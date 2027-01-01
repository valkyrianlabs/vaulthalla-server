// Services
#include "auth/mfa/Policy.hpp"
#include "identities/Manager.hpp"
#include "../include/protocols/ProtocolService.hpp"
#include "runtime/Manager.hpp"
#include "runtime/Deps.hpp"
#include "runtime/TestInstance.hpp"

// Database
#include "db/Transactions.hpp"
#include "auth/Bootstrap.hpp"
#include "db/query/identities/User.hpp"
#include "db/query/sync/Event.hpp"

// Storage
#include "storage/Manager.hpp"
#include "vault/model/S3Vault.hpp"
#include "fs/Filesystem.hpp"

// Previews
#include "preview/cache/Maintenance.hpp"
#include "preview/derive/Queue.hpp"
#include "protocols/http/upload/Staging.hpp"
#include "protocols/s3/GatewayService.hpp"
#include "protocols/http/upload/Resumable.hpp"
#include "preview/render/Raster.hpp"

// Seed
#include "seed/include/seed_db.hpp"
#include "ops/BackupGrants.hpp"
#include "ops/SyncStatus.hpp"
#include "sync/Controller.hpp"
#include "connector/Grants.hpp"
#include "lockbox/Manager.hpp"
#include "storage/upstream/Guard.hpp"
#include "rbac/Mirrored.hpp"
#include "mirror/access/Access.hpp"
#include "vault/opaque/Gate.hpp"
#include "mirror/opaque/Recover.hpp"
#include "seed/include/init_db_tables.hpp"

// Misc
#include "config/Registry.hpp"
#include "crypto/secrets/KeyProvider.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <cstring>
#include <paths.h>
#include "concurrency/ThreadPoolManager.hpp"
#include "log/Registry.hpp"

// Libraries
#include <atomic>
#include <chrono>
#include <csignal>
#include <thread>
#include <cstdint>
#include <execinfo.h>
#include <unistd.h>
#include "platform/Process.hpp"
#include "platform/StateDirectory.hpp"
#include "platform/Waker.hpp"

using namespace vh::config;
using namespace vh::concurrency;
using namespace vh::storage;
using namespace vh::fs;

namespace {
// systemd SIGKILLs after TimeoutStopSec (30s). An orderly shutdown that hasn't finished by this deadline ends the
// process itself, which also closes /dev/fuse and so aborts the mount.
constexpr auto kShutdownDeadline = std::chrono::seconds(10);

std::atomic<bool> shouldExit{false};
std::atomic<int> receivedSignal{0};
vh::platform::Waker* signalWaker = nullptr;  // set before the handler is installed, never freed

// Async-signal-safe only (atomics, write, _exit): logging from here could deadlock on a lock the interrupted
// thread holds. The main thread reports the signal. A second SIGTERM/SIGINT during shutdown exits at once.
void signalHandler(const int signum) {
    if (shouldExit.exchange(true)) ::_exit(128 + signum);
    receivedSignal.store(signum);
    signalWaker->notify();
}

// A crashing FUSE daemon must die at once. A core dump first waits for every thread to stop, but a thread in close()
// on a file of our own mount (HTTP upload staging goes through FUSE) waits for a FUSE reply this process can no
// longer send: the dump never finishes, the mount hangs and so does everything touching it, apt included, while
// Restart=on-failure never fires. Not being dumpable skips the dump (and keeps decrypted bytes out of cores, as
// LimitCORE=0 intends), so the kernel kills the process, the mount aborts and systemd restarts the daemon. The
// handler leaves a backtrace in the journal in place of the core.
void fatalSignalHandler(const int signum) {
    static constexpr char kHeader[] = "[vaulthalla] fatal signal, backtrace:\n";
    (void)!::write(STDERR_FILENO, kHeader, sizeof(kHeader) - 1);
    void* frames[64];
    const int depth = ::backtrace(frames, 64);
    ::backtrace_symbols_fd(frames, depth, STDERR_FILENO);
    // SA_RESETHAND restored the default action: re-raise to terminate with the original signal.
    ::raise(signum);
}

void installCrashGuard() {
    if (const int err = vh::platform::process::disableCoreDumps(); err != 0)
        std::fprintf(stderr, "[vaulthalla] could not disable core dumps: %s\n", std::strerror(err));

    // backtrace() loads libgcc on first use, which allocates: do it now, never from a handler on a broken heap.
    void* warm[1];
    (void)::backtrace(warm, 1);

    struct sigaction action{};
    action.sa_handler = fatalSignalHandler;
    action.sa_flags = SA_RESETHAND | SA_NODEFER;
    sigemptyset(&action.sa_mask);
    for (const int sig : {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT})
        ::sigaction(sig, &action, nullptr);
}

// Installs the SIGTERM/SIGINT handler and starts the shutdown watcher, before anything else. From the first signal
// on, the process has kShutdownDeadline to exit, whatever main is doing: still starting up (a database that never
// answers), or stuck shutting down. The watcher also wakes main, which the handler itself can't safely do.
void startShutdownWatcher() {
    signalWaker = new vh::platform::Waker();

    struct sigaction action{};
    action.sa_handler = signalHandler;
    action.sa_flags = SA_RESTART;
    sigemptyset(&action.sa_mask);
    for (const int sig : {SIGINT, SIGTERM}) ::sigaction(sig, &action, nullptr);

    std::thread([] {
        if (!signalWaker->wait())
            // Not expected; fall back to polling the flag the handler sets.
            while (!shouldExit.load()) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        shouldExit.notify_all();

        std::this_thread::sleep_for(kShutdownDeadline);
        static constexpr char kMessage[] = "[vaulthalla] shutdown did not finish within 10s; exiting now\n";
        (void)!::write(STDERR_FILENO, kMessage, sizeof(kMessage) - 1);
        std::_Exit(EXIT_FAILURE);
    }).detach();
}

// Blocks until SIGTERM/SIGINT (no polling interval to wait out).
void waitForShutdownSignal() {
    while (!shouldExit.load()) shouldExit.wait(false);
    vh::log::Registry::vaulthalla()->info("[!] Signal {} received. Shutting down gracefully...", receivedSignal.load());
}

// --- Core Init ---

void initDB() {
    vh::db::Transactions::initFromConfig(Registry::get().database.pool_size);
    vh::db::seed::init_tables_if_not_exists();
    vh::db::Transactions::dbPool_->initPreparedStatements();

    if (!vh::db::query::identities::User::adminUserExists())
        vh::seed::seed_database();

    vh::seed::reconcileSystemPrincipals();
    vh::auth::bootstrap::retireLegacyDefaultPassword();
    vh::seed::reconcileGlobalVaultPolicies();
}

// A failure is not fatal: such a run then reads as stalled.
void closeSyncRunsCutShort() {
    try {
        if (const auto closed = vh::db::query::sync::Event::closeInterrupted(); closed > 0)
            vh::log::Registry::vaulthalla()->info("[*] {} sync run(s) were cut short when the server stopped", closed);
    } catch (const std::exception& e) {
        vh::log::Registry::vaulthalla()->warn("[!] Closing interrupted sync runs failed: {}", e.what());
    }
}

void initDeps() {
    vh::runtime::Deps::init();
    // #357 (D2): the MFA policy (`admins`) is checked against every signed-in web session's refresh row from the first
    // request on: an aal 1 session of an account that must have MFA is never grandfathered.
    vh::auth::mfa::policy::install();

    // Every account and group in one snapshot: FUSE, HTTP, S3 and session checks answer identity lookups from memory
    // from here on. A failure is not fatal: lookups then load (and remember) what they need on first use.
    try {
        vh::identities::manager().preload();
    } catch (const std::exception& e) {
        vh::log::Registry::vaulthalla()->warn("[!] Identity preload failed, loading on demand: {}", e.what());
    }
    vh::runtime::Deps::setSyncController(
        vh::runtime::Manager::instance().getSyncController()
    );

    // #362 (D1): devices paired before key-backup grants existed keep their automatic key backup through a migrated
    // grant over exactly what their user may export now, made once from migration 130's snapshot, before any device
    // can connect. Then every grant is checked against its revocation triggers, and every later account change is.
    if (const auto migrated = vh::ops::backup_grants::migratePending(); migrated > 0)
        vh::log::Registry::vaulthalla()->info("[*] {} paired device(s) keep automatic key backup (migrated grants)",
                                              migrated);
    try {
        (void)vh::ops::backup_grants::reconcile();
    } catch (const std::exception& e) {
        vh::log::Registry::vaulthalla()->warn("[!] Key-backup grant check failed: {}", e.what());
    }
    try {
        (void)vh::connector::reconcile();
    } catch (const std::exception& e) {
        vh::log::Registry::vaulthalla()->warn("[!] Connector grant check failed: {}", e.what());
    }
    // Lockbox (design/core/lockbox.md): sealed envelopes live in memory only, so every lockbox sealed before this start
    // lost its envelope with the last process. Marked before any session can ask for one; a failure is not fatal
    // (each such row is settled to lost when it is next touched).
    try {
        if (const auto lost = vh::lockbox::Manager().markSealedAsLostAtStartup(); lost > 0)
            vh::log::Registry::vaulthalla()->info("[*] {} sealed lockbox(es) lost their envelope with the restart", lost);
    } catch (const std::exception& e) {
        vh::log::Registry::vaulthalla()->warn("[!] Marking sealed lockboxes lost failed: {}", e.what());
    }
    // One server per database: a sync run still open belongs to a process that is gone. Before anything can sync.
    closeSyncRunsCutShort();
    try {
        vh::ops::sync_status::restoreCutShort();
    } catch (const std::exception& e) {
        vh::log::Registry::vaulthalla()->warn("[!] How far the last sync runs got is not shown: {}", e.what());
    }
    // One publication hook per process: key-backup grants (#362) and connector grants end with their user's rights.
    vh::identities::Manager::setPublishedHook([](const std::vector<uint32_t>& userIds, const bool everyone) {
        if (everyone) {
            (void)vh::ops::backup_grants::reconcile();
            (void)vh::connector::reconcile();
        } else if (!userIds.empty()) {
            (void)vh::ops::backup_grants::reconcile(userIds);
            (void)vh::connector::reconcile(userIds);
        }
    });
}

// --- Wiring ---

void wireStorage() {
    // Upstream bucket protection locks (#237) are loaded before any engine can make a request; a failure here stops
    // startup rather than running with an empty (unprotected) set.
    vh::storage::upstream::guard::reload();
    // The vaults held here as another server's copy (migration 162) resolve from what their core granted this server
    // alone, from the first request on: loaded before any engine serves one, and a failure stops startup rather than
    // resolving them from local roles.
    vh::rbac::mirrored::reload();
    // Their write gate (design/peers/mirror.md "Strict mode"): every write surface asks it, so it is loaded before any
    // engine serves a request too, and a failure stops startup rather than leaving such a copy writable.
    vh::mirror::access::reload();
    // A claim of a kept opaque copy interrupted by a stop (mirror/opaque/Recover.hpp, "Claiming a kept copy") is
    // settled from the database before anything loads: the copy's directory removed if it committed, the placed tree if
    // not. Never throws; what it can't settle waits for the next start or recovery.
    (void)vh::mirror::opaque::recover::sweepClaims();
    // The opaque vaults hosted here (vault/opaque/Gate.hpp): every surface refuses them with one typed refusal, which
    // needs the set before anything serves; a failure stops startup.
    vh::vault::opaque::reload();
    Filesystem::init(vh::runtime::Deps::get().storageManager);
    vh::runtime::Deps::get().storageManager->initStorageEngines();

    // Every start (so every upgraded install): legacy plaintext thumbnails and orphaned artifacts go away before
    // anything can serve them.
    vh::preview::cache::sweepAtStartup(vh::runtime::Deps::get().storageManager->getEngines());

    // Private HTTP upload staging (protocols/http/upload/Staging.hpp): a crash can leave partial uploads behind.
    vh::protocols::http::upload::staging::sweepAtStartup();

    // S3 gateway staging (#345): crashed request bodies go, plaintext multipart parts from older versions are sealed.
    vh::protocols::s3::sweepStagingAtStartup();

    // Resumable uploads (migration 114): sessions back in memory, the spool reconciled with the rows, interrupted
    // sealing and commits resumed on the upload workers.
    vh::protocols::http::upload::resumable::Service::recover();
}

// --- Runtime ---

void startRuntime() {
    vh::runtime::Manager::instance().startAll();
}

void stopRuntime() {
    vh::runtime::Manager::instance().stopAll(SIGTERM);
}

// --- Orchestration ---

void startVaulthalla() {
    const auto log = vh::log::Registry::vaulthalla();

    const auto& syncConfig = Registry::get().sync;
    ThreadPoolManager::instance().init({.syncWorkers = syncConfig.worker_threads,
                                        .syncPasses = syncConfig.max_concurrent_passes});
    {
        const auto workers = ThreadPoolManager::syncWorkersFor(syncConfig.worker_threads,
                                                               std::thread::hardware_concurrency());
        const auto passes = ThreadPoolManager::syncPassesFor(syncConfig.max_concurrent_passes);
        log->info("[*] Sync: {} operation thread(s), {} concurrent pass(es)", workers, passes);
        // Every sync thread may need a connection for a moment; the listeners and FUSE need theirs too.
        const auto poolSize = vh::db::DBPool::resolveSize(Registry::get().database.pool_size);
        if (poolSize < workers + passes)
            log->warn("[!] database.pool_size ({}) is below sync.worker_threads + sync.max_concurrent_passes ({}): sync "
                      "operations will wait for database connections; raise it (PostgreSQL max_connections permitting)",
                      poolSize, workers + passes);
    }

    // Before anything is written under it (sealed secrets, vault bytes, upload staging): only the daemon's uid may
    // traverse the backing tree. Fail closed: no secrets or storage without that boundary. (A no-op on Linux, where
    // the package owns its modes.)
    if (const auto problem = vh::platform::state::restrictToService(vh::paths::getBackingPath()); !problem.empty())
        throw std::runtime_error("cannot make the state directory private: " + problem);
    // Sealed secret blobs owner-only too (earlier releases wrote 0644 files in 0755 directories); contents untouched.
    (void)vh::crypto::secrets::KeyProvider::restrictSealedAccess();

    // Reader policies (preview.media.*) and the derived-artifact negative-cache TTL.
    vh::preview::cache::applyConfig();

    log->info("[*] Initializing database...");
    initDB();

    log->info("[*] Initializing runtime dependencies...");
    initDeps();

    log->info("[*] Wiring storage layer...");
    wireStorage();

    log->info("[*] Starting runtime...");
    startRuntime();

    log->info("[✓] Started Vaulthalla - The Final Cloud.");
}

void shutdownVaulthalla() {
    auto log = vh::log::Registry::vaulthalla();

    log->info("[*] Shutting down Vaulthalla services...");

    // First, while everything they need is up: each pass ends as cancelled, with what it did.
    if (const auto& sync = vh::runtime::Deps::get().syncController) sync->stopPasses();
    stopRuntime();
    // No request can enqueue any more: SIGKILL running converter helpers and join the derive workers while the
    // storage engines and the DB pool they use are still up.
    vh::preview::derive::Queue::instance().shutdown();
    ThreadPoolManager::instance().shutdown();
    // A pass that didn't get to its end in that time: closed here, as the next start would.
    closeSyncRunsCutShort();
    // Every listener has stopped. The resumable-upload workers are joined once more: ProtocolService joined them, but a
    // device-listener upload still finishing then could start them again, and a joinable thread left in their static
    // registry aborts the process at exit (#389).
    vh::protocols::http::upload::resumable::Service::shutdown();
    // Cached ws sessions go now, while their listeners' io_contexts (kept by the stopped services) and everything else
    // a session's teardown uses are still alive; never in static destruction after main (#397, #385).
    (void)vh::runtime::Deps::releaseSessions();

    log->info("[✓] Vaulthalla services shut down cleanly.");
}

// VH_TEST_MODE=1: a private instance for the integration engine (tools/harness). Refuses to start unless every
// path, the CLI socket and the database are private; never falls back to a real install's state.
constexpr int kExitConfig = 78;  // EX_CONFIG

bool enterTestInstanceMode() {
    const auto env = [](const char* key) { return std::getenv(key); };
    if (!vh::runtime::test_instance::requested(env)) return true;
    std::string hostname(256, '\0');
    if (::gethostname(hostname.data(), hostname.size()) != 0) hostname.clear();
    hostname.resize(std::strlen(hostname.c_str()));
    std::string cgroup;
    if (std::FILE* f = std::fopen("/proc/self/cgroup", "r")) {
        char buf[512];
        while (std::fgets(buf, sizeof buf, f)) cgroup += buf;
        std::fclose(f);
    }
    if (const auto why = vh::runtime::test_instance::hostRefusal(hostname, cgroup)) {
        std::fprintf(stderr, "[-] Refusing to start a test instance: %s\n", why->c_str());
        return false;
    }
    if (const auto why = vh::runtime::test_instance::refusal(env)) {
        std::fprintf(stderr, "[-] Refusing to start a test instance: %s\n", why->c_str());
        return false;
    }
    vh::paths::enableTestMode();
    // Test instances only: new encrypting vaults on the legacy path_v0 layout, so the harness can drill the bucket
    // layout migration (#373, `vhh drill migrate`) on a daemon whose product default is opaque_v1.
    if (const char* layout = std::getenv("VH_TEST_NEW_ENCRYPTING_LAYOUT"); layout && std::string_view(layout) == "path_v0")
        vh::vault::model::setNewEncryptingLayoutForTesting(vh::vault::model::StorageLayout::PathV0);
    std::fprintf(stderr, "[*] Test instance: config %s, CLI socket %s\n", vh::paths::getConfigPath().c_str(),
                 vh::paths::getCliSocketPath().c_str());
    return true;
}
}

int main() {
    installCrashGuard();
    if (!enterTestInstanceMode()) return kExitConfig;

    try {
        Registry::init();
        vh::log::Registry::init();
        for (const auto& deprecation : Registry::deprecations())
            vh::log::Registry::vaulthalla()->warn("[config] {}", deprecation);

        vh::preview::render::PdfiumLibrary pdfium;

        startShutdownWatcher();  // first: its deadline also covers startup and static destruction after main
        startVaulthalla();

        waitForShutdownSignal();
        shutdownVaulthalla();
        return EXIT_SUCCESS;

    } catch (const std::exception& e) {
        // Config is loaded before logging, so a malformed or missing config.yaml lands here with no logger;
        // calling it would throw again and abort with a core dump instead of this message (vh-storage).
        try {
            vh::log::Registry::vaulthalla()->error("[-] Failed to initialize Vaulthalla: {}", e.what());
        } catch (...) {
            std::fprintf(stderr, "[-] Failed to initialize Vaulthalla: %s\n", e.what());
        }
        return EXIT_FAILURE;
    }
}
