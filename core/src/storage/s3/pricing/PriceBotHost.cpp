#include "storage/s3/pricing/PriceBotHost.hpp"

#include "platform/ChildProcess.hpp"
#include "platform/Fd.hpp"
#include "preview/derive/Runner.hpp"
#include "storage/s3/pricing/PriceCatalogBundle.hpp"
#include "storage/s3/pricing/PriceCatalogTransport.hpp"

#include <paths.h>

#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fstream>
#include <sstream>
#include <thread>
#include <utility>
#include <vector>

namespace vh::storage::s3::pricing {

// Named, not anonymous: the unity build joins this file with the rest of pricing.
namespace price_bot_host_detail {

constexpr int kHighFdBase = 16;
constexpr std::size_t kMaxChildFds = 5;
constexpr std::size_t kContractOutputCap = 64 * 1024;
constexpr std::size_t kHealthCap = 256 * 1024;
constexpr auto kReapGrace = std::chrono::seconds(5);

class Fd {
public:
    Fd() = default;
    explicit Fd(const int fd) : fd_(fd) {}
    ~Fd() { reset(); }
    Fd(Fd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    [[nodiscard]] int get() const { return fd_; }
    [[nodiscard]] bool open() const { return fd_ >= 0; }
    void reset() {
        if (fd_ >= 0) ::close(fd_);
        fd_ = -1;
    }

private:
    int fd_ = -1;
};

std::string errnoText(const char* what) { return std::string(what) + ": " + std::strerror(errno); }

bool makePipe(Fd& readEnd, Fd& writeEnd) {
    std::array<int, 2> fds{};
    if (!platform::fd::pipe(fds.data())) return false;
    readEnd = Fd(fds[0]);
    writeEnd = Fd(fds[1]);
    return true;
}

// Everything the child needs, prepared before fork.
struct ChildPlan {
    const char* path = nullptr;
    char* const* argv = nullptr;
    char* const* envp = nullptr;
    std::array<int, kMaxChildFds> fds{};  // sources for child fds 0..count-2; the last one is the exec status pipe
    std::size_t count = 0;
    pid_t parent = 0;
    int closeLoopLimit = 1024;
};

[[noreturn]] void childExec(const ChildPlan& plan) noexcept {
    const int statusTarget = static_cast<int>(plan.count) - 1;
    int statusFd = plan.fds[plan.count - 1];
    const auto fail = [&statusFd](const int err) {
        const ssize_t ignored = ::write(statusFd, &err, sizeof err);
        (void)ignored;
        ::_exit(127);
    };

    if (::setsid() < 0) fail(errno);
    if (const int armed = platform::child::armChild(plan.parent); armed < 0) ::_exit(127);  // the server died
    else if (armed != 0) fail(armed);

    sigset_t none;
    sigemptyset(&none);  // a macro on macOS: no ::
    ::sigprocmask(SIG_SETMASK, &none, nullptr);
    struct sigaction defaults{};
    defaults.sa_handler = SIG_DFL;
    for (int sig = 1; sig < NSIG; ++sig)
        if (sig != SIGKILL && sig != SIGSTOP) ::sigaction(sig, &defaults, nullptr);

    // Every source above the target range first, so no dup2 clobbers a source still needed.
    std::array<int, kMaxChildFds> high{};
    for (std::size_t i = 0; i < plan.count; ++i) {
        high[i] = ::fcntl(plan.fds[i], F_DUPFD, kHighFdBase);
        if (high[i] < 0) fail(errno);
    }
    statusFd = high[plan.count - 1];
    for (std::size_t i = 0; i < plan.count; ++i)
        if (::dup2(high[i], static_cast<int>(i)) < 0) fail(errno);
    statusFd = statusTarget;
    if (::fcntl(statusTarget, F_SETFD, FD_CLOEXEC) < 0) fail(errno);
    platform::child::closeFrom(static_cast<int>(plan.count), plan.closeLoopLimit);
    if (::chdir("/") != 0) fail(errno);

    ::execve(plan.path, plan.argv, plan.envp);
    fail(errno);
    ::_exit(127);  // unreachable
}

// The descriptor the child gets as its stdout/stderr: the server's own when open, else /dev/null.
int inheritedOr(const int fd, const int fallback) { return ::fcntl(fd, F_GETFD) >= 0 ? fd : fallback; }

struct Spawned {
    pid_t pid = -1;
    std::string error;
};

// fork + exec of `argv` with `env` and the child fds `sources` (0, 1, 2, ...). Waits only for the exec (close-on-exec
// status pipe), never for the child.
Spawned spawnChild(const std::vector<std::string>& args, const std::vector<std::string>& env,
                   const std::vector<int>& sources) {
    Spawned out;
    std::vector<std::string> argStore = args, envStore = env;
    std::vector<char*> argv, envp;
    for (auto& a : argStore) argv.push_back(a.data());
    argv.push_back(nullptr);
    for (auto& e : envStore) envp.push_back(e.data());
    envp.push_back(nullptr);

    Fd statusR, statusW;
    if (!makePipe(statusR, statusW)) {
        out.error = errnoText("pipe");
        return out;
    }
    ChildPlan plan;
    plan.path = argStore.front().c_str();
    plan.argv = argv.data();
    plan.envp = envp.data();
    for (const int fd : sources) plan.fds[plan.count++] = fd;
    plan.fds[plan.count++] = statusW.get();
    plan.parent = ::getpid();
    if (rlimit current{}; ::getrlimit(RLIMIT_NOFILE, &current) == 0 && current.rlim_cur != RLIM_INFINITY)
        plan.closeLoopLimit = static_cast<int>(std::min<rlim_t>(current.rlim_cur, 1u << 20));

    out.pid = platform::child::forkForExec();
    if (out.pid < 0) {
        out.error = errnoText("fork");
        return out;
    }
    if (out.pid == 0) childExec(plan);
    statusW.reset();

    int execErr = 0;
    ssize_t got = 0;
    do got = ::read(statusR.get(), &execErr, sizeof execErr);
    while (got < 0 && errno == EINTR);
    if (got == static_cast<ssize_t>(sizeof execErr)) {
        out.error = "exec " + args.front() + ": " + std::strerror(execErr);
        int status = 0;
        while (::waitpid(out.pid, &status, 0) < 0 && errno == EINTR) {}
        out.pid = -1;
    }
    return out;
}

std::optional<PriceBotExit> exitOf(const int status) {
    PriceBotExit exit;
    if (WIFEXITED(status)) exit.code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) exit.signal = WTERMSIG(status);
    return exit;
}

std::optional<std::string> readCapped(const std::filesystem::path& path, const std::size_t cap) {
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size > cap) return std::nullopt;
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::ostringstream buf;
    buf << in.rdbuf();
    auto text = buf.str();
    if (text.size() > cap) return std::nullopt;
    return text;
}

bool ensurePrivateDirectory(const std::filesystem::path& dir, std::string& error) {
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
        error = errnoText(("mkdir " + dir.string()).c_str());
        return false;
    }
    struct stat st{};
    if (::lstat(dir.c_str(), &st) != 0) {
        error = errnoText(("stat " + dir.string()).c_str());
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        error = dir.string() + " is not a directory";
        return false;
    }
    if (st.st_uid != ::geteuid()) {
        error = dir.string() + " is owned by uid " + std::to_string(st.st_uid) + ", not the server's account";
        return false;
    }
    if ((st.st_mode & 07777) != 0700 && ::chmod(dir.c_str(), 0700) != 0) {
        error = errnoText(("chmod " + dir.string()).c_str());
        return false;
    }
    return true;
}

} // namespace price_bot_host_detail

PriceBotProcessHost::PriceBotProcessHost(PriceBotProcessHostOptions options)
    : options_(std::move(options)),
      root_(options_.root.empty() ? paths::getBackingPath() / "price-bot" : options_.root) {
    if (!paths::testMode) options_.enforce_trust = true;
    if (!options_.key) options_.key = [] { return loadNodePublisherKey(true); };
}

PriceBotProbe PriceBotProcessHost::probe() {
    PriceBotProbe out;
#if defined(__APPLE__)
    out.detail = "the price bot does not run on macOS";
    return out;
#else
    struct stat st{};
    if (::stat(options_.executable.c_str(), &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            out.detail = std::string(kPriceBotPackage) + " is not installed (" + options_.executable.string() + ")";
            return out;
        }
        out.kind = PriceBotProbe::Kind::Untrusted;
        out.detail = price_bot_host_detail::errnoText(("cannot stat " + options_.executable.string()).c_str());
        return out;
    }
    std::error_code ec;
    const auto canonical = std::filesystem::canonical(options_.executable, ec);
    if (ec) {
        out.kind = PriceBotProbe::Kind::Untrusted;
        out.detail = "cannot resolve " + options_.executable.string() + ": " + ec.message();
        return out;
    }
    if (options_.enforce_trust)
        if (auto problem = preview::derive::Runner::helperTrustProblem(canonical); !problem.empty()) {
            out.kind = PriceBotProbe::Kind::Untrusted;
            out.detail = std::move(problem);
            return out;
        }
    if (::stat(canonical.c_str(), &st) != 0 || !S_ISREG(st.st_mode) ||
        ::faccessat(AT_FDCWD, canonical.c_str(), X_OK, AT_EACCESS) != 0) {
        out.kind = PriceBotProbe::Kind::Untrusted;
        out.detail = canonical.string() + " is not an executable regular file";
        return out;
    }
    out.kind = PriceBotProbe::Kind::Ready;
    out.path = canonical;
    out.identity = {.device = static_cast<std::uint64_t>(st.st_dev),
                    .inode = static_cast<std::uint64_t>(st.st_ino),
                    .size = static_cast<std::int64_t>(st.st_size),
                    .mtime_ns = static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000LL +
                                static_cast<std::int64_t>(st.st_mtim.tv_nsec)};
    return out;
#endif
}

std::optional<std::string> PriceBotProcessHost::runContract(const std::filesystem::path& executable, std::string& error) {
    namespace d = price_bot_host_detail;
    d::Fd devnull(::open("/dev/null", O_RDWR | O_CLOEXEC));
    d::Fd outR, outW;
    if (!devnull.open() || !d::makePipe(outR, outW)) {
        error = d::errnoText("pipe");
        return std::nullopt;
    }
    const auto spawned = d::spawnChild({executable.string(), "contract"}, {}, {devnull.get(), outW.get(), devnull.get()});
    outW.reset();
    if (spawned.pid < 0) {
        error = spawned.error;
        return std::nullopt;
    }

    const auto deadline = std::chrono::steady_clock::now() + options_.contract_timeout;
    std::string output;
    bool timedOut = false;
    std::array<char, 4096> buf{};
    while (true) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0) {
            timedOut = true;
            break;
        }
        pollfd pfd{.fd = outR.get(), .events = POLLIN, .revents = 0};
        const int ready = ::poll(&pfd, 1, static_cast<int>(left.count()));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) {
            timedOut = ready == 0;
            break;
        }
        const ssize_t n = ::read(outR.get(), buf.data(), buf.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        output.append(buf.data(), static_cast<std::size_t>(n));
        if (output.size() > d::kContractOutputCap) {
            error = "its output exceeded " + std::to_string(d::kContractOutputCap) + " bytes";
            ::kill(-spawned.pid, SIGKILL);
            break;
        }
    }
    if (timedOut) ::kill(-spawned.pid, SIGKILL);

    // Reaped within a bounded time; one stuck in uninterruptible sleep is reaped in the background.
    int status = 0;
    bool reaped = false;
    for (const auto until = std::chrono::steady_clock::now() + d::kReapGrace; std::chrono::steady_clock::now() < until;) {
        const pid_t got = ::waitpid(spawned.pid, &status, WNOHANG);
        if (got == spawned.pid || (got < 0 && errno != EINTR)) {
            reaped = got == spawned.pid;
            break;
        }
        if (timedOut || !error.empty()) ::kill(-spawned.pid, SIGKILL);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (!reaped) {
        ::kill(-spawned.pid, SIGKILL);
        std::thread([pid = spawned.pid] {
            int ignored = 0;
            while (::waitpid(pid, &ignored, 0) < 0 && errno == EINTR) {}
        }).detach();
        if (error.empty()) error = "it did not exit";
        return std::nullopt;
    }
    if (timedOut) {
        error = "it did not answer within " + std::to_string(options_.contract_timeout.count()) + " ms";
        return std::nullopt;
    }
    if (!error.empty()) return std::nullopt;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        const auto exit = d::exitOf(status);
        error = "it ended with " + describePriceBotExit(*exit);
        return std::nullopt;
    }
    return output;
}

PriceBotKeyState PriceBotProcessHost::signingKey() {
    if (!key_) {
        try {
            key_ = options_.key();
        } catch (const std::exception& e) {
            return {.ok = false, .key_id = {}, .error = e.what()};
        }
        if (!key_) return {.ok = false, .key_id = {}, .error = "no key"};
    }
    return {.ok = true, .key_id = key_->keyId(), .error = {}};
}

bool PriceBotProcessHost::prepareDirectories(std::string& error) {
    namespace d = price_bot_host_detail;
    std::error_code ec;
    std::filesystem::create_directories(root_.parent_path(), ec);
    return d::ensurePrivateDirectory(root_, error) && d::ensurePrivateDirectory(stateDir(), error) &&
           d::ensurePrivateDirectory(publicDir(), error);
}

std::optional<long long> PriceBotProcessHost::spawn(const PriceBotSpawnRequest& request, std::string& error) {
    namespace d = price_bot_host_detail;
    if (!key_) {
        error = "the signing key is not loaded";
        return std::nullopt;
    }
    d::Fd devnull(::open("/dev/null", O_RDWR | O_CLOEXEC));
    d::Fd keyR, keyW;
    if (!devnull.open() || !d::makePipe(keyR, keyW)) {
        error = d::errnoText("pipe");
        return std::nullopt;
    }
    {
        // Small enough for the pipe's buffer: written whole and closed before the child exists, so it reads to EOF.
        const auto pem = key_->privatePem();
        const auto bytes = pem.bytes();
        std::size_t written = 0;
        while (written < bytes.size()) {
            const ssize_t n = ::write(keyW.get(), bytes.data() + written, bytes.size() - written);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                error = d::errnoText("write the signing key");
                return std::nullopt;
            }
            written += static_cast<std::size_t>(n);
        }
    }
    keyW.reset();

    std::vector<std::string> env;
    env.reserve(request.environment.size());
    for (const auto& [name, value] : request.environment) env.push_back(name + "=" + value);
    const auto spawned = d::spawnChild({request.executable.string(), "run"}, env,
                                       {devnull.get(), d::inheritedOr(STDOUT_FILENO, devnull.get()),
                                        d::inheritedOr(STDERR_FILENO, devnull.get()), keyR.get()});
    if (spawned.pid < 0) {
        error = spawned.error;
        return std::nullopt;
    }
    return static_cast<long long>(spawned.pid);
}

void PriceBotProcessHost::signal(const long long pid, const int sig) {
    if (pid <= 0) return;
    if (::kill(-static_cast<pid_t>(pid), sig) != 0) ::kill(static_cast<pid_t>(pid), sig);
}

std::optional<PriceBotExit> PriceBotProcessHost::reap(const long long pid) {
    int status = 0;
    pid_t got = 0;
    do got = ::waitpid(static_cast<pid_t>(pid), &status, WNOHANG);
    while (got < 0 && errno == EINTR);
    if (got == 0) return std::nullopt;
    if (got < 0) return PriceBotExit{};  // not our child any more: nothing to wait for, the status is unknown
    return price_bot_host_detail::exitOf(status);
}

std::optional<PriceBotHealth> PriceBotProcessHost::readHealth() {
    const auto text = price_bot_host_detail::readCapped(publicDir() / "health.json", price_bot_host_detail::kHealthCap);
    if (!text) return std::nullopt;
    return parsePriceBotHealth(*text);
}

std::optional<std::string> PriceBotProcessHost::currentRelease() {
    std::error_code ec;
    const auto target = std::filesystem::read_symlink(publicDir() / "current", ec);
    if (ec || target.parent_path() != "releases" || target.filename().empty()) return std::nullopt;
    auto name = target.filename().string();
    if (!priceArtifactPathAllowed(name)) return std::nullopt;
    return name;
}

std::optional<std::string> PriceBotProcessHost::readPublishedBundle(const std::string& release, std::string& error) const {
    if (!priceArtifactPathAllowed(release) || release.find('/') != std::string::npos) {
        error = "unsafe release name";
        return std::nullopt;
    }
    const auto path = publicDir() / "releases" / release / "catalog.bundle.json";
    auto text = price_bot_host_detail::readCapped(path, kPriceCatalogBundleMaxBytes);
    if (!text) error = "cannot read " + path.string() + " (missing, unreadable or larger than " +
                       std::to_string(kPriceCatalogBundleMaxBytes) + " bytes)";
    return text;
}

} // namespace vh::storage::s3::pricing
