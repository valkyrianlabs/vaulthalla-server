#include "sync/Outside.hpp"

#include "config/Registry.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/Trash.hpp"
#include "db/query/sync/Conflict.hpp"
#include "email/templates/OperatorTemplates.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "fs/model/file/Trashed.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "notifications/OperatorNotificationBus.hpp"
#include "recovery/local/Versions.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/ETagProof.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "trash/Room.hpp"
#include "units/Size.hpp"
#include "vault/Content.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <cmath>
#include <map>
#include <mutex>
#include <utility>

namespace vh::sync::outside {

namespace outside_detail {

thread_local Recording* current = nullptr;

std::string size(const uint64_t bytes) { return units::sizeText(bytes); }

Changes::Version versionOf(const fs::model::File& f) { return {.bytes = f.size_bytes, .at = f.updated_at}; }

// The event of a pass, found once for all its files. Its worker threads ask at the same time.
uint64_t eventOf(const bucket_change::Change& change) {
    static std::mutex m;
    static std::map<uint32_t, std::pair<std::string, uint64_t>> known;   // by remote: the pass, its event
    const auto remote = change.remote.ref();
    std::scoped_lock lock(m);
    auto& [pass, event] = known[remote.id];
    if (event && !change.event.id.empty() && pass == change.event.id) return event;
    event = Changes::eventFor(remote, change.remote.row().name, change.event.vault_files, change.event.changes);
    pass = change.event.id;
    return event;
}

bool sameEtag(const std::string& a, const std::string& b) {
    return !a.empty() && storage::s3::etag::unquoted(a) == storage::s3::etag::unquoted(b);
}

std::string pathOf(const fs::model::File& f) { return fs::model::makeAbsolute(f.path).generic_string(); }

}

uint64_t limitBytes() {
    return static_cast<uint64_t>(std::llround(config::Registry::get().vaults.smart_versioning.limit_gb * static_cast<double>(units::kGB)));
}

bool keeps(const storage::CloudEngine& engine) {
    if (!engine.vault || !limitBytes() || mirror::access::held(engine.vault->id)) return false;
    const auto policy = engine.remote_policy();
    return policy && policy->conflict_policy == model::RemotePolicy::ConflictPolicy::Auto &&
           !recovery::local::versioningPolicy(engine.vault->id).enabled;
}

Recording::Recording(const storage::CloudEngine& engine, const bucket_change::Change& change)
    : engine_(engine), change_(change), outer_(std::exchange(outside_detail::current, this)) {
    using What = bucket_change::Change::What;
    const auto& mine = change.previous;
    try {
        if (!keeps(engine)) return;
        note_ = {.vault_id = engine.vault->id, .file_uid = mine ? mine->object_uid : std::nullopt,
                 .path = mine ? outside_detail::pathOf(*mine) : change.key};
        const auto open = Changes::openOf(note_.vault_id, note_.file_uid, note_.path);
        if (change.what == What::Added && !open) return;   // new here: nothing was lost
        note_.event_id = outside_detail::eventOf(change);
        note_.what = change.what == What::Removed ? Changes::What::Deleted : Changes::What::Changed;
        if (mine) {
            const auto base = db::query::sync::Conflict::baseline(change.remote.ref(), mine->id);
            const bool changedHere = base && model::localChangedSince(*mine, *base);
            if (changedHere && change.what != What::Removed) note_.what = Changes::What::Both;
            note_.mine = outside_detail::versionOf(*mine);
            note_.mine_is_theirs = open && !open->server_won && holdsTheirs(*open, *mine, &change.remote);
        }
        if (const auto& theirs = change.object) {
            note_.theirs = outside_detail::versionOf(*theirs);
            note_.theirs_etag = storage::s3::etag::unquoted(theirs->remote_etag.value_or(""));
        }
        active_ = true;
    } catch (...) {
        outside_detail::current = outer_;
        throw;
    }
}

Recording::~Recording() { outside_detail::current = outer_; }

void Recording::kept(pqxx::work& txn, const uint32_t trashId) {
    auto* r = outside_detail::current;
    if (!r || !r->active_) return;
    auto n = r->note_;
    n.kept = trashId;
    Changes::record(txn, n);
    r->recorded_ = true;
}

void Recording::unchanged() noexcept {
    if (outside_detail::current) outside_detail::current->unchanged_ = true;
}

void Recording::followed(const std::shared_ptr<fs::model::File>& now) {
    if (!active_ || unchanged_) return;
    try {
        // An empty file that got content lost nothing.
        if (!recorded_ && !(change_.previous && change_.previous->size_bytes == 0))
            db::Transactions::exec("outside::Recording::followed", [&](pqxx::work& txn) {
                auto n = note_;
                if (now) n.file_uid = now->object_uid;
                n.lost = Changes::Lost::NotHere;
                Changes::record(txn, n);
            });
        if (now && now->object_uid)
            Changes::followed(engine_.vault->id, *now->object_uid, storage::generationOf(*now).sourceId(), now->size_bytes);
    } catch (const std::exception& e) {   // the file is what it should be, and what it was is in the trash
        log::Registry::sync()->warn("[Outside] Vault {}: a change made outside Vaulthalla to {} was not listed: {}",
                                    engine_.vault->id, log::path(change_.key), e.what());
    }
}

bool holdsTheirs(const Changes::Row& change, const fs::model::File& file, const storage::Remote* remote) {
    if (!change.theirs_source.empty() && change.theirs_source == storage::generationOf(file).sourceId()) return true;
    // The server stopped before it could note that: what both sides agreed on says it too.
    const auto base = remote ? db::query::sync::Conflict::baseline(remote->ref(), file.id) : std::nullopt;
    return base && !model::localChangedSince(file, *base) && outside_detail::sameEtag(change.theirs_etag, base->remote_etag.value_or(""));
}

void keepTheirs(const storage::CloudEngine& engine, const bucket_change::Change& change) {
    using Q = db::query::fs::Trash;
    if (!keeps(engine) || !change.previous || !change.object) return;
    const auto head = change.remote.headObjectKeyStrict(change.key);
    if (!head) return;   // the upload finds out the same
    const auto etag = storage::s3::etag::unquoted(head->etag);

    const auto path = outside_detail::pathOf(*change.previous);
    uint32_t row = 0;
    uint64_t id = 0;
    if (const auto open = Changes::openOf(engine.vault->id, change.previous->object_uid, path); open && open->server_won) {
        const auto there = open->theirs_kept ? Q::get(*open->theirs_kept) : nullptr;
        if (outside_detail::sameEtag(open->theirs_etag, etag)) {   // the upload was cut off, and is tried again
            if (!there || there->blob_id) return;
            row = there->id;
            id = open->id;
        }
    }

    const auto stored = head->content_length.value_or(change.object->size_bytes);
    const auto plain = head->encrypted && !head->iv_b64.empty() ? vault::content::plaintextSizeOfGeneration(stored, head->iv_b64)
                                                                : std::optional(stored);
    const auto fits = [&] {
        const auto needed = vault::content::newSealedSize(stored);
        uint64_t used = 0;
        for (const auto& e : Changes::openEvents())
            if (!e.ends_at && !e.held_at) used += e.kept_bytes;
        const auto disk = trash::disk();
        return used + needed <= limitBytes() && engine.freeSpace() >= needed && !(disk && disk->low());
    };
    const bool fetch = plain && *plain > 0 && !head->archive.blocksRead() && (row || fits());

    Changes::Note n{.event_id = outside_detail::eventOf(change), .vault_id = engine.vault->id,
                    .file_uid = change.previous->object_uid, .path = path, .what = Changes::What::Both, .server_won = true,
                    .mine = outside_detail::versionOf(*change.previous),
                    .theirs = Changes::Version{.bytes = plain.value_or(stored), .at = change.object->updated_at}, .theirs_etag = etag};
    if (!fetch) n.lost = Changes::Lost::NotFetched;
    if (!row)
        db::Transactions::exec("outside::keepTheirs", [&](pqxx::work& txn) {
            if (fetch) n.kept = row = Changes::addTheirs(txn, change.previous->id, *n.theirs, etag, head->iv_b64, head->key_version);
            id = Changes::record(txn, n);
        });
    if (!fetch) return;
    try {
        engine.fetchTrashed(change.remote, *Q::get(row));
        return;
    } catch (const storage::IntegrityError& e) {
        log::Registry::sync()->warn("[Outside] The bucket's version of {} can't be opened and is not kept: {}", log::path(path), e.what());
    } catch (const storage::ContentUnavailable& e) {
        log::Registry::sync()->info("[Outside] The bucket's version of {} is not kept: {}", log::path(path), e.what());
    } catch (const storage::s3::RequestBudgetExceeded& e) {
        log::Registry::sync()->info("[Outside] The bucket's version of {} is not kept (budget): {}", log::path(path), e.what());
    }
    (void)Q::empty({row}, Q::Why::Missing);
    Changes::notFetched(id);
}

void settle() {
    static std::mutex m;
    std::scoped_lock lock(m);
    if (!Changes::anyOpen()) return;
    Changes::reconcile();
    auto events = Changes::openEvents();
    // What stays already isn't pushed out by a later one.
    std::ranges::stable_partition(events, [](const auto& e) { return !e.ends_at; });
    const auto limit = limitBytes();
    const auto now = std::time(nullptr);
    uint64_t used = 0;
    for (auto& e : events) {
        if (!e.kept_files) continue;
        // Versions in between are the first that don't fit: a program may write the same file again and again.
        if ((e.held_at ? 0 : used) + e.kept_bytes > limit && Changes::letInBetweenGo(e.id))
            if (const auto less = Changes::event(e.id)) e = *less;
        if (e.held_at) continue;
        if (used + e.kept_bytes <= limit) {
            used += e.kept_bytes;
            if (e.ends_at) Changes::setEnd(e.id, std::nullopt);
            continue;
        }
        const std::time_t day = std::chrono::seconds(kEndsAfter).count();
        // After its last change, but an event is a day long at most: later changes to its files don't put it off for ever.
        const auto due = std::max<std::time_t>(std::min(e.last_at, e.started_at + day), e.ends_at ? *e.ends_at - day : now) + day;
        if (!e.ends_at || *e.ends_at < due) Changes::setEnd(e.id, std::chrono::seconds(due - now));
    }
}

std::vector<Changes::Event> pressing() {
    auto events = Changes::openEvents();
    std::erase_if(events, [](const auto& e) { return !e.open || (!e.large() && !e.ends_at && !e.let_go); });
    return events;
}

std::string describe(const Changes::Event& e, const std::string& vaultName, const std::time_t now) {
    const auto files = std::max(e.files, e.expected);
    auto text = fmt::format("{} file{} of the vault {} {} changed or deleted in its bucket {}, and not through Vaulthalla.", files,
                            files == 1 ? "" : "s", vaultName, files == 1 ? "was" : "were", e.remote_name);
    if (e.let_go)
        text += fmt::format(" The earlier version{} of {} had to go, as the room was needed: what is there now stays.",
                            e.let_go == 1 ? "" : "s", e.let_go);
    if (!e.kept_files) return e.let_go ? text : text + " This server has no earlier version of them.";
    text += fmt::format(" This server still has the earlier versions of {} ({}).", e.kept_files, outside_detail::size(e.kept_bytes));
    if (!e.ends_at) return text + " They stay until somebody decides, or until the room is needed.";
    const auto left = std::max<std::time_t>(0, *e.ends_at - now);
    return text + (left >= 2 * 3600 ? fmt::format(" They are gone in {} hours, unless somebody decides before.", left / 3600)
                                    : fmt::format(" They are gone in {} minutes, unless somebody decides before.", (left + 59) / 60));
}

namespace outside_detail {

// False: it could not be sent, and is tried again.
bool tell(const Changes::Event& e, const std::string& vault, const std::time_t now, const int stage) {
    const auto text = describe(e, vault, now);
    const std::string where = "Decide on the Sync page of the console or of Vaulthalla Desktop, or with vh vault sync outside "
                              "list. \"Bring mine back\" puts the earlier versions back, \"Keep the changes\" leaves everything as "
                              "it is now.";
    notifications::OperatorNotification n;
    n.eventKey = "outside_changes";
    n.eventType = "storage";
    n.severity = e.ends_at ? "critical" : "warning";
    n.recipientGroup = "alerts";
    n.fingerprint = fmt::format("outside_changes:{}:{}:{}", e.id, e.ends_since.value_or(0), stage);
    n.rendered.subject = fmt::format("[Vaulthalla] {}the vault {} changed in its bucket, not through Vaulthalla",
                                     stage == 3 ? "Last hour: " : stage == 2 ? "Reminder: " : "", vault);
    n.rendered.text = text + "\n\n" + where + "\n";
    n.rendered.html = "<p>" + email::templates::escapeHtml(text) + "</p><p>" + email::templates::escapeHtml(where) + "</p>";
    n.tags = {{"event_type", "storage"}, {"severity", n.severity}, {"vault_id", std::to_string(e.vault_id)}};
    if (!notifications::OperatorNotificationBus::instance().enqueue(std::move(n))) return false;   // the queue is full
    log::Registry::audit()->warn("[outside] vault {}: event {}, notice {}: {}", e.vault_id, e.id, stage, text);
    return true;
}

}

void tick() noexcept {
    try {
        settle();
        const auto now = std::time(nullptr);
        for (const auto& e : pressing()) {
            int stage = 1;
            if (e.ends_at) {
                if (now >= *e.ends_at - 3600) stage = 3;
                else if (now >= *e.ends_since + (*e.ends_at - *e.ends_since) / 2) stage = 2;
            }
            if (stage <= e.told) continue;
            const auto& manager = runtime::Deps::get().storageManager;
            const auto engine = manager ? manager->getEngine(e.vault_id) : nullptr;
            if (outside_detail::tell(e, engine && engine->vault ? engine->vault->name : fmt::format("number {}", e.vault_id), now, stage))
                Changes::setTold(e.id, stage);
        }
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[Outside] Changes made outside Vaulthalla were not looked at: {}", e.what());
    }
}

}
