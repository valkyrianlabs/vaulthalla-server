#include "storage/BucketAhead.hpp"

#include "log/Registry.hpp"
#include "notifications/OperatorNotificationBus.hpp"
#include "storage/RemoteAccess.hpp"

#include <fmt/format.h>

namespace vh::storage::bucket_ahead {

namespace bucket_ahead_detail {

using Q = db::query::vault::RemoteAhead;

std::string recordOf(const uint64_t epoch, const std::optional<std::string>& at) {
    return at ? fmt::format("epoch {} of {}", epoch, *at) : fmt::format("epoch {}", epoch);
}

void tell(const Row& row) {
    const auto text = message(row);
    notifications::OperatorNotification n;
    n.eventKey = kStop;
    n.eventType = "sync";
    n.severity = row.moved() ? "critical" : "warning";
    n.recipientGroup = "security";
    n.fingerprint = fmt::format("{}:{}:{}", kStop, row.remote_id, row.moved() ? "moved" : "found");
    n.rendered.subject = row.moved()
        ? fmt::format("[Vaulthalla] Another server writes to vault {} under this server's name", row.vault_id)
        : fmt::format("[Vaulthalla] Vault {} waits for a decision: its bucket is newer than this server", row.vault_id);
    n.rendered.text = text + "\n";
    n.rendered.html = "<p>" + text + "</p>";
    n.tags = {{"event_type", "sync"}, {"severity", n.severity}, {"vault_id", std::to_string(row.vault_id)},
              {"reason", kStop}};
    if (!notifications::OperatorNotificationBus::instance().enqueue(std::move(n)))
        log::Registry::sync()->warn("[BucketAhead] Dropped the alert for vault {}: the queue is full", row.vault_id);
}

}

std::string message(const Row& row) {
    namespace d = bucket_ahead_detail;
    const auto last = row.known_epoch ? "the last one it remembers is " + d::recordOf(*row.known_epoch, row.known_at)
                                      : std::string("it remembers none");
    if (row.moved())
        return fmt::format("Another server is running with a copy of this server's database: the bucket of vault {} keeps "
                           "changing under this server's own name while this server only watches (now {}; {}). This server "
                           "changed nothing and writes nothing to the bucket. Switch one of the two off. To go on with this "
                           "one: vh vault remote catch-up {} --other-server-off",
                           row.vault_id, d::recordOf(row.epoch, row.published_at), last, row.vault_id);
    return fmt::format("The bucket of vault {} holds a newer state than this server remembers: its newest record, {}, was "
                       "written under this server's own name, and {}. Most likely this server was restored from an older "
                       "backup; if it was not, another server is running with a copy of its database. Nothing was changed, "
                       "and nothing is written to the bucket until someone decides. What going on would change: vh vault "
                       "remote catch-up {}",
                       row.vault_id, d::recordOf(row.epoch, row.published_at), last, row.vault_id);
}

Row note(const vault::model::RemoteRef remote, const Found& found) {
    const auto noted = bucket_ahead_detail::Q::note(remote, found);
    remote_access::hold(remote);
    if (noted.first || noted.moved_now) {
        log::Registry::sync()->warn("[BucketAhead] {}", message(noted.row));
        bucket_ahead_detail::tell(noted.row);
    }
    return noted.row;
}

void settleWaiting(const vault::model::RemoteRef remote) {
    if (bucket_ahead_detail::Q::settle(remote))
        log::Registry::sync()->info("[BucketAhead] Vault {}: this server knows what its bucket holds again; writes to it go on",
                                    remote.vault_id);
    remote_access::release(remote);
}

void taken(const vault::model::RemoteRef remote) {
    bucket_ahead_detail::Q::markTaken(remote);
    remote_access::release(remote);
    log::Registry::sync()->info("[BucketAhead] Vault {}: the newer state of its bucket was taken in; writes to it go on",
                                remote.vault_id);
}

bool merging(const vault::model::RemoteRef remote) {
    const auto row = bucket_ahead_detail::Q::get(remote);
    return row && !row->waiting();
}

void merged(const vault::model::RemoteRef remote) { bucket_ahead_detail::Q::remove(remote); }

void refresh(const vault::model::RemoteRef remote) {
    if (remote.id == 0) return;   // not stored yet
    try {
        if (const auto row = bucket_ahead_detail::Q::get(remote); row && row->waiting()) remote_access::hold(remote);
        else remote_access::release(remote);
    } catch (const std::exception& e) {
        // The first write asks the bucket anyway (Remote::requireWrite).
        log::Registry::storage()->warn("[BucketAhead] Vault {}: not read whether its bucket waits for a decision: {}",
                                       remote.vault_id, e.what());
    }
}

}
