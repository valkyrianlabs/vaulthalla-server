#include "ops/Outside.hpp"

#include "audit/Trail.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Trash.hpp"
#include "db/query/sync/ObjectIdentity.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/ops/file.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "ops/RecoveryAccess.hpp"
#include "ops/Trash.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/permission/vault/sync/Config.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "sync/Controller.hpp"
#include "sync/Outside.hpp"
#include "sync/model/Action.hpp"
#include "trash/Restore.hpp"
#include "trash/Room.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <utility>

namespace vh::ops::outside {

namespace outside_detail {

using Changes = vh::db::query::sync::OutsideChange;
using Q = vh::db::query::fs::Trash;
using Action = vh::rbac::permission::vault::FilesystemAction;
using Gate = vh::ops::recovery::access::Gate;
using EnginePtr = std::shared_ptr<vh::storage::CloudEngine>;
using FilePtr = std::shared_ptr<vh::fs::model::File>;

std::string filesText(const uint64_t n) { return fmt::format("{} file{}", n, n == 1 ? "" : "s"); }

EnginePtr engineOf(const uint32_t vaultId) {
    const auto& manager = vh::runtime::Deps::get().storageManager;
    auto engine = manager ? std::dynamic_pointer_cast<vh::storage::CloudEngine>(manager->getEngine(vaultId)) : nullptr;
    return engine && engine->vault && !vh::mirror::access::held(vaultId) ? engine : nullptr;
}

const vh::storage::Remote* remoteOf(const vh::storage::CloudEngine& engine, const std::optional<uint32_t> id) {
    for (const auto& r : engine.remotes())
        if (id && r->ref().id == *id) return r.get();
    return nullptr;
}

std::vector<Changes::Row> visible(Gate& gate, const uint64_t eventId) {
    auto rows = Changes::openChanges(eventId);
    std::erase_if(rows, [&](const auto& r) { return !gate.allows(r.path, Action::Lookup); });
    return rows;
}

// The version that isn't the file's now, if this server has it.
std::optional<uint32_t> otherOf(const Changes::Row& r) { return r.server_won ? r.theirs_kept : r.mine_kept; }

std::string stateOf(const Changes::Row& r) {
    return otherOf(r) ? "kept" : std::string(Changes::code(r.lost.value_or(Changes::Lost::LetGo)));
}

bool mayDecide(Gate& gate, const Changes::Row& r) {
    return gate.allows(r.path, gate.exists(r.path) ? Action::Overwrite : Action::Write);
}

Event viewOf(const Changes::Event& e, const vh::storage::CloudEngine& engine, const std::vector<Changes::Row>& rows, Gate& gate,
             const bool settings) {
    Event out{.id = e.id, .vault_id = e.vault_id, .vault_name = engine.vault->name, .remote_id = e.remote_id, .remote_name = e.remote_name,
              .started_at = e.started_at, .last_at = e.last_at, .files = rows.size(), .large = e.large(), .ends_at = e.ends_at,
              .held = e.held_at.has_value(), .limit_bytes = vh::sync::outside::limitBytes()};
    if (const auto* remote = remoteOf(engine, e.remote_id)) {
        if (const auto key = remote->apiKey()) out.provider = vh::vault::model::to_string(key->provider);
        if (settings) out.bucket = remote->row().bucket;
    }
    for (const auto& r : rows) {
        ++(r.what == Changes::What::Changed ? out.changed : r.what == Changes::What::Deleted ? out.deleted : out.both);
        out.kept_bytes += r.kept_bytes;
        if (otherOf(r)) ++out.kept_files;
        else ++(r.lost == Changes::Lost::NotHere ? out.not_here : r.lost == Changes::Lost::NotFetched ? out.not_fetched : out.let_go);
        if (!out.may_decide) out.may_decide = mayDecide(gate, r);
    }
    if (e.vault_files) out.share = std::min(100.0, 100.0 * static_cast<double>(rows.size()) / static_cast<double>(e.vault_files));
    const auto disk = vh::trash::disk();
    out.can_hold = out.may_decide && e.ends_at && out.kept_files && !(disk && disk->low());
    if (out.can_hold && disk) out.free_bytes = disk->free;
    if (out.may_decide && out.kept_files)
        if (const auto room = vh::trash::roomForDecided(engine); room && *room < out.kept_bytes) out.trash_room_bytes = *room;
    return out;
}

// An event the caller sees something of.
struct Open {
    Changes::Event event;
    EnginePtr engine;
    std::vector<Changes::Row> rows;
};
Open openEvent(const Actor& actor, const uint64_t id, std::optional<Gate>& gate) {
    requireActor(actor);
    if (const auto e = Changes::event(id)) {
        Open out{.event = *e, .engine = engineOf(e->vault_id), .rows = {}};
        if (out.engine) {
            gate.emplace(actor, out.engine);
            out.rows = visible(*gate, id);
            if (!out.rows.empty()) return out;
        }
    }
    throw NotFound("nothing is left to decide about event " + std::to_string(id));
}

// One caller at a time decides about an event.
class Busy {
public:
    explicit Busy(const uint64_t id) : id_(id) {
        std::scoped_lock lock(mutex());
        if (!events().insert(id).second)
            throw Conflict("somebody is deciding about these files right now. Look again in a moment");
    }
    ~Busy() {
        std::scoped_lock lock(mutex());
        events().erase(id_);
    }
    Busy(const Busy&) = delete;
    Busy& operator=(const Busy&) = delete;

private:
    static std::mutex& mutex() {
        static std::mutex m;
        return m;
    }
    static std::set<uint64_t>& events() {
        static std::set<uint64_t> s;
        return s;
    }
    uint64_t id_;
};

// The file a change is about, as it is now.
FilePtr fileOf(const Changes::Row& r) {
    auto file = r.file_uid ? vh::db::query::sync::ObjectIdentity::fileByUid(r.vault_id, *r.file_uid) : nullptr;
    return file ? file : vh::db::query::fs::File::getFileByPath(r.vault_id, r.path);
}

// Puts the wanted version into the file, or the file back where it was. `one`: the caller named this file.
bool bringBack(const Actor& actor, const Open& open, Gate& gate, const Changes::Row& r, const Decision decision, const bool one) {
    const auto id = decision == Decision::Theirs ? r.theirs_kept : r.mine_kept;
    const auto kept = id ? Q::get(*id) : nullptr;
    if (!kept || kept->deleted_at || kept->emptied_at) return false;
    auto into = fileOf(r);
    if (into && !r.server_won && !vh::sync::outside::holdsTheirs(r, *into, remoteOf(*open.engine, open.event.remote_id))) {
        if (!one) throw Conflict("it was saved here again since, and stays as it is. Decide about it on its own");
        if (!kept->content_of) into = nullptr;   // another file has its name now: it comes back beside that one
    }
    (void)vh::ops::trash::restoreOne(actor, open.engine, gate, *kept, into);
    return true;
}

// What goes up again when this server's versions come back.
void confirmUpload(const Open& open, const std::vector<Changes::Row>& rows, const Decision decision) {
    namespace pricing = vh::storage::s3::pricing;
    vh::sync::model::S3CostEstimate planned;
    for (const auto& r : rows) {
        const auto& version = decision == Decision::Theirs ? r.theirs : r.mine;
        if (!otherOf(r) || !version || r.server_won != (decision == Decision::Theirs)) continue;
        ++planned.put_requests;
        planned.planned_upload_bytes += version->bytes;
    }
    if (planned.planned_upload_bytes < kLargeUpload && planned.put_requests < kManyUploads) return;
    double cost = 0;
    std::string currency;
    bool known = true;
    for (const auto& remote : open.engine->remotes()) {
        if (!remote->syncs()) continue;
        const auto price = pricing::estimatePlannedS3Sync(*remote, planned, {.mode = pricing::PriceEstimateMode::BudgetConservative});
        known = known && price.available;
        if (!price.available) continue;
        cost += std::strtod(price.estimated_cost.c_str(), nullptr);
        currency = price.currency;
    }
    const auto buckets = std::ranges::count_if(open.engine->remotes(), [](const auto& r) { return r->syncs(); });
    throw NeedsConfirmation(UPLOAD_CONFIRM, fmt::format(
        "This sends {} ({}) to {} again. {}", filesText(planned.put_requests), vh::fs::ops::bytesToSize(planned.planned_upload_bytes),
        buckets == 1 ? std::string("the bucket") : fmt::format("each of the vault's {} buckets", buckets),
        !known                   ? std::string("What the provider charges for it isn't known.")
        : currency == "USD"      ? fmt::format("The provider's list price for it: about ${:.2f}.", cost)
                                 : fmt::format("The provider's list price for it: about {:.2f} {}.", cost, currency)));
}

template <class T>
nlohmann::json orNull(const std::optional<T>& v) { return v ? nlohmann::json(*v) : nlohmann::json(nullptr); }

}

std::vector<Event> list(const Actor& actor, const std::optional<uint32_t> vaultId) {
    namespace d = outside_detail;
    using ConfigPerm = vh::rbac::permission::vault::sync::SyncConfigPermissions;
    requireActor(actor);
    // Over all vaults a "no" is an answer: one behind an identity check is left out. Asked about that one, it says so.
    std::optional<vh::rbac::resolver::vault::QuietFilesystemDenials> quiet;
    if (!vaultId) quiet.emplace();
    std::vector<Event> out;
    std::map<uint32_t, d::Gate> gates;
    for (const auto& e : d::Changes::openEvents(vaultId)) {
        if (!e.open) continue;
        const auto engine = d::engineOf(e.vault_id);
        if (!engine) continue;
        auto& gate = gates.try_emplace(e.vault_id, actor, engine).first->second;
        const auto rows = d::visible(gate, e.id);
        if (rows.empty()) continue;
        out.push_back(d::viewOf(e, *engine, rows, gate, vh::rbac::resolver::Vault::has<ConfigPerm>(
            {.user = actor, .permission = ConfigPerm::View, .vault_id = e.vault_id})));
    }
    std::ranges::sort(out, std::ranges::greater{}, [](const Event& e) { return std::pair(e.last_at, e.id); });
    return out;
}

std::vector<Often> often(const Actor& actor, const std::optional<uint32_t> vaultId) {
    namespace d = outside_detail;
    using ConfigPerm = vh::rbac::permission::vault::sync::SyncConfigPermissions;
    requireActor(actor);
    std::vector<Often> out;
    for (const auto& [id, events] : d::Changes::often(kOften, kOftenDays)) {
        if (vaultId && id != *vaultId) continue;
        const auto engine = d::engineOf(id);
        if (engine && vh::sync::outside::keeps(*engine) &&
            vh::rbac::resolver::Vault::has<ConfigPerm>({.user = actor, .permission = ConfigPerm::Edit, .vault_id = id}))
            out.push_back({.vault_id = id, .vault_name = engine->vault->name, .events = events});
    }
    return out;
}

Files files(const Actor& actor, const uint64_t eventId, const uint64_t offset, const std::size_t limit) {
    namespace d = outside_detail;
    std::optional<d::Gate> gate;
    const auto open = d::openEvent(actor, eventId, gate);
    Files out{.total = open.rows.size(), .offset = std::min<uint64_t>(offset, open.rows.size()), .files = {}};
    const auto version = [](const std::optional<d::Changes::Version>& v) {
        return v ? std::optional(File::Version{.bytes = v->bytes, .modified_at = v->at}) : std::nullopt;
    };
    for (auto i = out.offset; i < out.total && out.files.size() < std::clamp<std::size_t>(limit, 1, kPage); ++i) {
        const auto& r = open.rows[i];
        out.files.push_back({.id = r.id, .path = r.path, .what = std::string(d::Changes::code(r.what)),
                             .now = r.server_won ? "server" : "bucket", .mine = version(r.mine), .theirs = version(r.theirs),
                             .state = d::stateOf(r), .in_between = r.in_between});
    }
    return out;
}

Decision decisionFrom(const std::string& text) {
    if (text == "keep") return Decision::Keep;
    if (text == "mine") return Decision::Mine;
    if (text == "theirs") return Decision::Theirs;
    throw Invalid("a decision is keep, mine or theirs");
}

Report decide(const Actor& actor, const uint64_t eventId, const Ask& ask) {
    namespace d = outside_detail;
    using Changes = d::Changes;
    std::optional<d::Gate> gate;
    const d::Busy busy(eventId);
    auto open = d::openEvent(actor, eventId, gate);
    auto rows = open.rows;
    if (!ask.ids.empty()) {
        std::map<uint64_t, std::size_t> wanted;   // and in which order
        for (const auto wish : ask.ids) wanted.try_emplace(wish, wanted.size());
        std::erase_if(rows, [&](const auto& r) { return !wanted.contains(r.id); });
        std::ranges::sort(rows, {}, [&](const auto& r) { return wanted.at(r.id); });
        if (rows.size() != wanted.size())
            throw Conflict("somebody has decided about " + std::string(wanted.size() == 1 ? "this file" : "some of these files") +
                           " already. Look again");
    }
    if (ask.decision != Decision::Keep && !ask.confirm) d::confirmUpload(open, rows, ask.decision);

    Report out;
    const auto failed = [&](const Changes::Row& r, const std::string& why) {
        ++out.failed;
        if (out.errors.size() < 100) out.errors.push_back({.path = r.path, .error = why});
    };
    const auto begun = std::chrono::steady_clock::now();
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        if (i && std::chrono::steady_clock::now() - begun > std::chrono::seconds(kMaxSeconds)) {
            out.left = rows.size() - i;
            break;
        }
        try {
            if (!d::mayDecide(*gate, r)) throw Denied("you may not change this file");
            // The version that is wanted may be the one the file has.
            const bool change = ask.decision == Decision::Mine ? !r.server_won : ask.decision == Decision::Theirs && r.server_won;
            const bool back = change && d::bringBack(actor, open, *gate, r, ask.decision, !ask.ids.empty());
            if (change && !back && !ask.ids.empty()) throw Refused("outside_not_kept", "this server has no other version of it");
            const auto as = change && !back                         ? Changes::Decision::Keep
                            : ask.decision == Decision::Mine        ? Changes::Decision::Mine
                            : ask.decision == Decision::Theirs      ? Changes::Decision::Theirs
                                                                    : Changes::Decision::Keep;
            (void)Changes::decide(r.id, as, actor->id);
            ++out.files;
            if (back) ++out.back;
            else if (change) ++out.no_version;
        } catch (const std::exception& e) {
            failed(r, e.what());
            vh::log::Registry::sync()->warn("[Outside] Vault {}: change {} was not decided: {}", r.vault_id, r.id, e.what());
        }
    }
    const char* what = ask.decision == Decision::Mine ? "mine" : ask.decision == Decision::Theirs ? "theirs" : "keep";
    if (out.files)
        vh::audit::record({.action = "sync.outside.decide", .actor_id = actor->id, .actor = actor->name(), .vault_id = open.event.vault_id,
                           .entry_id = std::nullopt,
                           .details = {{"event", eventId}, {"decision", what}, {"files", out.files}, {"back", out.back},
                                       {"failed", out.failed}}},
                          fmt::format("[outside] {} decided about {} of vault {} changed in its bucket (event {}): {}", actor->name(),
                                      d::filesText(out.files), open.event.vault_id, eventId, what));
    if (out.back)
        if (const auto& controller = vh::runtime::Deps::get().syncController) controller->requestSync(open.event.vault_id);
    return out;
}

void hold(const Actor& actor, const uint64_t eventId) {
    namespace d = outside_detail;
    std::optional<d::Gate> gate;
    const auto open = d::openEvent(actor, eventId, gate);
    if (std::ranges::none_of(open.rows, [&](const auto& r) { return d::mayDecide(*gate, r); }))
        throw Denied("you may not decide about these files");
    if (std::ranges::none_of(open.rows, [](const auto& r) { return d::otherOf(r).has_value(); }))
        throw Refused("outside_not_kept", "this server has no other version of these files");
    if (const auto disk = vh::trash::disk(); disk && disk->low())
        throw Refused("outside_no_room", fmt::format("this server is low on disk space ({} free), so it can't promise to keep them longer",
                                                     vh::fs::ops::bytesToSize(disk->free)));
    d::Changes::hold(eventId, actor->id);
    vh::audit::record({.action = "sync.outside.hold", .actor_id = actor->id, .actor = actor->name(), .vault_id = open.event.vault_id,
                       .entry_id = std::nullopt, .details = {{"event", eventId}, {"bytes", open.event.kept_bytes}}},
                      fmt::format("[outside] {} keeps what event {} of vault {} replaced until somebody decides", actor->name(), eventId,
                                  open.event.vault_id));
}

nlohmann::json toJson(const Event& e) {
    namespace d = outside_detail;
    return {{"id", e.id}, {"vault_id", e.vault_id}, {"vault_name", e.vault_name}, {"remote_id", d::orNull(e.remote_id)},
            {"remote_name", e.remote_name}, {"provider", d::orNull(e.provider)}, {"bucket", d::orNull(e.bucket)},
            {"started_at", e.started_at}, {"last_at", e.last_at}, {"files", e.files}, {"changed", e.changed}, {"deleted", e.deleted},
            {"both", e.both}, {"kept_files", e.kept_files}, {"kept_bytes", e.kept_bytes}, {"not_here", e.not_here},
            {"not_fetched", e.not_fetched}, {"let_go", e.let_go}, {"share", d::orNull(e.share)}, {"large", e.large},
            {"ends_at", d::orNull(e.ends_at)}, {"held", e.held}, {"limit_bytes", e.limit_bytes}, {"can_hold", e.can_hold},
            {"may_decide", e.may_decide}, {"free_bytes", d::orNull(e.free_bytes)}, {"trash_room_bytes", d::orNull(e.trash_room_bytes)}};
}

nlohmann::json toJson(const Often& o) { return {{"vault_id", o.vault_id}, {"vault_name", o.vault_name}, {"events", o.events}}; }

nlohmann::json toJson(const Files& f) {
    const auto version = [](const std::optional<File::Version>& v) {
        return v ? nlohmann::json{{"bytes", v->bytes}, {"modified_at", v->modified_at}} : nlohmann::json(nullptr);
    };
    auto files = nlohmann::json::array();
    for (const auto& i : f.files)
        files.push_back({{"id", i.id}, {"path", i.path}, {"what", i.what}, {"now", i.now}, {"mine", version(i.mine)},
                         {"theirs", version(i.theirs)}, {"state", i.state}, {"in_between", i.in_between}});
    return {{"total", f.total}, {"offset", f.offset}, {"files", std::move(files)}};
}

nlohmann::json toJson(const Report& r) {
    auto errors = nlohmann::json::array();
    for (const auto& e : r.errors) errors.push_back({{"path", e.path}, {"error", e.error}});
    return {{"files", r.files}, {"back", r.back}, {"no_version", r.no_version}, {"failed", r.failed}, {"errors", std::move(errors)},
            {"left", r.left}};
}

}
