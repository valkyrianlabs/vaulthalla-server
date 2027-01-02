#include "ops/SyncStatus.hpp"

#include "auth/identity/Gate.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/vault/Vault.hpp"
#include "ops/FsChanges.hpp"
#include "ops/PathVisibility.hpp"
#include "ops/Stats.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/Remote.hpp"
#include "storage/RemoteAccess.hpp"
#include "sync/Controller.hpp"
#include "sync/Local.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <utility>

namespace vh::ops::sync_status {

namespace {

namespace live = vh::sync::progress;
namespace copies = vh::sync::parity;
using nlohmann::json;
using live::Planned;
using live::Snapshot;
using live::State;
using live::Tally;

std::shared_ptr<storage::CloudEngine> cloudEngineOf(const uint32_t vaultId) {
    const auto& manager = runtime::Deps::get().storageManager;
    return manager ? std::dynamic_pointer_cast<storage::CloudEngine>(manager->getEngine(vaultId)) : nullptr;
}

bool mayViewVault(const Actor& actor, const std::shared_ptr<vault::model::Vault>& vault) {
    using Perm = rbac::permission::admin::VaultPermissions;
    return ops::stats::canViewVault(actor, vault->id) ||
           rbac::resolver::Admin::has<Perm>({.user = actor, .permission = Perm::View, .vault = vault});
}

template <class T>
json orNull(const std::optional<T>& value) { return value ? json(*value) : json(nullptr); }
json timeOrNull(const std::time_t at) { return at ? json(at) : json(nullptr); }
json textOrNull(const std::string& text) { return text.empty() ? json(nullptr) : json(text); }

std::optional<uint64_t> speedOf(const double bytesPerSecond) {
    return bytesPerSecond > 0 ? std::make_optional(static_cast<uint64_t>(bytesPerSecond)) : std::nullopt;
}

// The provider's words for who sees the whole vault: they can name the bucket and the account behind it.
std::optional<std::string> errorFor(const bool whole, const bool failed, const live::Detail* detail) {
    if (!failed) return std::nullopt;
    if (!whole) return std::string(kPlainError);
    return detail && !detail->error.empty() ? std::make_optional(detail->error) : std::nullopt;
}

json fileJson(const Planned& file, const State state, const live::Detail* detail, const bool whole) {
    json out = {{"file_id", file.file_id ? json(file.file_id) : json(nullptr)},
                {"path", file.path},
                {"bytes", file.bytes},
                {"direction", live::toString(file.direction)},
                {"state", live::toString(state)},
                {"bytes_done", detail ? detail->moved : 0},
                {"bytes_fetched", detail && file.relayed ? json(detail->fetched) : json(nullptr)},
                {"bytes_per_second", detail ? orNull(speedOf(detail->speed)) : json(nullptr)},
                {"started_at", detail ? timeOrNull(detail->started_at) : json(nullptr)},
                {"ended_at", detail ? timeOrNull(detail->ended_at) : json(nullptr)},
                {"parts_retried", detail ? detail->retries : 0},
                {"error", orNull(errorFor(whole, state == State::Failed, detail))},
                {"retry", nullptr}};
    if (detail && detail->retry) {
        const auto& r = *detail->retry;
        out["retry"] = {{"part", r.part.part}, {"parts", r.part.parts}, {"attempt", r.part.attempt},
                        {"attempts", r.part.attempts}, {"next_try_at", r.next_try_at},
                        {"cause", r.part.connection ? "connection" : "provider_busy"}};
    }
    return out;
}

// `whole`: whether the reader sees every file. Which files are the last ones moving is about all of them.
json etaJson(const std::optional<live::Eta>& eta, const bool whole) {
    if (!eta) return nullptr;
    json out = {{"low_seconds", eta->low.count()}, {"high_seconds", eta->high.count()}, {"alone", nullptr}};
    if (const auto& a = eta->alone; whole && a)
        out["alone"] = {{"files", a->files}, {"bytes", a->bytes}, {"seconds", a->time.count()},
                        {"bytes_per_second", static_cast<uint64_t>(a->speed)}};
    return out;
}

bool moving(const State state) { return state == State::Active || state == State::Retrying; }

json headJson(const RemoteHead& remote) {
    return {{"remote_id", remote.remote_id}, {"name", remote.name}, {"provider", orNull(remote.provider)},
            {"storage_tier", orNull(remote.storage_tier)},
            {"bucket", orNull(remote.bucket)}, {"state", remote.state}, {"access", remote.access}};
}

json headJson(const VaultHead& vault) {
    return {{"vault_id", vault.vault_id}, {"vault_name", vault.vault_name}, {"whole_vault", vault.whole_vault},
            {"names_hidden", vault.names_hidden}};
}

// A file's place in one bucket, with what the running pass did since the survey.
struct Standing {
    const copies::Row* row{};
    std::optional<copies::Proof> held;
    std::string_view reason;             // when not held: parity's, or "sending" and "failed"
    const live::Detail* detail{};    // of the pass that is sending it, or that failed at it
};

struct Overlay {
    std::optional<Snapshot> running, last;
    std::unordered_map<uint32_t, std::pair<const Snapshot*, std::size_t>> files;

    explicit Overlay(const storage::Remote& remote) {
        auto read = live::registry()->read(remote.ref());
        running = std::move(read.running);
        last = std::move(read.last);
        for (const auto* pass : {last ? &*last : nullptr, running ? &*running : nullptr}) {
            if (!pass) continue;
            for (std::size_t i = 0; i < pass->planned->size(); ++i) {
                const auto& f = (*pass->planned)[i];
                if (f.file_id == 0 || f.direction != live::Direction::Up) continue;
                // A file that failed last time and waits again in this pass still says what went wrong.
                if (pass == (running ? &*running : nullptr) && pass->states[i] == State::Waiting && files.contains(f.file_id))
                    continue;
                files[f.file_id] = {pass, i};
            }
        }
    }

    [[nodiscard]] Standing of(const copies::Row& row) const {
        Standing out{.row = &row, .held = row.held, .reason = {}, .detail = nullptr};
        if (row.held) return out;
        out.reason = copies::toString(row.missing);
        const auto it = files.find(row.file_id);
        if (it == files.end()) return out;
        const auto& [pass, at] = it->second;
        const auto state = pass->states[at];
        if (state == State::Done && !row.generation.empty() && (*pass->planned)[at].generation == row.generation)
            out.held = copies::Proof::Records;   // its checksum is recorded with the index, when the pass ends
        else if (moving(state)) out.reason = "sending";
        else if (state == State::Failed) out.reason = "failed";
        if (const auto detail = pass->details.find(at); detail != pass->details.end()) out.detail = &detail->second;
        return out;
    }
};

json tallyJson(const Tally& tally) { return {{"files", tally.files}, {"bytes", tally.bytes}}; }
void add(Tally& tally, const uint64_t bytes) {
    ++tally.files;
    tally.bytes += bytes;
}

// What needs somebody first, then what is on its way.
constexpr std::array<std::string_view, 9> kReasons{"lost", "conflict", "failed", "unavailable", "archived", "sending", "waiting", "incoming", "in_use"};

}

json passJson(const Snapshot& pass, const std::vector<bool>& sees, const bool whole) {
    const auto& files = *pass.planned;
    const bool running = pass.ended_at == 0;

    Tally total = pass.total, done = pass.done, failed = pass.failed, waiting;
    uint64_t moved = pass.moved, hiddenActive = 0;
    double speed = pass.speed;
    if (!whole) {
        // Of a pass that ended only its failures are kept, so that is all there is to say about these files.
        total = done = failed = {};
        moved = 0;
        speed = 0;
    }
    json active = json::array(), failures = json::array(), next = json::array();
    std::vector<live::Remaining> rest;
    if (running) rest.reserve(files.size());
    for (std::size_t i = 0; i < files.size(); ++i) {
        const auto& file = files[i];
        const auto state = pass.states[i];
        const auto at = pass.details.find(i);
        const auto* detail = at == pass.details.end() ? nullptr : &at->second;
        const bool open = state == State::Waiting || moving(state);
        if (running && open) {
            const auto gone = std::min(detail ? detail->moved : 0, file.bytes);
            rest.push_back({.bytes = file.bytes - gone, .whole = gone == 0, .active = moving(state), .relayed = file.relayed,
                            .direction = file.direction, .counted = whole || sees[i]});
        }
        if (whole && state == State::Waiting) add(waiting, file.bytes);
        if (!sees[i]) {
            hiddenActive += moving(state);
            continue;
        }
        if (!whole) {
            add(total, file.bytes);
            if (state == State::Done) {
                add(done, file.bytes);
                moved += file.bytes;
            } else if (state == State::Failed) {
                add(failed, file.bytes);
            } else if (state == State::Waiting) {
                add(waiting, file.bytes);
            } else if (detail && moving(state)) {
                moved += detail->moved;
                speed += detail->speed;
            }
        }
        if (moving(state) && active.size() < kMaxActive) active.push_back(fileJson(file, state, detail, whole));
        else if (state == State::Failed && failures.size() < kMaxFailed)
            // Without a time or a count for who sees a part: they are only kept for the first few hundred of all.
            failures.push_back(fileJson(file, state, whole ? detail : nullptr, whole));
        else if (state == State::Waiting && next.size() < kNextFiles) next.push_back(fileJson(file, state, nullptr, whole));
    }
    const auto eta = running ? live::estimate(rest, pass.streams, pass.rates) : std::nullopt;
    // A pass that failed only at files the person can't see went well as far as they know.
    const auto status = running ? "running"
                        : !whole && pass.status == "error" && pass.failed.files > 0 && failed.files == 0 ? "success"
                                                                                                         : pass.status;
    return {{"run", pass.run_uuid},
            {"trigger", pass.trigger},
            {"scoped", pass.scoped},
            {"phase", running ? json(live::toString(pass.phase)) : json(nullptr)},
            {"status", status},
            {"reason", whole ? textOrNull(pass.reason) : json(nullptr)},
            {"failure", whole ? diag::orNull(pass.failure) : json(nullptr)},
            {"started_at", pass.started_at},
            {"ended_at", timeOrNull(pass.ended_at)},
            {"total", tallyJson(total)},
            {"done", tallyJson(done)},
            {"failed", tallyJson(failed)},
            {"waiting", tallyJson(waiting)},
            {"bytes_moved", moved},
            {"removals", whole ? pass.removals : 0},
            {"removals_done", whole ? pass.removals_done : 0},
            {"bytes_per_second", running ? orNull(speedOf(speed)) : json(nullptr)},
            {"time_left", etaJson(eta, whole)},
            {"active", std::move(active)},
            {"active_hidden", whole ? hiddenActive : 0},
            {"failures", std::move(failures)},
            {"next", std::move(next)}};
}

json toJson(const VaultHead& vault, const std::vector<RemoteProgress>& remotes) {
    auto out = headJson(vault);
    out["remotes"] = json::array();
    for (const auto& r : remotes) {
        auto entry = headJson(r.remote);
        entry["running"] = r.running;
        entry["last"] = r.last;
        entry["next"] = {{"state", r.next.state}, {"due_at", orNull(r.next.due_at)},
                         {"after_seconds", orNull(r.next.after_seconds)}};
        out["remotes"].push_back(std::move(entry));
    }
    return out;
}

json toJson(const VaultHead& vault, const std::vector<RemoteParity>& remotes) {
    auto out = headJson(vault);
    out["remotes"] = json::array();
    for (const auto& r : remotes) {
        auto entry = headJson(r.remote);
        entry["all"] = tallyJson(r.all);
        entry["held"] = tallyJson(r.held);
        entry["proof"] = {{"listed", tallyJson(r.listed)}, {"checksum", tallyJson(r.checksum)},
                          {"records", tallyJson(r.records)}};
        entry["missing"] = json::array();
        for (const auto& [reason, tally] : r.missing)
            entry["missing"].push_back({{"reason", reason}, {"files", tally.files}, {"bytes", tally.bytes}});
        entry["listed_at"] = orNull(r.listed_at);
        entry["last_success_at"] = orNull(r.last_success_at);
        entry["surveyed_at"] = r.surveyed_at;
        entry["bucket_changes"] = nullptr;
        if (const auto& c = r.bucket_changes)
            entry["bucket_changes"] = {{"days", c->days}, {"put_back", c->put_back}, {"followed", c->followed},
                                       {"last_at", orNull(c->last_at)}, {"held", c->held}};
        out["remotes"].push_back(std::move(entry));
    }
    return out;
}

json toJson(const MissingPage& page) {
    auto files = json::array();
    for (const auto& f : page.files)
        files.push_back({{"file_id", f.file_id}, {"path", f.path}, {"bytes", f.bytes}, {"bytes_done", f.bytes_done},
                         {"reason", f.reason}, {"error", orNull(f.error)}});
    return {{"vault_id", page.vault_id}, {"remote_id", page.remote_id}, {"names_hidden", page.names_hidden},
            {"offset", page.offset}, {"total", page.total}, {"files", std::move(files)}};
}

std::optional<Viewer> Viewer::of(const Actor& actor, const uint32_t vaultId, Names names) {
    if (!actor) return std::nullopt;
    const auth::identity::FollowScope following;   // permissions alone; names_ is the identity check
    auto engine = cloudEngineOf(vaultId);
    if (!engine || !engine->vault) return std::nullopt;
    const bool whole = mayViewVault(actor, engine->vault);
    if (!whole && !ops::fs_changes::canFollow(actor, vaultId)) return std::nullopt;
    return Viewer(actor, std::move(engine), whole, std::move(names));
}

Viewer::Viewer(Actor actor, std::shared_ptr<storage::CloudEngine> engine, const bool whole, Names names)
    : actor_(std::move(actor)), engine_(std::move(engine)), whole_(whole), names_(std::move(names)) {}

bool Viewer::namesHidden() const { return names_ && !names_(*engine_->vault); }

VaultHead Viewer::head(const bool hidden) const {
    return {.vault_id = vaultId(), .vault_name = engine_->vault->name, .whole_vault = whole_, .names_hidden = hidden};
}

RemoteHead Viewer::headOf(const storage::Remote& remote) const {
    const auto& key = remote.apiKey();
    return {.remote_id = remote.ref().id,
            .name = remote.row().name,
            .provider = key ? std::make_optional<std::string>(vault::model::to_string(key->provider)) : std::nullopt,
            .storage_tier = remote.row().storage_tier_id,
            .bucket = whole_ ? std::make_optional(remote.row().bucket) : std::nullopt,
            .state = std::string(vault::model::to_string(remote.state())),
            .access = std::string(storage::remote_access::to_string(remote.access().mode))};
}

uint32_t Viewer::vaultId() const noexcept { return engine_->vault->id; }

const std::vector<bool>& Viewer::visible(const Plan& plan) {
    const auto now = std::chrono::steady_clock::now();
    std::erase_if(seen_, [&](const auto& kv) { return kv.second.until <= now || (kv.first != plan && kv.first.use_count() == 1); });
    auto [it, fresh] = seen_.try_emplace(plan);
    if (fresh) {
        const auth::identity::FollowScope following;
        const PathVisibility visibility(actor_, engine_);
        it->second.files.assign(plan->size(), visibility.whole());
        if (!visibility.whole())
            for (std::size_t i = 0; i < plan->size(); ++i)
                it->second.files[i] = visibility.sees("file", (*plan)[i].file_id, (*plan)[i].parent_id, (*plan)[i].path);
        // Asked for a million files it takes a while, so it holds for longer; a change of anybody's access ends it at once
        // (SyncNotifier::look).
        const auto after = std::chrono::steady_clock::now();
        it->second.until = after + std::clamp<std::chrono::steady_clock::duration>(20 * (after - now), kTrustVisibility,
                                                                                   4 * kTrustVisibility);
    }
    return it->second.files;
}

json Viewer::shownPass(const Snapshot& pass, const bool hidden) {
    auto out = passJson(pass, hidden ? std::vector<bool>(pass.planned->size(), false) : visible(pass.planned), whole_);
    if (hidden) {   // an error's text can name a file
        out["reason"] = nullptr;
        if (!out["failure"].is_null()) out["failure"]["detail"] = nullptr;
    }
    return out;
}

void Viewer::useCurrentEngine() {
    if (auto engine = cloudEngineOf(vaultId()); engine && engine->vault) engine_ = std::move(engine);
}

json Viewer::progress() {
    useCurrentEngine();
    using Next = vh::sync::Controller::NextPass;
    const auto& controller = runtime::Deps::get().syncController;
    std::optional<std::chrono::seconds> interval;   // none: sync is off
    {
        std::shared_lock lock(engine_->mutex);
        if (engine_->sync && engine_->sync->enabled) interval = vh::sync::model::Policy::clampInterval(engine_->sync->interval);
    }
    const bool hidden = namesHidden();
    std::vector<RemoteProgress> remotes;
    for (const auto& remote : engine_->remotes()) {
        const auto read = live::registry()->read(remote->ref());
        RemoteProgress out{.remote = headOf(*remote),
                           .running = read.running ? shownPass(*read.running, hidden) : json(nullptr),
                           .last = read.last ? shownPass(*read.last, hidden) : json(nullptr),
                           .next = {}};
        const auto planned = controller ? controller->nextPass(remote->ref()) : Next{};
        if (!remote->syncs() || !interval) {
            // Paused, or sync is off: nothing is due until that changes.
        } else if (read.running) {
            using Status = vh::sync::model::Event::Status;
            const auto status = out.running.at("failed").at("files") > 0 ? Status::ERROR : Status::SUCCESS;   // those shown
            const auto before = whole_ ? read.running->failures_before : 0;
            out.next = {.state = "after_running", .due_at = {},
                        .after_seconds = vh::sync::Local::retryDelay(static_cast<uint8_t>(status), *interval,
                                                                     before + 1).count()};
        } else if (planned.state == Next::State::Started) {
            out.next.state = "starting";
        } else if (planned.state == Next::State::Scheduled) {
            out.next = {.state = "scheduled", .due_at = std::chrono::system_clock::to_time_t(planned.at), .after_seconds = {}};
        }
        remotes.push_back(std::move(out));
    }
    return toJson(head(hidden), remotes);
}

uint64_t Viewer::revision() {
    useCurrentEngine();
    const auto& controller = runtime::Deps::get().syncController;
    uint64_t out = 14695981039346656037ULL;
    const auto mix = [&](const uint64_t value) { out = (out ^ value) * 1099511628211ULL; };
    for (const auto& remote : engine_->remotes()) {
        mix(remote->ref().id);
        mix(static_cast<uint64_t>(remote->state()));
        mix(live::registry()->revision(remote->ref()));
        if (!controller) continue;
        const auto next = controller->nextPass(remote->ref());
        mix(static_cast<uint64_t>(next.state));
        mix(static_cast<uint64_t>(next.due.time_since_epoch().count()));
    }
    return out;
}

json Viewer::parity() const {
    using copies::Proof;
    const auth::identity::FollowScope following;
    const bool hidden = namesHidden();
    const PathVisibility visibility(actor_, engine_);
    std::vector<RemoteParity> remotes;
    for (const auto& remote : engine_->remotes()) {
        const auto table = copies::recent(*engine_, *remote);
        const Overlay overlay(*remote);
        RemoteParity out{.remote = headOf(*remote), .all = {}, .held = {}, .listed = {}, .checksum = {}, .records = {},
                         .missing = {}, .listed_at = table->listed_at,
                         .last_success_at = db::query::sync::Event::lastSuccess(remote->ref()),
                         .surveyed_at = table->computed_at, .bucket_changes = {}};
        if (whole_)
            out.bucket_changes = db::query::sync::Event::bucketChanges(remote->ref());
        std::unordered_map<std::string_view, Tally> missing;
        for (const auto& row : table->rows) {
            if (!whole_ && (hidden || !visibility.sees("file", row.file_id, row.parent_id, row.path))) continue;
            add(out.all, row.bytes);
            const auto standing = overlay.of(row);
            if (!standing.held) {
                add(missing[standing.reason], row.bytes);
                continue;
            }
            add(out.held, row.bytes);
            add(*standing.held == Proof::Listed ? out.listed : *standing.held == Proof::Checksum ? out.checksum : out.records,
                row.bytes);
        }
        for (const auto reason : kReasons)
            if (const auto it = missing.find(reason); it != missing.end()) out.missing.emplace_back(reason, it->second);
        remotes.push_back(std::move(out));
    }
    return toJson(head(hidden), remotes);
}

json Viewer::missing(const Page& page) const {
    if (page.limit < 1 || page.limit > kMaxLimit) throw Invalid("limit must be between 1 and " + std::to_string(kMaxLimit));
    const auto& all = engine_->remotes();
    const auto remote = std::ranges::find_if(all, [&](const auto& r) { return !page.remote_id || r->ref().id == *page.remote_id; });
    if (remote == all.end()) throw NotFound("the vault has no such remote");
    if (!page.remote_id && all.size() > 1) throw Invalid("the vault has several remotes: remote_id says which");

    const auth::identity::FollowScope following;
    MissingPage out{.vault_id = vaultId(), .remote_id = (*remote)->ref().id, .names_hidden = namesHidden(),
                    .offset = page.offset, .total = 0, .files = {}};
    if (out.names_hidden) return toJson(out);
    const PathVisibility visibility(actor_, engine_);
    const auto table = copies::recent(*engine_, **remote);
    const Overlay overlay(**remote);
    std::vector<std::pair<std::ptrdiff_t, Standing>> files;
    for (const auto& row : table->rows) {
        const auto standing = overlay.of(row);
        if (standing.held || !visibility.sees("file", row.file_id, row.parent_id, row.path)) continue;
        files.emplace_back(std::ranges::find(kReasons, standing.reason) - kReasons.begin(), standing);
    }
    std::ranges::stable_sort(files, {}, [](const auto& f) { return f.first; });

    out.total = files.size();
    for (auto i = page.offset; i < files.size() && out.files.size() < page.limit; ++i) {
        const auto& standing = files[i].second;
        const auto* detail = standing.detail;
        out.files.push_back({.file_id = standing.row->file_id, .path = standing.row->path, .bytes = standing.row->bytes,
                             .bytes_done = detail && standing.reason == "sending" ? detail->moved : 0,
                             .reason = std::string(standing.reason),
                             .error = errorFor(whole_, standing.reason == "failed", detail)});
    }
    return toJson(out);
}

void restoreCutShort() {
    for (const auto& run : db::query::sync::Event::cutShort()) {
        Snapshot pass;
        pass.remote = run.remote;
        pass.run_uuid = run.run_uuid;
        pass.trigger = run.trigger;
        pass.started_at = run.started_at;
        pass.ended_at = run.ended_at;
        pass.status = "cancelled";
        pass.reason = run.reason;
        pass.total = {.files = run.files_planned, .bytes = run.bytes_planned};
        pass.done = {.files = run.files, .bytes = run.bytes};
        pass.moved = run.bytes;
        live::registry()->restore(std::move(pass));
    }
}

std::vector<uint32_t> followable(const Actor& actor) {
    std::vector<uint32_t> out;
    const auto& manager = runtime::Deps::get().storageManager;
    if (!actor || !manager) return out;
    for (const auto& engine : manager->getEngines())
        if (engine && engine->vault && engine->type() == storage::StorageType::Cloud && Viewer::of(actor, engine->vault->id, {}))
            out.push_back(engine->vault->id);
    std::ranges::sort(out);
    return out;
}

namespace {

Viewer requireViewer(const Actor& actor, const uint32_t vaultId, const Viewer::Names& names) {
    requireActor(actor);
    if (auto viewer = Viewer::of(actor, vaultId, names)) return std::move(*viewer);
    // Whether the vault exists is only told to who may know it.
    const auto vault = db::query::vault::Vault::getVault(vaultId);
    if (vault && mayViewVault(actor, vault)) throw Invalid("vault " + vault->name + " has no bucket: nothing of it syncs");
    throw Denied("you may not follow this vault's sync");
}

}

json progress(const Actor& actor, const std::optional<uint32_t> vaultId, const Viewer::Names& names) {
    requireActor(actor);
    auto vaults = json::array();
    if (vaultId) vaults.push_back(requireViewer(actor, *vaultId, names).progress());
    else
        for (const auto id : followable(actor))
            if (auto viewer = Viewer::of(actor, id, names)) vaults.push_back(viewer->progress());
    return {{"now", std::time(nullptr)}, {"vaults", std::move(vaults)}};
}

json parity(const Actor& actor, const uint32_t vaultId, const Viewer::Names& names) {
    return requireViewer(actor, vaultId, names).parity();
}

json missing(const Actor& actor, const uint32_t vaultId, const Viewer::Page& page, const Viewer::Names& names) {
    return requireViewer(actor, vaultId, names).missing(page);
}

}
