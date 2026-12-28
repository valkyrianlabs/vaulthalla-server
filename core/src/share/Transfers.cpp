#include "share/Transfers.hpp"

#include "audit/Trail.hpp"
#include "db/query/share/AuditEvent.hpp"
#include "db/query/share/Transfer.hpp"
#include "log/Registry.hpp"
#include "notifications/ShareDownloads.hpp"
#include "share/AuditEvent.hpp"
#include "share/Principal.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <algorithm>
#include <charconv>
#include <ranges>
#include <stdexcept>
#include <utility>

namespace vh::share {

// ---- which bytes ----------------------------------------------------------------------------------------------------

void ByteRanges::add(uint64_t from, uint64_t to) {
    if (from >= to) return;
    auto it = ranges_.upper_bound(from);
    if (it != ranges_.begin() && std::prev(it)->second >= from) --it;  // it reaches into or up to this one
    else if (ranges_.size() >= kMaxPieces && (it == ranges_.end() || it->first > to)) return;
    while (it != ranges_.end() && it->first <= to) {
        from = std::min(from, it->first);
        to = std::max(to, it->second);
        it = ranges_.erase(it);
    }
    ranges_.emplace(from, to);
}

void ByteRanges::remove(const uint64_t from, const uint64_t to) {
    if (from >= to) return;
    auto it = ranges_.upper_bound(from);
    if (it != ranges_.begin()) --it;
    while (it != ranges_.end() && it->first < to) {
        const auto [begin, end] = *it;
        if (end <= from) {
            ++it;
            continue;
        }
        it = ranges_.erase(it);
        if (begin < from) ranges_.emplace(begin, from);
        if (end > to) it = std::next(ranges_.emplace(to, end).first);
    }
}

uint64_t ByteRanges::size() const {
    uint64_t sum = 0;
    for (const auto& [from, to] : ranges_) sum += to - from;
    return sum;
}

bool ByteRanges::covers(const uint64_t total) const {
    return total == 0 || (ranges_.size() == 1 && ranges_.begin()->first == 0 && ranges_.begin()->second >= total);
}

bool ByteRanges::has(const uint64_t at) const {
    const auto it = ranges_.upper_bound(at);
    return it != ranges_.begin() && std::prev(it)->second > at;
}

uint64_t ByteRanges::endBefore(const uint64_t at) const {
    const auto it = ranges_.lower_bound(at);
    return it == ranges_.begin() ? 0 : std::prev(it)->second;
}

uint64_t ByteRanges::after(const uint64_t at) const {
    const auto it = ranges_.upper_bound(at);
    return it == ranges_.begin() ? 0 : std::prev(it)->second - std::min(at, std::prev(it)->second);
}

std::string ByteRanges::text() const {
    std::string out;
    for (const auto& [from, to] : ranges_) out += (out.empty() ? "" : ",") + std::to_string(from) + "-" + std::to_string(to);
    return out;
}

ByteRanges ByteRanges::parse(const std::string_view text) {
    ByteRanges out;
    for (const auto part : std::views::split(text, ',')) {
        const std::string_view piece(part.begin(), part.end());
        uint64_t from = 0, to = 0;
        const auto dash = piece.find('-');
        if (dash == std::string_view::npos) continue;
        const auto* end = piece.data() + piece.size();
        if (std::from_chars(piece.data(), piece.data() + dash, from).ec == std::errc{} &&
            std::from_chars(piece.data() + dash + 1, end, to).ec == std::errc{})
            out.add(from, to);
    }
    return out;
}

// ---- the record -----------------------------------------------------------------------------------------------------

std::string to_string(const Transfer::State state) {
    switch (state) {
        case Transfer::State::Running: return "running";
        case Transfer::State::Interrupted: return "interrupted";
        case Transfer::State::Complete: return "complete";
    }
    throw std::invalid_argument("Invalid transfer state");
}

std::string to_string(const Transfer::Reason reason) {
    switch (reason) {
        case Transfer::Reason::None: return "none";
        case Transfer::Reason::Left: return "left";
        case Transfer::Reason::Stalled: return "stalled";
        case Transfer::Reason::LinkClosed: return "link_closed";
        case Transfer::Reason::ServerStopped: return "server_stopped";
        case Transfer::Reason::Unreadable: return "unreadable";
    }
    throw std::invalid_argument("Invalid transfer reason");
}

Transfer::State transfer_state_from_string(const std::string_view text) {
    for (const auto state : {Transfer::State::Running, Transfer::State::Interrupted, Transfer::State::Complete})
        if (text == to_string(state)) return state;
    throw std::invalid_argument("Invalid transfer state");
}

Transfer::Reason transfer_reason_from_string(const std::string_view text) {
    using enum Transfer::Reason;
    for (const auto reason : {None, Left, Stalled, LinkClosed, ServerStopped, Unreadable})
        if (text == to_string(reason)) return reason;
    throw std::invalid_argument("Invalid transfer reason");
}

Transfer::Transfer(pqxx::row_ref row)
    : id(row["id"].as<uint64_t>()),
      share_id(row["share_id"].as<std::string>()),
      event(row["event"].as<std::string>()),
      visitor(row["visitor"].as<std::string>()),
      email(row["email"].as<std::optional<std::string>>()),
      user_agent(row["user_agent"].as<std::optional<std::string>>()),
      entry_id(row["entry_id"].as<std::optional<uint32_t>>()),
      path(row["path"].as<std::string>()),
      name(row["name"].as<std::string>()),
      etag(row["etag"].as<std::string>()),
      size(row["size_bytes"].as<uint64_t>()),
      sent(ByteRanges::parse(row["sent"].as<std::string>())),
      served(row["served"].as<uint64_t>()),
      speed(row["speed"].as<uint64_t>()),
      state(transfer_state_from_string(row["state"].as<std::string>())),
      reason(transfer_reason_from_string(row["reason"].as<std::string>())),
      resumes(row["resumes"].as<uint32_t>()),
      started_at(static_cast<std::time_t>(row["started_at"].as<int64_t>())),
      moved_at(static_cast<std::time_t>(row["moved_at"].as<int64_t>())) {
    const auto time = [&](const char* column) {
        const auto field = row[column];
        return field.is_null() ? std::nullopt : std::make_optional(static_cast<std::time_t>(field.as<int64_t>()));
    };
    ended_at = time("ended_at");
    noticed_at = time("noticed_at");
    if (const auto text = row["notice"].as<std::optional<std::string>>()) notice = transfer_state_from_string(*text);
    // Only some queries join the link.
    for (pqxx::row_size_type i = 0; i < row.size(); ++i)
        if (std::string_view(row[i].name()) == "link_name") {
            link_name = row[i].as<std::string>();
            vault_id = row["vault_id"].as<uint32_t>();
            package = row["package"].as<bool>();
        }
}

nlohmann::json Transfer::toJson() const {
    const auto time = [](const std::optional<std::time_t>& value) {
        return value ? nlohmann::json(static_cast<int64_t>(*value)) : nlohmann::json(nullptr);
    };
    return {{"id", id},
            {"share_id", share_id},
            {"name", name},
            {"email", email},
            {"user_agent", user_agent},
            {"size_bytes", size},
            {"sent_bytes", std::min(sent.size(), size)},
            {"speed", state == State::Running ? nlohmann::json(speed) : nlohmann::json(nullptr)},
            {"state", to_string(state)},
            {"reason", reason == Reason::None ? nlohmann::json(nullptr) : nlohmann::json(to_string(reason))},
            {"resumes", resumes},
            {"started_at", static_cast<int64_t>(started_at)},
            {"moved_at", static_cast<int64_t>(moved_at)},
            {"ended_at", time(ended_at)}};
}

namespace transfers {

nlohmann::json toJson(const Summary& summary) {
    return {{"running", summary.running},
            {"interrupted", summary.interrupted},
            {"complete", summary.complete},
            {"latest", summary.latest ? summary.latest->toJson() : nlohmann::json(nullptr)},
            {"refused", summary.refused ? toJson(*summary.refused) : nlohmann::json(nullptr)}};
}

nlohmann::json toJson(const Refusal& refusal) {
    return {{"at", static_cast<int64_t>(refusal.at)}, {"upload", refusal.upload}, {"needs", refusal.needs}, {"left", refusal.left},
            {"volume", refusal.volume}, {"period", refusal.period},
            {"room", refusal.room ? nlohmann::json(static_cast<int64_t>(*refusal.room)) : nlohmann::json(nullptr)}, {"reference", refusal.reference}};
}

std::optional<Refusal> refusalFrom(const nlohmann::json& j) {
    constexpr uint64_t most = 1ULL << 53;
    if (!j.is_object()) return std::nullopt;
    const auto bytes = [&](const char* name) -> std::optional<uint64_t> {
        const auto it = j.find(name);
        if (it == j.end() || !it->is_number_integer() || it->get<int64_t>() < 0 || it->get<uint64_t>() > most) return std::nullopt;
        return it->get<uint64_t>();
    };
    const auto text = [&](const char* name) { const auto it = j.find(name); return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{}; };
    const auto needs = bytes("needs"), left = bytes("left"), volume = bytes("volume");
    Refusal out{.at = std::time(nullptr), .period = text("period"), .reference = text("reference")};
    const auto known = [](const std::string_view letters) {
        return !letters.empty() && letters.size() <= 16 && std::ranges::all_of(letters, [](const char c) { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || c == '-'; });
    };
    if (!needs || !left || !volume.value_or(0) || (out.period != "1d" && out.period != "1w" && out.period != "1m") || !known(out.reference)) return std::nullopt;
    out.needs = *needs, out.left = *left, out.volume = *volume;
    if (const auto it = j.find("upload"); it != j.end() && it->is_boolean()) out.upload = it->get<bool>();
    if (const auto room = bytes("room"); room && *room < 100'000'000'000ULL) out.room = static_cast<std::time_t>(*room);
    return out;
}

namespace transfers_detail {

using Reason = Transfer::Reason;
using State = Transfer::State;
namespace query = db::query::share;

// What can have been on its way when a connection broke, or have gone out since it was last written down, when the server stopped
// without a word: a few seconds at full speed.
[[nodiscard]] uint64_t lostAtMost(const Transfer& t) {
    return std::max<uint64_t>(64ULL << 20U, t.speed * static_cast<uint64_t>(4 * Tracker::kSave.count()));
}

// Whether a request from `first` on still belongs to this download, by what went out twice so far and would now.
[[nodiscard]] bool withinReason(const Transfer& t, const uint64_t first) {
    return t.again() + t.sent.after(first) <= Tracker::freeAgain(t.size);
}

// Whether `first` is about where it stopped. Somebody who only has the link could say so, too: they get no more of what went out
// before than they claim to have.
[[nodiscard]] bool stoppedAbout(const Transfer& t, const uint64_t first) {
    if (t.sent.has(first - 1)) return t.sent.after(first) <= std::min(lostAtMost(t), first);
    const auto end = t.sent.endBefore(first);  // what the visitor has beyond it was never written down
    return t.reason == Transfer::Reason::ServerStopped && first > end && first - end <= lostAtMost(t);
}

[[nodiscard]] std::string visitorOf(const Request& request) {
    return request.client.empty() ? request.principal->share_session_id : request.client;
}

[[nodiscard]] std::optional<std::string> emailOf(const Request& request) {
    return request.principal->email_verified ? query::Transfer::emailOf(request.principal->share_session_id) : std::nullopt;
}

// In the server's audit trail, and, unless that has it already (access::recordShareAccess), among what the link's managers see.
void audit(const Transfer& t, const std::shared_ptr<Principal>& principal, const std::string_view what, const bool ofLink = true) {
    const auto sent = std::min(t.sent.size(), t.size);
    try {
        const bool stopped = t.state == State::Interrupted;
        nlohmann::json details{{"share", t.share_id}, {"transfer", t.id}, {"sent", sent}, {"size", t.size}, {"resumes", t.resumes}};
        if (stopped) details["reason"] = to_string(t.reason);
        vh::audit::record({.action = "share.transfer." + std::string(what),
                           .outcome = stopped ? vh::audit::Outcome::Failure : vh::audit::Outcome::Success,
                           .vault_id = principal ? std::make_optional(principal->vault_id) : std::nullopt,
                           .entry_id = t.entry_id,
                           .details = std::move(details)},
                          fmt::format("[share] download {} of link {} {}: {} of {} bytes{}", t.id, t.share_id, what, sent, t.size,
                                      stopped ? " (" + to_string(t.reason) + ")" : ""));
        if (!ofLink) return;
        auto event = std::make_shared<AuditEvent>();
        event->share_id = t.share_id;
        event->event_type = t.event + "." + std::string(what);
        event->actor_type = AuditActorType::SharePrincipal;
        event->target_entry_id = t.entry_id;
        event->target_path = t.path;
        event->status = t.state == State::Interrupted ? AuditStatus::Failed : AuditStatus::Success;
        event->bytes_transferred = sent;
        if (t.state == State::Interrupted && t.reason != Reason::None) event->error_code = to_string(t.reason);
        event->user_agent = t.user_agent;
        if (principal) {
            event->share_session_id = principal->share_session_id;
            event->vault_id = principal->vault_id;
            event->ip_address = principal->ip_address;
        }
        query::AuditEvent::append(event);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Transfers] An audit entry of download {} was not written: {}", t.id, e.what());
    }
}

}
namespace detail = transfers_detail;

// ---- one connection -------------------------------------------------------------------------------------------------

Tracker::Connection::Connection(Tracker& tracker, const uint64_t id, const uint64_t first, const uint64_t length, const Kind kind)
    : tracker_(tracker), id_(id), first_(first), length_(length), kind_(kind) {}

Tracker::Connection::~Connection() {
    try {
        ended(sent_, Transfer::Reason::Left);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Transfers] The end of download {} was not noted: {}", id_, e.what());
    }
}

void Tracker::Connection::sent(const uint64_t total) {
    if (total <= sent_ || over_) return;
    if (kind_ != Kind::Nothing) tracker_.moved(id_, first_ + sent_, first_ + total, kind_ == Kind::Counts);
    sent_ = total;
}

void Tracker::Connection::ended(const uint64_t total, const Transfer::Reason why) {
    if (over_) return;
    sent(total);
    over_ = true;
    if (kind_ != Kind::Nothing) tracker_.over(id_, first_, length_, sent_, why);
}

// ---- the service ----------------------------------------------------------------------------------------------------

Tracker::Tracker() : AsyncService("ShareTransfers") {}

const std::shared_ptr<Tracker>& Tracker::instance() {
    static const auto tracker = std::make_shared<Tracker>();
    return tracker;
}

// The record a request belongs to; none: it begins a download.
std::optional<Transfer> Tracker::find(const Request& request, const std::string& visitor, const std::optional<std::string>& email,
                                      const uint64_t first) {
    Transfer like;
    like.share_id = request.principal->share_id;
    like.visitor = visitor;
    like.email = email;
    like.user_agent = request.principal->user_agent;
    like.path = request.path;
    like.etag = request.etag;
    const auto now = std::time(nullptr);
    auto found = detail::query::Transfer::candidates(like);
    for (auto& t : found) overlay(t);
    for (auto& t : found) {
        if (t.visitor != visitor) continue;
        const std::chrono::seconds since(t.ended_at ? now - *t.ended_at : 0);
        const bool whole = t.state == Transfer::State::Complete;
        if (first == 0) {
            if (!whole || since < kSameDownload) return std::move(t);
            break;  // they fetch it once more
        }
        if ((!whole || since < kLateEnd) && detail::withinReason(t, first)) return std::move(t);
    }
    if (first == 0) return std::nullopt;
    // Somebody who goes on from another address or in a new visit: with what stopped just where they begin.
    for (auto& t : found) {
        if (t.visitor == visitor || t.state != Transfer::State::Interrupted) continue;
        if (detail::stoppedAbout(t, first) && detail::withinReason(t, first)) return std::move(t);
    }
    return std::nullopt;
}

bool Tracker::goesOn(const Request& request, const uint64_t first) {
    if (first == 0 || !request.principal) return false;
    return find(request, detail::visitorOf(request), detail::emailOf(request), first).has_value();
}

std::shared_ptr<Tracker::Connection> Tracker::begin(const Request& request, const uint64_t first, const uint64_t length) {
    if (!request.principal) return nullptr;
    const auto visitor = detail::visitorOf(request);
    std::scoped_lock one(beginning_);
    const auto email = detail::emailOf(request);
    auto known = find(request, visitor, email, first);
    const auto now = std::time(nullptr);
    if (!known) {
        Transfer t;
        t.share_id = request.principal->share_id;
        t.event = request.event;
        t.visitor = visitor;
        t.email = email;
        t.user_agent = request.principal->user_agent;
        t.entry_id = request.entry_id;
        t.path = request.path;
        t.name = request.name;
        t.etag = request.etag;
        t.size = request.size;
        t.started_at = t.moved_at = now;
        t.id = detail::query::Transfer::insert(t);
        detail::audit(t, request.principal, "started", false);
        known = std::move(t);
    }

    bool resumed = false;
    Transfer copy;
    {
        std::scoped_lock lock(mutex_);
        auto& live = live_.try_emplace(known->id, Live{.transfer = *known, .measuredAt = Clock::now()}).first->second;
        auto& t = live.transfer;
        live.principal = request.principal;
        if (t.state == Transfer::State::Complete && first == 0)
            return std::make_shared<Connection>(*this, t.id, first, length, Connection::Kind::Nothing);
        if (t.state == Transfer::State::Complete && live.connections > 0) {
            ++live.connections;
            return std::make_shared<Connection>(*this, t.id, first, length, Connection::Kind::Repeats);
        }
        if (live.connections == 0) {
            // They ask from here: what is before it they have, and what they ask for they don't.
            if (const auto end = t.sent.endBefore(first);
                t.reason == Transfer::Reason::ServerStopped && first > end && first - end <= detail::lostAtMost(t)) {
                t.sent.add(end, first);
                t.served += first - end;
            }
            t.sent.remove(first, first + length);
            if (first == 0) t.served = t.sent.size();  // from the start: the link has counted that, or lets it pass
            resumed = t.state == Transfer::State::Interrupted;
            if (resumed) ++t.resumes;
            live.measured = live.moved;
            live.measuredAt = Clock::now();
        }
        t.visitor = visitor;
        t.user_agent = request.principal->user_agent;
        t.state = Transfer::State::Running;
        t.reason = Transfer::Reason::None;
        t.ended_at.reset();
        ++live.connections;
        live.dirty = true;
        copy = t;
    }
    if (resumed) detail::audit(copy, request.principal, "resumed");
    return std::make_shared<Connection>(*this, copy.id, first, length, Connection::Kind::Counts);
}

void Tracker::moved(const uint64_t id, const uint64_t from, const uint64_t to, const bool news) {
    std::scoped_lock lock(mutex_);
    const auto it = live_.find(id);
    if (it == live_.end()) return;
    auto& live = it->second;
    live.transfer.served += to - from;
    live.dirty = true;
    if (!news) return;
    live.transfer.sent.add(from, to);
    live.transfer.moved_at = std::time(nullptr);
    live.moved += to - from;
}

void Tracker::over(const uint64_t id, const uint64_t first, const uint64_t length, const uint64_t sent, const Transfer::Reason why) {
    std::vector<std::function<void()>> after;
    {
        std::scoped_lock lock(mutex_);
        const auto it = live_.find(id);
        if (it == live_.end()) return;
        auto& live = it->second;
        auto& t = live.transfer;
        if (live.connections > 0) --live.connections;
        live.dirty = true;
        const bool whole = why == Transfer::Reason::None && first == 0 && sent == length && length == t.size;
        if (whole) t.sent.add(0, t.size);
        // The last bytes went out, and nobody took them: that isn't all of it.
        else if (why != Transfer::Reason::None && sent > 0 && first + sent == t.size && t.state != Transfer::State::Complete)
            t.sent.remove(t.size - 1, t.size);
        if (t.sent.covers(t.size) && t.state != Transfer::State::Complete) {
            t.state = Transfer::State::Complete;
            t.reason = Transfer::Reason::None;
            t.ended_at = std::time(nullptr);
            after.emplace_back([copy = t, principal = live.principal] { detail::audit(copy, principal, "complete"); });
        }
        if (live.connections == 0) {
            live.quietSince = Clock::now();
            live.why = why;
            if (t.state == Transfer::State::Running && (why == Transfer::Reason::LinkClosed || why == Transfer::Reason::ServerStopped))
                settle(live, why, after);
        }
    }
    for (const auto& act : after) act();
}

// Under the lock. What the database has to do comes after it.
void Tracker::settle(Live& live, const Transfer::Reason why, std::vector<std::function<void()>>& after) {
    auto& t = live.transfer;
    t.state = Transfer::State::Interrupted;
    t.reason = why;
    t.ended_at = t.moved_at;
    live.dirty = true;
    after.emplace_back([copy = t, principal = live.principal] { detail::audit(copy, principal, "interrupted"); });
}

void Tracker::save(const std::vector<Transfer>& transfers) {
    try {
        detail::query::Transfer::save(transfers);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Transfers] {} download(s) were not written down: {}", transfers.size(), e.what());
        std::scoped_lock lock(mutex_);
        for (const auto& t : transfers)
            if (const auto it = live_.find(t.id); it != live_.end()) it->second.dirty = true;
    }
}

void Tracker::tick(const Clock::time_point now) {
    std::vector<std::function<void()>> after;
    std::vector<Transfer> due;
    std::vector<uint64_t> done;
    {
        std::scoped_lock saving(saving_);
        {
            std::scoped_lock lock(mutex_);
            for (auto& [id, live] : live_) {
                auto& t = live.transfer;
                if (const auto since = std::chrono::duration<double>(now - live.measuredAt).count(); since >= 1) {
                    const auto fresh = static_cast<double>(live.moved - live.measured) / since;
                    if (live.connections > 0) t.speed = static_cast<uint64_t>(t.speed ? 0.6 * static_cast<double>(t.speed) + 0.4 * fresh : fresh);
                    live.measured = live.moved;
                    live.measuredAt = now;
                }
                if (live.connections == 0 && t.state == Transfer::State::Running && now - live.quietSince >= kSettle)
                    settle(live, live.why == Transfer::Reason::None ? Transfer::Reason::Left : live.why, after);
                if (live.dirty && (now - live.savedAt >= kSave || t.state != Transfer::State::Running)) {
                    due.push_back(t);
                    live.dirty = false;
                    live.savedAt = now;
                    if (t.state == Transfer::State::Complete) done.push_back(id);
                }
            }
        }
        save(due);
        std::scoped_lock lock(mutex_);
        std::erase_if(live_, [](const auto& item) {
            return item.second.connections == 0 && !item.second.dirty && item.second.transfer.state != Transfer::State::Running;
        });
    }
    for (const auto& act : after) act();

    std::vector<Transfer> told;
    for (const auto id : done)
        if (auto t = detail::query::Transfer::takeComplete(id, kNoticesADay)) told.push_back(std::move(*t));
    if (now >= noticesAt_) {
        noticesAt_ = now + std::chrono::minutes(1);
        for (auto& t : detail::query::Transfer::takeDue(std::time(nullptr) - std::chrono::seconds(kNoticeAfter).count(),
                                                        static_cast<unsigned>(kWorthANotice.count()), kNoticesADay))
            told.push_back(std::move(t));
    }
    Sink sink;
    {
        std::scoped_lock lock(mutex_);
        sink = sink_;
    }
    for (const auto& t : told) sink ? sink(t) : notifications::share_downloads::tell(t);
}

void Tracker::recover() { detail::query::Transfer::interruptAll(); }

void Tracker::settleAll() {
    std::vector<std::function<void()>> after;
    std::vector<Transfer> due;
    {
        std::scoped_lock saving(saving_);
        {
            std::scoped_lock lock(mutex_);
            for (auto& [_, live] : live_) {
                if (live.transfer.state == Transfer::State::Running) settle(live, Transfer::Reason::ServerStopped, after);
                due.push_back(live.transfer);
            }
            live_.clear();
        }
        save(due);
    }
    for (const auto& act : after) act();
}

void Tracker::overlay(Transfer& transfer) {
    std::scoped_lock lock(mutex_);
    const auto it = live_.find(transfer.id);
    if (it == live_.end()) return;
    auto now = it->second.transfer;
    now.link_name = std::move(transfer.link_name);
    now.vault_id = transfer.vault_id;
    now.package = transfer.package;
    transfer = std::move(now);
}

std::unordered_map<std::string, Summary> Tracker::summaries(const std::vector<std::string>& shareIds) {
    auto out = detail::query::Transfer::summaries(shareIds);
    for (auto& [_, summary] : out) {
        if (!summary.latest) continue;
        const auto was = summary.latest->state;
        overlay(*summary.latest);
        if (const auto is = summary.latest->state; is != was) {
            const auto count = [&](const Transfer::State state) -> uint64_t& {
                return state == Transfer::State::Running ? summary.running
                       : state == Transfer::State::Complete ? summary.complete : summary.interrupted;
            };
            if (count(was) > 0) --count(was);
            ++count(is);
        }
    }
    return out;
}

std::vector<Transfer> Tracker::ofLink(const std::string& shareId, const unsigned limit) {
    auto out = detail::query::Transfer::ofLink(shareId, limit);
    for (auto& t : out) overlay(t);
    return out;
}

std::vector<Transfer> Tracker::noticesFor(const uint32_t userId, const std::time_t since, const unsigned limit) {
    return detail::query::Transfer::noticesFor(userId, since, limit);
}

void Tracker::start() {
    try {
        recover();
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Transfers] What an earlier run left behind was not settled: {}", e.what());
    }
    AsyncService::start();
}

void Tracker::stop() {
    AsyncService::stop();
    settleAll();
}

void Tracker::runLoop() {
    while (!shouldStop()) {
        try {
            tick(Clock::now());
        } catch (const std::exception& e) {
            log::Registry::http()->warn("[Transfers] Downloads were not looked after: {}", e.what());
        }
        lazySleep(kTick);
    }
}

void Tracker::setSinkForTesting(Sink sink) {
    std::scoped_lock lock(mutex_);
    sink_ = std::move(sink);
}

void Tracker::forgetForTesting() {
    std::scoped_lock lock(mutex_);
    live_.clear();
    noticesAt_ = {};
}

}

}
