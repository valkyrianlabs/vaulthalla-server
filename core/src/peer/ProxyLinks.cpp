#include "peer/ProxyLinks.hpp"

#include "db/query/peer/ProxyLink.hpp"
#include "log/Registry.hpp"

#include <chrono>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <utility>

namespace vh::peer::proxy_links {

namespace proxy_links_detail {

using Clock = std::chrono::steady_clock;
using Query = db::query::peer::ProxyLink;
using Name = std::pair<std::string, std::string>;  // the server's node id and the link's id
constexpr std::chrono::minutes kAgain{1};          // how soon the same thing is written down again
constexpr std::size_t kRemembered = 10'000;

struct State {
    std::mutex mutex;
    std::optional<std::set<Name>> stopped;
    // What was written last, and when.
    std::map<Name, std::pair<std::string, Clock::time_point>> seen;
    std::map<Name, Clock::time_point> used;
};
State& state() {
    static auto& value = *new State;
    return value;
}

// Under the lock. Throws when it can't be read: then nobody gets anything, rather than something that was ended.
[[nodiscard]] std::set<Name>& stoppedLinks(State& s) {
    if (!s.stopped) {
        std::set<Name> all;
        for (const auto& link : Query::stopped()) all.emplace(link.node_id, link.link.id);
        s.stopped = std::move(all);
    }
    return *s.stopped;
}

}
namespace links_detail = proxy_links_detail;

void seen(const std::string& nodeId, const proxy_lane::LinkInfo& link) noexcept {
    try {
        auto known = link;
        known.name.clear();
        const auto now = links_detail::Clock::now();
        auto text = proxy_lane::toJson(known).dump();
        {
            auto& s = links_detail::state();
            std::scoped_lock lock(s.mutex);
            if (s.seen.size() >= links_detail::kRemembered) s.seen.clear();
            auto& [last, at] = s.seen[{nodeId, link.id}];
            if (last == text && now - at < links_detail::kAgain) return;
            last = std::move(text);
            at = now;
        }
        links_detail::Query::seen(nodeId, known);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Proxy Mirror] A link of {} is not on the list: {}", nodeId, e.what());
    }
}

void used(const std::string& nodeId, const std::string& linkId) noexcept {
    try {
        const auto now = links_detail::Clock::now();
        {
            auto& s = links_detail::state();
            std::scoped_lock lock(s.mutex);
            if (s.used.size() >= links_detail::kRemembered) s.used.clear();
            auto& at = s.used[{nodeId, linkId}];
            if (at != links_detail::Clock::time_point{} && now - at < links_detail::kAgain) return;
            at = now;
        }
        links_detail::Query::used(nodeId, linkId);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Proxy Mirror] When a link of {} was used is not on the list: {}", nodeId, e.what());
    }
}

bool stopped(const std::string& nodeId, const std::string& linkId) {
    auto& s = links_detail::state();
    std::scoped_lock lock(s.mutex);
    return links_detail::stoppedLinks(s).contains({nodeId, linkId});
}

std::vector<std::string> stoppedOf(const std::string& nodeId) {
    std::vector<std::string> out;
    for (const auto& link : links_detail::Query::stopped())
        if (link.node_id == nodeId && out.size() < proxy_lane::kMaxLinks) out.push_back(link.link.id);
    return out;
}

bool setStopped(const std::string& nodeId, const std::string& linkId, const std::optional<std::string>& by) {
    auto& s = links_detail::state();
    std::scoped_lock lock(s.mutex);
    auto& all = links_detail::stoppedLinks(s);
    if (!links_detail::Query::setStopped(nodeId, linkId, by)) return false;
    if (by) all.emplace(nodeId, linkId);
    else all.erase({nodeId, linkId});
    return true;
}

void forgetForTesting() {
    auto& s = links_detail::state();
    std::scoped_lock lock(s.mutex);
    s.stopped.reset();
    s.seen.clear();
    s.used.clear();
}

}
