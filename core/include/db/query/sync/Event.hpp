#pragma once

#include <memory>
#include <vector>
#include "sync/Fwd.hpp"

namespace vh::db::query::sync {

class Event {
    using E = vh::sync::model::Event;

public:
    using EventPtr = std::shared_ptr<E>;

    static void create(const EventPtr& event);
    static void upsert(const EventPtr& event);
    static EventPtr getLatest(unsigned int vaultId);
    static std::vector<EventPtr> getEvents(unsigned int vaultId, unsigned int limit, unsigned int offset);
    static std::vector<EventPtr> getEvents(unsigned int vaultId);
    static void heartbeat(const EventPtr& event);

    // Vaults (sync on) whose last kFailingRuns finished passes all ended in error, by id. A pass that is running, or
    // one a budget stopped (stalled, a finding of its own), changes nothing.
    static constexpr unsigned int kFailingRuns = 3;
    static std::vector<unsigned int> vaultsFailing();

    static void purgeOld();
};

}
