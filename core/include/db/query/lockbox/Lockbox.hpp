#pragma once

#include "lockbox/Fwd.hpp"

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// Queries over `lockbox` (migration 175). lockbox::makeQueryStore() adapts them to lockbox::Store, whose comments
// say what each one does. Ids and lookup ids that are not UUIDs find nothing (never reach the database).
namespace vh::db::query::lockbox {

struct Lockbox {
    static vh::lockbox::Lockbox insert(const vh::lockbox::NewLockbox& row);
    static std::optional<vh::lockbox::Lockbox> get(const std::string& id);
    static std::optional<vh::lockbox::Lockbox> getByLookupId(const std::string& lookupId);
    static std::vector<vh::lockbox::Lockbox> listForOwner(uint32_t ownerId);
    static std::vector<vh::lockbox::Lockbox> listAll();
    static uint64_t countLive(uint32_t ownerId);
    static std::optional<vh::lockbox::Lockbox> seal(const vh::lockbox::SealInput& input);
    static std::optional<vh::lockbox::Lockbox> transition(const std::string& id,
                                                          const std::vector<vh::lockbox::State>& from,
                                                          vh::lockbox::State to, std::time_t at);
    static std::vector<vh::lockbox::Lockbox> expireDue(std::time_t now);
    static std::vector<vh::lockbox::Lockbox> markAllSealedLost(std::time_t at);
    static bool removeTerminal(const std::string& id);
};

}
