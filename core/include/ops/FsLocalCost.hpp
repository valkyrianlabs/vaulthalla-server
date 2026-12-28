#pragma once

#include "storage/CloudEngine.hpp"
#include "vault/LocalSpace.hpp"

#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

// What reading files back from a vault's buckets costs and takes, by the price catalogue and the storage classes.
namespace vh::ops::fs::local::cost {

using vh::vault::local_space::Count;

// Files by the bucket each is read from, and their price together.
class Reading {
public:
    void add(const storage::Remote& remote, uint64_t bytes) { parts_[&remote].add(bytes); }
    struct Part {
        std::string bucket{};
        Count count{};
        std::optional<std::string> cost{};   // list price; none when it isn't known
    };
    [[nodiscard]] std::vector<Part> parts();
    [[nodiscard]] std::optional<std::string> total();   // none when a part has no price, or there is nothing to read
    [[nodiscard]] bool empty() const { return parts_.empty(); }

    std::string currency{};
    std::optional<std::string> unpriced{};   // why there is no price

private:
    std::map<const storage::Remote*, Count> parts_;
};

// What reading a file again takes and costs whose copies are all archived, by their storage classes.
class ArchivedConditions {
public:
    void of(const storage::CloudEngine::Copy& copy);
    void of(const storage::s3::provider::StorageTier& tier);
    std::vector<std::string> lines{};

private:
    std::set<std::string> seen_;
};

// The storage tiers a new file at this place gets, when every bucket archives it: opening it would take a restore. Empty: one
// of them can give it back at once.
[[nodiscard]] std::vector<storage::s3::provider::StorageTier> archiveTiersAt(const storage::CloudEngine& engine,
                                                                            const std::filesystem::path& place);

}
