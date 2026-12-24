#pragma once

#include <pqxx/transaction>
#include "share/Package.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace vh::db::query::share {

// Packages (migration 206). A package's id is its share_link's.
struct Package {
    using Ptr = std::shared_ptr<vh::share::Package>;

    // The package as it lies in the database, for whoever manages it.
    struct Overview {
        Ptr package;
        std::vector<vh::share::PackageItem> items{};
        uint64_t missing{};     // packed files that were deleted since
        std::string owner;      // the name of who made it
    };

    [[nodiscard]] static Ptr get(const std::string& id);
    // The packages of one person, and every package of the vaults they manage sharing in; newest first.
    [[nodiscard]] static std::vector<Overview> list(uint32_t userId, const std::vector<uint32_t>& vaultIds);

    // Writes a new package: its key, who it is for, what was picked and what was packed, or nothing.
    [[nodiscard]] static Ptr create(const vh::share::Package& package, const std::vector<vh::share::PackagePick>& picks,
                                    const std::vector<vh::share::PackageMember>& members);
    // Saves the package's own fields and its link's name, expiry, access mode and disabled state; its contents too, when
    // `members` is given.
    [[nodiscard]] static Ptr update(const vh::share::Package& package, const std::vector<vh::share::PackagePick>* picks,
                                    const std::vector<vh::share::PackageMember>* members);
    static void remove(const std::string& id);

    [[nodiscard]] static std::vector<vh::share::PackagePick> picks(const std::string& id);
    [[nodiscard]] static std::vector<vh::share::PackageMember> members(const std::string& id);

    // `to` takes the place of `from` (a file renamed over another): packages that hold `from` hold `to` from now on,
    // unless they do already. In the caller's transaction.
    static void passEntry(pqxx::work& txn, uint32_t from, uint32_t to);
};

}
