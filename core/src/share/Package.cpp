#include "share/Package.hpp"

#include "db/encoding/timestamp.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/File.hpp"
#include "ops/Error.hpp"
#include "share/Scope.hpp"

#include <pqxx/row>

#include <algorithm>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace vh::share {

namespace package_detail {

using EntryPtr = std::shared_ptr<fs::model::Entry>;

[[nodiscard]] std::optional<std::time_t> timeOf(pqxx::row_ref row, const char* column) {
    if (row[column].is_null()) return std::nullopt;
    return db::encoding::parsePostgresTimestamp(row[column].as<std::string>());
}

[[nodiscard]] std::string pathOf(const fs::model::Entry& entry) { return Scope::normalizeVaultPath(entry.path.string()); }

[[nodiscard]] std::string parentPath(const std::string& path) {
    const auto slash = path.rfind('/');
    return slash == 0 || slash == std::string::npos ? "/" : path.substr(0, slash);
}

[[nodiscard]] bool isFile(const EntryPtr& entry) { return static_cast<bool>(std::dynamic_pointer_cast<fs::model::File>(entry)); }

// In-flight HTTP upload staging (http/upload/Coordinator.cpp) is not content.
[[nodiscard]] bool isUploadStaging(const std::string_view name) {
    return name.starts_with(".upload-http-") && name.ends_with(".part");
}

// What two names must differ in to be two files after unpacking on a disk that ignores case, with the characters the
// ZIP writer replaces (http/handler/Archive.cpp) replaced.
[[nodiscard]] std::string collisionKey(const std::string_view name) {
    std::string out(name);
    for (auto& c : out) {
        const auto u = static_cast<unsigned char>(c);
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        else if (c == '\\' || u < 0x20 || u == 0x7f) c = '_';
    }
    return out;
}

class Packer {
public:
    Packer(const std::vector<PackagePick>& picks, const uint32_t vaultId, const std::size_t maxMembers, const PackSource& source)
        : source_(source), maxMembers_(maxMembers) {
        std::vector<EntryPtr> taken;
        for (const auto& pick : picks) {
            const auto entry = source.entry(pick.entry_id);
            if (!entry || !entry->vault_id || static_cast<uint32_t>(*entry->vault_id) != vaultId ||
                (!entry->isDirectory() && !isFile(entry)))
                throw ops::Invalid("Something you picked is no longer there. Go through the files again.");
            const auto path = pathOf(*entry);
            if (path == "/") throw ops::Invalid("Pick files and folders, not the vault itself");
            if (!rules_.emplace(path, pick.include).second) throw ops::Invalid("The same entry was picked twice");
            if (!pick.include) continue;
            taken.push_back(entry);
            for (auto at = parentPath(path); at != "/"; at = parentPath(at)) leading_.insert(at);
        }
        // The outermost ones are what the package opens with; the others are found on the way down.
        for (const auto& entry : taken) {
            bool inside = false;
            for (auto at = parentPath(pathOf(*entry)); at != "/" && !inside; at = parentPath(at))
                if (const auto rule = rules_.find(at); rule != rules_.end()) inside = rule->second;
            if (!inside) roots_.push_back(entry);
        }
    }

    [[nodiscard]] std::vector<PackageMember> pack() {
        std::vector<std::pair<std::string, bool>> names;
        for (const auto& root : roots_) names.emplace_back(root->name, root->isDirectory());
        const auto unique = uniqueNames(names);
        for (std::size_t i = 0; i < roots_.size(); ++i) add(roots_[i], unique[i], true);
        if (std::ranges::all_of(members_, &PackageMember::directory)) throw ops::Invalid("There is no file in what you picked");
        return std::move(members_);
    }

private:
    const PackSource& source_;
    std::size_t maxMembers_;
    std::unordered_map<std::string, bool> rules_;  // vault path -> taken in, or left out
    std::unordered_set<std::string> leading_;      // folders on the way down to something taken in
    std::vector<EntryPtr> roots_;
    std::vector<PackageMember> members_;

    void push(const EntryPtr& entry, const std::string& path) {
        if (members_.size() >= maxMembers_)
            throw ops::Invalid("That is more than " + std::to_string(maxMembers_) + " files and folders, too many for one package");
        members_.push_back({.entry_id = entry->id, .directory = entry->isDirectory(), .path = path, .modified = entry->updated_at});
    }

    void add(const EntryPtr& entry, const std::string& path, const bool in) {
        if (in && !source_.maySend(entry))
            throw ops::Denied("You can't send \"" + path + "\": that takes the right to read it and to share it. Leave it out, "
                              "or ask whoever manages the vault.");
        if (!entry->isDirectory()) {
            if (in) push(entry, path);
            return;
        }
        const auto at = members_.size();
        push(entry, path);
        auto children = source_.children(entry);
        std::ranges::sort(children, {}, [](const EntryPtr& child) { return child->name; });
        for (const auto& child : children) {
            // Symlinks are never served; what is still being uploaded isn't there yet.
            if ((!child->isDirectory() && !isFile(child)) || isUploadStaging(child->name)) continue;
            const auto vaultPath = pathOf(*child);
            const auto rule = rules_.find(vaultPath);
            const bool childIn = rule == rules_.end() ? in : rule->second;
            if (childIn || (child->isDirectory() && leading_.contains(vaultPath))) add(child, path + "/" + child->name, childIn);
        }
        if (!in && members_.size() == at + 1) members_.pop_back();  // left out, and nothing in it was picked again
    }
};

}

std::string to_string(const PackageState state) {
    switch (state) {
        case PackageState::Draft: return "draft";
        case PackageState::Active: return "active";
        case PackageState::Paused: return "paused";
        case PackageState::Expired: return "expired";
        case PackageState::Ended: return "ended";
    }
    throw std::invalid_argument("Invalid package state");
}

Package::Package(const pqxx::row_ref row)
    : link(std::make_shared<Link>(row)),
      recipient(row["recipient"].as<std::string>()),
      sender(row["sender"].as<std::string>()),
      message(row["message"].as<std::string>()),
      front(row["front_node_id"].is_null() ? std::nullopt : std::make_optional(row["front_node_id"].as<std::string>())),
      packed_by(row["packed_by"].is_null() ? std::nullopt : std::make_optional(row["packed_by"].as<uint32_t>())),
      packed_at(db::encoding::parsePostgresTimestamp(row["packed_at"].as<std::string>())),
      published_at(package_detail::timeOf(row, "published_at")),
      last_download_at(package_detail::timeOf(row, "last_download_at")) {
    std::istringstream addresses(row["emails"].as<std::string>());  // one per line (kPackageColumns)
    for (std::string address; std::getline(addresses, address);) emails.push_back(address);
}

PackageState Package::state(const std::time_t now) const {
    if (link->isRevoked()) return PackageState::Ended;
    if (!published_at) return PackageState::Draft;
    if (link->isExpired(now)) return PackageState::Expired;
    return link->isDisabled() ? PackageState::Paused : PackageState::Active;
}

std::vector<PackageMember> pack(const std::vector<PackagePick>& picks, const uint32_t vaultId, const std::size_t maxMembers,
                                const PackSource& source) {
    if (picks.empty()) throw ops::Invalid("Pick at least one file or folder");
    if (picks.size() > kMaxPackagePicks)
        throw ops::Invalid("That is more than " + std::to_string(kMaxPackagePicks) + " picks. Pick the folders they are in.");
    return package_detail::Packer(picks, vaultId, maxMembers, source).pack();
}

std::vector<std::string> uniqueNames(const std::vector<std::pair<std::string, bool>>& namesAndIsFolder) {
    std::vector<std::string> out;
    out.reserve(namesAndIsFolder.size());
    std::unordered_set<std::string> taken;
    for (const auto& [name, folder] : namesAndIsFolder) {
        auto candidate = name;
        // A leading dot is part of the name (".profile"), not an extension.
        const auto dot = folder ? std::string::npos : name.rfind('.');
        const auto stem = dot == std::string::npos || dot == 0 ? name : name.substr(0, dot);
        const auto extension = name.substr(stem.size());
        for (std::size_t n = 2; !taken.insert(package_detail::collisionKey(candidate)).second; ++n)
            candidate = stem + " (" + std::to_string(n) + ")" + extension;
        out.push_back(std::move(candidate));
    }
    return out;
}

std::vector<PackageItem> PackageContents::items() const {
    std::vector<PackageItem> out;
    std::unordered_map<std::string, std::size_t> byName;
    for (const auto& member : members) {
        const auto name = member.path.substr(0, member.path.find('/'));
        const auto [it, added] = byName.emplace(name, out.size());
        if (added) out.push_back({.name = name, .directory = !member.file || name.size() < member.path.size()});
        if (!member.file) continue;
        ++out[it->second].files;
        out[it->second].size_bytes += member.file->size_bytes;
    }
    return out;
}

uint64_t PackageContents::files() const {
    return static_cast<uint64_t>(std::ranges::count_if(members, [](const auto& m) { return static_cast<bool>(m.file); }));
}

uint64_t PackageContents::bytes() const {
    uint64_t total = 0;
    for (const auto& member : members)
        if (member.file) total += member.file->size_bytes;
    return total;
}

const PackageContents::Member* PackageContents::single() const {
    return members.size() == 1 && members.front().file && missing.empty() ? &members.front() : nullptr;
}

std::string PackageContents::filename(const std::string_view packageName) const {
    if (const auto* only = single()) return only->path;
    std::string name(packageName.empty() ? "Package" : packageName);
    std::ranges::replace_if(name, [](const char c) { return c == '/' || c == '\\'; }, '-');  // a name, not a path
    return name.ends_with(".zip") ? name : name + ".zip";
}

}
