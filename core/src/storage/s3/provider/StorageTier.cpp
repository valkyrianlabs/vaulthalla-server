#include "storage/s3/provider/StorageTier.hpp"

#include <algorithm>
#include <cctype>

namespace vh::storage::s3::provider {

std::string trimStorageTierValue(const std::string& value) {
    auto begin = value.begin();
    while (begin != value.end() && std::isspace(static_cast<unsigned char>(*begin))) ++begin;

    auto end = value.end();
    while (end != begin && std::isspace(static_cast<unsigned char>(*(end - 1)))) --end;

    return {begin, end};
}

std::string normalizeTierAliasKey(const std::string& value) {
    auto normalized = trimStorageTierValue(value);
    std::ranges::transform(normalized, normalized.begin(), [](const unsigned char ch) {
        if (ch == '-') return '_';
        return static_cast<char>(std::tolower(ch));
    });
    return normalized;
}

bool containsControlCharacter(const std::string& value) {
    return std::ranges::any_of(value, [](const unsigned char ch) {
        return std::iscntrl(ch) != 0;
    });
}

bool isProviderDefaultTierValue(const std::string& value) {
    const auto normalized = normalizeTierAliasKey(value);
    return normalized.empty() || normalized == "none" || normalized == "null" ||
           normalized == "default" || normalized == "provider_default";
}

std::vector<std::string> tierConditions(const StorageTier& tier) {
    const auto kib = [](const std::uint64_t bytes) { return std::to_string(bytes / 1024) + " KB"; };
    std::vector<std::string> out;
    if (!tier.immediate_read) {
        out.push_back("Files stored only in the bucket can't be read until you request a restore (vh fs restore), which "
                      "takes " + tier.standard_retrieval + " (standard) or " + tier.bulk_retrieval +
                      " (bulk) and is billed by the provider.");
    } else if (tier.retrieval_fee_possible) {
        out.push_back("Files are read at once; the provider bills a retrieval fee for every GB read.");
    }
    if (tier.minimum_storage_duration_days)
        out.push_back("Minimum storage duration: " + std::to_string(*tier.minimum_storage_duration_days) +
                      " days. A file deleted or replaced sooner is billed for the rest.");
    if (tier.minimum_billable_object_size_bytes)
        out.push_back("Files smaller than " + kib(*tier.minimum_billable_object_size_bytes) + " are billed as " +
                      kib(*tier.minimum_billable_object_size_bytes) + ".");
    if (tier.billed_overhead_bytes)
        out.push_back("Every file is billed for " + kib(*tier.billed_overhead_bytes) +
                      " more than its size: best for large files.");
    if (!tier.note.empty()) out.push_back(tier.note);
    return out;
}

std::string describeTiers(const std::vector<StorageTier>& tiers) {
    std::string out;
    for (const auto& tier : tiers) {
        if (!tier.selectable) continue;
        out += tier.id + ": " + tier.display_name + "\n";
        for (const auto& line : tierConditions(tier)) out += "  " + line + "\n";
    }
    return out;
}

} // namespace vh::storage::s3::provider
