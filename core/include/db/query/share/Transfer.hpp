#pragma once

#include "share/Transfers.hpp"

#include <chrono>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace vh::db::query::share {

// Downloads through links and packages (migration 219).
struct Transfer {
    using Row = vh::share::Transfer;

    static constexpr unsigned kKeptPerLink = 500;

    [[nodiscard]] static uint64_t insert(const Row& transfer);
    static void save(const std::vector<Row>& transfers);
    // Records of this link and representation that a request could belong to, the one that moved last first: the visitor's own,
    // and unfinished ones of the same person (by the address they confirmed) or, on a link for anybody, the same browser.
    [[nodiscard]] static std::vector<Row> candidates(const Row& like);
    [[nodiscard]] static std::unordered_map<std::string, vh::share::transfers::Summary> summaries(const std::vector<std::string>& shareIds);
    [[nodiscard]] static std::vector<Row> ofLink(const std::string& shareId, unsigned limit);
    // Everything that says it runs doesn't any more.
    static void interruptAll();
    // Interrupted since `before` or longer, worth a word and nobody told; and complete ones that a restart kept from being told
    // about. Marked as told, with their links.
    [[nodiscard]] static std::vector<Row> takeDue(std::time_t before, unsigned leastSeconds, unsigned perLinkADay);
    // The same for one that is complete; none: its link's maker doesn't want to hear, or heard enough today.
    [[nodiscard]] static std::optional<Row> takeComplete(uint64_t id, unsigned perLinkADay);
    [[nodiscard]] static std::vector<Row> noticesFor(uint32_t userId, std::time_t since, unsigned limit);
    // The address behind a visitor's session, and who made a link.
    [[nodiscard]] static std::optional<std::string> emailOf(const std::string& sessionId);
    [[nodiscard]] static std::optional<uint32_t> makerOf(const std::string& shareId);

    // The linked server that hands this link out refused somebody (migration 222). Whether its maker is to be told: they want to hear
    // of its downloads, and weren't told of this for an hour.
    [[nodiscard]] static bool refused(const std::string& shareId, const vh::share::transfers::Refusal& refusal);
};

}
