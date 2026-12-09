#include "mirror/opaque/Replay.hpp"

#include <fmt/format.h>

namespace vh::mirror::opaque::replay {

std::optional<Verdict> check(const Recorded& recorded, const std::vector<HostGeneration>& host, const KeptHash& kept) {
    const auto diverged = [](std::string detail) { return Verdict{std::string(kDiverged), std::move(detail)}; };
    const auto rolledBack = [](std::string detail) { return Verdict{std::string(kRolledBack), std::move(detail)}; };

    // The retained chain itself: consecutive, each naming its predecessor.
    for (std::size_t i = 1; i < host.size(); ++i) {
        const auto& prev = host[i - 1];
        const auto& cur = host[i];
        if (cur.generation != prev.generation + 1)
            return diverged(fmt::format("the copy's retained generations are not consecutive ({} follows {})",
                                        cur.generation, prev.generation));
        if (!cur.parent_hash || *cur.parent_hash != prev.hash)
            return diverged(fmt::format("the copy's generation {} does not name generation {} as its parent: its chain "
                                        "is broken",
                                        cur.generation, prev.generation));
    }

    // Against what this core recorded there.
    if (recorded.generation) {
        const auto g = *recorded.generation;
        if (host.empty())
            return rolledBack(fmt::format("the copy holds no generation, but this server committed generation {} there",
                                          g));
        const auto head = host.back().generation;
        if (head < g)
            return rolledBack(fmt::format("the copy's head is generation {}, older than generation {} this server "
                                          "committed there",
                                          head, g));
        if (recorded.hash) {
            for (const auto& h : host)
                if (h.generation == g && h.hash != *recorded.hash)
                    return diverged(fmt::format("the copy holds another generation {} than the one this server "
                                                "committed there",
                                                g));
            // The recorded generation was pruned there since: the first one it retains must follow it.
            const auto& first = host.front();
            if (first.generation == g + 1 && (!first.parent_hash || *first.parent_hash != *recorded.hash))
                return diverged(fmt::format("the copy's generation {} does not follow generation {} this server "
                                            "committed there",
                                            g + 1, g));
        }
    }

    // Against the generations this core still keeps.
    if (kept)
        for (const auto& h : host)
            if (const auto ours = kept(h.generation); ours && *ours != h.hash)
                return diverged(fmt::format("the copy's generation {} is not this server's", h.generation));
    return std::nullopt;
}

}
