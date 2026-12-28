#include "db/query/share/Transfer.hpp"

#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"
#include "share/EmailChallenge.hpp"

#include <pqxx/pqxx>

#include <sstream>

namespace vh::db::query::share {

namespace transfer_query_detail {

[[nodiscard]] std::string uuids(const std::vector<std::string>& ids) {
    std::string out = "{";
    for (const auto& id : ids) out += (out.size() > 1 ? "," : "") + id;
    return out + "}";
}

[[nodiscard]] std::vector<vh::share::Transfer> rows(const pqxx::result& result) {
    std::vector<vh::share::Transfer> out;
    out.reserve(static_cast<std::size_t>(result.size()));
    for (const auto row : result) out.emplace_back(row);
    return out;
}

}
namespace detail = transfer_query_detail;

uint64_t Transfer::insert(const Row& transfer) {
    return Transactions::exec("share::Transfer::insert", [&](pqxx::work& txn) {
        const auto id = txn.exec(pqxx::prepped{"share_transfer_insert"},
                                 pqxx::params{transfer.share_id, transfer.event, transfer.visitor, transfer.email, transfer.user_agent,
                                              transfer.entry_id, transfer.path, transfer.name, transfer.etag, transfer.size,
                                              static_cast<int64_t>(transfer.started_at)})
                            .one_field_ref()
                            .as<uint64_t>();
        txn.exec(pqxx::prepped{"share_transfer_trim"}, pqxx::params{transfer.share_id, kKeptPerLink});
        return id;
    });
}

void Transfer::save(const std::vector<Row>& transfers) {
    if (transfers.empty()) return;
    Transactions::exec("share::Transfer::save", [&](pqxx::work& txn) {
        for (const auto& t : transfers)
            txn.exec(pqxx::prepped{"share_transfer_save"},
                     pqxx::params{t.id, t.visitor, t.user_agent, t.sent.text(), t.speed, vh::share::to_string(t.state),
                                  vh::share::to_string(t.reason), t.resumes, static_cast<int64_t>(t.moved_at),
                                  t.ended_at ? std::make_optional(static_cast<int64_t>(*t.ended_at)) : std::nullopt, t.served});
    });
}

std::vector<Transfer::Row> Transfer::candidates(const Row& like) {
    return Transactions::exec("share::Transfer::candidates", [&](pqxx::work& txn) {
        return detail::rows(txn.exec(pqxx::prepped{"share_transfer_candidates"},
                                     pqxx::params{like.share_id, like.etag, like.path, like.visitor, like.email, like.user_agent}));
    });
}

std::unordered_map<std::string, vh::share::transfers::Summary> Transfer::summaries(const std::vector<std::string>& shareIds) {
    std::unordered_map<std::string, vh::share::transfers::Summary> out;
    if (shareIds.empty()) return out;
    const auto ids = detail::uuids(shareIds);
    Transactions::exec("share::Transfer::summaries", [&](pqxx::work& txn) {
        for (const auto row : txn.exec(pqxx::prepped{"share_transfer_counts"}, pqxx::params{ids})) {
            auto& summary = out[row["share_id"].as<std::string>()];
            const auto n = row["n"].as<uint64_t>();
            switch (vh::share::transfer_state_from_string(row["state"].as<std::string>())) {
                case Row::State::Running: summary.running = n; break;
                case Row::State::Interrupted: summary.interrupted = n; break;
                case Row::State::Complete: summary.complete = n; break;
            }
        }
        for (const auto row : txn.exec(pqxx::prepped{"share_transfer_latest"}, pqxx::params{ids}))
            out[row["share_id"].as<std::string>()].latest = Row(row);
    });
    return out;
}

std::vector<Transfer::Row> Transfer::ofLink(const std::string& shareId, const unsigned limit) {
    return Transactions::exec("share::Transfer::ofLink", [&](pqxx::work& txn) {
        return detail::rows(txn.exec(pqxx::prepped{"share_transfer_of_link"}, pqxx::params{shareId, limit}));
    });
}

void Transfer::interruptAll() {
    Transactions::exec("share::Transfer::interruptAll", [&](pqxx::work& txn) { txn.exec(pqxx::prepped{"share_transfer_interrupt_all"}); });
}

std::vector<Transfer::Row> Transfer::takeDue(const std::time_t before, const unsigned leastSeconds, const unsigned perLinkADay) {
    return Transactions::exec("share::Transfer::takeDue", [&](pqxx::work& txn) {
        return detail::rows(txn.exec(pqxx::prepped{"share_transfer_take_due"},
                                     pqxx::params{static_cast<int64_t>(before), leastSeconds, perLinkADay}));
    });
}

std::optional<Transfer::Row> Transfer::takeComplete(const uint64_t id, const unsigned perLinkADay) {
    return Transactions::exec("share::Transfer::takeComplete", [&](pqxx::work& txn) -> std::optional<Row> {
        const auto result = txn.exec(pqxx::prepped{"share_transfer_take_complete"}, pqxx::params{id, perLinkADay});
        if (result.empty()) return std::nullopt;
        return Row(result.one_row_ref());
    });
}

std::vector<Transfer::Row> Transfer::noticesFor(const uint32_t userId, const std::time_t since, const unsigned limit) {
    return Transactions::exec("share::Transfer::noticesFor", [&](pqxx::work& txn) {
        return detail::rows(txn.exec(pqxx::prepped{"share_transfer_notices"}, pqxx::params{userId, static_cast<int64_t>(since), limit}));
    });
}

std::optional<std::string> Transfer::emailOf(const std::string& sessionId) {
    return Transactions::exec("share::Transfer::emailOf", [&](pqxx::work& txn) -> std::optional<std::string> {
        const auto result = txn.exec(pqxx::prepped{"share_transfer_email"}, pqxx::params{sessionId});
        if (result.empty()) return std::nullopt;
        const auto row = result.one_row_ref();
        if (!row["email"].is_null()) return row["email"].as<std::string>();
        if (row["emails"].is_null()) return std::nullopt;
        const auto hash = vh::db::encoding::from_hex_bytea("\\x" + row["hash"].as<std::string>());
        std::istringstream lines(row["emails"].as<std::string>());
        for (std::string line; std::getline(lines, line);)
            if (vh::share::EmailChallenge::hashEmail(vh::share::EmailChallenge::normalizeEmail(line)) == hash) return line;
        return std::nullopt;
    });
}

std::optional<uint32_t> Transfer::makerOf(const std::string& shareId) {
    return Transactions::exec("share::Transfer::makerOf", [&](pqxx::work& txn) -> std::optional<uint32_t> {
        const auto result = txn.exec(pqxx::prepped{"share_transfer_maker"}, pqxx::params{shareId});
        if (result.empty()) return std::nullopt;
        return result.one_field_ref().as<uint32_t>();
    });
}

}
