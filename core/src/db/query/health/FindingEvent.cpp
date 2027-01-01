#include "db/query/health/FindingEvent.hpp"

#include "db/Transactions.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

namespace vh::db::query::health {

namespace {

constexpr const char* kFindingEventColumns =
    "class, subject, kind, severity, previous_severity, message, EXTRACT(EPOCH FROM at)::bigint AS at, "
    "EXTRACT(EPOCH FROM opened_at)::bigint AS opened_at, evidence::text AS evidence, subjects::text AS subjects";

FindingEvent::Event findingEventFrom(const pqxx::row_ref& row) {
    return {.cls = row["class"].as<std::string>(),
            .subject = row["subject"].as<std::string>(),
            .kind = row["kind"].as<std::string>(),
            .severity = row["severity"].as<std::string>(),
            .previousSeverity = row["previous_severity"].as<std::optional<std::string>>(),
            .message = row["message"].as<std::string>(),
            .at = static_cast<std::uint64_t>(row["at"].as<long long>()),
            .openedAt = static_cast<std::uint64_t>(row["opened_at"].as<long long>()),
            .evidence = nlohmann::json::parse(row["evidence"].as<std::string>()).get<std::vector<::vh::health::Evidence>>(),
            .subjects = nlohmann::json::parse(row["subjects"].as<std::string>()).get<std::vector<::vh::health::Subject>>()};
}

// An error text can hold bytes that are no UTF-8, or a NUL, which jsonb refuses.
std::string findingEventJson(const nlohmann::json& value) {
    auto text = value.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    constexpr std::string_view nul = "\\u0000";
    for (auto at = text.find(nul); at != std::string::npos; at = text.find(nul, at)) text.replace(at, nul.size(), " ");
    return text;
}

}

std::vector<FindingEvent::Event> FindingEvent::open(pqxx::work& txn) {
    std::vector<Event> out;
    for (const auto& row : txn.exec(std::string("SELECT * FROM (SELECT DISTINCT ON (class, subject) ") + kFindingEventColumns +
                                    " FROM health_finding_event ORDER BY class, subject, id DESC) last WHERE kind <> 'cleared'"))
        out.push_back(findingEventFrom(row));
    return out;
}

void FindingEvent::add(pqxx::work& txn, const std::vector<Event>& events) {
    for (const auto& e : events)
        txn.exec("INSERT INTO health_finding_event (class, subject, kind, severity, previous_severity, message, at, opened_at, "
                 "evidence, subjects) VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7::bigint), to_timestamp($8::bigint), "
                 "$9::jsonb, $10::jsonb)",
                 pqxx::params{e.cls, e.subject, e.kind, e.severity, e.previousSeverity, e.message, static_cast<long long>(e.at),
                              static_cast<long long>(e.openedAt), findingEventJson(e.evidence), findingEventJson(e.subjects)});
}

std::map<::vh::health::Key, std::uint64_t> FindingEvent::openedSince(pqxx::work& txn, const std::uint64_t since) {
    std::map<::vh::health::Key, std::uint64_t> out;
    for (const auto& row : txn.exec("SELECT class, subject, count(*) FROM health_finding_event "
                                    "WHERE kind = 'opened' AND at >= to_timestamp($1::bigint) GROUP BY class, subject",
                                    pqxx::params{static_cast<long long>(since)}))
        out[{row[0].as<std::string>(), row[1].as<std::string>()}] = row[2].as<std::uint64_t>();
    return out;
}

void FindingEvent::purge(pqxx::work& txn, const std::uint64_t now) {
    txn.exec("DELETE FROM health_finding_event e USING ("
             "  SELECT id, kind, row_number() OVER (PARTITION BY class, subject ORDER BY id DESC) AS nth FROM health_finding_event"
             ") r WHERE r.id = e.id AND NOT (r.nth = 1 AND r.kind <> 'cleared') "
             "  AND (e.at < to_timestamp($1::bigint) - make_interval(days => $2) "
             "       OR (r.nth > $3 AND e.at < to_timestamp($1::bigint) - INTERVAL '8 days'))",
             pqxx::params{static_cast<long long>(now), kKeptDays, kKeptEach});
    // The newest stays: the next start is compared with its version.
    txn.exec("DELETE FROM server_start WHERE at < to_timestamp($1::bigint) - make_interval(days => $2) "
             "AND id <> (SELECT max(id) FROM server_start)",
             pqxx::params{static_cast<long long>(now), kKeptDays});
}

std::vector<FindingEvent::Event> FindingEvent::between(const std::uint64_t since, const std::uint64_t until, const std::size_t limit) {
    return Transactions::exec("HealthFindingEvent::between", [&](pqxx::work& txn) {
        std::vector<Event> out;
        for (const auto& row : txn.exec(std::string("SELECT ") + kFindingEventColumns +
                                            " FROM health_finding_event WHERE at >= to_timestamp($1::bigint) AND at < "
                                            "to_timestamp($2::bigint) ORDER BY health_finding_event.at DESC, id DESC LIMIT $3",
                                        pqxx::params{static_cast<long long>(since), static_cast<long long>(until),
                                                     static_cast<long long>(limit)}))
            out.push_back(findingEventFrom(row));
        return out;
    });
}

void ServerStart::add(const std::uint64_t at, const std::string& version) {
    Transactions::exec("ServerStart::add", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO server_start (at, version) VALUES (to_timestamp($1::bigint), $2)",
                 pqxx::params{static_cast<long long>(at), version});
    });
}

std::vector<ServerStart> ServerStart::between(const std::uint64_t since, const std::uint64_t until, const std::size_t limit) {
    return Transactions::exec("ServerStart::between", [&](pqxx::work& txn) {
        std::vector<ServerStart> out;
        for (const auto& row : txn.exec("SELECT EXTRACT(EPOCH FROM at)::bigint, version, previous FROM ("
                                        "  SELECT id, at, version, lag(version) OVER (ORDER BY id) AS previous FROM server_start"
                                        ") s WHERE at >= to_timestamp($1::bigint) AND at < to_timestamp($2::bigint) "
                                        "ORDER BY s.at DESC, id DESC LIMIT $3",
                                        pqxx::params{static_cast<long long>(since), static_cast<long long>(until),
                                                     static_cast<long long>(limit)}))
            out.push_back({.at = static_cast<std::uint64_t>(row[0].as<long long>()), .version = row[1].as<std::string>(),
                           .previousVersion = row[2].as<std::optional<std::string>>()});
        return out;
    });
}

}
