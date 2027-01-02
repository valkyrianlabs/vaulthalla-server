#include "diag/guess/Guess.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <functional>
#include <set>
#include <utility>

namespace vh::diag::guess {

namespace {

health::Remedy page(std::string label, std::string href) { return {.id = "look", .label = std::move(label), .kind = "open", .href = std::move(href)}; }
health::Remedy line(std::string label, std::string shell) { return {.id = "look", .label = std::move(label), .kind = "shell", .shell = std::move(shell)}; }

health::Remedy apiKeys() { return page("Open the API keys", "/credentials"); }
health::Remedy lastSyncs() { return line("See its last syncs and what the provider answered", "vh vault sync runs <vault>"); }
health::Remedy aroundThen() { return line("See what happened around that time", "vh diag around <time>"); }
health::Remedy running() { return line("Show what runs", "vh status"); }
#ifdef __APPLE__
health::Remedy clockLine() { return line("Compare the clock with a time server", "sntp time.apple.com"); }
health::Remedy lookupLine() { return line("See which name servers are used", "scutil --dns"); }
health::Remedy routeLine() { return line("See the way out of the network", "netstat -rn"); }
health::Remedy systemLog() { return line("See whether the disk is writable", "mount"); }
health::Remedy postgres() { return line("Read the server's log", "vh diag logs"); }
#else
health::Remedy clockLine() { return line("See whether the clock is set over the network", "timedatectl"); }
health::Remedy lookupLine() { return line("See which name servers are used", "resolvectl status --no-pager"); }
health::Remedy routeLine() { return line("See the way out of the network", "ip route"); }
health::Remedy systemLog() { return line("Read what the system says about its disks", "sudo journalctl -k -n 100 --no-pager"); }
health::Remedy postgres() { return line("See whether PostgreSQL runs", "systemctl status postgresql --no-pager"); }
#endif
health::Remedy diskRoom() { return line("See the room on the disks", "df -h"); }

enum class Spread : std::uint8_t {
    Unknown,
    Local,            // nothing failed at a bucket
    OneBucket,        // and others work
    OneCredential,    // all buckets of one API key, and those of another work
    Everything        // two or more, and none works
};

// The facts with what every hint asks of them.
struct Case {
    const Facts& facts;
    std::vector<Seen> seen{};
    std::vector<const Bucket*> mine{};       // that fail in the finding's vaults
    Spread spread = Spread::Unknown;
    std::size_t failing = 0, buckets = 0, credentials = 0;
    bool sameKeyWorks = false;
    std::optional<std::uint64_t> first{};
    std::set<std::uint64_t> vaults{};        // the finding's

    [[nodiscard]] std::size_t failures(const std::function<bool(const Failure&)>& is) const {
        return static_cast<std::size_t>(std::ranges::count_if(seen, [&](const Seen& s) { return is(s.failure); }));
    }
    [[nodiscard]] bool all(const std::function<bool(const Failure&)>& is) const { return !seen.empty() && failures(is) == seen.size(); }

    // Whether what fails there is something the change is about.
    [[nodiscard]] bool concerns(const Happened& h, const Seen& s) const {
        if (h.vaultId && s.vaultId && *h.vaultId != *s.vaultId) return false;
        return !h.credentialId || !s.vaultId ||
               std::ranges::any_of(facts.buckets, [&](const Bucket& b) { return b.vaultId == *s.vaultId && b.credentialId == *h.credentialId; });
    }
};

// What came shortly before failures it may have brought on.
struct Before {
    const Happened* what{};
    std::uint64_t first{};        // when the first of those failures began
    std::size_t explains{};       // how many
};

std::uint64_t beganAt(const Facts& facts, const Seen& s) {
    auto first = s.at;
    for (const auto& b : facts.buckets)
        if (s.vaultId && b.vaultId == *s.vaultId && b.failing && b.since && (!first || *b.since < *first)) first = b.since;
    return first.value_or(facts.openedAt.value_or(0));
}

// The newest thing of a kind no more than `window` before the first failure of a vault it is about, among the failures that `is`
// takes. Without recorded failures: before the finding began.
std::optional<Before> before(const Case& c, const Happened::Kind kind, const std::uint64_t window, const std::function<bool(const Failure&)>& is) {
    std::optional<Before> found;
    const auto shortlyBefore = [&](const Happened& h, const std::uint64_t first) { return h.at <= first && first - h.at <= window; };
    for (const auto& h : c.facts.happened) {
        if (h.kind != kind || (found && std::pair(h.at, h.what) <= std::pair(found->what->at, found->what->what))) continue;
        Before b{.what = &h};
        if (c.seen.empty()) {
            if (!c.first || !shortlyBefore(h, *c.first) || (h.vaultId && !c.vaults.empty() && !c.vaults.contains(*h.vaultId))) continue;
            b.first = *c.first;
        } else {
            for (const auto& s : c.seen) {
                const auto first = beganAt(c.facts, s);
                if (!is(s.failure) || !c.concerns(h, s) || !shortlyBefore(h, first)) continue;
                b.first = b.explains++ == 0 ? first : std::min(b.first, first);
            }
            if (b.explains == 0) continue;
        }
        found = b;
    }
    return found;
}
// Likely only when it may have brought on all of it.
Confidence ifAllOf(const Case& c, const Before& b) { return b.explains == c.seen.size() ? Confidence::Likely : Confidence::Possible; }

bool atBucket(const Failure& f) {
    const auto id = entryOf(f.code).id;
    return id.starts_with("s3.") || id.starts_with("net.") || id.starts_with("aws.");
}
bool isRefusal(const Failure& f) {
    return f.code == Code::S3AccessDenied || f.code == Code::S3BadCredentials || f.code == Code::S3ExpiredCredentials ||
           f.code == Code::AwsSignInRefused || f.code == Code::AwsCertificate;
}
bool isUnreachable(const Failure& f) {
    return f.code == Code::NetDns || f.code == Code::NetConnect || f.code == Code::NetTimeout || f.code == Code::NetLost || f.code == Code::NetTls ||
           f.code == Code::NetFailed || f.code == Code::S3RequestTimeout || f.code == Code::AwsSignInUnreachable;
}
auto is(const Code code) { return [code](const Failure& f) { return f.code == code; }; }
bool isUnexplained(const Failure& f) { return f.code == Code::Unknown || f.code == Code::S3Rejected || f.cause == diag::Cause::VaulthallaBug; }

Case caseOf(const Facts& facts) {
    Case c{.facts = facts};
    auto& vaults = c.vaults;
    for (const auto& s : facts.subjects) {
        std::optional<std::uint64_t> vault;
        if (s.kind == "vault" && !s.id.empty() && s.id.size() < 19 && s.id.find_first_not_of("0123456789") == std::string::npos) vault = std::stoull(s.id);
        if (vault) vaults.insert(*vault);
        if (s.failure) c.seen.push_back({.failure = *s.failure, .at = s.at, .vaultId = vault});
    }
    c.first = firstFailure(facts);

    std::set<std::uint64_t> keys, failingKeys;
    std::size_t working = 0;
    for (const auto& b : facts.buckets) {
        ++c.buckets;
        keys.insert(b.credentialId);
        const bool counts = b.failing && b.failure && atBucket(*b.failure);
        if (!b.failing) ++working;
        if (!counts) continue;
        ++c.failing;
        if (vaults.empty() || vaults.contains(b.vaultId)) {
            c.mine.push_back(&b);
            failingKeys.insert(b.credentialId);
        }
    }
    c.credentials = keys.size();
    if (!c.seen.empty() && c.failures(atBucket) == 0) {
        c.spread = Spread::Local;
        return c;
    }
    if (c.mine.empty()) return c;
    if (working == 0) {
        if (c.failing >= 2 && c.failing == c.buckets) c.spread = Spread::Everything;
        return c;
    }
    if (failingKeys.size() != 1) return c;
    const auto key = *failingKeys.begin();
    const auto ofKey = std::ranges::count(facts.buckets, key, &Bucket::credentialId);
    c.sameKeyWorks = std::ranges::any_of(facts.buckets, [&](const Bucket& b) { return b.credentialId == key && !b.failing; });
    if (!c.sameKeyWorks && ofKey >= 2) c.spread = Spread::OneCredential;
    else if (c.mine.size() == 1) c.spread = Spread::OneBucket;
    return c;
}

// The facts a hint rests on.
Fact failureFact(const Case& c, const std::function<bool(const Failure&)>& which) {
    const Seen* newest = nullptr;
    for (const auto& s : c.seen)
        if (which(s.failure) && (!newest || s.at.value_or(0) > newest->at.value_or(0))) newest = &s;
    if (!newest) return {.id = "failure", .label = "Failed with", .value = ""};
    const auto n = c.failures(which);
    return {.id = "failure", .label = "Failed with", .value = inShort(newest->failure) + (n > 1 ? " (" + std::to_string(n) + " of " + std::to_string(c.seen.size()) + ")" : ""),
            .at = newest->at, .vaultId = newest->vaultId};
}
Fact firstFact(const std::optional<std::uint64_t> at) { return {.id = "first_failure", .label = "First failure", .value = "", .at = at}; }
Fact happenedFact(const Happened& h) {
    static constexpr std::array<std::pair<std::string_view, std::string_view>, 4> kLabels{{
        {"server_started", "Vaulthalla started"}, {"version_changed", "New version"}, {"setting_changed", "Setting changed"}, {"credential_changed", "API key or sign-in changed"}}};
    const auto& [id, label] = kLabels.at(static_cast<std::size_t>(h.kind));
    return {.id = std::string(id), .label = std::string(label), .value = h.what, .at = h.at};
}
Fact spreadFact(const Case& c) {
    return {.id = "buckets_failing", .label = "Buckets that fail", .value = std::to_string(c.failing) + " of " + std::to_string(c.buckets)};
}
Fact keysFact(const Case& c) { return {.id = "api_keys_in_use", .label = "API keys in use", .value = std::to_string(c.credentials)}; }
Fact sameKeyFact() { return {.id = "same_key_works", .label = "Another bucket with the same API key", .value = "works"}; }

struct Draft {
    Confidence confidence{};
    std::vector<Fact> evidence{};
};
using Judge = std::optional<Draft> (*)(const Case&);

struct Hint {
    std::string_view id;
    std::string_view topic;   // of one topic only the first hint that fits is told: they are the more and the less exact answer
    std::string_view words;
    health::Remedy (*look)();
    Judge judge;
};

// Some of the failures only: others say something else.
Confidence ifAll(const Case& c, const std::function<bool(const Failure&)>& which, const Confidence best = Confidence::Likely) {
    return c.all(which) ? best : Confidence::Possible;
}
// For a code that says by itself what is the matter.
template <Code kCode>
std::optional<Draft> saidSo(const Case& c) {
    if (c.failures(is(kCode)) == 0) return std::nullopt;
    return Draft{ifAll(c, is(kCode)), {failureFact(c, is(kCode))}};
}

// The same of what is in the API key: a change of it shortly before is told, too.
template <Code kCode>
std::optional<Draft> saidSoOfKey(const Case& c) {
    auto draft = saidSo<kCode>(c);
    if (!draft) return draft;
    if (const auto changed = before(c, Happened::Kind::Credential, kChangeWindow, is(kCode)))
        draft->evidence.insert(draft->evidence.begin(), {happenedFact(*changed->what), firstFact(changed->first)});
    return draft;
}

bool isStartFinding(const std::string& finding) {
    static constexpr std::array<std::string_view, 6> kClasses{"system.health.services", "system.health.components", "system.health.listeners",
                                                              "system.health.fuse_missing", "system.health.database", "system.db.disconnected"};
    return std::ranges::find(kClasses, finding) != kClasses.end();
}

// Findings without a recorded failure for which an upgrade or something passing is a cause at all, unlike a full disk or a budget.
bool isOfTheServer(const std::string& finding) {
    return isStartFinding(finding) || finding.starts_with("system.health.") || finding.starts_with("system.fuse.") ||
           finding.starts_with("system.threadpools.");
}

bool hasErrno(const Facts& facts, const std::string_view name) {
    return facts.finding.starts_with("system.fuse.") &&
           std::ranges::any_of(facts.subjects, [&](const auto& s) { return s.kind == "errno" && s.id == name; });
}

// In the order they are told when they are equally likely: what happened before what the failure says alone.
constexpr auto kHints = std::to_array<Hint>({
    {"just_started", "start", "The server has only just started and isn't done yet.", running, [](const Case& c) -> std::optional<Draft> {
        if (!isStartFinding(c.facts.finding) || !c.facts.openedAt) return std::nullopt;
        for (const auto& h : c.facts.happened)
            if ((h.kind == Happened::Kind::Started || h.kind == Happened::Kind::NewVersion) && h.at <= c.facts.now && c.facts.now - h.at <= kStartWindow &&
                *c.facts.openedAt + 60 >= h.at)
                return Draft{Confidence::Likely, {happenedFact(h)}};
        return std::nullopt;
    }},

    {"api_key_changed", "credential", "The API key, or the way this server signs in, was changed shortly before, and the provider doesn't accept it now.",
     apiKeys, [](const Case& c) -> std::optional<Draft> {
        const auto changed = before(c, Happened::Kind::Credential, kChangeWindow, isRefusal);
        if (!changed || changed->explains == 0) return std::nullopt;
        return Draft{ifAllOf(c, *changed), {happenedFact(*changed->what), firstFact(changed->first), failureFact(c, isRefusal)}};
    }},
    {"api_key_cannot_write", "credential", "The API key may read the bucket, but not change it.", lastSyncs, [](const Case& c) -> std::optional<Draft> {
        const auto writing = [](const Failure& f) {
            return f.code == Code::S3AccessDenied && (f.stage == Stage::Upload || f.stage == Stage::Multipart || f.stage == Stage::Delete);
        };
        if (!c.all(writing)) return std::nullopt;
        return Draft{Confidence::Likely, {failureFact(c, writing)}};
    }},
    {"api_key_refused_everywhere", "credential", "The provider refuses this API key itself: every bucket that uses it fails, and buckets with another key work.",
     apiKeys, [](const Case& c) -> std::optional<Draft> {
        if (c.spread != Spread::OneCredential || c.failures(isRefusal) == 0) return std::nullopt;
        return Draft{ifAll(c, isRefusal), {spreadFact(c), keysFact(c), failureFact(c, isRefusal)}};
    }},
    {"bucket_leaves_key_out", "credential", "The API key works, but not for this bucket: the bucket's policy or the key's permissions leave it out.",
     lastSyncs, [](const Case& c) -> std::optional<Draft> {
        if (c.spread != Spread::OneBucket || !c.sameKeyWorks || c.failures(is(Code::S3AccessDenied)) == 0) return std::nullopt;
        return Draft{ifAll(c, is(Code::S3AccessDenied)), {sameKeyFact(), failureFact(c, is(Code::S3AccessDenied))}};
    }},
    {"aws_certificate", "credential", "This server's certificate for AWS is missing, expired or not accepted.", apiKeys, saidSo<Code::AwsCertificate>},
    {"api_key_gone", "credential", "The API key was deleted, turned off or replaced at the provider, or copied incompletely.", apiKeys,
     [](const Case& c) -> std::optional<Draft> {
        const auto gone = [](const Failure& f) { return f.code == Code::S3BadCredentials || f.code == Code::AwsSignInRefused; };
        if (c.failures(gone) == 0) return std::nullopt;
        return Draft{ifAll(c, gone), {failureFact(c, gone)}};
    }},
    {"api_key_rights", "credential", "The API key isn't allowed to do what the vault needs, or the provider refuses it for a reason of its own, such as an unpaid bill.",
     lastSyncs, [](const Case& c) -> std::optional<Draft> {
        if (c.failures(is(Code::S3AccessDenied)) == 0) return std::nullopt;
        return Draft{Confidence::Possible, {failureFact(c, is(Code::S3AccessDenied))}};
    }},

    {"clock", "clock", "This server's clock is wrong, so the provider refuses its signatures.", clockLine, saidSo<Code::S3ClockSkew>},
    {"bucket_gone", "bucket", "The bucket was deleted or renamed at the provider, or the API key belongs to another account.", lastSyncs, saidSoOfKey<Code::S3NoSuchBucket>},
    {"wrong_region", "bucket", "The region or the address in the API key isn't the bucket's.", apiKeys, saidSoOfKey<Code::S3WrongRegion>},

    {"address_changed", "reach", "The API key was changed shortly before, and the provider's address in it may be wrong.", apiKeys,
     [](const Case& c) -> std::optional<Draft> {
        const auto changed = before(c, Happened::Kind::Credential, kChangeWindow, isUnreachable);
        if (!changed || changed->explains == 0 || (c.spread == Spread::Everything && c.credentials > 1)) return std::nullopt;
        return Draft{ifAllOf(c, *changed), {happenedFact(*changed->what), firstFact(changed->first), failureFact(c, isUnreachable)}};
    }},
    {"name_lookup", "reach", "This server can't look up names: no bucket can be reached, whoever its provider is.", lookupLine, [](const Case& c) -> std::optional<Draft> {
        if (c.spread != Spread::Everything || c.credentials < 2 || !c.all(is(Code::NetDns))) return std::nullopt;
        return Draft{Confidence::Likely, {spreadFact(c), keysFact(c), failureFact(c, is(Code::NetDns))}};
    }},
    {"own_connection", "reach", "This server's own connection to the internet: no bucket can be reached, whichever API key it uses.", routeLine,
     [](const Case& c) -> std::optional<Draft> {
        if (c.spread != Spread::Everything || c.credentials < 2 || c.failures(isUnreachable) == 0) return std::nullopt;
        return Draft{ifAll(c, isUnreachable), {spreadFact(c), keysFact(c), failureFact(c, isUnreachable)}};
    }},
    {"provider_unreachable", "reach", "This provider, or the way to it: buckets elsewhere can be reached from this server.", lastSyncs,
     [](const Case& c) -> std::optional<Draft> {
        if ((c.spread != Spread::OneCredential && (c.spread != Spread::OneBucket || c.sameKeyWorks)) || c.failures(isUnreachable) == 0) return std::nullopt;
        return Draft{ifAll(c, isUnreachable), {spreadFact(c), failureFact(c, isUnreachable)}};
    }},
    {"connection_or_provider", "reach", "Either this server's connection or the provider: the two can't be told apart from here.", lastSyncs,
     [](const Case& c) -> std::optional<Draft> {
        if (c.failures(isUnreachable) == 0) return std::nullopt;
        return Draft{Confidence::Possible, {failureFact(c, isUnreachable)}};
    }},
    {"own_certificates", "trust", "Something between this server and the provider, such as a proxy, shows a certificate of its own, or the system's list of trusted certificates is out of date.",
     lastSyncs, [](const Case& c) -> std::optional<Draft> {
        if (c.failures(is(Code::NetCertificate)) == 0) return std::nullopt;
        return Draft{Confidence::Possible, {failureFact(c, is(Code::NetCertificate))}};
    }},

    {"provider_fault", "provider", "The provider has a fault of its own.", lastSyncs, [](const Case& c) -> std::optional<Draft> {
        const auto outage = [](const Failure& f) { return f.code == Code::S3Unavailable || f.code == Code::S3BadAnswer; };
        if (c.failures(outage) == 0) return std::nullopt;
        Draft d{ifAll(c, is(Code::S3Unavailable)), {failureFact(c, outage)}};
        if (c.buckets > 1) d.evidence.push_back(spreadFact(c));
        return d;
    }},
    {"provider_slows", "provider", "The syncs ask more of the provider at a time than it allows.", [] { return page("Open the sync settings", "/settings#sync"); },
     saidSo<Code::S3SlowDown>},
    {"provider_limit", "provider", "The account with the provider has reached a limit.", lastSyncs, saidSo<Code::S3QuotaExceeded>},

    {"disk_full", "disk", "There is no room left on this server's disk or in the vault's quota.", [] { return page("Open disk and trash", "/health/storage#trash"); },
     [](const Case& c) -> std::optional<Draft> {
        if (c.failures(is(Code::DiskFull)) > 0) return Draft{ifAll(c, is(Code::DiskFull)), {failureFact(c, is(Code::DiskFull))}};
        if (hasErrno(c.facts, "ENOSPC")) return Draft{Confidence::Likely, {{.id = "errno", .label = "The filesystem answered", .value = "ENOSPC"}}};
        return std::nullopt;
    }},
    {"disk_faulty", "disk", "The disk has a fault, or the system made it read-only after one.", systemLog, [](const Case& c) -> std::optional<Draft> {
        const auto faulty = [](const Failure& f) { return f.code == Code::DiskIo || f.code == Code::DiskReadOnly; };
        if (c.failures(faulty) == 0) return std::nullopt;
        return Draft{ifAll(c, faulty), {failureFact(c, faulty)}};
    }},
    {"disk_rights", "disk", "Something other than Vaulthalla changed, moved or removed its files on this server.", running, [](const Case& c) -> std::optional<Draft> {
        const auto changed = [](const Failure& f) { return f.code == Code::DiskPermission || f.code == Code::DiskMissing; };
        if (c.failures(changed) == 0) return std::nullopt;
        return Draft{Confidence::Possible, {failureFact(c, changed)}};
    }},
    {"files_only_in_bucket", "disk", "Files that are only in a bucket can't be fetched, since the bucket can't be used.",
     [] { return page("Open the storage checks", "/health/storage#storage-backend"); }, [](const Case& c) -> std::optional<Draft> {
        if (!hasErrno(c.facts, "EIO") || c.failing == 0) return std::nullopt;
        return Draft{Confidence::Likely, {{.id = "errno", .label = "The filesystem answered", .value = "EIO"}, spreadFact(c)}};
    }},

    {"database_full", "database", "The disk the database is on is full.", diskRoom, saidSo<Code::DbFull>},
    {"database_restarted", "database", "The database was restarted together with this server.", aroundThen, [](const Case& c) -> std::optional<Draft> {
        if (c.failures(is(Code::DbUnavailable)) == 0 || !c.first) return std::nullopt;
        for (const auto& h : c.facts.happened)
            if ((h.kind == Happened::Kind::Started || h.kind == Happened::Kind::NewVersion) && h.at + kStartWindow >= *c.first && h.at <= *c.first + kStartWindow)
                return Draft{ifAll(c, is(Code::DbUnavailable)), {happenedFact(h), firstFact(c.first), failureFact(c, is(Code::DbUnavailable))}};
        return std::nullopt;
    }},
    {"database_away", "database", "PostgreSQL was stopped or restarting, or had no connection to spare.", postgres, [](const Case& c) -> std::optional<Draft> {
        const auto away = [](const Failure& f) { return f.code == Code::DbUnavailable || f.code == Code::DbBusy; };
        if (c.failures(away) == 0) return std::nullopt;
        return Draft{Confidence::Possible, {failureFact(c, away)}};
    }},

    {"other_server", "writers", "Another server that uses the same bucket.", [] { return page("Open the linked servers", "/linked-servers"); },
     [](const Case& c) -> std::optional<Draft> {
        const auto other = [](const Failure& f) { return f.code == Code::ManifestConflict || f.code == Code::ManifestStopped || f.code == Code::ServerOutdated; };
        if (c.failures(other) == 0) return std::nullopt;
        return Draft{ifAll(c, other), {failureFact(c, other)}};
    }},
    {"request_limit", "limit", "A sync of this vault needs more requests than the vault's limit allows.",
     [] { return line("See its request limits", "vh vault sync info <vault>"); }, saidSo<Code::BudgetRequests>},
    {"cost_budget", "limit", "A budget for storage costs is used up.", [] { return page("Open the budget alerts", "/cost#budget-alerts"); }, saidSo<Code::BudgetPrice>},

    {"new_version", "change", "The new version of Vaulthalla: it began shortly after the upgrade.", aroundThen, [](const Case& c) -> std::optional<Draft> {
        if (c.seen.empty() && !isOfTheServer(c.facts.finding)) return std::nullopt;
        const auto upgrade = before(c, Happened::Kind::NewVersion, kChangeWindow, isUnexplained);
        if (!upgrade) return std::nullopt;
        const bool own = c.all([](const Failure& f) { return f.cause == diag::Cause::VaulthallaBug; });
        Draft d{own ? ifAllOf(c, *upgrade) : Confidence::Possible, {happenedFact(*upgrade->what), firstFact(upgrade->first)}};
        if (!c.seen.empty()) d.evidence.push_back(failureFact(c, isUnexplained));
        return d;
    }},
    {"setting_changed", "change", "A setting that was changed shortly before.", aroundThen, [](const Case& c) -> std::optional<Draft> {
        // What a bucket answers is rarely about a setting here, though its cause is one: the provider's, or the API key's.
        const auto setting = [](const Failure& f) { return f.cause == diag::Cause::Configuration && !atBucket(f); };
        const auto fits = [](const Failure& f) { return f.cause == diag::Cause::Configuration || isUnexplained(f); };
        if (c.seen.empty() && !isStartFinding(c.facts.finding)) return std::nullopt;
        const auto changed = before(c, Happened::Kind::Setting, kSettingWindow, fits);
        if (!changed) return std::nullopt;
        Draft d{c.all(setting) ? ifAllOf(c, *changed) : Confidence::Possible, {happenedFact(*changed->what), firstFact(changed->first)}};
        if (!c.seen.empty()) d.evidence.push_back(failureFact(c, fits));
        return d;
    }},
    {"own_fault", "own", "A fault in Vaulthalla itself.", [] { return line("Read the server's log", "vh diag logs"); }, saidSo<Code::InternalError>},

    {"comes_and_goes", "pattern", "Something that comes and goes, such as an unstable connection or a job that runs at certain times.", aroundThen,
     [](const Case& c) -> std::optional<Draft> {
        const auto passing = [](const Failure& f) { return f.retryable; };
        if (c.facts.opened7d.value_or(0) < 3 || (c.seen.empty() ? !isOfTheServer(c.facts.finding) : !c.all(passing))) return std::nullopt;
        return Draft{Confidence::Possible, {{.id = "opened_7d", .label = "Began in the last 7 days", .value = std::to_string(*c.facts.opened7d) + " times", .at = c.facts.openedAt}}};
    }},
});

// The line for the vault and the time the evidence is about.
health::Remedy filled(health::Remedy look, const Case& c, const std::vector<Fact>& evidence) {
    if (!look.shell) return look;
    std::optional<std::uint64_t> vault, time;
    for (const auto& fact : evidence) {
        if (fact.vaultId) vault = fact.vaultId;
        if (fact.id == "first_failure") time = fact.at;
    }
    if (!vault && !c.mine.empty()) vault = c.mine.front()->vaultId;
    const auto fill = [&](const std::string_view hole, const std::optional<std::uint64_t>& with) {
        if (const auto at = look.shell->find(hole); at != std::string::npos && with) look.shell->replace(at, hole.size(), std::to_string(*with));
    };
    fill("<vault>", vault);
    fill("<time>", time ? time : c.first);
    return look;
}

nlohmann::json guessOrNull(const std::optional<std::string>& value) { return value ? nlohmann::json(*value) : nlohmann::json(nullptr); }

}

std::string inShort(const Failure& failure) {
    auto out = std::string(entryOf(failure.code).id);
    if (failure.stage != Stage::Unknown) out += " while " + std::string(named(failure.stage).words);
    if (!failure.upstream) return out;
    if (failure.upstream->http_status) out += ", HTTP " + std::to_string(*failure.upstream->http_status);
    if (!failure.upstream->code.empty()) out += (failure.upstream->http_status ? " " : ", ") + failure.upstream->code;
    return out;
}

std::optional<std::uint64_t> firstFailure(const Facts& facts) {
    std::optional<std::uint64_t> first;
    const auto earlier = [&](const std::optional<std::uint64_t>& at) {
        if (at && (!first || *at < *first)) first = at;
    };
    for (const auto& b : facts.buckets)
        if (b.failing && std::ranges::any_of(facts.subjects, [&](const auto& s) { return s.kind == "vault" && s.failure && s.id == std::to_string(b.vaultId); }))
            earlier(b.since);
    for (const auto& s : facts.subjects)
        if (s.failure) earlier(s.at);
    return first ? first : facts.openedAt;
}

std::vector<Stretch> stretches(const Facts& facts) {
    std::vector<Stretch> all;
    const auto add = [&](const std::uint64_t first) { all.push_back({.since = first > kChangeWindow ? first - kChangeWindow : 0, .until = first + kStartWindow + 1}); };
    for (const auto& s : caseOf(facts).seen)
        if (const auto first = beganAt(facts, s)) add(first);
    if (const auto first = firstFailure(facts)) add(*first);
    std::ranges::sort(all);
    std::vector<Stretch> out;
    for (const auto& s : all) {
        if (!out.empty() && s.since <= out.back().until) out.back().until = std::max(out.back().until, s.until);
        else out.push_back(s);
    }
    return out;
}

Answer causesOf(const Facts& facts) {
    const auto c = caseOf(facts);
    Answer out{.missing = facts.missing};
    std::set<std::string_view> topics;
    for (const auto& hint : kHints) {
        if (topics.contains(hint.topic)) continue;
        auto draft = hint.judge(c);
        if (!draft) continue;
        topics.insert(hint.topic);
        auto look = filled(hint.look(), c, draft->evidence);
        out.causes.push_back({.id = std::string(hint.id), .words = std::string(hint.words), .confidence = draft->confidence,
                              .evidence = std::move(draft->evidence), .look = std::move(look)});
    }
    std::ranges::stable_sort(out.causes, std::ranges::greater{}, &Cause::confidence);
    if (out.causes.size() > kMostCauses) out.causes.resize(kMostCauses);
    if (out.causes.empty()) {
        // "No key of this vault was saved elsewhere" is no failure, and leaves nothing to guess. A failure recorded by an older server
        // has only its message.
        const bool failed = facts.finding.starts_with("system.storage.sync_") || facts.finding.starts_with("system.operations.");
        const bool told = !failed && std::ranges::any_of(facts.subjects, [](const auto& s) { return !s.failure && (s.reason || s.detail); });
        out.note = (c.seen.empty() && !told) || c.failures(is(Code::Unknown)) > 0 ? kTooLittle : kSaysItself;
    }
    return out;
}

std::vector<HintInfo> hints() {
    std::vector<HintInfo> out;
    for (const auto& hint : kHints) out.push_back({.id = hint.id, .words = hint.words, .look = hint.look()});
    return out;
}

void to_json(nlohmann::json& j, const Fact& fact) {
    j = nlohmann::json{{"id", fact.id}, {"label", fact.label}, {"value", fact.value}, {"at", fact.at ? nlohmann::json(*fact.at) : nlohmann::json(nullptr)}};
}

void to_json(nlohmann::json& j, const Cause& cause) {
    j = nlohmann::json{{"id", cause.id},
                       {"words", cause.words},
                       {"confidence", cause.confidence == Confidence::Likely ? "likely" : "possible"},
                       {"evidence", cause.evidence},
                       {"look", cause.look}};
}

void to_json(nlohmann::json& j, const Answer& answer) {
    j = nlohmann::json{{"causes", answer.causes}, {"note", guessOrNull(answer.note)}, {"missing", answer.missing}};
}

}
