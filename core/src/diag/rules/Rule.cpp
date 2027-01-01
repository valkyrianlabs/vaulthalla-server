#include "diag/rules/Rule.hpp"

#include "storage/upstream/Names.hpp"

#include <algorithm>
#include <array>
#include <regex>

namespace vh::diag::rules {

namespace {

// Each detector goes by the typed failure alone, never by its text.
bool ruleSeesOutage(const Trouble& t) {
    if (t.kind == Trouble::Kind::StandsStill || !t.failure) return false;
    switch (t.failure->code) {
    case Code::NetDns:
    case Code::NetConnect:
    case Code::NetTimeout:
    case Code::NetLost:
    case Code::NetTls:
    case Code::NetFailed:
    case Code::S3Unavailable:
    case Code::S3RequestTimeout:
    case Code::S3BadAnswer:
    case Code::AwsSignInUnreachable: return t.key.has_value();   // somebody to ask whether it is over
    default: return false;
    }
}

bool ruleSeesOldSignIn(const Trouble& t) {
    if (t.kind == Trouble::Kind::StandsStill || !t.failure || !t.key || !t.key->roles_anywhere) return false;   // a stored key can't be renewed
    return t.failure->code == Code::S3ExpiredCredentials ||
           (t.failure->code == Code::S3BadCredentials && t.failure->upstream && t.failure->upstream->code == "InvalidToken");
}

bool ruleSeesOtherWriter(const Trouble& t) {
    if (t.kind == Trouble::Kind::StandsStill || !t.failure) return false;
    return t.failure->code == Code::ManifestConflict || t.failure->code == Code::ManifestUnsettled || t.failure->code == Code::S3Changed;
}

bool ruleSeesRegion(const Trouble& t) {
    if (t.kind == Trouble::Kind::StandsStill || !t.failure || t.failure->code != Code::S3WrongRegion || !t.failure->upstream || !t.key) return false;
    const auto& key = *t.key;
    // Another bucket of the same key may be where the key says.
    if (key.provider != vault::model::S3Provider::AWS || key.cloud_issued || key.buckets != 1) return false;
    const auto moved = endpointIn(key.endpoint, t.failure->upstream->region);
    return moved && (key.region != t.failure->upstream->region || *moved != key.endpoint);
}

bool ruleSeesStandstill(const Trouble& t) { return t.kind == Trouble::Kind::StandsStill && t.quiet >= kStandsStillAfter; }

constexpr std::string_view kNextSync = "The bucket's next sync that ends: it helped if that one succeeds.";
using On = config::FixesConfig::Rules;

constexpr auto kRules = std::to_array<Rule>({
    {.id = "outage_cleared", .title = "An outage is over",
     .cause = "The provider, or the network on the way to it, didn't answer, so each next sync waits longer than the one before.",
     .remedy = "Ask the provider's address, without signing in, whether it answers again. Once it does, the next sync runs at once.",
     .check = kNextSync, .mode = Mode::Automatic, .action = Action::SyncNow,
     .done = "the provider answered again, so the sync ran at once", .tried = "sync at once, as the provider answered again",
     .offer = "The provider may answer again by now. The next sync would try it later.", .button = "Sync now", .on = &On::outage_cleared,
     .detects = ruleSeesOutage},
    {.id = "sign_in_again", .title = "A temporary AWS sign-in was refused",
     .cause = "AWS no longer accepts the temporary sign-in this server holds, before the time it was issued for.",
     .remedy = "Sign in again with this server's certificate. Once AWS has issued the new sign-in, the next sync runs at once.",
     .check = kNextSync, .mode = Mode::Automatic, .action = Action::SignInAndSync,
     .done = "this server signed in to AWS again, and the sync ran at once", .tried = "sign in to AWS again and sync at once",
     .offer = "This server can sign in to AWS again with its certificate.", .button = "Sign in again", .on = &On::sign_in_again,
     .detects = ruleSeesOldSignIn},
    {.id = "plan_again", .title = "The bucket changed during a sync",
     .cause = "Another server wrote to the bucket at the same time, or it isn't certain that this server's own index arrived there.",
     .remedy = "The next sync runs at once: it reads the bucket's state first and plans from that.",
     .check = kNextSync, .mode = Mode::Automatic, .action = Action::SyncNow,
     .done = "the bucket's state was read again, and the sync went through",
     .tried = "read the bucket's state again and sync at once",
     .offer = "A new sync reads the bucket's state again first.", .button = "Sync now", .on = &On::plan_again, .detects = ruleSeesOtherWriter},
    {.id = "use_region", .title = "The bucket is in another region",
     .cause = "AWS says that the bucket is in another region than its API key has. Only this bucket uses the key.",
     .remedy = "Set the API key to the region AWS named, then sync.",
     .check = kNextSync, .mode = Mode::Offered, .action = Action::UseRegion,
     .done = "the API key now has the region {}", .tried = "use the region {}",
     .offer = "AWS says the bucket is in {}. Its API key has another region.", .button = "Use region {} for this bucket", .on = &On::use_region,
     .detects = ruleSeesRegion},
    {.id = "restart_sync", .title = "A sync stands still",
     .cause = "A sync runs but hasn't moved anything for an hour or longer, and gives no reason.",
     .remedy = "End it, as stopping the server would, and start the next one. What it had sent stays sent.",
     .check = "The new sync succeeds. It didn't help if the old one hasn't ended after 15 minutes.",
     .mode = Mode::Offered, .action = Action::RestartSync,
     .done = "the sync that stood still was ended, and the next one went through", .tried = "end the sync that stood still and start the next one",
     .offer = "The sync can be ended and started again. Nothing that was sent is lost.", .button = "Restart this sync",
     .on = &On::restart_sync, .detects = ruleSeesStandstill},
});
static_assert(std::ranges::all_of(kRules, [](const Rule& r) { return r.mode == Mode::Offered || mayRunByItself(r.action); }),
              "a remedy that changes settings, ends work or costs more than a retry is offered, never done by itself");

}

std::span<const Rule> table() { return kRules; }

const Rule* find(const std::string_view id) {
    const auto it = std::ranges::find(kRules, id, &Rule::id);
    return it == kRules.end() ? nullptr : &*it;
}

std::string valueOf(const Rule& rule, const Trouble& trouble) {
    return rule.action == Action::UseRegion && trouble.failure && trouble.failure->upstream ? trouble.failure->upstream->region : std::string{};
}

std::string filled(const std::string_view text, const std::string_view value) {
    std::string out(text);
    if (const auto at = out.find("{}"); at != std::string::npos) out.replace(at, 2, value);
    return out;
}

std::optional<std::string> endpointIn(const std::string& endpoint, const std::string& region) {
    if (!storage::upstream::validAwsRegion(region)) return std::nullopt;
    static const std::regex address(R"(^(https://s3(?:-fips)?(?:\.dualstack)?)(?:\.[a-z]{2,4}(?:-[a-z]+){1,2}-[0-9]{1,2})?(\.amazonaws\.com(?:\.cn)?)/?$)");
    std::smatch m;
    if (endpoint.size() > 256 || !std::regex_match(endpoint, m, address)) return std::nullopt;
    if (region.starts_with("cn-") != m[2].str().ends_with(".cn")) return std::nullopt;   // another AWS, with accounts of its own
    return m[1].str() + "." + region + m[2].str();
}

std::string_view findingOf(const Trouble::Kind kind) {
    switch (kind) {
    case Trouble::Kind::Failed: return "system.storage.sync_failing";
    case Trouble::Kind::Stalled: return "system.storage.sync_stalling";
    case Trouble::Kind::StandsStill: return "system.storage.sync_stands_still";
    }
    return {};
}

}
