#include "ops/SetupGuide.hpp"
#include "units/Size.hpp"

#include <algorithm>
#include <chrono>
#include <map>
#include <utility>

namespace vh::ops::setup_guide {

namespace {

using namespace std::chrono_literals;

// A setting that takes one of a few values.
template <typename T, typename Get>
void guideValues(Question& q, std::vector<std::pair<std::string, T>> values, Get get) {
    q.now = [values, get](const Config& c) -> std::string {
        const T& v = get(const_cast<Config&>(c));
        const auto it = std::ranges::find(values, v, &std::pair<std::string, T>::second);
        return it == values.end() ? "" : it->first;
    };
    q.set = [values, get](Config& c, const std::string& choice) {
        get(c) = std::ranges::find(values, choice, &std::pair<std::string, T>::first)->second;
    };
}

// "1 day", "6 hours", "90 minutes"
std::string guideTime(const std::chrono::seconds time) {
    const auto say = [](const long long n, const std::string& unit) { return std::to_string(n) + " " + unit + (n == 1 ? "" : "s"); };
    if (time.count() && time % 24h == 0s) return say(time / 24h, "day");
    if (time.count() && time % 1h == 0s) return say(time / 1h, "hour");
    if (time % 1min == 0s) return say(time / 1min, "minute");
    return say(time.count(), "second");
}

Question guideTrash() {
    // Written through ops::trash::setServer, which asks first when files that are in the trash would go.
    Question q{.id = "trash", .step = "deleted", .name = "Deleted files",
               .title = "How long should deleted files be kept?",
               .text = "When someone deletes or replaces a file, the old one waits in the trash first. Until it’s gone from there, "
                       "you can bring it back.",
               .keep_in_mind = "When the trash is full or the disk runs low, the oldest files go first, even before their time is "
                               "up. A vault with a bucket keeps them for at least an hour.",
               .applies = "Works at once, also for what is in the trash already",
               .keys = {"trash.keep"},
               .choices = {{"hours_2", "2 hours", "For a quick undo. Takes up the least room.", "2 hours"},
                           {"day", "One day", "Enough to notice most mistakes.", "One day"},
                           {"week", "One week", "For mistakes you notice late.", "One week"},
                           {"off", "Don’t keep them", "Nobody can bring them back, not even you.", "Not kept"}},
               .recommended = "day"};
    guideValues<std::chrono::seconds>(q, {{"hours_2", 2h}, {"day", 24h}, {"week", 24h * 7}, {"off", 0s}},
                                      [](Config& c) -> auto& { return c.trash.keep; });
    q.other = [](const Config& c) { return guideTime(c.trash.keep); };
    q.careful = [](const Config& c) { return c.trash.keep >= 24h; };
    return q;
}

Question guideDeletedVaults() {
    Question q{.id = "deleted_vaults", .step = "deleted", .name = "Deleted vaults",
               .title = "How long can a deleted vault be brought back?",
               .text = "Deleting a vault takes away all its files at once. For a while, you can still restore it.",
               .keep_in_mind = "When the time is up, all files of that vault are gone for good. “Delete now” doesn’t wait at all.",
               .applies = "Counts for vaults deleted from now on",
               .keys = {"vaults.retention_window"},
               .choices = {{"minutes", "5 minutes", "Enough for a wrong click.", "5 minutes"},
                           {"day", "One day", "Enough to notice that something is missing.", "One day"},
                           {"week", "One week", "The files take up room that long.", "One week"}},
               .recommended = "day"};
    guideValues<std::chrono::seconds>(q, {{"minutes", 5min}, {"day", 24h}, {"week", 24h * 7}},
                                      [](Config& c) -> auto& { return c.vaults.retention_window; });
    q.other = [](const Config& c) { return guideTime(c.vaults.retention_window); };
    q.careful = [](const Config& c) { return c.vaults.retention_window >= 24h; };
    return q;
}

Question guideSecondStep() {
    Question q{.id = "second_step", .step = "access", .name = "Second step at sign-in",
               .title = "Who needs a second step to sign in?",
               .text = "After the password, the server also asks for a passkey or a code from an app.",
               .keep_in_mind = "Everyone else is protected by a password alone until they turn it on for themselves.",
               .applies = "Works at once",
               .keys = {"auth.mfa.policy"},
               .choices = {{"admins", "Administrators", "Others can turn it on for themselves.", "Administrators"},
                           {"all", "Everyone", "They set it up at their next sign-in.", "Everyone"},
                           {"optional", "Nobody has to", "A stolen password is then enough to get in.", "Nobody has to"}},
               .recommended = "admins"};
    q.now = [](const Config& c) { return c.auth.mfa.policy; };
    q.set = [](Config& c, const std::string& choice) { c.auth.mfa.policy = choice; };
    q.careful = [](const Config& c) { return c.auth.mfa.policy != "optional"; };
    return q;
}

Question guidePasskeys() {
    // Written by ops::setup_guide::answer, which knows the console's address.
    return {.id = "passkeys", .step = "access", .name = "Passkeys",
            .title = "Let people sign in with Touch ID or a security key?",
            .text = "That’s called a passkey. It belongs to the name you open the console with, here {host}.",
            .keep_in_mind = "If that name changes later, every passkey stops working and has to be set up again. With an "
                            "address made of numbers, passkeys never work.",
            .applies = "Works at once",
            .keys = {"auth.webauthn.rp_id", "auth.webauthn.origins"},
            .choices = {{"yes", "Yes, at {host}", "Everyone adds their own under Account.", "At {host}"},
                        {"no", "Not now", "Passwords and codes from an app still work.", "Not available"}},
            .recommended = "yes",
            .now = [](const Config& c) { return std::string(c.auth.webauthn.rp_id.empty() ? "no" : "yes"); },
            .careful = [](const Config& c) { return !c.auth.webauthn.rp_id.empty(); }};
}

Question guideIdle() {
    Question q{.id = "idle", .step = "access", .name = "Sign out when idle",
               .title = "When should the console sign people out?",
               .text = "After this long without a click or a key, they have to sign in again.",
               .keep_in_mind = "An open page that nobody uses counts as idle. Vaulthalla Desktop stays connected.",
               .applies = "Works at once",
               .keys = {"services.connection_lifecycle_manager.idle_timeout_minutes"},
               .choices = {{"minutes_15", "15 minutes", "For computers several people use.", "15 minutes"},
                           {"minutes_30", "30 minutes", "Fine for most.", "30 minutes"},
                           {"hours_2", "2 hours", "For a computer only you use.", "2 hours"},
                           {"never", "Never", "They still sign in again after {signin_days} days.", "Never"}},
               .recommended = "minutes_30"};
    guideValues<uint32_t>(q, {{"minutes_15", 15}, {"minutes_30", 30}, {"hours_2", 120}, {"never", 0}},
                          [](Config& c) -> auto& { return c.services.connection_lifecycle_manager.idle_timeout_minutes; });
    q.other = [](const Config& c) {
        return guideTime(std::chrono::minutes(c.services.connection_lifecycle_manager.idle_timeout_minutes));
    };
    q.careful = [](const Config& c) {
        const auto minutes = c.services.connection_lifecycle_manager.idle_timeout_minutes;
        return minutes > 0 && minutes <= 30;
    };
    return q;
}

Question guideDesktop() {
    // Written through ops::config::setDeviceRemote, which always asks for a confirmation of its own.
    return {.id = "desktop", .step = "access", .name = "Vaulthalla Desktop",
            .title = "May Vaulthalla Desktop connect from other computers?",
            .text = "Vaulthalla Desktop is the Mac app. It has its own way in, separate from this console.",
            .keep_in_mind = "While this is off, the app can’t connect from another Mac, even if the console opens there.",
            .applies = "Works at once, after you confirm it’s you",
            .keys = {"device_server.remote"},
            .choices = {{"no", "Only from this computer", "Right if the app runs on the server itself.", "Only from this computer"},
                        {"yes", "From other computers too", "You approve each one. They must reach port {device_port}.",
                         "From other computers too"}},
            .recommended = "no",
            .now = [](const Config& c) { return std::string(c.device_server.remote ? "yes" : "no"); },
            // Closing it cuts off the Macs that are paired.
            .careful = [](const Config&) { return true; }};
}

Question guideLinks() {
    Question q{.id = "links", .step = "access", .name = "Links and gifts",
               .title = "Who may open links you send?",
               .text = "People can send files and gifts as a link, also to somebody without an account.",
               .keep_in_mind = "A link can be passed on. A share link without an end date works until you take it back.",
               .applies = "Works at once, also for links already sent",
               .keys = {"sharing.enabled", "sharing.enable_anonymous", "sharing.enable_email_validated"},
               .choices = {{"anyone", "Anyone with the link", "Easy to send, easy to pass on.", "Anyone with the link"},
                           {"named", "Only people you name", "They confirm their email address first. Needs email.",
                            "Only people you name"},
                           {"nobody", "No links", "Links already sent stop working too.", "No links"}},
               .recommended = "anyone"};
    q.now = [](const Config& c) -> std::string {
        const auto& s = c.sharing;
        if (!s.enabled || (!s.enable_anonymous && !s.enable_email_validated)) return "nobody";
        return s.enable_anonymous ? "anyone" : "named";
    };
    q.set = [](Config& c, const std::string& choice) {
        c.sharing.enabled = choice != "nobody";
        if (choice == "nobody") return;
        c.sharing.enable_anonymous = choice == "anyone";
        if (choice == "named") c.sharing.enable_email_validated = true;
    };
    q.careful = [](const Config&) { return true; };
    return q;
}

Question guidePrices() {
    // Written through ops::config::setPricingSourcePolicy.
    return {.id = "prices", .step = "space", .name = "Prices for buckets",
            .title = "Where should this server get prices from?",
            .text = "For a vault with a bucket, it can estimate what the provider charges. For that it needs public price lists.",
            .keep_in_mind = "Without prices, nothing can warn you about cost. The number of requests is limited from the "
                            "start either way.",
            .applies = "Works at once",
            .keys = {"pricing.source_policy"},
            .choices = {{"self", "It looks them up itself", "Once a day, from the providers you use.", "Looks them up itself"},
                        {"cloud", "Vaulthalla Cloud as a backup", "Uses our list too when its own is out of date.",
                         "Itself, Cloud as a backup"},
                        {"later", "Decide later", "No estimates until then.", "Not chosen"}},
            .recommended = "self",
            .now = [](const Config& c) -> std::string {
                using enum vh::config::PricingSourcePolicy;
                if (c.pricing.source_policy == Undecided) return "later";
                return c.pricing.source_policy == Sovereign ? "self" : "cloud";
            },
            .careful = [](const Config& c) { return c.pricing.source_policy != vh::config::PricingSourcePolicy::Undecided; }};
}

Question guideCostWarning() {
    return {.id = "cost_warning", .step = "space", .name = "Cost warning",
            .title = "Should it warn you about the cost?",
            .text = "The server adds up its estimates and tells you when a month gets more expensive than you like.",
            .keep_in_mind = "It’s an estimate, and your provider’s bill can differ. It only warns, it doesn’t stop anything.",
            .applies = "A price budget, kept outside config.yaml. Works at once",
            .choices = {{"on", "Yes", "Above the amount you enter.", "Above {amount} dollars a month"},
                        {"off", "No", "You keep an eye on it yourself.", "Off"}},
            .recommended = "on"};
}

Question guidePreviews() {
    Question q{.id = "previews", .step = "space", .name = "Room for previews",
               .title = "How much room may previews take?",
               .text = "Small pictures and converted videos are kept, encrypted, so that they open quickly.",
               .keep_in_mind = "This comes on top of your files. When it’s full, what nobody has opened for longest goes first.",
               .applies = "Works at once",
               .keys = {"caching.max_size"},
               .choices = {{"gb_2", "2 GB", "For a small disk.", "2 GB"},
                           {"gb_10", "10 GB", "Fine for most.", "10 GB"},
                           {"gb_50", "50 GB", "For many photos and videos.", "50 GB"}},
               .recommended = "gb_10"};
    guideValues<uint64_t>(q, {{"gb_2", 2 * units::kGB}, {"gb_10", 10 * units::kGB}, {"gb_50", 50 * units::kGB}},
                          [](Config& c) -> auto& { return c.caching.max_size_bytes; });
    q.other = [](const Config& c) { return units::sizeText(c.caching.max_size_bytes); };
    q.careful = [](const Config&) { return true; };
    return q;
}

Question guideHistory() {
    Question q{.id = "history", .step = "space", .name = "History",
               .title = "How long should the history be kept?",
               .text = "It records sign-ins, links, deletions and changes, and shows if somebody has tampered with it.",
               .keep_in_mind = "It has no size limit, and it lies in the server’s database.",
               .applies = "Works at once",
               .keys = {"auditing.trail.retention_days"},
               .choices = {{"year_1", "One year", "Enough to look something up.", "One year"},
                           {"years_6", "Six years", "What some laws ask of organizations.", "Six years"}},
               .recommended = "years_6"};
    guideValues<std::chrono::days>(q, {{"year_1", std::chrono::days(365)}, {"years_6", std::chrono::days(2190)}},
                                   [](Config& c) -> auto& { return c.auditing.trail.retention_days; });
    q.other = [](const Config& c) { return guideTime(c.auditing.trail.retention_days); };
    q.careful = [](const Config&) { return true; };
    return q;
}

Question guideVault() {
    return {.id = "vault", .step = "vault", .name = "First vault",
            .title = "Where should your first vault keep its files?",
            .text = "A vault is an encrypted place for files, with its own key. {your_vault}You can add more later.",
            .keep_in_mind = "This disk then holds the only copy. If it fails, the files are gone unless you back them up. "
                            "You can add a bucket to this vault at any time.",
            .choices = {{"disk", "On this server", "Encrypted on its own disk. Nothing else to set up.", "{vault}, on this server"},
                        {"bucket", "In a bucket as well",
                         "Also with a provider such as AWS or Cloudflare R2. You need an account there.", "{vault}, in a bucket as well"}},
            .recommended = "disk"};
}

Question guideKeys() {
    return {.id = "keys", .step = "breaks", .name = "Backup of your keys",
            .title = "How do you want to back up your keys?",
            .text = "Your files are encrypted with keys that only this machine can open. If it breaks, a copy of the files "
                    "is worth nothing without them.",
            .keep_in_mind = "The keys never pass through the web console. As soon as the backup is made, it shows up here.",
            .applies = "Not a setting: something to do once, and again after a key changes",
            .choices = {{"desktop", "With Vaulthalla Desktop", "Saves them to your 1Password and can remind you when there are new ones.",
                         "Not backed up yet"},
                        {"command", "With a command", "Writes files that only your own GPG key opens.", "Not backed up yet"},
                        {"later", "Later", "Stays on the list at the end.", "Not backed up"}}};
}

Question guideVersions() {
    return {.id = "versions", .step = "breaks", .name = "Earlier versions",
            .title = "Keep earlier versions of files?",
            .text = "Each time a file changes, the server can keep the one before it.",
            .keep_in_mind = "A vault is not a backup: earlier versions lie on the same disk. For a backup, copy the database, "
                            "the server’s folder and the keys to another place.",
            .applies = "Set for each vault, not in config.yaml. Works at once",
            .choices = {{"no", "No", "A changed file replaces the old one.", "Off"},
                        {"last_10", "The last 10", "For documents people change often. Takes more room.", "The last 10"}},
            .recommended = "no"};
}

}

const std::vector<Step>& steps() {
    static const std::vector<Step> all{
        {"deleted", "When something is deleted",
         {{"How much of the disk the trash may take is under Settings. A vault can have a time of its own.",
           {"trash.max_size", "trash.low_space"}}}},
        {"access", "Who can get in",
         {{"After a sign-in with a recovery code, sensitive changes wait 24 hours.", {"auth.mfa.recovery_cooldown_hours"}},
          {"Any vault can ask again who you are before it opens.", {"auth.identity_check.all_vaults"}},
          {"People outside your network can only open a link when the server has a public address: Settings › Sharing.",
           {"sharing.public_urls"}}}},
        {"space", "Cost and disk space",
         {{"Statistics are kept for up to a year.", {"stats_snapshots.retention_days", "stats_snapshots.rollup_1h_retention_days"}},
          {"Log files take " + units::sizeText(vh::config::AuditLogConfig{}.max_total_size_bytes) + " at most.",
           {"auditing.audit_log.max_total_size"}},
          {"The server always keeps some of its disk free. When there is less, it takes no new files.", {"disk.keep_free"}}}},
        {"vault", "Your first vault",
         {{"A vault has no size limit until you set one in its settings.", {}},
          {"Opening a file that is only in the bucket downloads all of it, and the provider bills that.", {"preview.media.remote"}}}},
        {"breaks", "If this server breaks",
         {{"The server’s own keys can be tied to a security chip, so that a stolen disk doesn’t open them.", {"secrets.require_hardware"}},
          {"The key of a deleted vault is kept for 90 days, or 180 if it had a bucket.", {"vaults.tpm_retention_window", "vaults.s3.tpm_retention_window"}}}},
    };
    return all;
}

const std::vector<Question>& questions() {
    static const std::vector<Question> all{
        guideTrash(),  guideDeletedVaults(), guideSecondStep(), guidePasskeys(), guideIdle(),  guideDesktop(), guideLinks(),
        guidePrices(), guideCostWarning(),   guidePreviews(),   guideHistory(),  guideVault(), guideKeys(),    guideVersions(),
    };
    return all;
}

const std::vector<Fact>& facts() {
    static const std::vector<Fact> all{
        {"Lockboxes let people here ask somebody for a password through a one-time link. An answer nobody has opened is lost "
         "when the server restarts.", {"lockbox.enabled"}},
        {"Other programs can use your vaults like an S3 bucket. That is off.", {"s3_gateway.enabled"}},
        {"On a Linux server, vaults also appear as folders under /mnt/vaulthalla.", {"mount.mode"}},
        {"One file can be " + units::sizeText(vh::config::TransferConfig{}.maxFileBytes()) + " at most.", {"transfer.max_file_bytes"}},
        {"When a sync fails for a passing reason, such as an outage, the server tries again by itself as soon as it is over.", {"fixes.automatic"}},
        {"An interrupted upload can go on for 24 hours.", {"transfer.session_idle_ttl_hours"}},
        {"Behind Cloudflare, uploads travel in pieces of " + units::sizeText(vh::config::TransferConfig{}.http.max_part_bytes) +
             ". Keep them under 95 MB there.", {"transfer.http.max_part_bytes"}},
        {"Videos, camera RAW and CAD files need extra packages for previews.", {"preview.media.transcode"}},
        {"Logs name files by number, not by name. Only in config.yaml, needs a restart.", {"logging.file_paths"}},
        {"Vaulthalla Cloud isn’t contacted unless you link this server or choose its price list.", {"cloud.endpoint"}},
    };
    return all;
}

const Question& question(const std::string_view id) {
    const auto it = std::ranges::find(questions(), id, &Question::id);
    if (it == questions().end()) throw Invalid("the setup guide has no question '" + std::string(id) + "'");
    return *it;
}

bool isGuideKey(const std::string& dotted) {
    return std::ranges::any_of(questions(), [&](const Question& q) {
        return std::ranges::any_of(q.keys, [&](const auto& key) { return dotted == key || dotted.starts_with(key + "."); });
    });
}

}
