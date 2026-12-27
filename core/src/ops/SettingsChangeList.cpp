#include "ops/SettingsChange.hpp"

#include <algorithm>
#include <cctype>
#include <ranges>
#include <utility>

namespace vh::ops::settings_change {

const std::vector<Topic>& topics() {
    static const std::vector<Topic> all{
        {"deleted", "Deleted files and vaults", "How long they can be brought back.", "deleted files and vaults"},
        {"access", "Who can get in", "Signing in, signing out, the Mac app.", "who can get in"},
        {"links", "Links and gifts", "Who may open what people send.", "links and gifts"},
        {"space", "Costs and disk space", "Prices, a warning, room for previews.", "costs and disk space"},
        {"safety", "Keys and earlier versions", "What is left when something breaks.", "keys and earlier versions"},
        {kOneVault, "Just one vault", "Its trash, its bucket, its versions.", "just one vault"},
    };
    return all;
}

const std::vector<Part>& parts() {
    static const std::vector<Part> all{
        {"trash", "deleted", "Deleted files", "how long files are kept", true, true,
         "trash bin recycle keep time restore undelete replaced"},
        {"deleted_vaults", "deleted", "Deleted vaults", "how long vaults are kept", true, false,
         "trash restore bring back keep time retention"},
        {"second_step", "access", "Second step at sign-in", "the second step at sign-in", true, false,
         "2fa mfa two factor login code app authenticator password"},
        {"passkeys", "access", "Passkeys", "passkeys", true, false, "login touch face id fingerprint security key yubikey webauthn"},
        {"idle", "access", "Sign out when idle", "when people are signed out", true, false,
         "logout log out session timeout inactive minutes"},
        {"desktop", "access", "Vaulthalla Desktop", "Vaulthalla Desktop", true, false, "mac app remote device port connect"},
        {"links", "links", "Links and gifts", "who may open links", true, false, "share public anonymous email guest send"},
        {"prices", "space", "Prices for buckets", "where prices come from", true, false, "cost bill catalog list provider aws cloudflare"},
        {"cost_warning", "space", "Cost warning", "the cost warning", true, false, "price budget money bill alert dollars month limit"},
        {"previews", "space", "Room for previews", "the room for previews", true, false, "cache thumbnails pictures videos disk space gb"},
        {"history", "space", "History", "how long the history is kept", true, false, "audit log record trail years"},
        {"keys", "safety", "Backup of your keys", "the backup of the keys", true, false, "key recovery export gpg 1password save"},
        {"versions", "safety", "Earlier versions", "earlier versions", false, true, "version old previous keep undo changes"},
        {"conflicts", "", "Who wins in a conflict", "who wins in a conflict", false, true,
         "sync bucket both sides changed newest local remote ask"},
        {"place", "", "Where its files are", "where its files are", false, true, "storage bucket s3 r2 aws disk provider cloud add"},
    };
    return all;
}

const Part& part(const std::string_view id) {
    const auto it = std::ranges::find(parts(), id, &Part::id);
    if (it == parts().end()) throw Invalid("there is no setting called '" + std::string(id) + "'");
    return *it;
}

namespace {

std::vector<std::string> changeWords(const std::string_view text) {
    std::vector<std::string> out;
    std::string word;
    for (const char c : text) {
        // Letters outside ASCII belong to the word they are in.
        if (const auto u = static_cast<unsigned char>(c); u >= 0x80 || std::isalnum(u)) word += static_cast<char>(std::tolower(u));
        else if (!word.empty()) out.push_back(std::exchange(word, {}));
    }
    if (!word.empty()) out.push_back(word);
    return out;
}

bool changeBegins(const std::vector<std::string>& any, const std::string& typed) {
    return std::ranges::any_of(any, [&](const auto& w) { return w.starts_with(typed); });
}

}

std::vector<const Part*> search(const std::string_view typed) {
    const auto wanted = changeWords(typed);
    std::vector<const Part*> named, others;
    if (wanted.empty()) return named;
    for (const auto& p : parts()) {
        const auto name = changeWords(p.name);
        if (p.id == typed || name == wanted) return {&p};
        const auto topic = std::ranges::find(topics(), p.topic, &Topic::id);
        const auto more = changeWords(p.words + " " + p.say + " " + (topic == topics().end() ? "" : topic->title));
        if (std::ranges::all_of(wanted, [&](const auto& w) { return changeBegins(name, w); })) named.push_back(&p);
        else if (std::ranges::all_of(wanted, [&](const auto& w) { return changeBegins(name, w) || changeBegins(more, w); }))
            others.push_back(&p);
    }
    named.insert(named.end(), others.begin(), others.end());
    return named;
}

}
