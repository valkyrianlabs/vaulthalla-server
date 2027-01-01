#include "protocols/shell/util/argsHelpers.hpp"
#include "runtime/Deps.hpp"
#include "CommandUsage.hpp"
#include "UsageManager.hpp"
#include "db/query/identities/User.hpp"
#include "db/query/identities/Group.hpp"
#include "db/query/rbac/role/Vault.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/identities/Group.hpp"
#include "ops/Error.hpp"
#include "ops/Peers.hpp"
#include "rbac/role/Vault.hpp"
#include "rbac/role/Admin.hpp"

#include <optional>
#include <string>
#include <cctype>
#include <algorithm>
#include <limits>
#include <numeric>
#include <string_view>
#include <utility>
#include <vector>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <ctime>

using vh::rbac::identities::User;
using vh::rbac::identities::Group;
using namespace vh::rbac;
using namespace vh::db::model;

namespace vh::protocols::shell {

CommandResult invalid(std::string msg) { return {2, "", std::move(msg)}; }
CommandResult ok(std::string out) { return {0, std::move(out), ""}; }

std::string yesNo(const bool value) { return value ? "yes" : "no"; }

CommandResult invalid(const std::vector<std::string>& args, std::string msg) {
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    return {2, usageManager->renderHelp(args), std::move(msg)};
}

namespace {

// How many letters to change, add or leave out to get from one to the other.
std::size_t lettersApart(const std::string_view a, const std::string_view b) {
    std::vector<std::size_t> row(b.size() + 1);
    std::iota(row.begin(), row.end(), 0);
    for (std::size_t i = 1; i <= a.size(); ++i) {
        auto diagonal = std::exchange(row[0], i);
        for (std::size_t j = 1; j <= b.size(); ++j)
            diagonal = std::exchange(row[j], std::min({row[j] + 1, row[j - 1] + 1, diagonal + (a[i - 1] == b[j - 1] ? 0 : 1)}));
    }
    return row.back();
}

// The subcommands that `word` is most likely meant for, the nearest first: at most three, none when it is like none of them.
std::vector<std::string> nearestSubcommands(const CommandUsage& group, const std::string& word) {
    std::vector<std::pair<std::size_t, std::string>> near;
    for (const auto& child : group.subcommands) {
        std::optional<std::size_t> best;
        for (const auto& alias : child->aliases) {
            const auto apart = lettersApart(word, alias);
            const bool begins = word.size() >= 2 && alias.size() >= 2 && (alias.starts_with(word) || word.starts_with(alias));
            if (begins || apart <= std::max<std::size_t>(1, std::min(word.size(), alias.size()) / 3))
                best = std::min(best.value_or(apart), apart);
        }
        // One letter for another of a one-letter word is no likeness.
        if (best && (word.size() > 1 || *best == 0)) near.emplace_back(*best, child->primary());
    }
    std::ranges::stable_sort(near, {}, &std::pair<std::size_t, std::string>::first);
    std::vector<std::string> out;
    for (auto& [apart, name] : near)
        if (out.size() < 3) out.push_back(std::move(name));
    return out;
}

}

CommandResult unknownSubcommand(const CommandCall& call, const std::string_view sub, const std::string& note) {
    const auto lower = [](std::string text) {
        std::ranges::transform(text, text.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return text;
    };
    const std::string word(sub);
    auto group = runtime::Deps::get().shellUsageManager->root();
    std::string path = "vh";
    if (const auto name = lower(call.name); word != call.name || !call.original_positionals.empty()) {
        auto top = group->findSubcommand(name);
        if (!top && name.ends_with('s')) top = group->findSubcommand(name.substr(0, name.size() - 1));   // vh vaults
        if (top) {
            group = top;
            path += " " + group->primary();
            // Arguments may stand between the subcommands (s3-gateway creds scope <credential> set).
            for (const auto& positional : call.original_positionals) {
                if (auto child = group->findSubcommand(positional)) {
                    group = std::move(child);
                    path += " " + group->primary();
                } else if (positional == word) {
                    break;
                }
            }
        }
    }
    const bool top = path == "vh";
    if (word.empty()) return invalid(call.constructFullArgs(), path + ": which subcommand?");

    auto text = path + ": unknown " + (top ? "command" : "subcommand") + " '" + word + "'.";
    const auto listed = [](const std::vector<std::string>& names, const std::string& last) {
        std::string out;
        for (std::size_t i = 0; i < names.size(); ++i) out += (i == 0 ? "" : i + 1 == names.size() ? last : ", ") + names[i];
        return out;
    };
    if (const auto near = nearestSubcommands(*group, lower(word)); !near.empty()) {
        text += " Did you mean " + listed(near, " or ") + "?";
    } else if (!top && !group->subcommands.empty()) {
        std::vector<std::string> all;
        for (const auto& child : group->subcommands) all.push_back(child->primary());
        text += " There " + std::string(all.size() == 1 ? "is " : "are ") + listed(all, " and ") + ".";
    }
    if (!note.empty()) text += " " + note;
    return invalid(text + " See: " + path + " --help");
}

CommandResult usage(const std::vector<std::string>& args) {
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    const auto usage = args.empty() ? usageManager->root()->basicStr() : usageManager->renderHelp(args);
    return {0, usage, ""};
}

std::optional<std::string> optVal(const CommandCall& c, const std::string& key) {
    for (const auto& [k, v] : c.options) if (k == key) return v.value_or(std::string{});
    return std::nullopt;
}

std::optional<std::string> optVal(const CommandCall& c, const std::vector<std::string>& args) {
    for (const auto& k : args) if (const auto v = optVal(c, k)) return v;
    return std::nullopt;
}

bool hasFlag(const CommandCall& c, const std::string& key) {
    for (const auto& [k, v] : c.options) if (k == key) return !v.has_value();
    return false;
}

bool hasFlag(const CommandCall& c, const std::vector<std::string>& keys) {
    for (const auto& k : keys) if (hasFlag(c, k)) return true;
    return false;
}

bool hasKey(const CommandCall& c, const std::string& key) {
    return std::ranges::any_of(c.options, [&key](const auto& kv) { return kv.key == key; });
}

std::optional<unsigned int> parseUInt(const std::string& sv) {
    if (sv.empty()) return std::nullopt;

    unsigned long long v = 0; // wide enough for overflow check
    for (const char c : sv) {
        if (c < '0' || c > '9') return std::nullopt;
        v = v * 10 + static_cast<unsigned>(c - '0');
        if (v > std::numeric_limits<unsigned int>::max()) {
            return std::nullopt; // overflow
        }
    }

    return static_cast<unsigned int>(v);
}

std::optional<std::uint64_t> epochArg(const CommandCall& call, const std::string& key) {
    const auto value = optVal(call, key);
    return value ? std::optional(epochFrom(*value, "--" + key)) : std::nullopt;
}

std::uint64_t epochFrom(const std::string& value, const std::string& what) {
    std::uint64_t number = 0;
    const auto* end = value.data() + value.size();
    const auto [p, ec] = std::from_chars(value.data(), end, number);
    if (ec == std::errc{} && p == end) return number;
    if (ec == std::errc{} && p + 1 == end && (*p == 'm' || *p == 'h' || *p == 'd') && number < 100'000) {
        const auto ago = number * (*p == 'm' ? 60 : *p == 'h' ? 3600 : 86400);
        const auto now = static_cast<std::uint64_t>(std::time(nullptr));
        return ago < now ? now - ago : 0;
    }
    std::tm tm{};
    int y = 0, mo = 0, d = 0, h = 0, mi = 0;
    const bool day = value.size() == 10 && std::sscanf(value.c_str(), "%4d-%2d-%2d", &y, &mo, &d) == 3;
    const bool minute = value.size() == 16 && std::sscanf(value.c_str(), "%4d-%2d-%2d%*1[T ]%2d:%2d", &y, &mo, &d, &h, &mi) == 5;
    if ((day || minute) && y >= 1970 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h >= 0 && h < 24 && mi >= 0 && mi < 60) {
        tm.tm_year = y - 1900;
        tm.tm_mon = mo - 1;
        tm.tm_mday = d;
        tm.tm_hour = h;
        tm.tm_min = mi;
        return static_cast<std::uint64_t>(timegm(&tm));
    }
    throw ops::Invalid(what + " takes a time ago (24h), YYYY-MM-DD or \"YYYY-MM-DD HH:MM\" (UTC) or Unix seconds, not '" +
                       value + "'");
}

bool isCommandMatch(const std::vector<std::string>& path, std::string_view subcmd) {
    const auto usage = runtime::Deps::get().shellUsageManager->resolve(path);
    return std::ranges::any_of(usage->aliases, [&](const auto& alias) { return alias == subcmd; });
}

std::pair<std::string_view, CommandCall> descend(const CommandCall& call) {
    if (call.positionals.empty()) return {"", call};
    std::string_view sub = call.positionals[0];
    CommandCall subcall = call;
    subcall.positionals.erase(subcall.positionals.begin());
    return {sub, subcall};
}

Lookup<Subject> parseSubject(const CommandCall& call, const std::string& errPrefix) {
    Lookup<Subject> out;

    const std::vector<std::string> userFlags = {"user", "u"};
    for (const auto& f : userFlags) {
        if (const auto v = optVal(call, f)) {
            if (const auto idOpt = parseUInt(*v)) {
                if (*idOpt <= 0) { out.error = errPrefix + ": user ID must be a positive integer"; return out; }
                out.ptr = std::make_shared<Subject>(Subject{"user", static_cast<unsigned int>(*idOpt)});
                return out;
            }
            auto user = vh::identities::manager().userByName(*v);
            if (!user) { out.error = errPrefix + ": user not found: " + *v; return out; }
            out.ptr = std::make_shared<Subject>(Subject{"user", static_cast<unsigned int>(user->id)});
            return out;
        }
    }

    const std::vector<std::string> groupFlags = {"group", "g"};
    for (const auto& f : groupFlags) {
        if (const auto v = optVal(call, f)) {
            if (const auto idOpt = parseUInt(*v)) {
                if (*idOpt <= 0) { out.error = errPrefix + ": group ID must be a positive integer"; return out; }
                out.ptr = std::make_shared<Subject>(Subject{"group", static_cast<unsigned int>(*idOpt)});
                return out;
            }
            auto group = vh::identities::manager().groupByName(*v);
            if (!group) { out.error = errPrefix + ": group not found: " + *v; return out; }
            out.ptr = std::make_shared<Subject>(Subject{"group", group->id});
            return out;
        }
    }

    // A linked server (migration 162): its number, node id, name or key, as `vh peer` takes it. Whether it may be
    // named here is the operation's to decide (ops/PeerPolicy.hpp).
    if (const auto v = optVal(call, "peer")) {
        try {
            out.ptr = std::make_shared<Subject>(Subject{"peer", ::vh::ops::peers::resolveRef(*v).id});
        } catch (const ::vh::ops::Error& e) {
            out.error = errPrefix + ": " + e.what();
        }
        return out;
    }

    out.error = errPrefix + ": must specify either --user/-u or --group/-g";
    return out;
}

Lookup<rbac::role::Vault> resolveVaultRole(const std::string& roleArg, const std::string& errPrefix) {
    Lookup<rbac::role::Vault> out;

    if (const auto roleIdOpt = parseUInt(roleArg)) {
        if (*roleIdOpt <= 0) {
            out.error = errPrefix + ": role ID must be a positive integer";
            return out;
        }
        out.ptr = db::query::rbac::role::Vault::get(*roleIdOpt);
    } else out.ptr = db::query::rbac::role::Vault::get(roleArg);

    if (!out.ptr) out.error = errPrefix + ": role not found '" + roleArg + "'";
    return out;
}

Lookup<rbac::role::Admin> resolveAdminRole(const std::string &roleArg, const std::string &errPrefix) {
    Lookup<rbac::role::Admin> out;

    if (const auto roleIdOpt = parseUInt(roleArg)) {
        if (*roleIdOpt <= 0) {
            out.error = errPrefix + ": role ID must be a positive integer";
            return out;
        }
        out.ptr = db::query::rbac::role::Admin::get(*roleIdOpt);
    } else out.ptr = db::query::rbac::role::Admin::get(roleArg);

    if (!out.ptr) out.error = errPrefix + ": role not found '" + roleArg + "'";
    return out;
}

ListQueryParams parseListQuery(const CommandCall& call) {
    ListQueryParams p;

    if (const auto sortOpt = optVal(call, "sort")) {
        if (sortOpt->empty()) throw std::invalid_argument("Invalid --sort value: cannot be empty");
        p.sort = *sortOpt;
    }

    if (const auto dirOpt = optVal(call, "direction")) {
        if (dirOpt->empty()) throw std::invalid_argument("Invalid --direction value: cannot be empty");
        const auto dirLower = [&]() {
            std::string s = *dirOpt;
            std::ranges::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
            return s;
        }();
        if (dirLower == "asc") p.direction = SortDirection::ASC;
        else if (dirLower == "desc") p.direction = SortDirection::DESC;
        else throw std::invalid_argument("Invalid --direction value: must be 'asc' or 'desc'");
    }

    if (const auto filterOpt = optVal(call, "filter")) {
        if (filterOpt->empty()) throw std::invalid_argument("Invalid --filter value: cannot be empty");
        p.filter = *filterOpt;
    }

    if (const auto limitOpt = optVal(call, "limit")) {
        if (limitOpt->empty()) throw std::invalid_argument("Invalid --limit value: cannot be empty");
        const auto limitParsed = parseUInt(*limitOpt);
        if (!limitParsed || *limitParsed <= 0)
            throw std::invalid_argument("Invalid --limit value: must be a positive integer");
        p.limit = *limitParsed;
    }

    if (const auto pageOpt = optVal(call, "page")) {
        if (pageOpt->empty()) throw std::invalid_argument("Invalid --page value: cannot be empty");
        const auto pageParsed = parseUInt(*pageOpt);
        if (!pageParsed || *pageParsed <= 0)
            throw std::invalid_argument("Invalid --page value: must be a positive integer");
        p.page = *pageParsed;
    }

    return p;
}

Lookup<User> resolveUser(const std::string& userArg, const std::string& errPrefix) {
    Lookup<User> out;

    if (const auto idOpt = parseUInt(userArg)) {
        if (*idOpt <= 0) {
            out.error = errPrefix + ": user ID must be a positive integer";
            return out;
        }
        out.ptr = vh::identities::manager().user(*idOpt);
    } else out.ptr = vh::identities::manager().userByName(userArg);

    if (!out.ptr) out.error = errPrefix + ": user not found";
    return out;
}

}
