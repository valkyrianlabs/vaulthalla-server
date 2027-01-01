#pragma once

#include "protocols/shell/types.hpp"
#include "rbac/permission/Override.hpp"
#include "db/model/ListQueryParams.hpp"
#include "rbac/fs/glob/model/Pattern.hpp"
#include "rbac/identities/Fwd.hpp"
#include "rbac/Fwd.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>
#include <string_view>
#include <utility>
#include <memory>
#include <regex>

namespace vh::protocols::shell {
    template<typename T>
    struct Lookup {
        std::shared_ptr<T> ptr;
        std::string error;
        explicit operator bool() const { return static_cast<bool>(ptr); }
    };

    struct PatternParse {
        bool ok = false;
        std::optional<rbac::fs::glob::model::Pattern> pattern{};
        std::string error;
    };

    struct EnableParse {
        bool ok = false;
        std::optional<bool> value;
        std::string error;
    };

    struct EffectParse {
        bool ok = false;
        std::optional<rbac::permission::OverrideOpt> value;
        std::string error;
    };

    struct Subject {
        std::string type; // "user", "group" or "peer" (a linked server: `vh vault role assign|remove --peer`)
        unsigned int id = 0;
    };

    CommandResult invalid(std::string msg);

    CommandResult invalid(const std::vector<std::string> &args, std::string msg);

    // `sub` is no subcommand of the group this line names, or no command at all (sub == call.name). The answer says so in a line with the
    // nearest ones and where the help is; the help itself would bury it. `note` is one more sentence.
    CommandResult unknownSubcommand(const CommandCall& call, std::string_view sub, const std::string& note = {});

    CommandResult ok(std::string out);

    // "yes"/"no" for CLI status output.
    [[nodiscard]] std::string yesNo(bool value);

    CommandResult usage(const std::vector<std::string> &args = {});

    std::optional<std::string> optVal(const CommandCall &c, const std::vector<std::string> &args);

    std::optional<std::string> optVal(const CommandCall &c, const std::string &key);

    std::optional<unsigned int> parseUInt(const std::string &sv);

    // The option as epoch seconds: "24h" (that long ago), a day or a minute in UTC, or Unix seconds. Throws ops::Invalid.
    std::optional<std::uint64_t> epochArg(const CommandCall &call, const std::string &key);
    // The same of any value; `what` names it in the refusal.
    std::uint64_t epochFrom(const std::string &value, const std::string &what);

    [[nodiscard]] bool hasFlag(const CommandCall &c, const std::string &key);

    [[nodiscard]] bool hasFlag(const CommandCall &c, const std::vector<std::string> &keys);

    [[nodiscard]] bool hasKey(const CommandCall &c, const std::string &key);

    bool isCommandMatch(const std::vector<std::string> &path, std::string_view subcmd);

    Lookup<Subject> parseSubject(const CommandCall &call, const std::string &errPrefix);

    Lookup<rbac::role::Vault> resolveVaultRole(const std::string &roleArg, const std::string &errPrefix);

    Lookup<rbac::role::Admin> resolveAdminRole(const std::string &roleArg, const std::string &errPrefix);

    Lookup<rbac::identities::User> resolveUser(const std::string &userArg, const std::string &errPrefix);

    std::pair<std::string_view, CommandCall> descend(const CommandCall &call);

    db::model::ListQueryParams parseListQuery(const CommandCall &call);
}
