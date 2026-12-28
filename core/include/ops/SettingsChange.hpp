#pragma once

#include "ops/Actor.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Changing one setting step by step ("I'd like to change …"), for people who don't look for it on the Settings page:
// which one, for which vaults, the question, what happens because of it, saved, undone. The web console and
// `vh setup change` lead through the same list, which is here. The questions about the whole server are the setup guide's
// (ops/SetupGuide.hpp); those about one vault are what its settings page can do, through the same operations, so rights and
// confirmations are the same as there. Super admins only, as the Settings page is.
namespace vh::ops::setup_guide { struct Situation; }

namespace vh::ops::settings_change {

// What somebody wants to change, in the first list. `say` goes on the sentence: "I'd like to change " + say.
struct Topic {
    std::string id, title, text, say;
};

struct Part {
    std::string id;
    std::string topic;               // empty: only under "Just one vault"
    std::string name, say;
    bool server{};                   // the setup guide's question of this id
    bool vault{};                    // a vault can have its own
    std::string words;               // what people type for it, beside its name
};

inline constexpr const char* kOneVault = "vault";     // the topic that begins with the vault

[[nodiscard]] const std::vector<Topic>& topics();
[[nodiscard]] const std::vector<Part>& parts();
[[nodiscard]] const Part& part(std::string_view id);  // Invalid when there is none

// The parts somebody means by what they typed, best first: every word has to begin a word of the part's name, topic or
// `words`. Its id or its whole name means it alone. `vh setup change <words>`; the console does the same with what get() sends.
[[nodiscard]] std::vector<const Part*> search(std::string_view typed);

struct Ask {
    std::string part;
    std::optional<uint32_t> vault_id{};      // none: the whole server
    std::optional<std::string> origin{};     // as setup_guide::Answer's
};

struct Change {
    Ask of;
    std::string choice;
    std::optional<std::string> value{};      // cost_warning: the amount
    bool confirm{false};                     // read what review() says goes for good
};

// A vault with the parts it can have of its own; `own`: it doesn't follow the server's.
struct VaultParts {
    struct Set {
        std::string part, answer;
        bool own{};
    };
    uint32_t id{};
    std::string name;
    std::vector<Set> parts;
};

// A setting that was changed: what was set and what is now.
struct Changed {
    std::string part;
    std::optional<uint32_t> vault_id{};
    std::string from, to;
    std::optional<std::string> undo{};
};

// The JSON of get() and of save() (contract: SettingsChangeTopic, ...Part, ...Vault, SettingsChanged).
[[nodiscard]] nlohmann::json render(const setup_guide::Situation& now, const std::vector<VaultParts>& vaults);
[[nodiscard]] nlohmann::json toJson(const Changed& changed);

// Topics, parts with what is set, and the vaults that have a setting of their own or can have one.
[[nodiscard]] nlohmann::json get(const Actor& actor, const std::optional<std::string>& origin = std::nullopt);
// The question, as the contract's SetupGuideQuestion.
[[nodiscard]] nlohmann::json question(const Actor& actor, const Ask& ask);
// What saving it would do. Changes nothing.
[[nodiscard]] nlohmann::json review(const Actor& actor, const Change& change);
// Saves it: {from, to, undo}. `undo` is null where nothing can take it back.
nlohmann::json save(const Actor& actor, const Change& change);
// Sets what was set before the save that returned this id. Conflict once somebody has changed it again. Asks for the
// same confirmations as any change.
nlohmann::json undo(const Actor& actor, const std::string& id, bool confirm = false);

}
