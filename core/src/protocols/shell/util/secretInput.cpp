#include "protocols/shell/util/secretInput.hpp"

#include "ops/Error.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/types.hpp"

#include <algorithm>
#include <string>

namespace vh::protocols::shell::secret_input {

static SocketIO* secretSource(const CommandCall& call) noexcept {
    if (AgentCallScope::active()) return nullptr;
    return call.secrets.io ? call.secrets.io : call.io;
}

void refuseValue(const CommandCall& call, const std::string& option, const std::string& what, const std::string& command) {
    if (std::ranges::any_of(call.options, [&](const FlagKV& o) { return o.key == option && o.value; }))
        throw ops::Invalid("--" + option + " takes no value, since the shell history and the process list would show it: type " + what +
                           " when it is asked for, or give it on standard input: vh " + command + " < file");
}

void require(const CommandCall& call, const std::string& what, const std::string& command) {
    if (AgentCallScope::active()) throw ops::Invalid("an agent can't give " + what + "; run vh " + command + " yourself");
    if (!secretSource(call))
        throw ops::Invalid("type " + what + " in a terminal, or give it on standard input: vh " + command + " < file");
}

bool typed(const CommandCall& call) noexcept { return secretSource(call) && !(call.secrets.io && call.secrets.piped); }

void tell(const CommandCall& call, const std::string& line) {
    if (auto* io = secretSource(call)) io->print(line + "\n");
}

std::string ask(const CommandCall& call, const std::string& what, const std::string& prompt, const std::string& command) {
    require(call, what, command);
    auto secret = secretSource(call)->promptSecret(prompt);
    if (secret.empty())
        throw ops::Invalid(typed(call) ? what + " cannot be empty; nothing was changed"
                                       : "standard input had no line with " + what + "; nothing was changed");
    return secret;
}

}
