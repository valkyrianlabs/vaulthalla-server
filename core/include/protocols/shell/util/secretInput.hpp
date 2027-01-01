#pragma once

// A secret a command needs (an API key, a password) and how it gets one. The one rule, for every command that has such a
// question: `--yes` answers confirmations only, so the secret is still asked for at a terminal, without an echo; without a
// terminal it is the next line of standard input; where neither may be read, the command says how to give it. Never an argument
// of the command line, and never repeated in an answer.

#include <string>

namespace vh::protocols::shell {

struct CommandCall;

namespace secret_input {

// Throws ops::Invalid, a sentence, when `option`, which asks for `what`, was given a value (`--secret <value>`): the shell keeps it in
// its history, and everybody on the host sees it in the process list. The value isn't repeated, and nothing uses it.
void refuseValue(const CommandCall& call, const std::string& option, const std::string& what, const std::string& command);
// Before a command asks or changes anything. Throws ops::Invalid, a sentence, when there is nowhere to read a secret from.
// `what` is the secret in words ("the Resend API key"), `command` what follows `vh`, for the example.
void require(const CommandCall& call, const std::string& what, const std::string& command);
// Whether a person types it, so that it can be asked for twice.
[[nodiscard]] bool typed(const CommandCall& call) noexcept;
// Shows a line where the answer is read, also when questions are off (`--yes`).
void tell(const CommandCall& call, const std::string& line);
// Asks for it. Throws ops::Invalid when nothing was given.
[[nodiscard]] std::string ask(const CommandCall& call, const std::string& what, const std::string& prompt, const std::string& command);

}
}
