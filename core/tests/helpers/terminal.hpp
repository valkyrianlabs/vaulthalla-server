#pragma once

// A `vh` command run in a terminal: a client on the other end of a socket pair answers its questions in order and notes
// what it was shown. A question more than there are answers for hangs up, as Ctrl-C does.

#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/types.hpp"

#include <nlohmann/json.hpp>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace vh::test::terminal {

using CommandCall = protocols::shell::CommandCall;
using CommandResult = protocols::shell::CommandResult;

struct Seen {
    std::string text;                    // everything printed, the questions among it
    std::optional<CommandResult> result; // none: hung up in the middle
    std::size_t asked{0};
};

// At a terminal, there with questions off (`--yes`), or without one: the client then reads secrets from its standard input.
enum class At { Terminal, TerminalWithoutQuestions, Pipe };

inline Seen run(const std::function<CommandResult(const CommandCall&)>& command, CommandCall call, const std::vector<std::string>& answers,
                const At at = At::Terminal) {
    int fds[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) throw std::runtime_error("socketpair");
    for (const int fd : fds) {
        const timeval most{.tv_sec = 20, .tv_usec = 0};   // a broken handler fails the test and doesn't hang it
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most);
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &most, sizeof most);
    }
    Seen seen;
    std::thread client([&seen, &answers, fd = fds[1]] {
        try {
            while (true) {
                const auto frame = protocols::shell::SocketIO::recv_json(fd);
                seen.text += frame.value("text", std::string{});
                if (frame.value("type", std::string{}) != "prompt") continue;
                seen.text += "\n";
                if (seen.asked == answers.size()) break;
                protocols::shell::SocketIO::send_json(fd, {{"type", "input"}, {"id", frame.at("id")}, {"value", answers[seen.asked++]}});
            }
        } catch (const std::exception&) {}   // the command is over
        ::shutdown(fd, SHUT_RDWR);
    });
    protocols::shell::SocketIO io(fds[0]);
    if (at == At::Terminal) call.io = &io;
    call.secrets = {.io = &io, .piped = at == At::Pipe};
    try {
        seen.result = command(call);
    } catch (const std::runtime_error&) {}
    ::shutdown(fds[0], SHUT_RDWR);
    client.join();
    for (const int fd : fds) ::close(fd);
    return seen;
}

}
