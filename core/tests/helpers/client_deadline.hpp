#pragma once

// The time limit of the test clients' operations (device_client.hpp, relay_browser.hpp).

#include <boost/asio/io_context.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>

namespace vh::test {

// Only a server that never answers may reach it. The first command of a process builds the whole command contract:
// about 9 s with sanitizers on a busy machine.
inline constexpr std::chrono::seconds kClientDeadline{60};

// Runs `ioc` until its operations are done. False past the deadline: `socket` is closed then and the operation's
// handler has run, so it never writes to its caller's locals later.
template <typename Socket>
bool runToDeadline(boost::asio::io_context& ioc, Socket& socket) {
    ioc.restart();
    ioc.run_for(kClientDeadline);
    if (ioc.stopped()) return true;
    boost::system::error_code ignored;
    socket.close(ignored);
    ioc.run_for(std::chrono::seconds(5));
    return false;
}

}
