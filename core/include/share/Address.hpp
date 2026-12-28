#pragma once

#include "share/Through.hpp"

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The addresses links open at (#670, design/sharing/links.md): this server's own (config sharing.public_urls) or a linked
// server's (share/Through.hpp). And whether one of them really leads here.
namespace vh::share::address {

// The first one, https://<host>[:port]; none: nobody set one, so a link has whatever address its maker uses.
[[nodiscard]] std::optional<std::string> own();
// Where the web console is, for an app that wants to open it: the address emails link to (email.base_url), else the first one
// passkeys are used at, else own(), behind which a proxy may let nothing but links through.
[[nodiscard]] std::optional<std::string> console();

// What came of asking an address, from here, for a number only this server knows the answer to.
enum class State {
    Opens,        // it leads here, over a public address
    OpensInside,  // it leads here, but from here that is a private address: outside may be another matter
    NoAddress,    // none is set
    NoName,       // there is no such name
    NoAnswer,     // nothing answers, or it can't be reached from here
    Certificate,  // its certificate isn't good: browsers warn
    Elsewhere,    // something else answers there
    Away,         // the linked server is there and doesn't reach this one
};
[[nodiscard]] std::string to_string(State state);

struct Check {
    State state{State::NoAddress};
    std::optional<std::string> origin{};
    std::string message{};  // for the person who is about to send a link
};
// The first address of that server when the place names none. An answer holds for half a minute.
[[nodiscard]] Check check(const through::Place& place = {});

// Addresses this server probably has and nobody added yet: the domain of the site `vh setup nginx` made, and what passkeys are used
// at. For an admin to add, never used on their own.
[[nodiscard]] std::vector<std::string> suggestions();
// The domain in the text of a site `vh setup nginx` made; none when it has none, no HTTPS, or was written by somebody else.
[[nodiscard]] std::optional<std::string> nginxDomain(const std::string& site);

// The answer to a number `check` sent out: once, within its time. Everything else is a visitor's token.
[[nodiscard]] std::optional<std::string> answerTo(const std::string& token);

// Tests: what fetches the address.
struct Fetched {
    enum class Trouble { None, Name, Connection, Certificate } trouble{Trouble::None};
    unsigned status{0};
    std::string etag{}, ip{};
};
using Fetch = std::function<Fetched(const std::string& url)>;
void setFetchForTesting(Fetch fetch);

}
