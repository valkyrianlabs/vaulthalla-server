#pragma once

// A document the `vh` client reads on the caller's side and attaches to its request, so the daemon never opens a path
// the caller names: `vh vault keys import <vault> --file <path|->` (a key export) or `--recovery-kit <path|->` (a
// recovery kit, #370), `vh vault recover --kit <path|-> --export <path|->` (#371: both, bundled as one JSON
// document, kBundleType), and `vh vault read-grant recipient add --key-file <path|->` (an OpenPGP public key).
// Header-only, shared by the client (core/main/cli.cpp) and the daemon (shell/Server.cpp).
//
//   request frame: {..., "input": {"v": 1, "text": "<the file's contents>"}}
//
// The text is at most kMaxBytes (the server's request frame limit is 1 MiB). The daemon hands it to the command as
// CommandCall::input; a command that needs one and gets none refuses (an older client, or an alias the client didn't
// recognize: fails closed).

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vh::protocols::shell::client_input {

inline constexpr int kVersion = 1;
inline constexpr std::size_t kMaxBytes = 512 * 1024;

// `vh vault recover`'s documents travel as one text: {"type": kBundleType, "kit": "<text>"|null, "export": ...}.
inline constexpr std::string_view kBundleType = "vh.cli-input-bundle";

struct Plan {
    bool active = false;       // this command takes a client-side document
    std::string path{};        // "-" = stdin
    std::string error{};       // a usage error to print instead of connecting
    // A bundle (vault recover): the documents by name ("kit", "export"), each a path or "-" (at most one may be "-").
    std::vector<std::pair<std::string, std::string>> bundle{};
};

// What the client may ask its person, sent with the request as "interactive" and "secret_input". `--yes` answers confirmations
// only: a secret is still typed at a terminal. Without a terminal a secret is a line of standard input, and nothing else is asked.
struct Questions {
    bool interactive = false;
    std::string_view secrets = kNoSecrets;

    static constexpr std::string_view kNoSecrets = "none", kTyped = "terminal", kPiped = "stdin";
};

[[nodiscard]] inline Questions questions(const std::vector<std::string>& argv, const bool terminal, const bool switchedOff) {
    const auto has = [&](const std::string_view flag) { return std::ranges::find(argv, flag) != argv.end(); };
    if (!terminal) return {.interactive = false, .secrets = Questions::kPiped};
    if (switchedOff || has("--non-interactive")) return {};
    return {.interactive = !has("--yes"), .secrets = Questions::kTyped};
}

namespace detail {
inline std::string lower(std::string_view s) {
    std::string out(s);
    std::ranges::transform(out, out.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}
}

// argv after the program name, as the client normalized it ({"vault", "keys", "import", "12", "--file", "k.json"}).
[[nodiscard]] inline Plan plan(const std::vector<std::string>& argv) {
    Plan p;
    if (argv.size() < 3) return p;
    const auto a = detail::lower(argv[0]), b = detail::lower(argv[1]), c = detail::lower(argv[2]);
    // `vh vault join` (replicated vaults) takes the same documents as recover.
    if ((a == "vault" || a == "vaults" || a == "v") && (b == "recover" || b == "join")) {
        p.active = true;
        bool fromCloud = false;
        for (std::size_t i = 2; i < argv.size(); ++i) {
            if (argv[i] == "--from-cloud") fromCloud = true;
            const bool isKit = argv[i] == "--kit" || argv[i] == "--recovery-kit";
            const bool isExport = argv[i] == "--export" || argv[i] == "--key-file";
            if (!isKit && !isExport) continue;
            if (i + 1 >= argv.size() || argv[i + 1].empty()) {
                p.error = argv[i] + " needs a file name (or - for stdin)";
                return p;
            }
            const std::string name = isKit ? "kit" : "export";
            if (std::ranges::any_of(p.bundle, [&](const auto& d) { return d.first == name; })) {
                p.error = "--" + name + " given twice";
                return p;
            }
            p.bundle.emplace_back(name, argv[i + 1]);
        }
        // --from-cloud: the keys come through the daemon, from the linked account; nothing is read here.
        if (fromCloud) {
            if (!p.bundle.empty()) p.error = "--from-cloud replaces --kit and --export";
            else p.active = false;
            return p;
        }
        if (std::ranges::count_if(p.bundle, [](const auto& d) { return d.second == "-"; }) > 1)
            p.error = "only one of --kit and --export can read standard input";
        else if (p.bundle.empty() && b == "join")
            p.error = "usage: vh vault join --api-key <key> --bucket <bucket> --kit <kit.json|-> [--vault-uid <uid>] "
                      "[--dry-run]  (or --vault-uid <uid> --from-cloud)";
        else if (p.bundle.empty())
            p.error = "usage: vh vault recover --api-key <key> --bucket <bucket> --kit <kit.json|-> [--export "
                      "<keys.json|->] [--into <name>] [--dry-run]  (or --vault-uid <uid> --from-cloud; or --from-copy "
                      "<link> | --from-dump <archive> | --from-held <copy> with --kit/--export)";
        return p;
    }
    // `vh vault read-grant recipient add --key-file <path|->`: the recipient's public key.
    if ((a == "vault" || a == "vaults" || a == "v") && (b == "read-grant" || b == "read-grants") &&
        (c == "recipient" || c == "recipients") && argv.size() >= 4 &&
        (detail::lower(argv[3]) == "add" || detail::lower(argv[3]) == "pin")) {
        for (std::size_t i = 4; i < argv.size(); ++i) {
            if (argv[i] != "--key-file") continue;
            if (i + 1 >= argv.size() || argv[i + 1].empty()) {
                p.active = true;
                p.error = "--key-file needs a file name (or - for stdin)";
                return p;
            }
            p.active = true;
            p.path = argv[i + 1];
        }
        return p;
    }
    if (!(a == "vault" || a == "vaults" || a == "v") || !(b == "key" || b == "keys" || b == "k") || c != "import")
        return p;
    p.active = true;
    bool file = false, kit = false;
    for (std::size_t i = 3; i < argv.size(); ++i) {
        const bool isFile = argv[i] == "--file" || argv[i] == "-f";
        const bool isKit = argv[i] == "--recovery-kit" || argv[i] == "--kit";
        if (!isFile && !isKit) continue;
        if (i + 1 >= argv.size() || argv[i + 1].empty()) {
            p.error = argv[i] + " needs a file name (or - for stdin)";
            return p;
        }
        (isFile ? file : kit) = true;
        p.path = argv[i + 1];
    }
    if (file && kit) p.error = "--file and --recovery-kit can't be combined: an import reads one or the other";
    else if (p.path.empty())
        p.error = "usage: vh vault keys import <vault> --file <export.json|-> | --recovery-kit <kit.json|-> "
                  "[--confirm-name <name>]";
    return p;
}

}
