#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Text that leaves this server's hands (`vh diag logs`, later a support bundle) without what it names and without secrets.
//
// Names become tokens that stay the same as long as the Redactor lives: vault-1, bucket-2, host-3, path-4. Keys, tokens, passwords,
// signed links, authorization headers and PEM blocks are removed. Percent-encoding is undone first, and base64 or hex that decodes to
// text is removed whole.
//
// It knows the names it is given, and recognizes the rest by shape. Where a rule can't tell where a name ends (a path with spaces), it
// takes the rest of the clause: losing a few words of a log line is the better mistake. What no rule can see is a name in plain prose
// that this server doesn't have (any more) and that nothing around it marks as one.
namespace vh::diag::redact {

enum class Kind : std::uint8_t { Vault, Bucket, Account, Host, Address, Email, Path, File, Name, Id };
inline constexpr std::size_t kKinds = static_cast<std::size_t>(Kind::Id) + 1;
[[nodiscard]] std::string_view word(Kind kind);   // "vault"

struct Known {
    std::vector<std::pair<Kind, std::string>> names{};   // what this server calls its vaults, buckets, accounts, hosts
    std::set<std::string> vocabulary{};                  // dotted or quoted words of Vaulthalla's own that tell nothing, lower case
};

class Redactor {
public:
    explicit Redactor(Known known);

    // One message, which may have several lines. Valid UTF-8 stays valid UTF-8.
    [[nodiscard]] std::string text(std::string_view raw);

    // How many different names of each kind were replaced so far ("vault" -> 2), and how many secrets were removed.
    [[nodiscard]] std::map<std::string, std::uint64_t> replaced() const;
    [[nodiscard]] std::uint64_t removed() const noexcept { return removed_; }

private:
    struct Pass;   // the rules, in Redactor.cpp
    std::string token(Kind kind, std::string_view name);

    Known known_;                                 // longest name first
    std::set<std::string> encoded_;               // base64 of each name, without padding
    std::map<std::string, std::string> tokens_;   // the name in lower case -> its token
    std::array<std::uint64_t, kKinds> counts_{};
    std::uint64_t removed_ = 0;
};

}
