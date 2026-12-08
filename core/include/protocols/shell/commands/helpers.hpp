#pragma once

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "config/Fwd.hpp"
#include "protocols/shell/Fwd.hpp"

namespace vh::protocols::shell {

std::shared_ptr<CommandUsage> resolveUsage(const std::vector<std::string>& path);
void validatePositionals(const CommandCall& call, const std::shared_ptr<CommandUsage>& usage);

// `--output` files for secret material are written by the daemon, not by the `vh` client, so a relative path
// would land in the daemon's working directory. Returns why `path` is unacceptable (not absolute, or an existing
// symlink/non-regular file), or nullopt when it is fine.
[[nodiscard]] std::optional<std::string> secretOutputPathError(const std::string& path);

// Creates or truncates `path` with mode 0600 (never follows a symlink) and writes `content`. Throws on failure.
void writePrivateFile(const std::string& path, std::string_view content);

// The first S3 upstream's pricing source answer (#547) for vault create and remote attach: --pricing-source when
// given (Invalid on anything but sovereign or cloud-fallback; refused for agents); otherwise, on a terminal, for a
// super admin, while the policy is undecided and pricing is not administratively disabled, the question, with Full
// Sovereignty as the default answer. Without a terminal nothing is asked: nullopt, and creation is never blocked.
[[nodiscard]] std::optional<vh::config::PricingSourcePolicy> pricingSourceAnswer(const CommandCall& call);

// Forces an existing file (e.g. one written by gpg) to mode 0600. Throws on failure.
void restrictToOwner(const std::string& path);

}
