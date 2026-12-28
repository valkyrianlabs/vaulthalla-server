#pragma once

#include "peer/Fwd.hpp"
#include "share/Fwd.hpp"
#include "share/Quota.hpp"

#include <cstdint>
#include <string>

// Who hears about the quota for links (share/Quota.hpp): the super admins of the server that has it, in every console and app they are
// signed in to (event share.quota.noticed) and by operator email.
namespace vh::notifications::share_quota {

// Somebody was refused a download or an upload of this link of a linked server. Written down each time, with the reference they were
// shown; told once an hour for each link.
void refused(const peer::Record& home, const std::string& linkId, const share::quota::Shortage& why) noexcept;

// Whether 80 or 100 % are used up now: told once in a period. Called every few seconds.
void watch() noexcept;

void forgetForTesting();

}
