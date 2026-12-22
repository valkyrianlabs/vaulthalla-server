#pragma once

#include "aws/RolesAnywhere.hpp"

#include <vl/sigv4/types.hpp>
#include <vl/sigv4/x509.hpp>

namespace vh::aws {

// The certificate a CreateSession is signed with, made or read afresh: Managed issues one from this node's authority
// (aws/Authority.hpp) that is valid from 5 minutes ago to an hour ahead and whose key exists only in the result; Files
// reads the configured PEM files. Throws std::runtime_error in an operator's words.
[[nodiscard]] vl::sigv4::x509::Identity loadIdentity(const RolesAnywhere& config, vl::sigv4::TimePoint now);

// The Files source. A file that group or world can read or write is refused; so is one that is not a regular file or
// is larger than 64 KiB.
[[nodiscard]] vl::sigv4::x509::Identity loadIdentityFiles(const RolesAnywhere& config);

}
