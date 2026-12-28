#pragma once

#include "vault/model/RemoteRef.hpp"

#include <vl/vaultfmt/manifest/Document.hpp>

#include <filesystem>
#include <string>

// This server's own list of the manifest roots it published, one small file per vault and bucket beside the logs
// (paths::getLogPath()/published-roots; design/sync/restored-server.md). It is outside the database and outside the
// documented backup on purpose: a server whose database is set back to an older backup still finds here what it published
// since, and that proves that a bucket's newer state is its own and not a second installation's.
//
// The list only ever saves a question. It is missing on new hardware, and older when the whole machine was set back; both
// read as Unknown or Passed, and then a person decides (storage/BucketAhead.hpp). It holds hashes only.
namespace vh::sync::vault_manifest::published_roots {

// Before a root is sent, and once it is the bucket's. A list that can't be written costs a later question, never the
// publish: both only warn.
void noteSending(vault::model::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vault, const std::string& rootSha256);
void noteSent(vault::model::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vault, const std::string& rootSha256);

enum class Standing {
    Unknown,   // not in the list
    Passed,    // this server published another root after it: the bucket was set back, or somebody else did something
    Newest     // the last thing this server published here
};
[[nodiscard]] Standing standingOf(vault::model::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vault,
                                  const std::string& rootSha256);

[[nodiscard]] std::filesystem::path fileOf(vault::model::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vault);

}
