#pragma once

#include "fs/Fwd.hpp"
#include "rbac/Fwd.hpp"

// Whether an entry may be placed at a new path: what creating it there would need (#256). FUSE rename and ws
// fs.entry.move / fs.entry.rename into another folder, beside fs.entry.copy's per-entry authorizer (#167). What a
// folder carries is checked by rbac::fs::subtree::allBelowPlaceable (rbac/fs/Subtree.hpp).
namespace vh::rbac::fs::placement {

// The action creating `entry` needs: Touch for a folder (mkdir), Write for a file or symlink (create, upload).
[[nodiscard]] permission::vault::FilesystemAction createAction(const vh::fs::model::Entry& entry);

}
