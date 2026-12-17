#include "rbac/fs/Placement.hpp"

#include "fs/model/Entry.hpp"
#include "rbac/permission/vault/Filesystem.hpp"

namespace vh::rbac::fs::placement {

permission::vault::FilesystemAction createAction(const vh::fs::model::Entry& entry) {
    return entry.isDirectory() ? permission::vault::FilesystemAction::Touch
                               : permission::vault::FilesystemAction::Write;
}

}
