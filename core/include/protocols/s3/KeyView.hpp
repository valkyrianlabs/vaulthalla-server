#pragma once

#include "db/query/s3/Gateway.hpp"
#include "rbac/fs/tree/Rules.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// Which of a bucket's keys a request may be shown, and a page of only those.
//
// The rule is the mount's: a key is listed when a walk from the vault's root down would find it, that is when every
// folder above it is one the request sees (Lookup) and may list (List), and it sees the file itself (Lookup: preview or
// download). "Hidden means not there" (docs/admin/users-groups-roles.md): a hidden key is not listed, is not counted,
// makes no common prefix, does not make a page "truncated", and is never a position a page hands back.
namespace vh::protocols::s3 {

// The keys one request sees in one vault. Everyone whose rules bound the request has to let a key through: the
// principal, and the gateway key's own role where it has one. Decisions are made in memory from roles read once; the
// folders above the key asked last are remembered, so keys asked in listing order cost one decision each and one a
// folder. Not for sharing between threads.
class KeyView {
public:
    // Adds one party's rules. `showsAllChildren`: the vault's owner, to whom readdir shows every entry of a folder they
    // may list (rbac::fs::visibility::seesWholeSubtree). `held`: what the judge reads, kept for as long as the view.
    void add(rbac::fs::tree::Judge judge, bool showsAllChildren = false, std::shared_ptr<const void> held = nullptr);

    // Whether every party may list the vault's root, without which a bucket lists nothing at all (AccessDenied).
    [[nodiscard]] bool opensRoot() const;

    enum class Under { Nothing, Everything, Some };
    // What of the keys under `prefix` (a listing's, which may end inside a name) is seen, as far as it is known
    // without looking at one: Nothing when the folder the prefix lies in is closed, Everything when no path rule of
    // anyone's reaches it and the base permissions show both files and folders, else Some: ask hiddenBy.
    [[nodiscard]] Under under(const std::string& prefix);

    // nullopt when `key` is seen. Otherwise what hides it: a folder ("a/b/", ending in '/'), and then nothing under it
    // is seen either, or the key itself. A key that names no file path of a vault ("a/../b") is never seen.
    [[nodiscard]] std::optional<std::string> hiddenBy(const std::string& key);

private:
    struct Party {
        rbac::fs::tree::Judge judge;
        bool shows_all_children{};
        std::shared_ptr<const void> held;
    };

    [[nodiscard]] bool sees(const std::string& path, bool isFolder) const;
    [[nodiscard]] bool opens(const std::string& folder) const;
    // The topmost folder above `path` (or `path` itself, with `andSelf`) that is not open, nullopt when all are.
    [[nodiscard]] std::optional<std::string> closedAbove(const std::string& path, bool andSelf = false);

    std::vector<Party> parties_;
    std::string open_{"/"};   // the folder known open last, with every folder above it
};

// Reads the next keys in listing order: Gateway::listObjectStates on the bucket, always without a delimiter.
using KeySource = std::function<db::query::s3::ObjectListResult(const db::query::s3::ObjectListParams&)>;

// The page `asked` wants of the keys `view` sees, reading as many as it takes: the same page a bucket holding only
// those keys would give, whatever was left out on the way. A folder that is hidden, or already rolled up into a common
// prefix, is stepped over in one read, however many keys it holds. `asked.prefix` has no leading '/'.
[[nodiscard]] db::query::s3::ObjectListResult pageOf(const db::query::s3::ObjectListParams& asked, KeyView& view,
                                                     const KeySource& keys);

// The first text, in ascending UTF-8 byte order, that comes after everything starting with `prefix`; nullopt when
// nothing does.
[[nodiscard]] std::optional<std::string> pastEverythingUnder(std::string prefix);

}
