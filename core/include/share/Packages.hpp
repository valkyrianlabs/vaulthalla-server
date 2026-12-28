#pragma once

#include "rbac/identities/Fwd.hpp"
#include "share/Package.hpp"
#include "share/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <cstdint>
#include <ctime>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// What people do with packages (design/sharing/packages.md): the person who sends one, and whoever manages sharing in
// its vault. Refusals are ops:: errors; a package that somebody has no business with isn't there for them.
namespace vh::share::packages {

using UserPtr = std::shared_ptr<rbac::identities::User>;
using PackagePtr = std::shared_ptr<Package>;

// What to save. Left out: as it is (for a new package: nothing).
struct Changes {
    std::optional<std::string> name{}, recipient{}, sender{}, message{};
    std::optional<std::optional<std::time_t>> until{};  // null: until its sender ends it
    std::optional<std::vector<std::string>> emails{};   // empty: whoever has the link
    std::optional<std::vector<PackagePick>> picks{};    // packs again, with what the picked folders hold now
    std::optional<std::optional<std::string>> front{};  // the linked server that hands it out, by node id; null: this one
    std::optional<bool> draft{};                        // false: from now on its link works; a sent one stays sent
    std::optional<bool> notify{};                       // whether its sender is told what became of downloads
};

// A linked server that can hand out this one's packages (design/sharing/linked-delivery.md).
struct Front {
    std::string node_id, name;
    std::optional<std::string> url;  // where; none: it doesn't at the moment
    bool share_links{true};          // share links too; false: it is connected, and its version can't
};
// The ones a package can be given to now: switched on on both sides.
[[nodiscard]] std::vector<Front> fronts();
// The vaults whose files this account may send through one: it takes a permission of its own (share.through_server), because
// the other server gets the files decrypted. Nobody who lacks it can give a package to one, and a package whose sender loses
// it doesn't open there any more (kServerDeniedCode); it can still be given back to this server.
[[nodiscard]] std::vector<uint32_t> vaultsThroughFronts(const UserPtr& user);
inline constexpr const char* kServerDeniedCode = "package_server_denied";
// The one with this node id, whatever it does now; the bare id when this server doesn't know it any more.
[[nodiscard]] Front front(const std::string& nodeId);

// One package as its list shows it.
struct Overview {
    PackagePtr package;
    std::vector<PackageItem> items;  // what is at the top of it
    uint64_t missing{};              // packed files that can't be sent any more
    uint64_t changed{}, moved{};     // of the others: written anew, or somewhere else in the vault now; only for who made it
    std::string owner;
    std::optional<Front> via{};      // the linked server that hands it out
    bool via_denied{false};          // its sender may not send through one any more, so its link there doesn't open
    bool mine{false};
};

struct PickedEntry {
    PackagePick pick;
    std::shared_ptr<fs::model::Entry> entry;
    uint64_t size_bytes{};
    uint64_t files{};
};

struct Details : Overview {
    // Only for who made it:
    std::vector<std::string> missing_paths, changed_paths;
    std::vector<PackageContents::Moved> moved_paths;
    std::vector<std::string> added_paths;  // what lies in the picked folders now and isn't in the package
    std::vector<PickedEntry> picks;        // where they are now, for the picker
};

[[nodiscard]] PackagePtr create(const UserPtr& user, uint32_t vaultId, const Changes& changes);
// Everything but the end is its sender's to change.
PackagePtr update(const UserPtr& user, const std::string& id, const Changes& changes);
// Everybody's own packages, and all of them in vaults whose sharing they manage.
[[nodiscard]] std::vector<Overview> list(const UserPtr& user);
[[nodiscard]] Details get(const UserPtr& user, const std::string& id);
// Whoever manages sharing can pause a package; only its sender lets it go on.
void setPaused(const UserPtr& user, const std::string& id, bool paused);
// For good: its link never works again. The package stays in the list until it is deleted.
void end(const UserPtr& user, const std::string& id);
void remove(const UserPtr& user, const std::string& id);
// The link's token. It can be worked out again at any time, so that a link can be copied again (Token::forPackage).
[[nodiscard]] std::string token(const UserPtr& user, const std::string& id);
// Where that link opens: what goes before "/gift#" and what behind the token. ops::Refused "package_server_unavailable"
// while the linked server it was given to doesn't hand out packages, and kServerDeniedCode when its sender may not send
// through one any more.
struct Address {
    std::optional<std::string> origin;  // none: this server's own, and nobody set one (address::own)
    std::string home;                   // through a front: this server's node id, so that the front knows whom to ask
};
[[nodiscard]] Address address(const Package& package);
// A new token: the link that is out there stops working at once.
[[nodiscard]] std::string replaceToken(const UserPtr& user, const std::string& id);

// Whether this server can confirm an address by email. The reason, a stable code, when it can't.
struct EmailOption {
    bool available{false};
    std::string reason{};  // "not_configured" | "disabled"
};
[[nodiscard]] EmailOption emailOption();

// --- A share link at a linked server --------------------------------------------------------------------------------
// One that is just a download can be given to one as well (Link::front, design/sharing/links.md), under the rules above.

// Whether `user` may give a link of this vault to that server now. Throws what create() would for a package.
void requireMayGive(const UserPtr& user, uint32_t vaultId, const std::string& nodeId);
// Where the link opens; the suffix is for Link::path. Throws as for a package.
[[nodiscard]] Address address(const Link& link);
// Whether its maker may still send files of its vault that way.
[[nodiscard]] bool mayStillGoThrough(const Link& link);
void requireFront(const Link& link, const std::optional<std::string>& front);

// --- What a visitor gets ------------------------------------------------------------------------------------------

struct Visit {
    PackagePtr package;
    PackageContents contents{};
};
// The package behind an open link, with what it can send now. Throws Unavailable when there is nothing to send.
[[nodiscard]] Visit visit(const std::string& id);

// Refuses a visitor who came by another server than the one the package was given to: `front` is that server's node id, none
// for a visitor of this one, who gets in either way. It also takes that its sender may still send through a linked server.
void requireFront(const std::string& id, const std::optional<std::string>& front);
// The same for a download that goes on: false once the package, or the share link, isn't that server's to hand out any more.
[[nodiscard]] std::function<bool()> frontGuard(const std::string& id, const std::string& front);

// The one answer to a link that doesn't open a package: unknown, paused, over, ended, or empty by now. code
// "package_unavailable".
[[noreturn]] void refuseUnavailable();
inline constexpr const char* kUnavailableCode = "package_unavailable";

}
