#include "protocols/s3/KeyView.hpp"

#include "rbac/permission/vault/Filesystem.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string_view>
#include <utility>

namespace vh::protocols::s3 {

namespace {

using FsAction = rbac::permission::vault::FilesystemAction;

// A key's vault path ("/a/b" for "a/b" and for the directory marker "a/b/"), and whether the key spells it as it is.
struct KeyPath {
    std::string path;
    bool exact{true};
};

// nullopt for a key that is no path of a vault: nothing in it, or a ".." (ObjectStore::keyToVaultPath refuses both).
std::optional<KeyPath> pathOfKey(const std::string_view key) {
    KeyPath out;
    out.path.reserve(key.size() + 1);
    for (std::size_t at = 0; at < key.size();) {
        const auto slash = std::min(key.find('/', at), key.size());
        const auto name = key.substr(at, slash - at);
        if (name == "..") return std::nullopt;
        if (name.empty() || name == ".") {
            out.exact = false;
        } else {
            out.path += '/';
            out.path += name;
        }
        at = slash + 1;
    }
    if (out.path.empty()) return std::nullopt;
    return out;
}

std::string parentOf(const std::string& path) {
    const auto slash = path.rfind('/');
    return slash == 0 || slash == std::string::npos ? std::string{"/"} : path.substr(0, slash);
}

// Whether `folder` is `path` or a folder above it.
bool holds(const std::string& folder, const std::string& path) {
    if (folder == "/") return true;
    return path.starts_with(folder) && (path.size() == folder.size() || path[folder.size()] == '/');
}

}

void KeyView::add(rbac::fs::tree::Judge judge, const bool showsAllChildren, std::shared_ptr<const void> held) {
    parties_.push_back({.judge = std::move(judge), .shows_all_children = showsAllChildren, .held = std::move(held)});
    open_ = "/";
}

bool KeyView::sees(const std::string& path, const bool isFolder) const {
    return std::ranges::all_of(parties_, [&](const Party& party) {
        return party.shows_all_children || party.judge.allows(FsAction::Lookup, path, true, isFolder);
    });
}

bool KeyView::opens(const std::string& folder) const {
    return sees(folder, true) && std::ranges::all_of(parties_, [&](const Party& party) {
        return party.judge.allows(FsAction::List, folder, true, true);
    });
}

bool KeyView::opensRoot() const {
    return !parties_.empty() && std::ranges::all_of(parties_, [](const Party& party) {
        return party.judge.allows(FsAction::List, "/", true, true);
    });
}

std::optional<std::string> KeyView::closedAbove(const std::string& path, const bool andSelf) {
    // Down from the deepest folder already known open that holds `path`.
    while (!holds(open_, path)) open_ = parentOf(open_);
    for (auto end = open_ == "/" ? 1 : open_.size() + 1; end < path.size() + 1;) {
        const auto slash = path.find('/', end);
        if (slash == std::string::npos && !andSelf) break;
        auto folder = path.substr(0, slash);
        if (!opens(folder)) return folder;
        open_ = std::move(folder);
        end = open_.size() + 1;
    }
    return std::nullopt;
}

KeyView::Under KeyView::under(const std::string& prefix) {
    if (!opensRoot()) return Under::Nothing;
    // The folder the prefix lies in: "a/b/" and "a/b/na" are both in /a/b.
    const auto slash = prefix.rfind('/');
    auto at = KeyPath{.path = "/", .exact = true};
    if (slash != std::string::npos)
        at = pathOfKey(prefix.substr(0, slash)).value_or(KeyPath{.path = "", .exact = false});
    if (!at.exact) return Under::Some;   // no file of a vault is there; what a provider holds is judged key by key
    if (at.path != "/" && closedAbove(at.path, true)) return Under::Nothing;

    // Where no path rule reaches, the base permissions decide by kind alone: one probe a kind stands for them all.
    const auto inside = (at.path == "/" ? std::string{} : at.path) + "/.vh-visibility-probe";
    const auto everything = std::ranges::all_of(parties_, [&](const Party& party) {
        return party.judge.rulesMayReach && !party.judge.rulesMayReach(at.path);
    }) && opens(inside) && sees(inside, false);
    return everything ? Under::Everything : Under::Some;
}

std::optional<std::string> KeyView::hiddenBy(const std::string& key) {
    const auto at = pathOfKey(key);
    if (!at || parties_.empty()) return key;
    if (const auto closed = closedAbove(at->path)) return at->exact ? closed->substr(1) + '/' : key;
    // A key that ends in '/' is a directory marker: the folder itself.
    if (!sees(at->path, key.ends_with('/'))) return key;
    return std::nullopt;
}

std::optional<std::string> pastEverythingUnder(std::string prefix) {
    // UTF-8 bytes order as code points do, so the text that follows is the one with its last code point raised by one.
    while (!prefix.empty()) {
        std::size_t start = prefix.size() - 1;
        while (start > 0 && (static_cast<unsigned char>(prefix[start]) & 0xC0) == 0x80) --start;
        const auto lead = static_cast<unsigned char>(prefix[start]);
        uint32_t point = lead < 0x80 ? lead : lead < 0xE0 ? lead & 0x1Fu : lead < 0xF0 ? lead & 0x0Fu : lead & 0x07u;
        for (auto i = start + 1; i < prefix.size(); ++i)
            point = (point << 6) | (static_cast<unsigned char>(prefix[i]) & 0x3Fu);
        prefix.resize(start);
        if (point >= 0x10FFFF) continue;   // the last there is: raise the one before it
        point = point == 0xD7FF ? 0xE000 : point + 1;   // no surrogates in UTF-8
        const auto put = [&](const uint32_t byte) { prefix.push_back(static_cast<char>(byte)); };
        if (point < 0x80) {
            put(point);
        } else if (point < 0x800) {
            put(0xC0 | (point >> 6));
            put(0x80 | (point & 0x3F));
        } else if (point < 0x10000) {
            put(0xE0 | (point >> 12));
            put(0x80 | ((point >> 6) & 0x3F));
            put(0x80 | (point & 0x3F));
        } else {
            put(0xF0 | (point >> 18));
            put(0x80 | ((point >> 12) & 0x3F));
            put(0x80 | ((point >> 6) & 0x3F));
            put(0x80 | (point & 0x3F));
        }
        return prefix;
    }
    return std::nullopt;
}

db::query::s3::ObjectListResult pageOf(const db::query::s3::ObjectListParams& asked, KeyView& view,
                                       const KeySource& keys) {
    constexpr uint32_t kMostRead = 1000;
    constexpr uint32_t kLeastRead = 50;

    db::query::s3::ObjectListResult out;
    const auto maxKeys = std::min(asked.max_keys, 1000u);
    if (maxKeys == 0) return out;

    // What a key is listed as: itself, or the common prefix it rolls up into.
    const auto commonPrefixOf = [&](const std::string& key) -> std::optional<std::string> {
        if (!asked.delimiter || asked.delimiter->empty() || !key.starts_with(asked.prefix)) return std::nullopt;
        const auto at = key.find(*asked.delimiter, asked.prefix.size());
        if (at == std::string::npos) return std::nullopt;
        return key.substr(0, at + asked.delimiter->size());
    };

    db::query::s3::ObjectListParams read;
    read.prefix = asked.prefix;
    read.after = asked.after;
    read.max_keys = std::clamp(maxKeys + 1, kLeastRead, kMostRead);

    // The prefix whose keys are settled: hidden, or already listed as one item.
    std::optional<std::string> settled;
    // A page that ended on a common prefix resumes after everything under it.
    if (asked.after && commonPrefixOf(*asked.after) == asked.after) {
        settled = asked.after;
        read.from = pastEverythingUnder(*settled);
        if (!read.from) return out;
    }

    uint32_t listed = 0;
    bool lookingForOneMore = false;
    for (;;) {
        auto batch = keys(read);
        std::size_t steppedOver = 0;   // keys of this batch the prefix settled last covers
        for (auto& object : batch.objects) {
            if (settled && object.object_key.starts_with(*settled)) {
                ++steppedOver;
                continue;
            }
            if (auto hidden = view.hiddenBy(object.object_key)) {
                if (hidden->ends_with('/')) {
                    settled = std::move(hidden);
                    steppedOver = 1;
                }
                continue;
            }
            if (listed == maxKeys) {   // one more is seen: the page before it ends on what it listed last
                out.is_truncated = true;
                return out;
            }
            ++listed;
            if (auto common = commonPrefixOf(object.object_key)) {
                out.next_after = common;
                settled = common;
                steppedOver = 1;
                out.common_prefixes.push_back(std::move(*common));
            } else {
                out.next_after = object.object_key;
                out.objects.push_back(std::move(object));
            }
        }
        if (!batch.is_truncated) break;

        read.after = std::move(batch.next_after);
        read.from.reset();
        if (settled && read.after && read.after->starts_with(*settled)) {
            read.from = pastEverythingUnder(*settled);
            if (!read.from) break;
        }
        if (read.from && steppedOver * 2 > batch.objects.size()) {
            // Folders larger than a read are stepped over one a read: it needs only enough keys to find the next.
            read.max_keys = std::max(read.max_keys / 4, kLeastRead);
        } else if (listed == maxKeys && !std::exchange(lookingForOneMore, true)) {
            read.max_keys = kLeastRead;   // the page is full: all that is left to know is whether another key follows
        } else {
            read.max_keys = std::min(read.max_keys * 4, kMostRead);
        }
    }
    out.next_after.reset();   // the last page names no position
    return out;
}

}
