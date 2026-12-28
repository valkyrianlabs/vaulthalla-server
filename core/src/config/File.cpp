#include "config/File.hpp"
#include "platform/Durable.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <utility>

namespace vh::config::file {

namespace {

namespace fs = std::filesystem;
using Path = std::vector<std::string>;

// A YAML::Node is a handle: `a = b` rewrites the node every copy of `a` shares. Here handles are only ever pointed
// somewhere else (reset, emplace); an assignment to node[key] is an edit of that tree.

std::string dotted(const Path& path) {
    std::string out;
    for (const auto& key : path) out += (out.empty() ? "" : ".") + key;
    return out;
}

// ---- The text ----------------------------------------------------------------------------------------------------

// The file is valid YAML in a form the editor doesn't handle (an alias, a tag, a key inside a complex construct).
struct Unsupported : std::runtime_error {
    Unsupported() : std::runtime_error("unsupported") {}
};

std::size_t lineStart(const std::string& text, const std::size_t pos) {
    if (pos == 0) return 0;
    const auto nl = text.rfind('\n', pos - 1);
    return nl == std::string::npos ? 0 : nl + 1;
}

// Past the line's newline.
std::size_t lineEnd(const std::string& text, const std::size_t pos) {
    const auto nl = text.find('\n', pos);
    return nl == std::string::npos ? text.size() : nl + 1;
}

// The end of the line's own characters, before "\n" or "\r\n".
std::size_t lineStop(const std::string& text, const std::size_t pos) {
    auto end = std::min(text.find('\n', pos), text.size());
    if (end > pos && text[end - 1] == '\r') --end;
    return end;
}

std::size_t skipBlanks(const std::string& text, std::size_t pos) {
    while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t')) ++pos;
    return pos;
}

bool holdsContent(const std::string& text, const std::size_t line) {
    const auto first = skipBlanks(text, line);
    return first < lineStop(text, line) && text[first] != '#';
}

// The end of the last line in [from, limit) that is neither blank nor only a comment. `from`'s own line always counts.
std::size_t contentEnd(const std::string& text, const std::size_t from, const std::size_t limit) {
    auto end = lineEnd(text, from);
    for (auto line = end; line < limit; line = lineEnd(text, line))
        if (holdsContent(text, line)) end = lineEnd(text, line);
    return end;
}

std::string_view newline(const std::string& text) {
    const auto nl = text.find('\n');
    return nl != std::string::npos && nl > 0 && text[nl - 1] == '\r' ? "\r\n" : "\n";
}

std::size_t position(const YAML::Node& node) {
    const auto pos = node.Mark().pos;
    if (pos < 0) throw Unsupported();
    return static_cast<std::size_t>(pos);
}

// Past the closing quote of the quoted scalar at `pos`.
std::size_t quotedEnd(const std::string& text, std::size_t pos) {
    const char quote = text[pos++];
    for (; pos < text.size(); ++pos) {
        if (quote == '"' && text[pos] == '\\') ++pos;
        else if (text[pos] == quote) {
            if (quote == '\'' && pos + 1 < text.size() && text[pos + 1] == '\'') ++pos;
            else return pos + 1;
        }
    }
    throw Unsupported();
}

// Past the bracket that closes the flow collection at `pos`.
std::size_t flowEnd(const std::string& text, std::size_t pos) {
    int depth = 0;
    while (pos < text.size()) {
        const char c = text[pos];
        // A quote starts a quoted scalar only where a scalar can start; inside a plain one it is a character.
        const auto before = text.find_last_not_of(" \t\r\n", pos - (pos ? 1 : 0));
        const bool starts = before != std::string::npos && std::string_view("[{,:").contains(text[before]);
        if ((c == '"' || c == '\'') && starts) {
            pos = quotedEnd(text, pos);
            continue;
        }
        if (c == '#' && pos > 0 && std::string_view(" \t\n").contains(text[pos - 1])) {
            pos = lineEnd(text, pos);
            continue;
        }
        if (c == '[' || c == '{') ++depth;
        if ((c == ']' || c == '}') && --depth == 0) return pos + 1;
        ++pos;
    }
    throw Unsupported();
}

// A plain scalar on one line, in block context: up to a comment or the end of the line.
std::size_t plainEnd(const std::string& text, const std::size_t pos) {
    auto end = lineStop(text, pos);
    for (auto i = pos + 1; i < end; ++i)
        if (text[i] == '#' && (text[i - 1] == ' ' || text[i - 1] == '\t')) end = i;
    while (end > pos && (text[end - 1] == ' ' || text[end - 1] == '\t')) --end;
    return end;
}

// Just past the colon of the key at `pos`.
std::size_t afterColon(const std::string& text, const std::size_t pos) {
    const auto stop = lineStop(text, pos);
    auto i = text[pos] == '"' || text[pos] == '\'' ? quotedEnd(text, pos) : pos;
    for (; i < stop; ++i)
        if (text[i] == ':' && (i + 1 == stop || text[i + 1] == ' ' || text[i + 1] == '\t')) return i + 1;
    throw Unsupported();
}

// ---- Values as text ----------------------------------------------------------------------------------------------

void makeFlow(YAML::Node node) {
    if (node.IsSequence() || node.IsMap()) node.SetStyle(YAML::EmitterStyle::Flow);
    if (node.IsSequence()) for (auto item : node) makeFlow(item);
    if (node.IsMap()) for (auto entry : node) makeFlow(entry.second);
}

// On one line. `quote`: how the value it replaces was quoted (0: only if it has to be).
std::string inlineText(const YAML::Node& value, const char quote = 0) {
    if (value.IsNull()) return "null";
    YAML::Emitter out;
    if (value.IsScalar()) {
        const auto& scalar = value.Scalar();
        const bool line = scalar.find_first_of("\r\n") == std::string::npos;
        if (quote == '"') out << YAML::DoubleQuoted;
        if (quote == '\'' && line) out << YAML::SingleQuoted;
        out << scalar;
    } else {
        auto copy = YAML::Clone(value);
        makeFlow(copy);
        out << copy;
    }
    std::string text = out.c_str();
    if (!out.good() || text.find('\n') != std::string::npos) throw Unsupported();
    return text;
}

// "key: value" as lines of a block map; a map is written out key by key below it.
void appendEntry(std::string& out, const std::string& key, const YAML::Node& value, const std::size_t indent,
                 const std::string_view eol) {
    out.append(indent, ' ').append(key).append(":");
    if (value.IsMap() && value.size() > 0) {
        out.append(eol);
        for (const auto& entry : value) appendEntry(out, entry.first.Scalar(), entry.second, indent + 2, eol);
        return;
    }
    if (!value.IsNull()) out.append(" ").append(inlineText(value));
    out.append(eol);
}

YAML::Node nested(const Path& path, const std::size_t from, const YAML::Node& value) {
    if (from == path.size()) return value;
    YAML::Node map(YAML::NodeType::Map);
    map[path[from]] = nested(path, from + 1, value);
    return map;
}

// ---- Edits -------------------------------------------------------------------------------------------------------

// One key of a block map: where it starts, its value, and the text it may reach to (the next key, or the map's end).
struct Entry {
    std::size_t key{};
    std::size_t limit{};
    YAML::Node value;
};

std::optional<Entry> findEntry(const std::string& text, const YAML::Node& map, const std::string& key,
                               const std::size_t limit) {
    std::optional<Entry> found;
    for (const auto& item : map) {
        const auto pos = position(item.first);
        if (!found) {
            if (item.first.IsScalar() && item.first.Scalar() == key) found = Entry{pos, limit, item.second};
        } else if (pos > found->key) {
            found->limit = std::min(found->limit, lineStart(text, pos));
        }
    }
    if (found && skipBlanks(text, lineStart(text, found->key)) != found->key) throw Unsupported();
    return found;
}

// Puts `value` where [from, to) was, on one line, and keeps the comment behind it in its column where there is room.
void substitute(std::string& text, const std::size_t from, const std::size_t to, const std::string& value) {
    const auto comment = skipBlanks(text, to);
    auto end = to;
    std::string padding;
    if (comment < lineStop(text, to) && text[comment] == '#') {
        const auto room = comment - from;
        padding.assign(room > value.size() ? room - value.size() : 1, ' ');
        end = comment;
    }
    text.replace(from, end - from, value + padding);
}

void removeLines(std::string& text, const std::size_t pos, const std::size_t limit) {
    const auto from = lineStart(text, pos);
    text.erase(from, contentEnd(text, pos, limit) - from);
}

// The items of a block list ("- a" lines): kept ones stay as they are, with their comments; only the others move.
void editItems(std::string& text, const Entry& entry, const YAML::Node& next) {
    struct Item {
        std::size_t from, to;
    };
    std::vector<Item> items;
    std::vector<YAML::Node> old;
    for (const auto& item : entry.value) old.push_back(item);
    std::string dash;
    for (std::size_t i = 0; i < old.size(); ++i) {
        const auto pos = position(old[i]);
        const auto from = lineStart(text, pos);
        const auto mark = skipBlanks(text, from);
        if (pos < entry.key || text[mark] != '-' || skipBlanks(text, mark + 1) != pos) throw Unsupported();
        if (i == 0) dash = text.substr(from, pos - from);
        const auto limit = i + 1 < old.size() ? lineStart(text, position(old[i + 1])) : entry.limit;
        items.push_back({from, contentEnd(text, pos, limit)});
    }

    // The longest list both have in common, so an added or removed item touches one line.
    const auto n = old.size(), m = next.size();
    std::vector common(n + 1, std::vector<std::size_t>(m + 1));
    for (auto i = n; i-- > 0;)
        for (auto j = m; j-- > 0;)
            common[i][j] = same(old[i], next[j]) ? common[i + 1][j + 1] + 1 : std::max(common[i + 1][j], common[i][j + 1]);

    const auto eol = newline(text);
    std::string out = text.substr(0, items.front().from);
    if (text[items.back().to - 1] != '\n') text += eol, items.back().to = text.size();
    std::size_t i = 0, j = 0, copied = items.front().from;
    while (i < n || j < m) {
        if (i < n && j < m && same(old[i], next[j])) {
            out += text.substr(copied, items[i].to - copied);
            copied = items[i++].to;
            ++j;
        } else if (i < n && (j == m || common[i + 1][j] >= common[i][j + 1])) {
            out += text.substr(copied, items[i].from - copied);
            copied = items[i++].to;
        } else {
            out.append(dash).append(inlineText(next[j++])).append(eol);
        }
    }
    text = out + text.substr(copied);
}

// Replaces an entry's value, whatever it is now.
void setValue(std::string& text, const Entry& entry, const YAML::Node& value) {
    const auto colon = afterColon(text, entry.key);
    if (entry.value.IsSequence() && entry.value.Style() != YAML::EmitterStyle::Flow && entry.value.size() > 0) {
        if (value.IsSequence() && value.size() > 0) return editItems(text, entry, value);
        for (std::size_t i = entry.value.size(); i-- > 0;)
            removeLines(text, position(entry.value[i]),
                        i + 1 < entry.value.size() ? lineStart(text, position(entry.value[i + 1])) : entry.limit);
        return setValue(text, {entry.key, entry.limit, YAML::Node(YAML::NodeType::Null)}, value);
    }

    // The value's own characters; for a key without a value, the place right behind its colon.
    auto from = skipBlanks(text, colon), to = from;
    char quote = 0;
    const bool empty = from >= lineStop(text, colon) || text[from] == '#';
    if (entry.value.IsNull()) {
        if (!empty) to = plainEnd(text, from);
    } else {
        from = position(entry.value);
        if (from < colon || std::string_view("&*!|>").contains(text[from])) throw Unsupported();
        if (entry.value.IsScalar()) {
            if (text[from] == '"' || text[from] == '\'') quote = text[from], to = quotedEnd(text, from);
            else to = plainEnd(text, from);
        } else if (entry.value.Style() == YAML::EmitterStyle::Flow) {
            to = flowEnd(text, from);
        } else {
            throw Unsupported();
        }
        // Whatever follows the value on its line has to be a comment, or it was more than one line.
        const auto rest = skipBlanks(text, to);
        if ((rest < lineStop(text, to) && text[rest] != '#') || contentEnd(text, to, entry.limit) != lineEnd(text, to))
            throw Unsupported();
    }

    if (value.IsMap() && value.size() > 0 && entry.value.size() == 0) {
        // "section: {}" or "section:" gets its first keys: they go below it.
        const auto eol = newline(text);
        if (to > from) text.erase(colon, to - colon);
        std::string lines;
        for (const auto& item : value)
            appendEntry(lines, item.first.Scalar(), item.second, entry.key - lineStart(text, entry.key) + 2, eol);
        const auto next = lineEnd(text, entry.key);
        if (text[next - 1] != '\n') lines = std::string(eol) + lines;
        text.insert(next, lines);
        return;
    }
    if (value.IsNull()) {
        if (entry.value.IsNull()) return;
        return substitute(text, colon, to, "");
    }
    if (entry.value.IsNull() && empty) {
        // Leave the blanks behind the colon to substitute(): they are the comment's padding.
        return substitute(text, colon, colon, " " + inlineText(value));
    }
    substitute(text, from, to, inlineText(value, quote));
}

// Adds path[depth..] to a block map, behind its last key and the comments that belong to it.
void addEntry(std::string& text, const YAML::Node& map, const std::size_t limit, const Path& path,
              const std::size_t depth, const YAML::Node& value) {
    std::size_t last = 0, indent = 0;
    for (const auto& item : map) {
        const auto pos = position(item.first);
        indent = pos - lineStart(text, pos);
        last = std::max(last, pos);
    }
    const auto eol = newline(text);
    auto where = text.size();
    if (depth > 0) {
        where = contentEnd(text, last, limit);
        for (auto line = where; line < limit; line = lineEnd(text, line)) {
            const auto first = skipBlanks(text, line);
            if (first >= text.size() || text[first] != '#' || first - line < indent) break;
            where = lineEnd(text, line);
        }
    }
    std::string lines;
    if (where > 0 && text[where - 1] != '\n') lines += eol;
    if (depth == 0 && where > 0) lines += eol;   // a new section stands apart
    appendEntry(lines, path[depth], nested(path, depth + 1, value), indent, eol);
    text.insert(where, lines);
}

// `text` parsed is `tree`.
void edit(std::string& text, const YAML::Node& tree, const Change& change) {
    const auto& path = change.path;
    YAML::Node map = tree;
    if (map.IsNull()) map.reset(YAML::Node(YAML::NodeType::Map));
    if (!map.IsMap() || map.Style() == YAML::EmitterStyle::Flow) throw Unsupported();

    auto limit = text.size();
    for (std::size_t depth = 0; depth < path.size(); ++depth) {
        const auto entry = findEntry(text, map, path[depth], limit);
        if (!entry) {
            if (change.value) addEntry(text, map, limit, path, depth, *change.value);
            return;
        }
        const bool block = entry->value.IsMap() && entry->value.size() > 0 &&
                           entry->value.Style() != YAML::EmitterStyle::Flow;
        if (depth + 1 == path.size()) {
            if (change.value && !block) return setValue(text, *entry, *change.value);
            if (!change.value) return removeLines(text, entry->key, entry->limit);
            throw Unsupported();
        }
        if (block) {
            if (position(entry->value) < entry->key) throw Unsupported();   // an alias: its text is somewhere else
            map.reset(entry->value);
            limit = entry->limit;
            continue;
        }
        // The parent is empty or written on one line ({a: b}): it is written again as a whole.
        if (!entry->value.IsNull() && !entry->value.IsMap()) throw Unsupported();
        auto parent = entry->value.IsMap() ? YAML::Clone(entry->value) : YAML::Node(YAML::NodeType::Map);
        put(parent, {{path.begin() + static_cast<Path::difference_type>(depth) + 1, path.end()}, change.value});
        return setValue(text, *entry, parent);
    }
}

// Sizes had other names once, and those count in 1024 (config_yaml.hpp).
std::vector<std::string> oldNames(const std::string& key) {
    if (key == "rotate_size") return {"rotate_max_size"};
    if (key == "max_total_size") return {"max_retained_logs_size"};
    return {key + "_bytes", key + "_mb"};
}

// A size that is changed gets the name of today where its old one is: in the same line, with its comment. The keys that were
// renamed or, where a file has both old names, removed.
std::vector<Path> renameOldSize(std::string& text, const YAML::Node& tree, const Path& path) {
    YAML::Node map = tree;
    auto limit = text.size();
    for (std::size_t depth = 0; depth + 1 < path.size(); ++depth) {
        if (!map.IsMap() || map.Style() == YAML::EmitterStyle::Flow) return {};
        const auto entry = findEntry(text, map, path[depth], limit);
        if (!entry) return {};
        map.reset(entry->value);
        limit = entry->limit;
    }
    if (!map.IsMap() || map.Style() == YAML::EmitterStyle::Flow || at(map, {path.back()})) return {};
    std::vector<Path> gone;
    std::vector<Entry> found;
    for (const auto& name : oldNames(path.back()))
        if (const auto entry = findEntry(text, map, name, limit)) {
            if (!entry->value.IsScalar()) throw Unsupported();
            found.push_back(*entry);
            gone.push_back(path);
            gone.back().back() = name;
        }
    if (found.empty()) return {};
    const auto rename = [&] {
        const auto end = [&](const std::size_t pos) {
            return text[pos] == '"' || text[pos] == '\'' ? quotedEnd(text, pos) : plainEnd(text, pos);
        };
        const auto key = found.front().key;
        const auto was = text[key] == '"' || text[key] == '\'' ? quotedEnd(text, key) - key : gone.front().back().size();
        const auto value = end(position(found.front().value));
        if (const auto comment = skipBlanks(text, value); comment < lineStop(text, value) && was > path.back().size())
            text.insert(value, was - path.back().size(), ' ');   // the comment keeps its column
        text.replace(key, was, path.back());
    };
    // From the bottom up, so that what is still to be done stays where it was found.
    if (found.size() > 1 && found[1].key > found[0].key) removeLines(text, found[1].key, found[1].limit);
    rename();
    if (found.size() > 1 && found[1].key < found[0].key) removeLines(text, found[1].key, found[1].limit);
    return gone;
}

bool within(const Path& inner, const Path& outer) {
    return inner.size() >= outer.size() && std::equal(outer.begin(), outer.end(), inner.begin());
}

// Exactly the wanted value changed: it is there, and nothing outside it is different.
bool madeOnly(const Change& wanted, const YAML::Node& before, const YAML::Node& after) {
    if (!same(at(after, wanted.path), wanted.value)) return false;
    return std::ranges::all_of(changes(before, after), [&](const Change& made) {
        if (within(made.path, wanted.path)) return true;
        // A section that was missing or empty and now holds the new key, or the other way round.
        if (!within(wanted.path, made.path)) return false;
        const auto was = at(before, made.path);
        return !was || was->IsNull() || (was->IsMap() && was->size() <= 1);
    });
}

// ---- The write ---------------------------------------------------------------------------------------------------

void (*writeHook)(int) = nullptr;

struct Fd {
    int fd;
    explicit Fd(const int fd_) : fd(fd_) {}
    ~Fd() { if (fd >= 0) ::close(fd); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};

std::string reason() { return std::strerror(errno); }

bool writeAt(const int fd, const std::string_view data, off_t offset) {
    std::size_t done = 0;
    while (done < data.size()) {
        const auto n = ::pwrite(fd, data.data() + done, data.size() - done, offset + static_cast<off_t>(done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += static_cast<std::size_t>(n);
    }
    return true;
}

bool settle(const int fd, const std::string& text) {
    return writeAt(fd, text, 0) && ::ftruncate(fd, static_cast<off_t>(text.size())) == 0 &&
           platform::durable::sync(fd) == 0;
}

void syncDirectory(const fs::path& dir) {
    if (const Fd fd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)); fd.fd >= 0)
        (void)platform::durable::sync(fd.fd);
}

constexpr std::string_view kJournal = "vaulthalla config.yaml save 1";

// `text` as a whole new file, or nothing: written aside and renamed. Why it failed, or empty.
std::string writeWhole(const fs::path& target, const std::string& text, const mode_t mode) {
    const auto aside = target.string() + ".new";
    (void)::unlink(aside.c_str());
    std::string why;
    {
        const Fd fd(::open(aside.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode));
        if (fd.fd < 0 || !settle(fd.fd, text)) why = reason();
    }
    if (why.empty() && ::rename(aside.c_str(), target.c_str()) != 0) why = reason();
    if (!why.empty()) (void)::unlink(aside.c_str());
    else syncDirectory(target.parent_path());
    return why;
}

// The journal: a line naming the lengths, then the file's path and both texts.
void writeJournal(const fs::path& journal, const fs::path& file, const std::string& was, const std::string& now) {
    std::error_code ec;
    fs::create_directories(journal.parent_path(), ec);
    const auto name = file.string();
    const auto why = writeWhole(journal,
                                std::string(kJournal) + " " + std::to_string(name.size()) + " " +
                                    std::to_string(was.size()) + " " + std::to_string(now.size()) + "\n" + name + was + now,
                                0600);
    if (!why.empty())
        throw SaveError("The setting was not saved: " + journal.parent_path().string() + " can't be written (" + why +
                        ").");
}

void dropJournal(const fs::path& journal) {
    if (::unlink(journal.c_str()) == 0) syncDirectory(journal.parent_path());
}

struct Journal {
    std::string file, was, now;
};

std::optional<Journal> readJournal(const fs::path& journal) {
    const auto text = read(journal);
    const auto line = text.find('\n');
    if (line == std::string::npos || !text.starts_with(kJournal)) return std::nullopt;
    std::size_t sizes[3]{};
    const char *p = text.data() + kJournal.size(), *const end = text.data() + line;
    for (auto& size : sizes) {
        if (p == end || *p != ' ') return std::nullopt;
        const auto [next, ec] = std::from_chars(p + 1, end, size);
        if (ec != std::errc{} || size > text.size()) return std::nullopt;
        p = next;
    }
    if (p != end || text.size() != line + 1 + sizes[0] + sizes[1] + sizes[2]) return std::nullopt;
    return Journal{text.substr(line + 1, sizes[0]), text.substr(line + 1 + sizes[0], sizes[1]),
                   text.substr(line + 1 + sizes[0] + sizes[1], sizes[2])};
}

// Whether `text` is what a cut-off write of `now` over `was` can leave: each disk sector comes from one or the other (or
// is zeros, where the file grew), and one sector may change over where the shorter text ends, because what lies beyond
// is written separately. Text that is neither was put there by somebody.
bool cutOff(const std::string_view text, const std::string_view was, const std::string_view now) {
    constexpr std::size_t kSector = 512;
    const auto shared = std::min(was.size(), now.size());
    if (text.size() < shared || text.size() > std::max(was.size(), now.size())) return false;
    for (std::size_t i = 0; i < text.size();) {
        const auto sector = (i / kSector + 1) * kSector;
        const auto end = std::min(text.size(), i < shared ? std::min(sector, shared) : sector);
        const auto part = text.substr(i, end - i);
        const auto from = [&](const std::string_view whole) { return i < whole.size() && whole.substr(i, part.size()) == part; };
        if (!from(was) && !from(now) && part.find_first_not_of('\0') != std::string_view::npos) return false;
        i = end;
    }
    return true;
}

}

std::string Change::name() const { return dotted(path); }

bool same(const std::optional<YAML::Node>& a, const std::optional<YAML::Node>& b) {
    if (!a || !b) return !a && !b;
    if (a->Type() != b->Type() || a->size() != b->size()) return false;
    if (a->IsScalar()) return a->Scalar() == b->Scalar();
    if (a->IsSequence()) {
        for (std::size_t i = 0; i < a->size(); ++i)
            if (!same((*a)[i], (*b)[i])) return false;
    }
    if (a->IsMap()) {
        for (const auto& entry : *a)
            if (!same(entry.second, at(*b, {entry.first.Scalar()}))) return false;
    }
    return true;
}

std::optional<YAML::Node> at(const YAML::Node& root, const Path& path) {
    YAML::Node node = root;
    for (const auto& key : path) {
        if (!node.IsMap()) return std::nullopt;
        const auto child = std::as_const(node)[key];   // const: a lookup must not add the key
        if (!child) return std::nullopt;
        node.reset(child);
    }
    return node;
}

void put(YAML::Node& root, const Change& change) {
    auto node = root;
    for (std::size_t i = 0; i + 1 < change.path.size(); ++i) {
        if (!change.value && !std::as_const(node)[change.path[i]]) return;
        node.reset(node[change.path[i]]);
    }
    if (change.value) node[change.path.back()] = YAML::Clone(*change.value);
    else node.remove(change.path.back());
}

std::vector<Change> changes(const YAML::Node& from, const YAML::Node& to) {
    std::vector<Change> out;
    const auto walk = [&out](const auto& self, const YAML::Node& a, const YAML::Node& b, const Path& path) -> void {
        const auto child = [&path](const YAML::Node& key) {
            auto next = path;
            next.push_back(key.Scalar());
            return next;
        };
        for (const auto& entry : b) {
            const auto was = at(a, {entry.first.Scalar()});
            if (same(was, entry.second)) continue;
            if (was && was->IsMap() && entry.second.IsMap()) self(self, *was, entry.second, child(entry.first));
            else out.push_back({child(entry.first), entry.second});
        }
        for (const auto& entry : a)
            if (!at(b, {entry.first.Scalar()})) out.push_back({child(entry.first), std::nullopt});
    };
    if (to.IsMap()) walk(walk, from.IsMap() ? from : YAML::Node(YAML::NodeType::Map), to, {});
    return out;
}

std::string apply(const std::string& text, const std::vector<Change>& changes) {
    constexpr std::string_view kBom = "\xEF\xBB\xBF";
    const bool bom = text.starts_with(kBom);
    auto out = bom ? text.substr(kBom.size()) : text;
    YAML::Node tree = YAML::Load(out);
    for (const auto& change : changes) {
        bool ok = false;
        try {
            if (const auto gone = change.value ? renameOldSize(out, tree, change.path) : std::vector<Path>{}; !gone.empty()) {
                const auto renamed = YAML::Load(out);
                if (!std::ranges::all_of(file::changes(tree, renamed), [&](const Change& made) {
                        return made.path == change.path || std::ranges::contains(gone, made.path);
                    }))
                    throw Unsupported();
                tree.reset(renamed);
            }
            edit(out, tree, change);
            const auto after = YAML::Load(out);
            ok = madeOnly(change, tree, after);
            tree.reset(after);
        } catch (const Unsupported&) {
        } catch (const YAML::Exception&) {
        }
        if (!ok)
            throw SaveError("The setting was not saved: config.yaml writes " + change.name() + " in a way the server "
                            "can't change without touching the rest of the file. Change it in the file and restart the "
                            "server.");
    }
    return bom ? std::string(kBom) + out : out;
}

std::string read(const fs::path& file) {
    const Fd fd(::open(file.c_str(), O_RDONLY | O_CLOEXEC));
    if (fd.fd < 0) throw SaveError(file.string() + " can't be read (" + reason() + ").");
    std::string text;
    char buffer[16384];
    for (;;) {
        const auto n = ::read(fd.fd, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) throw SaveError(file.string() + " can't be read (" + reason() + ").");
        if (n == 0) return text;
        text.append(buffer, static_cast<std::size_t>(n));
    }
}

void setWriteHookForTesting(void (*hook)(int)) { writeHook = hook; }

void replace(const fs::path& file, const std::string& was, const std::string& now, const fs::path& journal) {
    const Fd fd(::open(file.c_str(), O_RDWR | O_CLOEXEC));
    if (fd.fd < 0)
        throw SaveError("The setting was not saved: the server may not write " + file.string() + " (" + reason() +
                        "). Change it in the file and restart the server.");
    writeJournal(journal, file, was, now);
    if (read(file) != was) {
        dropJournal(journal);
        throw SaveError("The setting was not saved: somebody changed config.yaml at the same moment. Try again.");
    }

    const auto step = [](const int n) { if (writeHook) writeHook(n); };
    const auto shared = std::min(was.size(), now.size());
    bool ok = true;
    // What the file grows by comes first: if the disk is full, that is where it shows, and nothing is overwritten yet.
    step(1);
    ok = writeAt(fd.fd, std::string_view(now).substr(shared), static_cast<off_t>(shared));
    if (ok) {
        step(2);
        ok = writeAt(fd.fd, std::string_view(now).substr(0, shared), 0);
    }
    if (ok) {
        step(3);
        ok = ::ftruncate(fd.fd, static_cast<off_t>(now.size())) == 0 && platform::durable::sync(fd.fd) == 0;
    }
    if (ok) return dropJournal(journal);

    const auto why = reason();
    if (settle(fd.fd, was)) {
        dropJournal(journal);
        throw SaveError("The setting was not saved: config.yaml can't be written (" + why + "). The file is as it was.");
    }
    throw SaveError("The setting was not saved: config.yaml can't be written (" + why + "). The server puts the file "
                    "back as it was when it starts next.");
}

void create(const fs::path& file, const std::string& text) {
    if (const auto why = writeWhole(file, text, 0640); !why.empty())
        throw SaveError("The setting was not saved: " + file.string() + " is missing and can't be created (" + why + ").");
}

bool recover(const fs::path& file, const fs::path& journal) {
    std::error_code ec;
    if (!fs::exists(journal, ec)) return false;
    const auto saved = readJournal(journal);
    if (!saved || saved->file != file.string()) {
        dropJournal(journal);
        return false;
    }
    const auto text = read(file);
    if (text == saved->was || text == saved->now || !cutOff(text, saved->was, saved->now)) {
        dropJournal(journal);
        return false;
    }
    const Fd fd(::open(file.c_str(), O_RDWR | O_CLOEXEC));
    if (fd.fd < 0 || !settle(fd.fd, saved->was))
        throw SaveError(file.string() + " was cut off while a setting was saved and can't be repaired (" + reason() +
                        "). The text it had before is in " + journal.string() + ".");
    dropJournal(journal);
    return true;
}

}
