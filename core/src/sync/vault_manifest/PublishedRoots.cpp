#include "sync/vault_manifest/PublishedRoots.hpp"

#include "log/Registry.hpp"
#include "platform/Durable.hpp"

#include <vl/vaultfmt/manifest/Objects.hpp>

#include <fmt/format.h>
#include <paths.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <vector>

namespace vh::sync::vault_manifest::published_roots {

namespace published_roots_detail {

constexpr std::string_view kSending = "sending ";
constexpr std::string_view kSent = "sent ";
// A file over the first size is cut to its last lines.
constexpr std::uintmax_t kMaxBytes = 64 * 1024;
constexpr std::size_t kKeepLines = 256;

std::mutex& fileMutex() {
    static std::mutex m;
    return m;
}

class Descriptor {
public:
    explicit Descriptor(const int fd) : fd_(fd) {
        if (fd_ < 0) throw std::system_error(errno, std::generic_category());
    }
    ~Descriptor() { ::close(fd_); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;

    void write(const std::string_view text) const {
        for (std::size_t done = 0; done < text.size();) {
            const auto n = ::write(fd_, text.data() + done, text.size() - done);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) throw std::system_error(errno, std::generic_category());
            done += static_cast<std::size_t>(n);
        }
    }
    void sync() const {
        if (platform::durable::sync(fd_) != 0) throw std::system_error(errno, std::generic_category());
    }

private:
    int fd_;
};

void syncDirectory(const std::filesystem::path& directory) {
    Descriptor(::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)).sync();
}

std::vector<std::string> linesOf(const std::filesystem::path& file) {
    std::vector<std::string> out;
    std::ifstream in(file);
    for (std::string line; std::getline(in, line);) out.push_back(line);
    return out;
}

// False after a write that was cut short: what follows must not become part of that line.
bool endsWithALine(const std::filesystem::path& file) {
    std::ifstream in(file, std::ios::binary | std::ios::ate);
    if (!in || in.tellg() <= 0) return true;
    in.seekg(-1, std::ios::end);
    return in.get() == '\n';
}

void shorten(const std::filesystem::path& file) {
    const auto lines = linesOf(file);
    std::string kept;
    for (auto i = lines.size() > kKeepLines ? lines.size() - kKeepLines : 0; i < lines.size(); ++i) kept += lines[i] + "\n";
    auto next = file;
    next += ".new";
    {
        const Descriptor out(::open(next.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0640));
        out.write(kept);
        out.sync();
    }
    std::filesystem::rename(next, file);
    syncDirectory(file.parent_path());
}

void append(const vault::model::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vault, const std::string_view what,
            const std::string& rootSha256) {
    const auto file = fileOf(remote, vault);
    const auto line = std::string(what) + rootSha256;
    std::scoped_lock lock(fileMutex());
    try {
        const bool fresh = !std::filesystem::exists(file);
        if (fresh) {
            std::filesystem::create_directories(file.parent_path());
            std::filesystem::permissions(file.parent_path(), std::filesystem::perms::owner_all |
                                                                 std::filesystem::perms::group_read |
                                                                 std::filesystem::perms::group_exec);
        } else {
            // A root is published once. Recording it again (its version id was missing) says nothing about the order.
            if (std::ranges::contains(linesOf(file), line)) return;
            if (std::filesystem::file_size(file) > kMaxBytes) shorten(file);
        }
        {
            const Descriptor out(::open(file.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0640));
            out.write((endsWithALine(file) ? "" : "\n") + line + "\n");
            out.sync();
        }
        if (fresh) syncDirectory(file.parent_path());
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[published_roots] Vault {}: {} was not written ({}). If this server is ever restored from a "
                                    "backup, it will have to ask whether the bucket's newer state is its own",
                                    remote.vault_id, file.string(), e.what());
    }
}

}

std::filesystem::path fileOf(const vault::model::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vault) {
    return paths::getLogPath() / "published-roots" / fmt::format("{}-{}", vl::vaultfmt::manifest::uidText(vault), remote.id);
}

void noteSending(const vault::model::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vault, const std::string& rootSha256) {
    published_roots_detail::append(remote, vault, published_roots_detail::kSending, rootSha256);
}

void noteSent(const vault::model::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vault, const std::string& rootSha256) {
    published_roots_detail::append(remote, vault, published_roots_detail::kSent, rootSha256);
}

Standing standingOf(const vault::model::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vault,
                    const std::string& rootSha256) {
    namespace d = published_roots_detail;
    std::scoped_lock lock(d::fileMutex());
    auto standing = Standing::Unknown;
    for (const std::string_view line : d::linesOf(fileOf(remote, vault))) {
        const bool sent = line.starts_with(d::kSent);
        if (!sent && !line.starts_with(d::kSending)) continue;   // a line cut short by a power loss
        if (line.substr(sent ? d::kSent.size() : d::kSending.size()) == rootSha256) standing = Standing::Newest;
        // One that was about to be sent may never have arrived, so it passes nothing.
        else if (sent && standing == Standing::Newest) standing = Standing::Passed;
    }
    return standing;
}

}
