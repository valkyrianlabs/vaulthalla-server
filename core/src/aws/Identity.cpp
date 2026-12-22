#include "aws/Identity.hpp"

#include "aws/Authority.hpp"

#include <fmt/format.h>
#include <vl/keykit/secret.hpp>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace vh::aws {

namespace {

constexpr std::size_t kLargestPem = 64UL * 1024;

struct Descriptor {
    int fd;
    ~Descriptor() {
        if (fd >= 0) ::close(fd);
    }
};

// PEM text wiped when it leaves scope.
struct PemText {
    std::string text;
    PemText() = default;
    ~PemText() { vl::keykit::wipe(text); }
    PemText(const PemText&) = delete;
    PemText& operator=(const PemText&) = delete;
};

// The checks are on the opened file, so what is checked is what is read.
void readPrivateFile(const std::string& path, const char* what, PemText& out) {
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK)};
    if (file.fd < 0) throw std::runtime_error(fmt::format("the {} {} cannot be opened: {}", what, path, std::strerror(errno)));
    struct stat st{};
    if (::fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode))
        throw std::runtime_error(fmt::format("the {} {} is not a regular file", what, path));
    if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0)
        throw std::runtime_error(fmt::format("the {} {} is open to other users (mode {:03o}); make it private to the "
                                             "account Vaulthalla runs as: chmod 600 {}",
                                             what, path, static_cast<unsigned int>(st.st_mode & 0777), path));
    if (st.st_size <= 0 || static_cast<std::size_t>(st.st_size) > kLargestPem)
        throw std::runtime_error(fmt::format("the {} {} is empty or too large to be a PEM file", what, path));
    out.text.resize(static_cast<std::size_t>(st.st_size));
    std::size_t have = 0;
    while (have < out.text.size()) {
        const auto n = ::read(file.fd, out.text.data() + have, out.text.size() - have);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        have += static_cast<std::size_t>(n);
    }
    if (have != out.text.size()) throw std::runtime_error(fmt::format("the {} {} could not be read", what, path));
}

}

vl::sigv4::x509::Identity loadIdentityFiles(const RolesAnywhere& config) {
    PemText certificate, key, chain;
    readPrivateFile(config.certificate_path, "certificate", certificate);
    readPrivateFile(config.private_key_path, "private key", key);
    if (!config.chain_path.empty()) readPrivateFile(config.chain_path, "certificate chain", chain);
    auto identity = vl::sigv4::x509::Identity::load(
        {.certificate = certificate.text, .private_key = key.text, .chain = chain.text});
    if (!identity) throw std::runtime_error(fmt::format("{}: {}", config.certificate_path, identity.error().message));
    return std::move(*identity);
}

vl::sigv4::x509::Identity loadIdentity(const RolesAnywhere& config, const vl::sigv4::TimePoint now) {
    if (config.source == CertificateSource::Files) return loadIdentityFiles(config);
    return authority::issue(authority::State::Active, config.subject, now);
}

}
