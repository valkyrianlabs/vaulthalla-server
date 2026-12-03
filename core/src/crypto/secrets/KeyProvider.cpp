#include "crypto/secrets/KeyProvider.hpp"
#include "platform/Sealer.hpp"
#include "config/Registry.hpp"
#include "log/Registry.hpp"

#include <paths.h>
#include <algorithm>
#include <atomic>
#include <stdexcept>
#include <utility>

namespace vh::crypto::secrets {

namespace {

std::atomic<KeyProvider::UnsealHook> unsealHook{nullptr};
std::atomic<const char*> postureOverride{nullptr};

std::filesystem::path resolveSealedDir(const std::string& key) {
    return paths::getBackingPath() / (".sealed_" + key + ".blob");
}

}

KeyProvider::KeyProvider(const std::string& name)
    : name_(name), sealedDir_(resolveSealedDir(name)) {
}

void KeyProvider::init(const std::span<const uint8_t> initial) {
    requirePosture();
    platform::sealer::recover(sealedDir_, name_);  // an interrupted reseal (#351)
    if (platform::sealer::present(sealedDir_, name_)) {
        unsealStored();
        return;
    }
    sealAndKeep(initial.empty() ? vl::keykit::SecretBytes{} : vl::keykit::SecretBytes(initial));
}

void KeyProvider::initGuarded(const DependentsCheck& dependents) {
    requirePosture();
    platform::sealer::recover(sealedDir_, name_);  // an interrupted reseal (#351)
    if (platform::sealer::present(sealedDir_, name_)) {
        unsealStored();
        return;
    }
    if (dependents) {
        if (const auto what = dependents())
            throw MasterSecretLost(
                "The sealed master secret '" + name_ + "' is missing (" + sealedDir_.string() + "), but " + *what +
                " in the database are encrypted with it. Refusing to create a new one: that would make them "
                "permanently undecryptable. Restore the state directory from backup (with the same TPM or Secure "
                "Enclave), or restore the vault keys from their backups (`vh vault keys import`) and the internal "
                "secrets with `vh secret` (docs: vaults/secrets-and-key-export).");
    }
    sealAndKeep({});
}

void KeyProvider::updateMasterKey(const std::span<const uint8_t> newMasterKey) {
    sealAndKeep(newMasterKey.empty() ? vl::keykit::SecretBytes{} : vl::keykit::SecretBytes(newMasterKey));
}

void KeyProvider::setUnsealHookForTesting(const UnsealHook hook) noexcept { unsealHook.store(hook); }

bool KeyProvider::sealedExists() const {
    return platform::sealer::complete(sealedDir_, name_);
}

void KeyProvider::destroySealed() {
    std::error_code ec;
    std::filesystem::remove_all(sealedDir_, ec);
    if (ec) throw std::filesystem::filesystem_error("deleting the sealed secret '" + name_ + "'", sealedDir_, ec);
    master_ = vl::keykit::SecretBytes{};
}

std::string_view KeyProvider::backend() noexcept { return platform::sealer::backend(); }

std::string_view KeyProvider::posture() noexcept {
    if (const auto* forced = postureOverride.load()) return forced;
    return platform::sealer::posture();
}

void KeyProvider::setPostureForTesting(const char* posture) noexcept { postureOverride.store(posture); }

platform::sealer::Policy KeyProvider::policy() const {
    if (!platform::sealer::complete(sealedDir_, name_)) return platform::sealer::Policy::None;
    return platform::sealer::policyOf(sealedDir_, name_);
}

platform::sealer::ResealResult KeyProvider::reseal(const platform::sealer::Policy to) {
    requirePosture();
    return platform::sealer::reseal(sealedDir_, name_, to);
}

platform::sealer::Policy KeyProvider::configuredPolicy() {
    if (!platform::sealer::policySupported()) return platform::sealer::Policy::None;
    return platform::sealer::parsePolicy(config::Registry::get().secrets.tpm_pcr_policy)
        .value_or(platform::sealer::Policy::None);
}

std::vector<std::string> KeyProvider::sealedNames() {
    std::vector<std::string> out;
    std::error_code ec;
    constexpr std::string_view prefix = ".sealed_", suffix = ".blob";
    for (const auto& entry : std::filesystem::directory_iterator(paths::getBackingPath(), ec)) {
        const auto file = entry.path().filename().string();
        if (!entry.is_directory(ec) || file.size() <= prefix.size() + suffix.size() || !file.starts_with(prefix) ||
            !file.ends_with(suffix))
            continue;
        out.push_back(file.substr(prefix.size(), file.size() - prefix.size() - suffix.size()));
    }
    std::ranges::sort(out);
    return out;
}

std::size_t KeyProvider::restrictSealedAccess() noexcept {
    namespace fs = std::filesystem;
    constexpr auto shared = fs::perms::group_all | fs::perms::others_all;
    std::size_t changed = 0;
    try {
        // Only what lstat says is a directory or a regular file: a symlink is never followed.
        const auto restrict = [&](const fs::path& p, const fs::file_status st) {
            if ((st.permissions() & shared) == fs::perms::none) return;
            std::error_code ec;
            fs::permissions(p, shared, fs::perm_options::remove, ec);
            if (ec) log::Registry::crypto()->warn("[KeyProvider] could not restrict {}: {}", p.string(), ec.message());
            else ++changed;
        };
        for (const auto& name : sealedNames()) {
            const auto dir = resolveSealedDir(name);
            std::error_code ec;
            const auto dirStatus = fs::symlink_status(dir, ec);
            if (ec || dirStatus.type() != fs::file_type::directory) continue;
            restrict(dir, dirStatus);
            for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
                std::error_code fec;
                const auto st = it->symlink_status(fec);
                if (!fec && st.type() == fs::file_type::regular) restrict(it->path(), st);
            }
            if (ec) log::Registry::crypto()->warn("[KeyProvider] could not list {}: {}", dir.string(), ec.message());
        }
        if (changed)
            log::Registry::crypto()->info("[KeyProvider] restricted {} sealed secret path(s) to the service account",
                                          changed);
    } catch (const std::exception& e) {
        try {
            log::Registry::crypto()->warn("[KeyProvider] restricting sealed secret permissions stopped: {}", e.what());
        } catch (...) {}
    }
    return changed;
}

void KeyProvider::requirePosture() {
    if (!config::Registry::get().secrets.require_hardware) return;
    if (const auto p = posture(); p != "hardware")
        throw std::runtime_error("secrets.require_hardware is set, but sealed secrets on this host are protected by '" +
                                 std::string(p) + "' sealing (" + std::string(backend()) +
                                 "), not hardware. Use a host with a hardware TPM (Linux) or the Secure Enclave "
                                 "(macOS), or turn the setting off.");
}

vl::keykit::SecretBytes KeyProvider::generateMasterSecret(const std::size_t bytes) {
    if (bytes == 0) throw std::invalid_argument("master secret size must be > 0");
    return vl::keykit::SecretBytes::random(bytes);
}

void KeyProvider::unsealStored() {
    // The sealer hands the secret back in a plain vector: it is wiped here on every path, a throw included, and
    // only the locked copy is kept.
    const WipedKeyCopy unsealed(platform::sealer::unseal(sealedDir_, name_));
    if (const auto hook = unsealHook.load()) hook(unsealed.bytes);
    master_ = vl::keykit::SecretBytes(unsealed.bytes);
}

void KeyProvider::sealAndKeep(vl::keykit::SecretBytes candidate) {
    if (candidate.empty()) candidate = generateMasterSecret();
    platform::sealer::seal(sealedDir_, name_, candidate.bytes(), configuredPolicy());
    master_ = std::move(candidate);
}

} // namespace vh::crypto::secrets
