#pragma once

#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace vh::crypto::encryptors {

class GPG {
public:
    // Encrypts `payload` to `recipient` in the keyring gpg uses here. Returns a plain warning per matching key that
    // encrypts with a classical (not post-quantum) algorithm (crypto/openpgp classicalWarnings), also logged; the
    // export is never refused for it.
    [[nodiscard]] static std::vector<std::string> encryptToFile(const nlohmann::json& payload,
                                                                const std::string& recipient,
                                                                const std::string& outputPath,
                                                                bool armor = true);
};

}
