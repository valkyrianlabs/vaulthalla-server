#include "aws/Overview.hpp"

#include "aws/Identity.hpp"
#include "config/Registry.hpp"
#include "db/query/vault/APIKey.hpp"
#include "vault/model/APIKey.hpp"

#include <algorithm>
#include <exception>

namespace vh::aws {

namespace {

std::string keyLabel(const vault::model::APIKey& key) { return "API key '" + key.name + "'"; }

bool sesInUse() {
    const auto& email = config::Registry::get().email;
    return email.enabled && email.provider == config::EmailProviderKind::Ses;
}

}

std::vector<Configured> configured() {
    std::vector<Configured> out;
    for (const auto& key : db::query::vault::APIKey::listAPIKeys())
        if (key && key->rolesAnywhere() && key->roles_anywhere) out.push_back({keyLabel(*key), *key->roles_anywhere});
    const auto& ses = config::Registry::get().email.ses;
    if (ses.auth == AuthMode::RolesAnywhere && ses.roles_anywhere)
        out.push_back({kEmailLabel, emailRolesAnywhere(*ses.roles_anywhere)});
    return out;
}

Overview overview() {
    Overview out{.now = vl::sigv4::Clock::now()};
    bool managed = false;
    for (const auto& [label, config] : configured()) {
        if (auto status = sessions().statusOf(config); status && !status->error.empty())
            out.failing.push_back(std::move(*status));
        if (config.source == CertificateSource::Managed) {
            managed = true;
            continue;
        }
        try {
            out.files.push_back({label, config.certificate_path, loadIdentityFiles(config).notAfter()});
        } catch (const std::exception&) {   // the next session's failure says what is wrong with the files
            continue;
        }
    }
    if (managed) out.authority = authority::find(authority::State::Active);
    for (const auto& key : db::query::vault::APIKey::listAPIKeys())
        if (key && key->provider == vault::model::S3Provider::AWS && !key->rolesAnywhere() && !key->cloudIssued())
            out.access_keys.push_back({keyLabel(*key), "vh aws setup " + std::to_string(key->id)});
    if (sesInUse() && config::Registry::get().email.ses.auth == AuthMode::AccessKey)
        out.access_keys.push_back({kEmailLabel, "vh aws setup --email"});
    return out;
}

}
