#pragma once

#include "crypto/secrets/KeyProvider.hpp"

// What each data-wrapping master secret protects, for KeyProvider::initGuarded (#326). Every row counted here is
// encrypted with the slot's secret; a fresh secret could never decrypt it.
//   vault_master: vault key versions (vault_keys, vault_keys_trashed) and keys retained for deleted vaults
//                 (vault_deletion_key)
//   ak_master:    provider API key secrets (api_keys) and the private key of this node's AWS authority (aws_authorities)
//   s3gw_master:  S3 gateway credential secrets (s3_gateway_credentials)
//   master:       internal_secrets: the MFA keys, the share-token pepper, email provider credentials (#393). The JWT
//                 secret doesn't count (it regenerates: everyone signs in again), nor the plaintext pre-#322 pepper row
//   mfa_seal:     sealed TOTP seeds (totp_factors), an internal secret (Manager::sealedKey, #356)
//   mfa_pepper:   recovery code hashes (recovery_codes), an internal secret (Manager::sealedKey, #356)
// vault_master, ak_master and s3gw_master rotate by a staged rewrap (crypto/secrets/Rewrap.hpp), never by regeneration.
// Other slots: master wraps internal_secrets (the JWT secret, the MFA keys, the share-token pepper, email credentials),
// so it is never regenerated over them either (#393); the JWT secret inside it rotates on its own (`vh secret jwt rotate`: sessions sign
// in again). key_attest regenerates (old public keys stay on record), device_tls rotates by regeneration (`vh secret
// device-identity rotate`: devices are revoked and pair again), psql is set from the installer.
namespace vh::crypto::secrets::dependents {

[[nodiscard]] DependentsCheck vaultMaster();
[[nodiscard]] DependentsCheck apiKeyMaster();
[[nodiscard]] DependentsCheck gatewayMaster();
[[nodiscard]] DependentsCheck internalSecrets();
[[nodiscard]] DependentsCheck mfaSeal();
[[nodiscard]] DependentsCheck mfaPepper();

}
