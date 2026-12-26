#pragma once

// Forward declarations for the vault subsystem. Declarations only: include the defining header to use a type.

namespace vh::vault {
    class EncryptionManager;
    class RetentionService;
    class FormatConversionService;
    class LayoutMigrationService;
    class RemoteAttachService;
}

namespace vh::vault::local_space {
    struct Stuck;
}

namespace vh::vault::facts {
    struct Facts;
    class Hash;
}

namespace vh::vault::model {
    struct Vault;
    struct S3Vault;
    struct RemoteRef;
    struct VaultRemote;
    struct APIKey;
    struct Key;
    enum class VaultType;
    struct Deletion;
    enum class DeletionState;
    enum class StorageLayout;
    enum class RemoteState;
}
