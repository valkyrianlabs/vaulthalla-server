#pragma once

// Forward declarations for the storage subsystem. Declarations only: include the defining header to use a type.

namespace vh::storage {
    struct Engine;
    class CloudEngine;
    class Remote;
    class Manager;
    class PlaintextReader;
    class ContentChecksum;
}

namespace vh::storage::s3 {
    class Controller;
}
