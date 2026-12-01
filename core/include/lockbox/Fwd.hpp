#pragma once

#include <cstdint>

// Forward declarations for Lockbox (design/core/lockbox.md). Declarations only: include the defining header to use a
// type.

namespace vh::lockbox {
    enum class State : uint8_t;
    enum class OpenerKind : uint8_t;
    struct Lockbox;
    struct NewLockbox;
    struct SealInput;
    struct TemplateInfo;
    struct Caller;
    struct AuditEvent;
    class Store;
    class Authorizer;
    class SealedStore;
    class Observer;
    class AuditSink;
    class Manager;
}
