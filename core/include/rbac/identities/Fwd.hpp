#pragma once

// Forward declarations for the identity models. Declarations only: include the defining header to use a type.

namespace vh::rbac::identities {
    class User;
    class Group;
    struct UserState;
    struct GroupState;
    struct GroupMember;
    struct AuthzView;
}

// The host's publisher, the one writer of a canonical model's state (User and Group befriend it).
namespace vh::identities {
    class Manager;
}
