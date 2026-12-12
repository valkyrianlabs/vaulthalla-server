#pragma once

// Forward declarations for linked servers (design/peers/link.md). Declarations only: include the defining header to
// use a type.

namespace vh::peer {
    struct Card;
    struct Endpoint;
    struct Record;
    struct Principal;
    class Pairing;
    class LinkService;
    namespace prices {
        struct Request;
        struct Selection;
    }
}
