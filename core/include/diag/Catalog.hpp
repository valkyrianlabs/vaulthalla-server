#pragma once

#include "diag/Reason.hpp"

#include <span>
#include <string_view>

// Every failure code: its id, its words for people, its cause and where the docs tell about it. One place for the server, `vh`
// and the console, which shows what the server sends.
namespace vh::diag {

struct CodeEntry {
    Code code{};
    std::string_view id;
    std::string_view words;        // a sentence, which names nothing of this server
    Cause cause{};
    bool retryable{};              // whether trying again can help without anybody doing something
    std::string_view docs;         // the heading in docs/admin/failure-codes.md that lists it
};

[[nodiscard]] std::span<const CodeEntry> catalog();   // in the order of Code
[[nodiscard]] const CodeEntry& entryOf(Code code);

struct Named {
    std::string_view id;
    std::string_view words;
};
[[nodiscard]] const Named& named(Stage stage);   // {"listing", "listing the bucket"}: after "while"
[[nodiscard]] const Named& named(Cause cause);   // {"network", "Network"}

// Of an id; the Unknown one for an id this server doesn't know (stored by a newer one).
[[nodiscard]] Code codeOf(std::string_view id);
[[nodiscard]] Stage stageOf(std::string_view id);
[[nodiscard]] Cause causeOf(std::string_view id);

}
