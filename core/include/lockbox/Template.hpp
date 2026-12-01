#pragma once

#include "lockbox/Types.hpp"

#include <cstddef>
#include <string>
#include <string_view>

// The template (design/core/lockbox.md "Template"): authored by the creator, stored and served verbatim. The node
// parses it only to enforce the limits below; the hash in the envelope is over the exact bytes, so there is no
// canonical form to disagree about.
//
//   {"v":1,"title":"…","from":"…","message":"…",
//    "fields":[{"id":"f1","label":"…","kind":"password","hint":"…","required":true}],
//    "allow_extra":false,"allow_note":true}
//
// Required: v (= 1), title, fields. Optional: from, message, allow_extra, allow_note; per field hint and required.
// Lengths count Unicode code points. Unknown and repeated keys are refused, as is anything but one JSON object.
namespace vh::lockbox {

inline constexpr std::size_t kMaxTemplateBytes = 16 * 1024;
inline constexpr std::size_t kMaxTitleChars = 120;
inline constexpr std::size_t kMaxFromChars = 120;
inline constexpr std::size_t kMaxMessageChars = 2000;
inline constexpr std::size_t kMaxFields = 32;
inline constexpr std::size_t kMaxFieldIdChars = 32;
inline constexpr std::size_t kMaxLabelChars = 80;
inline constexpr std::size_t kMaxHintChars = 200;

// What the node keeps from a valid template.
struct TemplateInfo {
    std::string title{};
    std::size_t field_count{};
    bool allow_extra{false};
    bool allow_note{false};
    Sha256 sha256{};
};

// SHA-256 of the template's exact bytes.
[[nodiscard]] Sha256 templateSha256(std::string_view templateJson);

// Throws ops::Refused("lockbox_template_invalid", <which limit>) for anything outside the limits.
[[nodiscard]] TemplateInfo validateTemplate(std::string_view templateJson);

}
