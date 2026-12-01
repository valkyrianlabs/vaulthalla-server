#include "lockbox/Template.hpp"

#include "device/Crypto.hpp"
#include "ops/Error.hpp"

#include <nlohmann/json.hpp>

#include <set>
#include <string>
#include <vector>

namespace vh::lockbox {
namespace template_detail {

constexpr const char* kCode = "lockbox_template_invalid";

[[noreturn]] void refuse(const std::string& why) { throw ops::Refused(kCode, "Invalid lockbox template: " + why); }

// Unicode code points of valid UTF-8 (the parser already refused invalid UTF-8).
std::size_t chars(const std::string& s) {
    std::size_t n = 0;
    for (const unsigned char c : s)
        if ((c & 0xC0) != 0x80) ++n;
    return n;
}

const std::string& requireString(const nlohmann::json& obj, const char* key, const std::string& where) {
    const auto& v = obj.at(key);
    if (!v.is_string()) refuse(where + key + " must be a string");
    return v.get_ref<const std::string&>();
}

void checkLength(const std::string& value, const std::size_t min, const std::size_t max, const std::string& name) {
    const auto n = chars(value);
    if (n < min || n > max)
        refuse(name + " must be " + (min == 0 ? "at most " + std::to_string(max) : std::to_string(min) + " to " +
                                     std::to_string(max)) + " characters");
}

bool optionalBool(const nlohmann::json& obj, const char* key, const std::string& where) {
    if (!obj.contains(key)) return false;
    const auto& v = obj.at(key);
    if (!v.is_boolean()) refuse(where + key + " must be true or false");
    return v.get<bool>();
}

bool validFieldId(const std::string& id) {
    if (id.empty() || id.size() > kMaxFieldIdChars) return false;
    for (const char c : id)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
    return true;
}

bool knownKind(const std::string& kind) {
    static const std::set<std::string> kinds{"password", "username", "text", "url", "note", "secret"};
    return kinds.contains(kind);
}

void onlyKeys(const nlohmann::json& obj, const std::set<std::string>& allowed, const std::string& where) {
    for (const auto& [key, value] : obj.items()) {
        (void)value;
        if (!allowed.contains(key)) refuse("unknown key " + where + key);
    }
}

struct Duplicate {};
struct TooDeep {};

// The parsed document; refuses repeated keys (a parser elsewhere might keep the other value) and nesting deeper than a
// template has (root object, fields array, field object).
nlohmann::json parseStrict(const std::string_view text) {
    std::vector<std::set<std::string>> keys;
    const nlohmann::json::parser_callback_t cb = [&keys](const int depth, const nlohmann::json::parse_event_t event,
                                                         nlohmann::json& parsed) {
        using Event = nlohmann::json::parse_event_t;
        switch (event) {
            case Event::object_start:
                if (depth > 2) throw TooDeep{};
                keys.emplace_back();
                break;
            case Event::array_start:
                if (depth > 2) throw TooDeep{};
                break;
            case Event::object_end:
                if (!keys.empty()) keys.pop_back();
                break;
            case Event::key:
                if (keys.empty() || !keys.back().insert(parsed.get<std::string>()).second) throw Duplicate{};
                break;
            default: break;
        }
        return true;
    };
    try {
        return nlohmann::json::parse(text.begin(), text.end(), cb);
    } catch (const Duplicate&) {
        refuse("a key is repeated");
    } catch (const TooDeep&) {
        refuse("nested too deeply");
    } catch (const nlohmann::json::exception&) {
        refuse("not valid JSON (UTF-8)");
    }
}

}

Sha256 templateSha256(const std::string_view templateJson) {
    return device::crypto::sha256({reinterpret_cast<const uint8_t*>(templateJson.data()), templateJson.size()});
}

TemplateInfo validateTemplate(const std::string_view templateJson) {
    namespace d = template_detail;
    if (templateJson.empty()) d::refuse("it is empty");
    if (templateJson.size() > kMaxTemplateBytes)
        d::refuse("it is larger than " + std::to_string(kMaxTemplateBytes) + " bytes");

    const auto doc = d::parseStrict(templateJson);
    if (!doc.is_object()) d::refuse("it must be a JSON object");
    d::onlyKeys(doc, {"v", "title", "from", "message", "fields", "allow_extra", "allow_note"}, "");

    if (!doc.contains("v") || !doc.at("v").is_number_integer() || doc.at("v").get<int64_t>() != 1)
        d::refuse("v must be 1");

    if (!doc.contains("title")) d::refuse("title is required");
    TemplateInfo info;
    info.title = d::requireString(doc, "title", "");
    d::checkLength(info.title, 1, kMaxTitleChars, "title");
    if (doc.contains("from")) d::checkLength(d::requireString(doc, "from", ""), 0, kMaxFromChars, "from");
    if (doc.contains("message"))
        d::checkLength(d::requireString(doc, "message", ""), 0, kMaxMessageChars, "message");
    info.allow_extra = d::optionalBool(doc, "allow_extra", "");
    info.allow_note = d::optionalBool(doc, "allow_note", "");

    if (!doc.contains("fields") || !doc.at("fields").is_array()) d::refuse("fields must be an array");
    const auto& fields = doc.at("fields");
    if (fields.empty() || fields.size() > kMaxFields)
        d::refuse("fields must hold 1 to " + std::to_string(kMaxFields) + " fields");

    std::set<std::string> ids;
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto& f = fields.at(i);
        const auto where = "fields[" + std::to_string(i) + "].";
        if (!f.is_object()) d::refuse(where.substr(0, where.size() - 1) + " must be an object");
        d::onlyKeys(f, {"id", "label", "kind", "hint", "required"}, where);
        for (const auto* key : {"id", "label", "kind"})
            if (!f.contains(key)) d::refuse(where + key + " is required");

        const auto& id = d::requireString(f, "id", where);
        if (!d::validFieldId(id)) d::refuse(where + "id must match ^[a-z0-9_]{1,32}$");
        if (!ids.insert(id).second) d::refuse("field id '" + id + "' is used twice");
        d::checkLength(d::requireString(f, "label", where), 1, kMaxLabelChars, where + "label");
        if (!d::knownKind(d::requireString(f, "kind", where)))
            d::refuse(where + "kind must be password, username, text, url, note or secret");
        if (f.contains("hint")) d::checkLength(d::requireString(f, "hint", where), 0, kMaxHintChars, where + "hint");
        (void)d::optionalBool(f, "required", where);
    }

    info.field_count = fields.size();
    info.sha256 = templateSha256(templateJson);
    return info;
}

}
