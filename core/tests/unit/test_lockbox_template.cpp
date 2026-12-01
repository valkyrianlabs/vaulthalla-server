// Lockbox templates (design/core/lockbox.md "Template"): parsed only to enforce limits, stored verbatim, hashed over
// the exact bytes.
#include "../helpers/lockbox_fakes.hpp"
#include "lockbox/Template.hpp"
#include "lockbox/Types.hpp"
#include "ops/Error.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <string>

namespace lb = vh::lockbox;

namespace {

nlohmann::json lockboxBaseTemplate() {
    return nlohmann::json::parse(vh::test::lockboxes::simpleTemplate());
}

// The refusal code, or "" when the template is accepted.
std::string templateRefusal(const std::string& text) {
    try {
        (void)lb::validateTemplate(text);
        return "";
    } catch (const vh::ops::Refused& e) {
        return e.code;
    }
}

std::string templateRefusalDoc(const nlohmann::json& doc) { return templateRefusal(doc.dump()); }

}

TEST(LockboxTemplate, AcceptsTheSpecShapeAndHashesTheExactBytes) {
    const auto text = vh::test::lockboxes::simpleTemplate();
    const auto info = lb::validateTemplate(text);
    EXPECT_EQ(info.title, "Staging login");
    EXPECT_EQ(info.field_count, 2u);
    EXPECT_FALSE(info.allow_extra);
    EXPECT_TRUE(info.allow_note);
    EXPECT_EQ(info.sha256, lb::templateSha256(text));

    // Whitespace is part of the bytes: the same document spelled differently hashes differently.
    const auto spaced = std::string(" ") + text;
    EXPECT_NE(lb::validateTemplate(spaced).sha256, info.sha256);
}

TEST(LockboxTemplate, SharedVectorsValidateAndHashAsPublished) {
    for (const auto& v : vh::test::lockboxes::vectors().at("vectors")) {
        const auto text = v.at("template").get<std::string>();
        const auto info = lb::validateTemplate(text);
        EXPECT_EQ(lb::toHex(info.sha256), v.at("template_sha256_hex").get<std::string>()) << v.at("name");
    }
}

TEST(LockboxTemplate, OptionalKeysMayBeAbsent) {
    EXPECT_EQ(templateRefusal(R"({"v":1,"title":"T","fields":[{"id":"a","label":"A","kind":"text"}]})"), "");
}

TEST(LockboxTemplate, TitleFromMessageLimitsCountCharacters) {
    auto doc = lockboxBaseTemplate();
    doc["title"] = "";
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");
    doc["title"] = std::string(120, 'x');
    EXPECT_EQ(templateRefusalDoc(doc), "");
    doc["title"] = std::string(121, 'x');
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");
    // 120 two-byte characters are 240 bytes but 120 characters.
    std::string umlauts;
    for (int i = 0; i < 120; ++i) umlauts += "\xC3\xBC";
    doc["title"] = umlauts;
    EXPECT_EQ(templateRefusalDoc(doc), "");

    doc = lockboxBaseTemplate();
    doc["from"] = std::string(121, 'f');
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");
    doc["from"] = "";
    EXPECT_EQ(templateRefusalDoc(doc), "");

    doc = lockboxBaseTemplate();
    doc["message"] = std::string(2000, 'm');
    EXPECT_EQ(templateRefusalDoc(doc), "");
    doc["message"] = std::string(2001, 'm');
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");
}

TEST(LockboxTemplate, FieldCountIdsLabelsHintsAndKinds) {
    auto doc = lockboxBaseTemplate();
    doc["fields"] = nlohmann::json::array();
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");

    doc["fields"] = nlohmann::json::array();
    for (int i = 0; i < 32; ++i) doc["fields"].push_back({{"id", "f" + std::to_string(i)}, {"label", "L"}, {"kind", "text"}});
    EXPECT_EQ(templateRefusalDoc(doc), "");
    doc["fields"].push_back({{"id", "f32"}, {"label", "L"}, {"kind", "text"}});
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");

    const auto withField = [](nlohmann::json field) {
        auto d = lockboxBaseTemplate();
        d["fields"] = nlohmann::json::array({field});
        return templateRefusalDoc(d);
    };
    EXPECT_EQ(withField({{"id", "ok_1"}, {"label", "L"}, {"kind", "secret"}}), "");
    EXPECT_EQ(withField({{"id", std::string(32, 'a')}, {"label", "L"}, {"kind", "url"}}), "");
    EXPECT_EQ(withField({{"id", std::string(33, 'a')}, {"label", "L"}, {"kind", "url"}}), "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", "Upper"}, {"label", "L"}, {"kind", "text"}}), "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", "has-dash"}, {"label", "L"}, {"kind", "text"}}), "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", ""}, {"label", "L"}, {"kind", "text"}}), "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", "a"}, {"label", ""}, {"kind", "text"}}), "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", "a"}, {"label", std::string(80, 'l')}, {"kind", "text"}}), "");
    EXPECT_EQ(withField({{"id", "a"}, {"label", std::string(81, 'l')}, {"kind", "text"}}), "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", "a"}, {"label", "L"}, {"kind", "text"}, {"hint", std::string(200, 'h')}}), "");
    EXPECT_EQ(withField({{"id", "a"}, {"label", "L"}, {"kind", "text"}, {"hint", std::string(201, 'h')}}),
              "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", "a"}, {"label", "L"}, {"kind", "email"}}), "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", "a"}, {"label", "L"}}), "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", "a"}, {"label", "L"}, {"kind", "text"}, {"required", "yes"}}),
              "lockbox_template_invalid");
    EXPECT_EQ(withField({{"id", "a"}, {"label", "L"}, {"kind", "text"}, {"color", "red"}}), "lockbox_template_invalid");

    doc = lockboxBaseTemplate();
    doc["fields"] = nlohmann::json::array({{{"id", "a"}, {"label", "A"}, {"kind", "text"}},
                                           {{"id", "a"}, {"label", "B"}, {"kind", "text"}}});
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");
}

TEST(LockboxTemplate, UnknownRepeatedOrMistypedKeysAndBadDocumentsAreRefused) {
    auto doc = lockboxBaseTemplate();
    doc["extra"] = 1;
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");

    doc = lockboxBaseTemplate();
    doc["v"] = 2;
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");
    doc["v"] = "1";
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");
    doc.erase("v");
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");

    doc = lockboxBaseTemplate();
    doc["allow_extra"] = "no";
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");
    doc = lockboxBaseTemplate();
    doc["title"] = 5;
    EXPECT_EQ(templateRefusalDoc(doc), "lockbox_template_invalid");

    EXPECT_EQ(templateRefusal(R"({"v":1,"title":"A","title":"B","fields":[{"id":"a","label":"A","kind":"text"}]})"),
              "lockbox_template_invalid");
    EXPECT_EQ(templateRefusal(R"({"v":1,"title":"A","fields":[{"id":"a","id":"b","label":"A","kind":"text"}]})"),
              "lockbox_template_invalid");
    EXPECT_EQ(templateRefusal(R"({"v":1,"title":"A","fields":[{"id":"a","label":"A","kind":"text","hint":[["deep"]]}]})"),
              "lockbox_template_invalid");
    EXPECT_EQ(templateRefusal(""), "lockbox_template_invalid");
    EXPECT_EQ(templateRefusal("[]"), "lockbox_template_invalid");
    EXPECT_EQ(templateRefusal("{"), "lockbox_template_invalid");
    EXPECT_EQ(templateRefusal(vh::test::lockboxes::simpleTemplate() + " x"), "lockbox_template_invalid");
    EXPECT_EQ(templateRefusal(std::string(R"({"v":1,"title":")") + "\xFF" + R"(","fields":[]})"), "lockbox_template_invalid");
}

TEST(LockboxTemplate, SixteenKibibytesAtMost) {
    auto doc = lockboxBaseTemplate();
    doc["message"] = "";
    const auto bare = doc.dump();
    // Pad with insignificant whitespace up to the limit: still valid; one byte more is refused.
    const auto padded = bare + std::string(lb::kMaxTemplateBytes - bare.size(), ' ');
    EXPECT_EQ(templateRefusal(padded), "");
    EXPECT_EQ(templateRefusal(padded + " "), "lockbox_template_invalid");
}
