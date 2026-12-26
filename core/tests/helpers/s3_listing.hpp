#pragma once

// An S3 client's side of a bucket listing, shared by test_s3_gateway_listing.cpp and test_s3_gateway_visibility.cpp:
// query values encoded and answers read as an SDK does it, and what S3 lists for a set of keys.

#include <boost/beast/http.hpp>
#include <gtest/gtest.h>
#include <pugixml.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace vh::test::s3listing {

namespace bhttp = boost::beast::http;
using Query = std::vector<std::pair<std::string, std::string>>;

// RFC 3986 percent-encoding of everything but the unreserved characters: what SDKs do to query values.
inline std::string pctEncode(const std::string& value) {
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string out;
    for (const unsigned char c : value) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[c >> 4]);
            out.push_back(hex[c & 0x0F]);
        }
    }
    return out;
}

// urllib's unquote, which is what botocore applies to the key fields of an EncodingType=url answer.
inline std::string pctDecode(const std::string& value) {
    const auto nibble = [](const char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '%' && i + 2 < value.size() && nibble(value[i + 1]) >= 0 && nibble(value[i + 2]) >= 0) {
            out.push_back(static_cast<char>(nibble(value[i + 1]) * 16 + nibble(value[i + 2])));
            i += 2;
        } else {
            out.push_back(value[i]);
        }
    }
    return out;
}

// One answer to a bucket GET, read as an SDK reads it.
struct Page {
    bhttp::status status{};
    std::string body;
    std::string error_code;                       // <Error><Code>
    std::vector<std::string> keys;                // Contents/Key, decoded
    std::vector<std::string> common_prefixes;     // CommonPrefixes/Prefix, decoded
    bool truncated{};
    std::optional<std::string> next_token;        // NextContinuationToken, verbatim: clients never decode it
    std::optional<std::string> next_marker;       // NextMarker, decoded (ListObjects v1)
    std::optional<std::string> marker;            // Marker, decoded (ListObjects v1)
    std::optional<std::string> start_after;       // StartAfter, decoded
    std::optional<std::string> continuation_token;
    std::optional<uint64_t> key_count;
    std::optional<std::string> encoding_type;
    std::optional<std::string> prefix;            // decoded
    std::optional<std::string> delimiter;         // decoded

    // Keys and common prefixes of this page as one ascending list.
    [[nodiscard]] std::vector<std::string> items() const {
        std::vector<std::string> out = keys;
        out.insert(out.end(), common_prefixes.begin(), common_prefixes.end());
        std::ranges::sort(out);
        return out;
    }
};

inline Page parsePage(const bhttp::status status, const std::string& body) {
    Page page;
    page.status = status;
    page.body = body;
    pugi::xml_document doc;
    if (!doc.load_buffer(body.data(), body.size())) {
        ADD_FAILURE() << "the answer is not XML: " << body;
        return page;
    }
    if (const auto error = doc.child("Error")) {
        page.error_code = error.child_value("Code");
        return page;
    }
    const auto root = doc.child("ListBucketResult");
    if (!root) {
        ADD_FAILURE() << "no ListBucketResult in: " << body;
        return page;
    }
    const auto text = [&](const char* name) -> std::optional<std::string> {
        const auto node = root.child(name);
        if (!node) return std::nullopt;
        return std::string(node.child_value());
    };
    page.encoding_type = text("EncodingType");
    const bool url = page.encoding_type == "url";
    const auto key = [&](std::optional<std::string> value) {
        if (value && url) value = pctDecode(*value);
        return value;
    };
    for (const auto contents : root.children("Contents")) page.keys.push_back(*key(contents.child_value("Key")));
    for (const auto prefix : root.children("CommonPrefixes"))
        page.common_prefixes.push_back(*key(prefix.child_value("Prefix")));
    page.truncated = std::string(root.child_value("IsTruncated")) == "true";
    page.next_token = text("NextContinuationToken");
    page.continuation_token = text("ContinuationToken");
    page.next_marker = key(text("NextMarker"));
    page.marker = key(text("Marker"));
    page.start_after = key(text("StartAfter"));
    page.prefix = key(text("Prefix"));
    page.delimiter = key(text("Delimiter"));
    if (const auto count = text("KeyCount")) page.key_count = std::stoull(*count);
    return page;
}

// Any answer, read for its shape: the document element, its text and child elements, and an error's code.
struct Answer {
    bhttp::status status{};
    std::string body;
    std::string root;                    // the document element's name
    std::string text;                    // its own text
    std::vector<std::string> children;   // the names of its child elements
    std::string error_code;              // <Error><Code>
};

inline Answer parseAnswer(const bhttp::status status, const std::string& body) {
    Answer answer;
    answer.status = status;
    answer.body = body;
    pugi::xml_document doc;
    if (body.empty() || !doc.load_buffer(body.data(), body.size())) return answer;
    const auto root = doc.document_element();
    answer.root = root.name();
    answer.text = root.child_value();
    for (const auto child : root.children())
        if (child.type() == pugi::node_element) answer.children.emplace_back(child.name());
    if (answer.root == "Error") answer.error_code = root.child_value("Code");
    return answer;
}

// What S3 answers for `keys` listed under `prefix` with `delimiter` (empty: none): every key, or the common prefix it
// rolls up into, once, in ascending UTF-8 byte order. std::string compares as unsigned bytes, which is that order.
inline std::vector<std::string> expectedItems(const std::vector<std::string>& keys, const std::string& prefix,
                                              const std::string& delimiter) {
    std::set<std::string> items;
    for (const auto& k : keys) {
        if (!k.starts_with(prefix)) continue;
        const auto at = delimiter.empty() ? std::string::npos : k.find(delimiter, prefix.size());
        items.insert(at == std::string::npos ? k : k.substr(0, at + delimiter.size()));
    }
    return {items.begin(), items.end()};
}

// Keys whose byte order and en_US order disagree, and every character a token or a query string could mangle: '/',
// '-', '.', '%', '+', space, uppercase, XML metacharacters and non-ASCII (é, 日本語).
inline std::vector<std::string> trickyKeys() {
    return {
        // The listing of the report: en_US puts big.bin before big-single.bin.
        "probe/big.bin", "probe/big-single.bin", "probe/copy.bin", "probe/inm.bin", "probe/meta.bin",
        "probe/plain.bin", "probe/sha.bin",
        "probe/Big.bin", "probe/BIG.bin", "probe/a", "probe/A", "probe/ab", "probe/a-b", "probe/a.b", "probe/a_b",
        "probe/a~b", "probe/a b.txt", "probe/a+b.txt", "probe/a%2Fb.txt", "probe/a%b", "probe/100%", "probe/%41",
        "probe/a&b<c>'\".txt", "probe/a/b", "probe/a/b%2F/c d", "probe/a/+/x", "probe/e.txt", "probe/f.txt",
        "probe/\xC3\xA9.txt", "probe/\xC3\x89.txt", "probe/\xE6\x97\xA5\xE6\x9C\xAC/\xE8\xAA\x9E.txt",
        "probe/sub dir/x+y", "probe/sub dir/\xC3\xA9", "probe/sub-dir/1", "probe/sub.dir/1", "probe/subdir/1",
        "probe/sub%dir/1", "other/z", "Zeta", "alpha", "_x", "%41", "a-b/c", "a.b/c", "ab/c",
    };
}

}  // namespace vh::test::s3listing
