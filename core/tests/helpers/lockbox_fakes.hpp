#pragma once

// In-memory Lockbox fakes for the lockbox unit suites: a Store over a map (with the same compare-and-set semantics as
// the Postgres one), an Authorizer of fixed answers, recording Observer and AuditSink, the shared test vectors, and a
// fixture that runs a lockbox::Manager over them on a clock the test moves.

#include "lockbox/Authorizer.hpp"
#include "lockbox/Envelope.hpp"
#include "lockbox/Manager.hpp"
#include "lockbox/SealedStore.hpp"
#include "lockbox/Store.hpp"
#include "lockbox/Template.hpp"
#include "lockbox/Types.hpp"
#include "share/Token.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace vh::test::lockboxes {

constexpr std::time_t kNow = 1'800'000'000;

class FakeStore final : public vh::lockbox::Store {
public:
    std::map<std::string, vh::lockbox::Lockbox> rows;
    uint32_t next{1};
    // The next seal() finds no open row (as if a racing submit had sealed it first).
    bool loseNextSeal{false};

    vh::lockbox::Lockbox insert(const vh::lockbox::NewLockbox& n) override {
        vh::lockbox::Lockbox l;
        l.id = std::format("00000000-0000-4000-8000-{:012d}", next++);
        l.owner_id = n.owner_id;
        l.title = n.title;
        l.template_json = n.template_json;
        l.template_sha256 = n.template_sha256;
        l.token_lookup_id = n.token_lookup_id;
        l.token_hash = n.token_hash;
        l.opener_kind = n.opener_kind;
        l.opener_device_id = n.opener_device_id;
        l.opener_wrap = n.opener_wrap;
        l.opener_key_sha256 = n.opener_key_sha256;
        l.created_at = n.created_at;
        l.expires_at = n.expires_at;
        rows[l.id] = l;
        return l;
    }

    std::optional<vh::lockbox::Lockbox> get(const std::string& id) override {
        const auto it = rows.find(id);
        if (it == rows.end()) return std::nullopt;
        return it->second;
    }

    std::optional<vh::lockbox::Lockbox> getByLookupId(const std::string& lookupId) override {
        for (const auto& [id, row] : rows)
            if (row.token_lookup_id == lookupId) return row;
        return std::nullopt;
    }

    std::vector<vh::lockbox::Lockbox> listForOwner(const uint32_t ownerId) override {
        std::vector<vh::lockbox::Lockbox> out;
        for (const auto& [id, row] : rows)
            if (row.owner_id == ownerId) out.push_back(row);
        return out;
    }

    std::vector<vh::lockbox::Lockbox> listAll() override {
        std::vector<vh::lockbox::Lockbox> out;
        for (const auto& [id, row] : rows) out.push_back(row);
        return out;
    }

    uint64_t countLive(const uint32_t ownerId) override {
        return static_cast<uint64_t>(std::ranges::count_if(rows, [ownerId](const auto& kv) {
            return kv.second.owner_id == ownerId && vh::lockbox::isLive(kv.second.state);
        }));
    }

    std::optional<vh::lockbox::Lockbox> seal(const vh::lockbox::SealInput& in) override {
        if (loseNextSeal) {
            loseNextSeal = false;
            return std::nullopt;
        }
        const auto it = rows.find(in.id);
        if (it == rows.end() || it->second.state != vh::lockbox::State::Open || it->second.expires_at <= in.sealed_at)
            return std::nullopt;
        auto& r = it->second;
        r.state = vh::lockbox::State::Sealed;
        r.sealed_at = in.sealed_at;
        r.sealed_until = in.sealed_until;
        r.submitter_address = in.submitter_address;
        r.submitter_user_agent = in.submitter_user_agent;
        return r;
    }

    std::optional<vh::lockbox::Lockbox> transition(const std::string& id, const std::vector<vh::lockbox::State>& from,
                                                   const vh::lockbox::State to, const std::time_t at) override {
        const auto it = rows.find(id);
        if (it == rows.end() || std::ranges::find(from, it->second.state) == from.end()) return std::nullopt;
        it->second.state = to;
        it->second.closed_at = vh::lockbox::isTerminal(to) ? std::optional(at) : std::nullopt;
        return it->second;
    }

    std::vector<vh::lockbox::Lockbox> expireDue(const std::time_t now) override {
        std::vector<vh::lockbox::Lockbox> out;
        for (auto& [id, r] : rows) {
            const bool due = (r.state == vh::lockbox::State::Open && r.expires_at <= now) ||
                             (r.state == vh::lockbox::State::Sealed && r.sealed_until && *r.sealed_until <= now);
            if (!due) continue;
            r.state = vh::lockbox::State::Expired;
            r.closed_at = now;
            out.push_back(r);
        }
        return out;
    }

    std::vector<vh::lockbox::Lockbox> markAllSealedLost(const std::time_t at) override {
        std::vector<vh::lockbox::Lockbox> out;
        for (auto& [id, r] : rows) {
            if (r.state != vh::lockbox::State::Sealed) continue;
            r.state = vh::lockbox::State::Lost;
            r.closed_at = at;
            out.push_back(r);
        }
        return out;
    }

    bool removeTerminal(const std::string& id) override {
        const auto it = rows.find(id);
        if (it == rows.end() || vh::lockbox::isLive(it->second.state)) return false;
        rows.erase(it);
        return true;
    }
};

class FakeAuthorizer final : public vh::lockbox::Authorizer {
public:
    std::set<uint32_t> users;     // hold admin.lockbox.use
    std::set<uint32_t> managers;  // hold admin.lockbox.manage_all

    [[nodiscard]] bool canUse(const uint32_t userId) const override { return users.contains(userId); }
    [[nodiscard]] bool canManageAll(const uint32_t userId) const override { return managers.contains(userId); }
};

class RecordingObserver final : public vh::lockbox::Observer {
public:
    std::vector<std::pair<std::string, vh::lockbox::State>> changes;
    void changed(const vh::lockbox::Lockbox& l) override { changes.emplace_back(l.id, l.state); }
};

class RecordingAudit final : public vh::lockbox::AuditSink {
public:
    std::vector<vh::lockbox::AuditEvent> events;
    void record(const vh::lockbox::AuditEvent& e) override { events.push_back(e); }

    [[nodiscard]] std::vector<std::string> actions() const {
        std::vector<std::string> out;
        for (const auto& e : events) out.push_back(e.action);
        return out;
    }
};

// design/core/lockbox-vectors.json (shared by the web, core and Desktop tests).
inline const nlohmann::json& vectors() {
    static const nlohmann::json doc = [] {
        const auto path = std::filesystem::path(VH_TEST_VECTORS_DIR).parent_path().parent_path() / "core" /
                          "lockbox-vectors.json";
        std::ifstream in(path);
        if (!in) throw std::runtime_error("cannot read " + path.string());
        return nlohmann::json::parse(in);
    }();
    return doc;
}

inline std::vector<uint8_t> fromHex(const std::string& hex) {
    std::vector<uint8_t> out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    return out;
}

inline std::string base64(const std::vector<uint8_t>& bytes) {
    static constexpr char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    std::size_t i = 0;
    for (; i + 2 < bytes.size(); i += 3) {
        const uint32_t v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
        out += {abc[v >> 18], abc[(v >> 12) & 63], abc[(v >> 6) & 63], abc[v & 63]};
    }
    if (i + 1 == bytes.size()) {
        const uint32_t v = bytes[i] << 16;
        out += {abc[v >> 18], abc[(v >> 12) & 63], '=', '='};
    } else if (i + 2 == bytes.size()) {
        const uint32_t v = (bytes[i] << 16) | (bytes[i + 1] << 8);
        out += {abc[v >> 18], abc[(v >> 12) & 63], abc[(v >> 6) & 63], '='};
    }
    return out;
}

// A structurally valid LBX1 envelope for `id` over `templateJson` (ciphertext bytes are filler: the node never
// decrypts).
inline std::vector<uint8_t> envelopeFor(const std::string& id, const std::string& templateJson,
                                        const std::size_t padded = 1024) {
    std::vector<uint8_t> e(vh::lockbox::kEnvelopeHeaderBytes + padded + vh::lockbox::kEnvelopeTagBytes, 0xA5);
    std::ranges::copy(vh::lockbox::kEnvelopeMagic, e.begin());
    e[4] = vh::lockbox::kEnvelopeVersion;
    e[5] = vh::lockbox::kEnvelopeSuite;
    e[6] = e[7] = 0;
    const auto uuid = vh::lockbox::uuidBytes(id).value();
    std::ranges::copy(uuid, e.begin() + 8);
    const auto hash = vh::lockbox::templateSha256(templateJson);
    std::ranges::copy(hash, e.begin() + 24);
    e[56] = 0x04;
    return e;
}

inline std::string simpleTemplate(const std::string& title = "Staging login") {
    return R"({"v":1,"title":")" + title +
           R"(","from":"Ops","message":"Please send it.","fields":[{"id":"user","label":"Username","kind":"username"},{"id":"pass","label":"Password","kind":"password","required":true}],"allow_extra":false,"allow_note":true})";
}

inline const std::string kKeySha = std::string(64, 'a');

class ManagerFixture : public ::testing::Test {
protected:
    static constexpr uint32_t kOwner = 7;
    static constexpr uint32_t kOther = 8;
    static constexpr uint32_t kManager = 9;
    static constexpr uint32_t kOwnerDevice = 41;

    std::shared_ptr<FakeStore> store = std::make_shared<FakeStore>();
    std::shared_ptr<FakeAuthorizer> authz = std::make_shared<FakeAuthorizer>();
    std::shared_ptr<RecordingObserver> observer = std::make_shared<RecordingObserver>();
    std::shared_ptr<RecordingAudit> audit = std::make_shared<RecordingAudit>();
    vh::lockbox::SealedStore sealed;
    std::time_t now{kNow};
    vh::lockbox::ManagerOptions options;

    void SetUp() override {
        vh::share::Token::setPepperForTesting(std::vector<uint8_t>(32, 0x6c));
        authz->users = {kOwner, kOther};
        authz->managers = {kManager};
        options.clock = [this] { return now; };
        options.observer = observer;
        options.audit = audit;
    }

    void TearDown() override { vh::share::Token::clearPepperForTesting(); }

    [[nodiscard]] vh::lockbox::Manager manager() { return {store, authz, sealed, options}; }

    static vh::lockbox::Caller console(const uint32_t user = kOwner) { return {.user_id = user}; }
    static vh::lockbox::Caller device(const uint32_t user = kOwner, const uint32_t dev = kOwnerDevice) {
        return {.user_id = user, .device_id = dev};
    }

    static vh::lockbox::CreateRequest consoleRequest(const std::string& tmpl = simpleTemplate()) {
        return {.template_json = tmpl,
                .opener = {.kind = vh::lockbox::OpenerKind::Console, .key_sha256 = kKeySha, .wrap = "wrapped-key"}};
    }

    static vh::lockbox::CreateRequest deviceRequest(const std::string& tmpl = simpleTemplate()) {
        return {.template_json = tmpl, .opener = {.kind = vh::lockbox::OpenerKind::Device, .key_sha256 = kKeySha}};
    }

    vh::lockbox::PublicSubmitResult submit(const vh::lockbox::CreateResult& created) {
        return manager().publicSubmit({.token = created.public_token,
                                       .envelope_base64 = base64(envelopeFor(created.lockbox.id,
                                                                             created.lockbox.template_json)),
                                       .client_address = "203.0.113.9", .user_agent = "Browser/1"});
    }
};

}
