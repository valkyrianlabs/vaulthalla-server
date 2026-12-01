#include "lockbox/Manager.hpp"

#include "config/Registry.hpp"
#include "device/Crypto.hpp"
#include "lockbox/Authorizer.hpp"
#include "lockbox/Envelope.hpp"
#include "lockbox/SealedStore.hpp"
#include "lockbox/Store.hpp"
#include "lockbox/Template.hpp"
#include "lockbox/Token.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"

#include <vl/keykit/secret.hpp>

#include <algorithm>
#include <mutex>
#include <utility>

namespace vh::lockbox {
namespace manager_detail {

constexpr std::size_t kMaxWrapBytes = 4096;
constexpr std::size_t kMaxAddressChars = 64;
constexpr std::size_t kMaxUserAgentChars = 512;
// Base64 of the largest envelope, padded: anything longer is refused before decoding.
constexpr std::size_t kMaxEnvelopeBase64 = (kMaxEnvelopeBytes + 2) / 3 * 4;

std::mutex hooksMutex;
std::shared_ptr<Observer> defaultObserver;
std::shared_ptr<AuditSink> defaultAudit;

[[noreturn]] void refuse(const char* code, const std::string& text) { throw ops::Refused(code, text); }

[[noreturn]] void notFound() { throw ops::NotFound("No such lockbox"); }

void warn(const std::string& what, const std::exception& e) {
    if (log::Registry::isInitialized()) log::Registry::vaulthalla()->warn("[lockbox] {}: {}", what, e.what());
}

// Stored as given, but bounded (columns are capped) and only printable ASCII: an address or user agent is display
// text, and a control character in it could forge a log line.
std::optional<std::string> displayText(const std::optional<std::string>& in, const std::size_t max) {
    if (!in || in->empty()) return std::nullopt;
    std::string out;
    out.reserve(std::min(in->size(), max));
    for (const char c : *in) {
        if (out.size() == max) break;
        out.push_back(c >= 0x20 && c < 0x7f ? c : '?');
    }
    return out;
}

bool printableAscii(const std::string& s) {
    return std::ranges::all_of(s, [](const char c) { return c >= 0x20 && c < 0x7f; });
}

// What Manager hands out: never the token hash; metadata-only views drop the template and the wrap.
Lockbox forCaller(Lockbox row, const bool withTemplate, const bool withWrap) {
    row.token_hash.clear();
    if (!withTemplate) row.template_json.clear();
    if (!withWrap) row.opener_wrap.reset();
    return row;
}

}

// ---------------------------------------------------------------------------------------------------- options

ManagerOptions ManagerOptions::fromConfig() {
    const auto& c = config::Registry::get().lockbox;
    ManagerOptions o;
    o.enabled = c.enabled;
    o.default_expiry_seconds = static_cast<std::time_t>(c.default_expiry_days) * 86400;
    o.max_expiry_seconds = static_cast<std::time_t>(c.max_expiry_days) * 86400;
    o.sealed_retention_seconds = static_cast<std::time_t>(c.sealed_retention_days) * 86400;
    o.max_active_per_user = c.max_active_per_user;
    return o;
}

// ---------------------------------------------------------------------------------------------------- construction

Manager::Manager()
    : Manager(makeQueryStore(), makeDefaultAuthorizer(), SealedStore::instance(), ManagerOptions::fromConfig()) {}

Manager::Manager(std::shared_ptr<Store> store, std::shared_ptr<Authorizer> authorizer, SealedStore& sealed,
                 ManagerOptions options)
    : store_(std::move(store)), authorizer_(std::move(authorizer)), sealed_(&sealed), options_(std::move(options)) {
    if (!store_) throw std::invalid_argument("lockbox::Manager needs a store");
    if (!authorizer_) throw std::invalid_argument("lockbox::Manager needs an authorizer");
    if (!options_.clock) options_.clock = [] { return std::time(nullptr); };
    if (!options_.observer || !options_.audit) {
        std::lock_guard lock(manager_detail::hooksMutex);
        if (!options_.observer) options_.observer = manager_detail::defaultObserver;
        if (!options_.audit) options_.audit = manager_detail::defaultAudit;
    }
}

void Manager::installHooks(std::shared_ptr<Observer> observer, std::shared_ptr<AuditSink> audit) {
    std::lock_guard lock(manager_detail::hooksMutex);
    manager_detail::defaultObserver = std::move(observer);
    manager_detail::defaultAudit = std::move(audit);
}

// ---------------------------------------------------------------------------------------------------- helpers

std::time_t Manager::now() const { return options_.clock(); }

void Manager::requireUse(const Caller& caller) const {
    if (!authorizer_->canUse(caller.user_id))
        throw ops::Denied("Lockbox is for people whose admin roles allow it (admin.lockbox.use)");
}

void Manager::changed(const Lockbox& row) const {
    if (!options_.observer) return;
    try {
        options_.observer->changed(manager_detail::forCaller(row, false, false));
    } catch (const std::exception& e) {
        manager_detail::warn("change observer failed for " + row.id, e);
    }
}

void Manager::audit(const char* action, const Lockbox& row, const Caller* caller,
                    std::optional<std::string> clientAddress) const {
    if (!options_.audit) return;
    AuditEvent event{.action = action, .lockbox_id = row.id, .owner_id = row.owner_id, .title = row.title,
                     .actor_user_id = caller ? std::optional(caller->user_id) : std::nullopt,
                     .actor_device_id = caller ? caller->device_id : std::nullopt,
                     .client_address = std::move(clientAddress)};
    try {
        options_.audit->record(event);
    } catch (const std::exception& e) {
        manager_detail::warn(std::string("audit sink failed for ") + action + " " + row.id, e);
    }
}

Lockbox Manager::settle(Lockbox row, const std::time_t now) {
    std::optional<State> to;
    const char* action = nullptr;
    if (row.state == State::Open && row.expires_at <= now) {
        to = State::Expired;
        action = "lockbox.expire";
    } else if (row.state == State::Sealed && row.sealed_until && *row.sealed_until <= now) {
        to = State::Expired;
        action = "lockbox.expire";
    } else if (row.state == State::Sealed && !sealed_->contains(row.id, now)) {
        // Sealed with nothing in memory: a restart that markSealedAsLostAtStartup did not reach, or a store that lost
        // it. Nobody can collect it now.
        to = State::Lost;
        action = "lockbox.lost";
    }
    if (!to) return row;

    const auto from = row.state;
    if (from == State::Sealed) sealed_->wipe(row.id);
    if (auto moved = store_->transition(row.id, {from}, *to, now)) {
        audit(action, *moved, nullptr);
        changed(*moved);
        return *moved;
    }
    // Someone else moved it first: what it is now.
    if (auto current = store_->get(row.id)) return *current;
    manager_detail::notFound();
}

std::optional<Lockbox> Manager::settled(const std::string& id, const std::time_t now) {
    auto row = store_->get(id);
    if (!row) return std::nullopt;
    return settle(std::move(*row), now);
}

void Manager::settleAllDue(const std::time_t now) {
    for (const auto& row : store_->expireDue(now)) {
        sealed_->wipe(row.id);
        audit("lockbox.expire", row, nullptr);
        changed(row);
    }
}

Lockbox Manager::visible(const Caller& caller, const std::string& id, const bool allowManager, const std::time_t now) {
    auto row = settled(id, now);
    if (!row) manager_detail::notFound();
    if (row->owner_id == caller.user_id && authorizer_->canUse(caller.user_id)) return std::move(*row);
    if (allowManager && authorizer_->canManageAll(caller.user_id)) return std::move(*row);
    // Someone else's lockbox is as good as absent, unless the caller may manage everyone's.
    manager_detail::notFound();
}

// ---------------------------------------------------------------------------------------------------- management

CreateResult Manager::create(const Caller& caller, const CreateRequest& request) {
    namespace d = manager_detail;
    if (!options_.enabled) d::refuse("lockbox_disabled", "Lockbox is turned off on this server (lockbox.enabled)");
    requireUse(caller);

    const auto& opener = request.opener;
    if (caller.isDevice() && opener.kind != OpenerKind::Device)
        throw ops::Denied("A device session creates lockboxes it opens itself (opener kind device)");
    if (!caller.isDevice() && opener.kind != OpenerKind::Console)
        throw ops::Denied("Only a device session can create a lockbox with a device opener");
    const auto keySha = sha256FromHex(opener.key_sha256);
    if (!keySha) d::refuse("lockbox_opener_invalid", "opener.key_sha256 must be 64 hex digits");
    if (opener.kind == OpenerKind::Device && opener.wrap)
        d::refuse("lockbox_opener_invalid", "A device opener's key never leaves the device: opener.wrap must be absent");
    if (opener.kind == OpenerKind::Console) {
        if (!opener.wrap || opener.wrap->empty())
            d::refuse("lockbox_opener_invalid", "A console opener needs opener.wrap (the wrapped private key)");
        if (opener.wrap->size() > d::kMaxWrapBytes)
            d::refuse("lockbox_opener_invalid", "opener.wrap is longer than 4096 bytes");
        if (!d::printableAscii(*opener.wrap))
            d::refuse("lockbox_opener_invalid", "opener.wrap must be printable ASCII");
    }

    const auto expiresIn = request.expires_in_seconds.value_or(options_.default_expiry_seconds);
    if (expiresIn < 1 || expiresIn > options_.max_expiry_seconds)
        d::refuse("lockbox_expiry_invalid", "expires_in_seconds must be 1 to " +
                                                std::to_string(options_.max_expiry_seconds) +
                                                " (lockbox.max_expiry_days)");

    const auto info = validateTemplate(request.template_json);

    const auto t = now();
    settleAllDue(t);
    if (store_->countLive(caller.user_id) >= options_.max_active_per_user)
        d::refuse("lockbox_limit_reached", "You have " + std::to_string(options_.max_active_per_user) +
                                               " open or sealed lockboxes (lockbox.max_active_per_user): revoke, "
                                               "purge or wait for some to expire");

    const auto token = issueToken();
    NewLockbox row{.owner_id = caller.user_id, .title = info.title, .template_json = request.template_json,
                   .template_sha256 = info.sha256, .token_lookup_id = token.lookup_id, .token_hash = token.hash,
                   .opener_kind = opener.kind,
                   .opener_device_id = opener.kind == OpenerKind::Device ? caller.device_id : std::nullopt,
                   .opener_wrap = opener.kind == OpenerKind::Console ? opener.wrap : std::nullopt,
                   .opener_key_sha256 = *keySha, .created_at = t, .expires_at = t + expiresIn};
    const auto created = store_->insert(row);

    audit("lockbox.create", created, &caller);
    changed(created);
    return {.lockbox = d::forCaller(created, true, true), .public_token = token.raw,
            .public_url_path = std::string(kPublicLockboxPath) + token.raw};
}

std::vector<Lockbox> Manager::list(const Caller& caller, const ListScope scope) {
    if (scope == ListScope::All) {
        if (!authorizer_->canManageAll(caller.user_id))
            throw ops::Denied("Listing everyone's lockboxes needs admin.lockbox.manage_all");
    } else {
        requireUse(caller);
    }
    const auto t = now();
    settleAllDue(t);
    auto rows = scope == ListScope::All ? store_->listAll() : store_->listForOwner(caller.user_id);
    std::vector<Lockbox> out;
    out.reserve(rows.size());
    for (auto& row : rows) out.push_back(manager_detail::forCaller(settle(std::move(row), t), false, false));
    return out;
}

Lockbox Manager::get(const Caller& caller, const std::string& id) {
    auto row = visible(caller, id, true, now());
    const bool owner = row.owner_id == caller.user_id;
    return manager_detail::forCaller(std::move(row), true, owner);
}

CollectResult Manager::collect(const Caller& caller, const std::string& id) {
    namespace d = manager_detail;
    const auto t = now();
    auto row = visible(caller, id, true, t);
    if (row.owner_id != caller.user_id)
        throw ops::Denied("Only the lockbox's opener can collect it (manage_all never collects)");
    const bool opener = row.opener_kind == OpenerKind::Device
                            ? caller.device_id && row.opener_device_id && *caller.device_id == *row.opener_device_id
                            : !caller.isDevice();
    if (!opener)
        throw ops::Denied(row.opener_kind == OpenerKind::Device
                              ? "This lockbox opens only on the device that created it"
                              : "This lockbox opens only in the console (its key is wrapped there)");
    if (row.state != State::Sealed)
        d::refuse("lockbox_not_sealed", "The lockbox is " + to_string(row.state) + ", not sealed");

    CollectResult out;
    const bool held = sealed_->read(row.id, t, [&out](const std::span<const uint8_t> envelope) {
        out.envelope_base64 = device::crypto::toBase64(envelope);
    });
    if (!held) {
        // Gone between settling and reading (its retention ended this second, or a revoke raced it).
        row = settle(std::move(row), t);
        d::refuse("lockbox_lost", "The sealed envelope is no longer held (the lockbox is " + to_string(row.state) +
                                      "); send a new lockbox");
    }
    audit("lockbox.collect", row, &caller);
    out.lockbox = d::forCaller(std::move(row), true, true);
    return out;
}

Lockbox Manager::purge(const Caller& caller, const std::string& id) {
    namespace d = manager_detail;
    const auto t = now();
    const auto row = visible(caller, id, false, t);
    if (row.state != State::Sealed)
        d::refuse("lockbox_not_sealed", "The lockbox is " + to_string(row.state) + ", not sealed");
    const auto moved = store_->transition(row.id, {State::Sealed}, State::Collected, t);
    if (!moved) d::refuse("lockbox_not_sealed", "The lockbox changed while purging it; reload it");
    sealed_->wipe(row.id);
    audit("lockbox.purge", *moved, &caller);
    changed(*moved);
    return d::forCaller(*moved, true, true);
}

Lockbox Manager::revoke(const Caller& caller, const std::string& id) {
    namespace d = manager_detail;
    const auto t = now();
    const auto row = visible(caller, id, true, t);
    if (!isLive(row.state)) d::refuse("lockbox_closed", "The lockbox is already " + to_string(row.state));
    const auto moved = store_->transition(row.id, {State::Open, State::Sealed}, State::Revoked, t);
    if (!moved) d::refuse("lockbox_closed", "The lockbox closed while revoking it; reload it");
    sealed_->wipe(row.id);
    audit("lockbox.revoke", *moved, &caller);
    changed(*moved);
    return d::forCaller(*moved, true, moved->owner_id == caller.user_id);
}

void Manager::remove(const Caller& caller, const std::string& id) {
    namespace d = manager_detail;
    const auto row = visible(caller, id, true, now());
    if (!isTerminal(row.state))
        d::refuse("lockbox_not_terminal", "Only a closed lockbox can be deleted (this one is " + to_string(row.state) +
                                              "): revoke it first");
    sealed_->wipe(row.id);
    if (!store_->removeTerminal(row.id)) manager_detail::notFound();
}

// ---------------------------------------------------------------------------------------------------- public

PublicOpenResult Manager::publicOpen(const std::string_view token) {
    namespace d = manager_detail;
    if (!options_.enabled) d::refuse("lockbox_disabled", "Lockbox is turned off on this server");
    const auto parsed = parseToken(token);
    if (!parsed) d::notFound();
    const auto stored = store_->getByLookupId(parsed->lookup_id);
    if (!stored || !verifyToken(stored->token_hash, parsed->secret)) d::notFound();

    const auto row = settle(*stored, now());
    PublicOpenResult out{.lockbox_id = row.id, .state = row.state, .expires_at = row.expires_at};
    if (row.state == State::Open) out.template_json = row.template_json;
    return out;
}

PublicSubmitResult Manager::publicSubmit(const PublicSubmitRequest& request) {
    namespace d = manager_detail;
    if (!options_.enabled) d::refuse("lockbox_disabled", "Lockbox is turned off on this server");
    const auto parsed = parseToken(request.token);
    if (!parsed) d::notFound();
    const auto stored = store_->getByLookupId(parsed->lookup_id);
    if (!stored || !verifyToken(stored->token_hash, parsed->secret)) d::notFound();

    const auto t = now();
    const auto row = settle(*stored, t);
    if (row.state != State::Open) d::refuse("lockbox_closed", "This lockbox is " + to_string(row.state));

    if (request.envelope_base64.size() > d::kMaxEnvelopeBase64)
        d::refuse("lockbox_envelope_invalid", "Invalid lockbox envelope: too long");
    auto decoded = device::crypto::fromBase64(request.envelope_base64);
    if (!decoded) d::refuse("lockbox_envelope_invalid", "Invalid lockbox envelope: not base64");
    // The decoded copy is ciphertext, but it is wiped on every path like the stored one.
    const std::unique_ptr<std::vector<uint8_t>, void (*)(std::vector<uint8_t>*)> wipeDecoded(
        &*decoded, [](std::vector<uint8_t>* v) { vl::keykit::wipe(*v); });
    validateEnvelope(*decoded, row.id, row.template_sha256);

    const auto until = t + options_.sealed_retention_seconds;
    // Held first, then the one atomic open → sealed; a second submit finds it held (or the row sealed) and is refused.
    if (!sealed_->put(row.id, *decoded, until, t)) d::refuse("lockbox_closed", "This lockbox is already sealed");
    std::optional<Lockbox> sealed;
    try {
        sealed = store_->seal({.id = row.id, .sealed_at = t, .sealed_until = until,
                               .submitter_address = d::displayText(request.client_address, d::kMaxAddressChars),
                               .submitter_user_agent = d::displayText(request.user_agent, d::kMaxUserAgentChars)});
    } catch (...) {
        sealed_->wipe(row.id);
        throw;
    }
    if (!sealed) {
        sealed_->wipe(row.id);
        d::refuse("lockbox_closed", "This lockbox is no longer open");
    }

    audit("lockbox.seal", *sealed, nullptr, sealed->submitter_address);
    changed(*sealed);
    return {.lockbox_id = sealed->id, .sealed_at = sealed->sealed_at.value_or(t)};
}

// ---------------------------------------------------------------------------------------------------- startup

std::size_t Manager::markSealedAsLostAtStartup() {
    const auto rows = store_->markAllSealedLost(now());
    for (const auto& row : rows) {
        sealed_->wipe(row.id);
        audit("lockbox.lost", row, nullptr);
        changed(row);
    }
    return rows.size();
}

}
