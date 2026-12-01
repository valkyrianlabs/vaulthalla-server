#pragma once

#include "audit/Trail.hpp"
#include "lockbox/Manager.hpp"
#include "protocols/ws/Fwd.hpp"

#include <functional>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>

// lockbox::Manager's two seams, as the daemon fills them (design/core/lockbox.md "Commands" push and "Audit"):
//
//   PushObserver  sends {"command": "lockbox.changed", "data": {lockbox_id, state}} to every signed-in session of the
//                 owner: console sessions and device sessions alike (never a share or lockbox page socket).
//   ChainAudit    records each event on the tamper-evident chain (audit::record, migration 117): the lockbox id, its
//                 owner, the acting user and device, and for lockbox.seal the submitter's client address. Titles may
//                 appear in the message; values never can (Manager never has them).
//
// install() hands both to Manager::installHooks and, once per process, marks the sealed rows the last process left
// behind as lost (their envelopes died with it).
namespace vh::protocols::ws::handler::lockbox {

class PushObserver final : public vh::lockbox::Observer {
public:
    // The frame every one of the owner's signed-in sessions gets.
    [[nodiscard]] static nlohmann::json eventFor(const vh::lockbox::Lockbox& lockbox);

    // Tests: where pushes go instead of Session::pushEvent.
    using Delivery = std::function<void(const std::shared_ptr<Session>&, const nlohmann::json&)>;

    void changed(const vh::lockbox::Lockbox& lockbox) override;

    static void setDeliveryForTesting(Delivery delivery);
    static void resetDeliveryForTesting();
};

class ChainAudit final : public vh::lockbox::AuditSink {
public:
    void record(const vh::lockbox::AuditEvent& event) override;

    // The chain event and the audit line record() writes for `event` (pure: the tests read it).
    [[nodiscard]] static std::pair<vh::audit::Event, std::string> entryFor(const vh::lockbox::AuditEvent& event);
};

struct Hooks {
    static void install();
};

}
