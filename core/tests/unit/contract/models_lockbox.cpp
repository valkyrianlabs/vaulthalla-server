// Contract models: Lockbox against its serializer (see model_suites.hpp), through the handler's own builder
// (protocols::ws::handler::lockbox::Lockboxes::lockboxJson): a sealed console lockbox as its owner sees it (template,
// wrap, every time set), a device lockbox in a listing (metadata only, nothing optional).

#include "model_suites.hpp"

#include "lockbox/Types.hpp"
#include "protocols/ws/handler/lockbox/Lockboxes.hpp"

namespace vh::test_contract_models_lockbox {

lockbox::Lockbox sealedConsoleLockbox() {
    lockbox::Lockbox l;
    l.id = "00000000-0000-4000-8000-000000000001";
    l.owner_id = 7;
    l.title = "Staging login";
    l.template_json = R"({"v":1,"title":"Staging login"})";
    l.template_sha256.fill(0xab);
    l.opener_kind = lockbox::OpenerKind::Console;
    l.opener_wrap = "wrapped-key";
    l.opener_key_sha256.fill(0xcd);
    l.state = lockbox::State::Sealed;
    l.created_at = 1800000000;
    l.expires_at = 1800604800;
    l.sealed_at = 1800000600;
    l.sealed_until = 1800605400;
    l.closed_at = 1800000900;
    l.submitter_address = "203.0.113.9";
    l.submitter_user_agent = "Browser/1";
    return l;
}

lockbox::Lockbox listedDeviceLockbox() {
    lockbox::Lockbox l;
    l.id = "00000000-0000-4000-8000-000000000002";
    l.owner_id = 7;
    l.title = "VPN";
    l.opener_kind = lockbox::OpenerKind::Device;
    l.opener_device_id = 41;
    l.created_at = 1800000000;
    l.expires_at = 1800604800;
    return l;
}

}

namespace vh::test::contract_models {

void checkLockboxModels(Checker& c) {
    namespace lbm = test_contract_models_lockbox;
    using protocols::ws::handler::lockbox::Lockboxes;
    c.check(Lockboxes::lockboxJson(lbm::sealedConsoleLockbox()), "Lockbox", "lockbox.get (owner, sealed, console)");
    c.check(Lockboxes::lockboxJson(lbm::listedDeviceLockbox()), "Lockbox", "lockbox.list lockboxes[] (device, open)");
}

}
