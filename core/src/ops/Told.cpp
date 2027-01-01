#include "ops/Told.hpp"

#include "auth/identity/Gate.hpp"
#include "auth/stepup/StepUp.hpp"
#include "device/Peer.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Session.hpp"

#include <nlohmann/json.hpp>

#include <exception>
#include <stdexcept>

namespace vh::ops::told {

std::string secretInWords(const bool wasSet, const bool isSet) {
    return isSet ? std::string(wasSet ? "(changed" : "(set") + ", its value is not told)" : "(cleared)";
}

std::string addChannel(nlohmann::json& details) {
    const auto* scope = auth::stepup::Scope::current();
    if (!scope) return {};
    details["channel"] = std::string(auth::stepup::to_string(scope->channel()));
    const auto& peer = scope->session() ? scope->session()->devicePeer() : nullptr;
    if (!peer || !peer->deviceRowId) return {};
    details["device"] = *peer->deviceRowId;
    return " from the paired device " + peer->shortId();
}

void onRefusal(const std::function<void()>& write, const std::function<void(const Refusal&)>& tell, const bool coded) {
    using vh::audit::Outcome;
    try {
        write();
    } catch (const Denied&) {
        tell({Outcome::Denied, "denied", "not allowed"});
        throw;
    } catch (const StepUpRequired&) {
        throw;
    } catch (const RecoveryCooldown&) {
        throw;
    } catch (const IdentityCheckPaused&) {
        throw;
    } catch (const Refused& e) {
        if (coded && e.code != auth::identity::kAgentCode && e.code != auth::identity::kHostCode)
            tell({Outcome::Failure, e.code, "it was refused (" + e.code + ")"});
        throw;
    } catch (const NeedsConfirmation&) {
        throw;
    } catch (const Invalid&) {
        tell({Outcome::Failure, "invalid", "a value isn't valid"});
        throw;
    } catch (const NotFound&) {
        tell({Outcome::Failure, "not_found", "something it names doesn't exist"});
        throw;
    } catch (const std::invalid_argument&) {
        tell({Outcome::Failure, "invalid", "a value isn't valid"});
        throw;
    } catch (const Error&) {
        tell({Outcome::Failure, "not_saved", "it was not saved"});
        throw;
    } catch (const std::exception&) {
        tell({Outcome::Failure, "fault", "something went wrong"});
        throw;
    }
}

}
