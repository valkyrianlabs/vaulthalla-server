#pragma once

#include "audit/Trail.hpp"

#include <nlohmann/json_fwd.hpp>

#include <functional>
#include <string>

// What events about changed settings have in common, a server's (ops/Config.hpp) and a vault's (ops/VaultSettings.hpp).
namespace vh::ops::told {

// For a value nobody gets to read: "(set, its value is not told)", "(cleared)", and "(its value is not told)" for one that changed,
// which is what such an event says already.
[[nodiscard]] std::string secretInWords(bool wasSet, bool isSet);

// Over which channel the change came (console: web, `vh`: host, Desktop: device, an AI app: agent) and from which paired device,
// for an event's details. The words for a message, when it was a device.
std::string addChannel(nlohmann::json& details);

// Why a change wasn't made. `why` never quotes a value: what was wrong with one is told to whoever asked.
struct Refusal {
    vh::audit::Outcome outcome{};
    std::string code, why;
};
// Runs a write and has its refusal told before that goes on to the caller. What asks for a confirmation, a step-up or an identity
// check isn't one: the latter two are recorded where they are asked for. Other refusals with a code of their own are only told with
// `coded`.
void onRefusal(const std::function<void()>& write, const std::function<void(const Refusal&)>& tell, bool coded = false);

}
