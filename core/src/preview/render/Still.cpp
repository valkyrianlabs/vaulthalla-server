#include "preview/render/Still.hpp"

#include "log/Registry.hpp"
#include "preview/derive/Runner.hpp"
#include "preview/render/Raster.hpp"

#include <algorithm>
#include <chrono>
#include <mutex>
#include <string>
#include <unordered_map>

namespace vh::preview::render {

// Named (not anonymous): Still.cpp shares unity chunks with the rest of preview::render.
namespace still_impl {

using Clock = std::chrono::steady_clock;

// A helper that refused to run unconfined (no Landlock or seccomp on this host) is reported unavailable for this long
// instead of being started again for every thumbnail; the Runner logs the refusal once per binary.
constexpr auto kUnconfinedMemo = std::chrono::minutes(5);
// Stills are made on the request path (or the thumbnail pool), so they get a tighter budget than queued conversions.
constexpr auto kStillWallTimeout = std::chrono::seconds(90);
constexpr uint64_t kStillCpuSeconds = 60;
constexpr uint64_t kStillMaxOutputBytes = 128ull << 20;
constexpr std::string_view kPosterDeadlineSeconds = "60";

std::mutex& memoMutex() {
    static std::mutex m;
    return m;
}

std::unordered_map<std::string, Clock::time_point>& unconfinedUntil() {
    static std::unordered_map<std::string, Clock::time_point> memo;
    return memo;
}

[[nodiscard]] bool recentlyUnconfined(const std::string_view helper) {
    const std::scoped_lock lock(memoMutex());
    auto& memo = unconfinedUntil();
    const auto it = memo.find(std::string(helper));
    if (it == memo.end()) return false;
    if (Clock::now() < it->second) return true;
    memo.erase(it);
    return false;
}

void rememberUnconfined(const std::string_view helper) {
    const std::scoped_lock lock(memoMutex());
    unconfinedUntil()[std::string(helper)] = Clock::now() + kUnconfinedMemo;
}

[[nodiscard]] std::string_view command(const contract::StillSource source) {
    return source == contract::StillSource::VideoPoster ? "poster" : "still";
}

[[nodiscard]] std::vector<std::string> args(const contract::StillSource source, const uint32_t size) {
    if (source == contract::StillSource::VideoPoster)
        return {"--max-width", std::to_string(std::clamp<uint32_t>(size, 16, 4096)), "--deadline-seconds",
                std::string(kPosterDeadlineSeconds)};
    return {"--size", std::to_string(std::clamp<uint32_t>(size, 16, 8192))};
}

[[nodiscard]] int orientationOf(const nlohmann::json& result) {
    if (!result.is_object()) return 1;
    const auto it = result.find("orientation");
    if (it == result.end() || !it->is_number_integer()) return 1;
    const auto value = it->get<int>();
    return value >= 1 && value <= 8 ? value : 1;
}

}

std::string_view stillHelper(const contract::StillSource source) {
    switch (source) {
        case contract::StillSource::VideoPoster: return derive::kMediaHelper;
        case contract::StillSource::CameraRaw: return derive::kRawHelper;
        case contract::StillSource::Decoded:
        case contract::StillSource::None: break;
    }
    return {};
}

bool stillAvailable(const contract::StillSource source) {
    if (source == contract::StillSource::Decoded) return true;
    const auto helper = stillHelper(source);
    if (helper.empty()) return false;
    return derive::Runner::helperAvailable(helper) && !still_impl::recentlyUnconfined(helper);
}

HelperStill runStillHelper(const contract::StillSource source, storage::PlaintextReader& input, const uint32_t size) {
    const auto helper = stillHelper(source);
    if (helper.empty()) throw std::invalid_argument("This still is not made by a helper");
    if (still_impl::recentlyUnconfined(helper))
        throw ConverterUnavailable(std::string(helper) + " cannot run confined on this host");

    auto limits = derive::limitsFromConfig();
    limits.wallTimeout = std::min<std::chrono::milliseconds>(limits.wallTimeout, still_impl::kStillWallTimeout);
    limits.maxCpuSeconds = std::min(limits.maxCpuSeconds, still_impl::kStillCpuSeconds);
    limits.maxOutputBytes = std::min(limits.maxOutputBytes, still_impl::kStillMaxOutputBytes);

    HelperStill still;
    derive::RunRequest request;
    request.command = std::string(still_impl::command(source));
    request.args = still_impl::args(source, size);
    request.input = &input;
    request.limits = limits;
    request.sink = [&still](const std::span<const uint8_t> bytes) {
        still.image.insert(still.image.end(), bytes.begin(), bytes.end());
    };

    derive::RunResult result;
    try {
        request.executable = derive::Runner::helperPath(helper);
        result = derive::Runner::run(request);
    } catch (const derive::HelperUnavailable& e) {
        throw ConverterUnavailable(e.what());
    }

    if (result.ok()) {
        if (still.image.empty()) throw InvalidInput(std::string(helper) + " produced no image");
        if (source == contract::StillSource::CameraRaw) still.orientation = still_impl::orientationOf(result.result);
        return still;
    }

    const auto reason = result.failureReason();
    const auto message = result.failureMessage();
    if (reason == "sandbox_unavailable") {
        still_impl::rememberUnconfined(helper);
        throw ConverterUnavailable(message);
    }
    // The same split as preview::derive::Queue: what retrying can't change is a property of this generation.
    if (reason == "limit_exceeded") throw LimitExceeded(message);
    if (reason == "invalid_input" || reason == "unsupported" || reason == "crashed" || reason == "timeout")
        throw InvalidInput(message);
    throw std::runtime_error(message);   // cancelled, protocol, internal: transient
}

void resetStillHelperStateForTesting() {
    const std::scoped_lock lock(still_impl::memoMutex());
    still_impl::unconfinedUntil().clear();
}

}
