#include "vault/LocalSpaceMover.hpp"

#include "db/query/fs/LocalSpace.hpp"
#include "log/Registry.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/s3/curl/Http.hpp"

#include <algorithm>
#include <string>
#include <utility>

namespace vh::vault::local_space {

namespace local_space_mover_detail {

constexpr const char* kVaultChanged = "the vault's settings were changed";
constexpr const char* kByHand = "somebody is keeping or freeing files of the vault";

std::shared_ptr<storage::CloudEngine> engineOf(const uint32_t vaultId) {
    const auto& manager = runtime::Deps::get().storageManager;
    auto engine = std::dynamic_pointer_cast<storage::CloudEngine>(manager ? manager->getEngine(vaultId) : nullptr);
    return engine && engine->vault && !engine->remotes().empty() ? engine : nullptr;
}

}

Mover::Mover() : AsyncService("LocalSpaceMover") {}

Mover::~Mover() {
    Mover::onStop();
    stop();
}

const std::shared_ptr<Mover>& Mover::instance() {
    static const auto mover = std::make_shared<Mover>();
    return mover;
}

void Mover::queue(const uint32_t vaultId) {
    if (std::ranges::find(line_, vaultId) == line_.end()) line_.push_back(vaultId);
}

void Mover::wake(const uint32_t vaultId) {
    {
        std::scoped_lock lock(mutex_);
        queue(vaultId);
    }
    changed_.notify_one();
}

std::optional<MoveOut> Mover::turn(const uint32_t vaultId, const std::chrono::seconds time) {
    namespace d = local_space_mover_detail;
    std::optional<MoveOut> out;
    if (const auto engine = d::engineOf(vaultId)) {
        const storage::s3::curl::http::ScopedCancellation cancellation(&cancelled_);
        out = moveOut(engine, static_cast<unsigned int>(time.count()),
                      {.stop = [&]() -> std::optional<std::string> {
                          if (byHand(vaultId)) return d::kByHand;
                          return d::engineOf(vaultId) == engine ? std::nullopt : std::make_optional<std::string>(d::kVaultChanged);
                      }, .progress = {}});
    }
    std::scoped_lock lock(mutex_);
    if (out) last_.insert_or_assign(vaultId, *out);
    else last_.erase(vaultId);
    return out;
}

std::optional<MoveOut> Mover::last(const uint32_t vaultId) const {
    std::scoped_lock lock(mutex_);
    const auto it = last_.find(vaultId);
    return it == last_.end() ? std::nullopt : std::make_optional(it->second);
}

std::vector<Stuck> Mover::stuck() const {
    std::vector<Stuck> out;
    std::scoped_lock lock(mutex_);
    for (const auto& [vault, last] : last_) {
        Stuck one{.vault_id = vault, .stays = {}};
        for (const auto& [why, count] : last.stays)
            if (!temporary(why)) one.stays.emplace(why, count);
        if (!one.stays.empty()) out.push_back(std::move(one));
    }
    return out;
}

Mover::ByHand::ByHand(const uint32_t vaultId) : vault_(vaultId) {
    const auto& mover = instance();
    std::scoped_lock lock(mover->mutex_);
    ++mover->hands_[vault_];
}

Mover::ByHand::~ByHand() {
    const auto& mover = instance();
    {
        std::scoped_lock lock(mover->mutex_);
        if (const auto it = mover->hands_.find(vault_); it != mover->hands_.end() && --it->second == 0) mover->hands_.erase(it);
        mover->queue(vault_);
    }
    mover->changed_.notify_one();
}

bool Mover::byHand(const uint32_t vaultId) const {
    std::scoped_lock lock(mutex_);
    return hands_.contains(vaultId);
}

void Mover::resetForTesting() {
    std::scoped_lock lock(mutex_);
    line_.clear();
    last_.clear();
    hands_.clear();
    cancelled_ = false;
}

void Mover::onStop() {
    {
        std::scoped_lock lock(mutex_);
        cancelled_ = true;
    }
    changed_.notify_all();
}

void Mover::runLoop() {
    using Clock = std::chrono::steady_clock;
    {
        std::scoped_lock lock(mutex_);
        cancelled_ = shouldStop();
    }
    auto everyone = Clock::now() + first_;
    if (!lazySleep(first_)) return;
    while (!shouldStop()) {
        std::optional<uint32_t> vault;
        {
            std::unique_lock lock(mutex_);
            changed_.wait_until(lock, everyone, [&] { return cancelled_ || !line_.empty(); });
            if (cancelled_) return;
            if (!line_.empty()) {
                vault = line_.front();
                line_.pop_front();
            }
        }
        try {
            if (Clock::now() >= everyone) {
                everyone = Clock::now() + kEvery;
                const auto all = db::query::fs::LocalSpace::vaultsWithBucketOnly();
                std::scoped_lock lock(mutex_);
                for (const auto id : all) queue(id);
                std::erase_if(last_, [&](const auto& v) { return std::ranges::find(all, v.first) == all.end(); });
            }
            if (!vault) continue;
            // It goes on at once only when its time was up. What else stopped it is waited for.
            if (const auto done = turn(*vault); done && done->left.files && done->time_was_up) {
                std::scoped_lock lock(mutex_);
                queue(*vault);
            }
        } catch (const std::exception& e) {
            log::Registry::storage()->error("[LocalSpaceMover] Vault {}: {}", vault.value_or(0), e.what());
            if (!lazySleep(std::chrono::seconds(30))) return;   // the database is away, say
        }
    }
}

}
