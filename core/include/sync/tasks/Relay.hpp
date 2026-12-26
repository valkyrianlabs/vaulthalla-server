#pragma once

#include "concurrency/Task.hpp"
#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"
#include "sync/Fwd.hpp"
#include "sync/Progress.hpp"

#include <filesystem>
#include <memory>

namespace vh::sync::tasks {

// Upload of a file that isn't on disk: its sealed bytes come from another of the vault's buckets, through a temporary
// file in `dir` (CloudEngine::relay). Run on the pass's own thread, one at a time.
struct Relay final : concurrency::PromisedTask {
    std::shared_ptr<storage::CloudEngine> engine;
    const storage::Remote& remote;   // where it goes
    std::shared_ptr<fs::model::File> file;
    std::filesystem::path dir;
    std::shared_ptr<model::ScopedOp> op;
    progress::Pass::Transfer shown;

    Relay(std::shared_ptr<storage::CloudEngine> eng, const storage::Remote& to, std::shared_ptr<fs::model::File> f,
          std::filesystem::path dir, std::shared_ptr<model::ScopedOp> op, progress::Pass::Transfer shown = {});

    void operator()() override;
};

}
