#pragma once

#include "concurrency/Task.hpp"
#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"
#include "sync/Fwd.hpp"
#include "sync/Progress.hpp"

#include <memory>

namespace vh::sync::tasks {

struct Download final : concurrency::PromisedTask {
    std::shared_ptr<storage::CloudEngine> engine;
    const storage::Remote& remote;   // of the engine
    std::shared_ptr<fs::model::File> file;
    std::shared_ptr<model::ScopedOp> op;
    bool freeAfterDownload;
    progress::Pass::Transfer shown;

    Download(std::shared_ptr<storage::CloudEngine> eng,
                 const storage::Remote& from,
                 std::shared_ptr<fs::model::File> f,
                 std::shared_ptr<model::ScopedOp> op,
                 bool freeAfter = false,
                 progress::Pass::Transfer shown = {});

    void operator()() override;
};

}
