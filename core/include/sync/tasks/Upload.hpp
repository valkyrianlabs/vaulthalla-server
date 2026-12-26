#pragma once

#include "concurrency/Task.hpp"
#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"
#include "sync/Fwd.hpp"
#include "sync/Progress.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace vh::sync::tasks {

struct Upload final : concurrency::PromisedTask {
    std::shared_ptr<storage::CloudEngine> engine;
    const storage::Remote& remote;   // of the engine
    std::shared_ptr<fs::model::File> file;
    std::shared_ptr<model::ScopedOp> op;
    std::optional<std::string> previousETag;
    progress::Pass::Transfer shown;
    std::function<void(const std::shared_ptr<fs::model::File>&)> sent;   // called once the bucket has it, on this thread

    Upload(std::shared_ptr<storage::CloudEngine> eng,
                 const storage::Remote& to,
                 std::shared_ptr<fs::model::File> f,
                 std::shared_ptr<model::ScopedOp> op,
                 std::optional<std::string> previousETag = std::nullopt,
                 progress::Pass::Transfer shown = {},
                 std::function<void(const std::shared_ptr<fs::model::File>&)> sent = {});

    void operator()() override;
};

}
