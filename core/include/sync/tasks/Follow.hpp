#pragma once

#include "concurrency/Task.hpp"
#include "storage/Fwd.hpp"
#include "sync/BucketChange.hpp"
#include "sync/Fwd.hpp"
#include "sync/Progress.hpp"

#include <functional>
#include <memory>

namespace vh::sync::tasks {

// One file follows its bucket (sync/BucketChange.hpp).
struct Follow final : concurrency::PromisedTask {
    std::shared_ptr<storage::CloudEngine> engine;
    bucket_change::Change change;
    std::shared_ptr<model::ScopedOp> op;
    progress::Pass::Transfer shown;
    std::function<void(bucket_change::Result::Outcome)> done;   // on this thread

    Follow(std::shared_ptr<storage::CloudEngine> eng, bucket_change::Change what, std::shared_ptr<model::ScopedOp> op,
           progress::Pass::Transfer shown = {}, std::function<void(bucket_change::Result::Outcome)> done = {});

    void operator()() override;
};

}
