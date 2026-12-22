#pragma once

#include "storage/Remote.hpp"
#include "storage/s3/Controller.hpp"

namespace vh::storage {

// The request budget of one remote for as long as this lives, counted from zero.
class ScopedS3RequestBudget final {
public:
    ScopedS3RequestBudget(const Remote& remote, const s3::S3RequestBudget& budget)
        : remote_(remote) {
        remote_.resetS3RequestMetrics();
        remote_.configureS3RequestBudget(budget);
    }

    ScopedS3RequestBudget(const ScopedS3RequestBudget&) = delete;
    ScopedS3RequestBudget& operator=(const ScopedS3RequestBudget&) = delete;

    ~ScopedS3RequestBudget() {
        try {
            remote_.clearS3RequestBudget();
        } catch (...) {
        }
    }

    [[nodiscard]] s3::S3RequestMetrics metrics() const {
        return remote_.s3RequestMetrics();
    }

private:
    const Remote& remote_;
};

}
