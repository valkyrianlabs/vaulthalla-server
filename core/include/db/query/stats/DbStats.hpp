#pragma once

#include <memory>

namespace vh::stats::model { struct DbStats; }

namespace vh::db::query::stats {

struct DbStats {
    static std::shared_ptr<vh::stats::model::DbStats> snapshot();
    // The counters' past is kept by the process and read from stats_snapshot once: a test with its own rows starts over.
    static void forgetHistoryForTesting();
};

}
