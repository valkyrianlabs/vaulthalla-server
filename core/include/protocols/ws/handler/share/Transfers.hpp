#pragma once

#include "protocols/ws/Fwd.hpp"
#include "share/Fwd.hpp"

#include <memory>
#include <nlohmann/json_fwd.hpp>

namespace vh::share {
struct Transfer;
}

namespace vh::protocols::ws::handler::share {

using json = nlohmann::json;

// Downloads through share links and packages, for whoever manages the link (#673, design/sharing/transfers.md).
struct Transfers {
    // share.transfer.list: the downloads of one link or package.
    static json list(const json& payload, const std::shared_ptr<Session>& session);
    // share.transfer.notices: what the caller was told about their own links since a point in time.
    static json notices(const json& payload, const std::shared_ptr<Session>& session);

    // ShareTransferNotice
    static json noticeJson(const vh::share::Transfer& transfer);
};

}
