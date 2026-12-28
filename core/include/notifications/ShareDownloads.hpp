#pragma once

#include <string>

namespace vh::share {
struct Transfer;
namespace transfers { struct Refusal; }
}

// Tells whoever made a share link or a package that a download of it is complete, or has been interrupted for a while (#673,
// design/sharing/transfers.md): to every app and console they are signed in to, as the ws event share.transfer.noticed, and by
// email where operator emails are on and their account has an address. What they miss, share.transfer.notices still has.
namespace vh::notifications::share_downloads {

void tell(const share::Transfer& transfer) noexcept;

// That a linked server had no room for a download or an upload of a link of theirs (event share.download.refused). Kept with the
// link; told once an hour at most.
void refused(const std::string& shareId, const std::string& server, const share::transfers::Refusal& refusal);

}
