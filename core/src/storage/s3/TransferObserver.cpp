#include "storage/s3/TransferObserver.hpp"

#include "storage/s3/curl/Http.hpp"

#include <curl/curl.h>

#include <algorithm>

namespace vh::storage::s3 {

namespace {

thread_local ScopedTransferObserver* installedObserver = nullptr;

int reportTransfer(void*, const curl_off_t dltotal, const curl_off_t dlnow, const curl_off_t ultotal,
                   const curl_off_t ulnow) {
    if (auto* observer = ScopedTransferObserver::current())
        observer->moved(static_cast<std::uint64_t>(std::max<curl_off_t>(dlnow, 0)),
                        static_cast<std::uint64_t>(std::max<curl_off_t>(ulnow, 0)));
    return curl::http::cancellationProgressHook(nullptr, dltotal, dlnow, ultotal, ulnow);
}

}

ScopedTransferObserver::ScopedTransferObserver(TransferObserver& observer) noexcept
    : observer_(observer), previous_(installedObserver) {
    installedObserver = this;
}

ScopedTransferObserver::~ScopedTransferObserver() { installedObserver = previous_; }

ScopedTransferObserver* ScopedTransferObserver::current() noexcept { return installedObserver; }

void ScopedTransferObserver::confirmed(const std::uint64_t bytes) noexcept {
    confirmed_ = bytes;
    next_ = std::chrono::steady_clock::now() + kTransferInterval;
    observer_.sent(bytes);
}

void ScopedTransferObserver::retrying(const PartRetry& retry) noexcept {
    observer_.sent(confirmed_);
    observer_.retrying(retry);
}

void ScopedTransferObserver::moved(const std::uint64_t received, const std::uint64_t sent) noexcept {
    const auto now = std::chrono::steady_clock::now();
    if (now < next_) return;
    next_ = now + kTransferInterval;
    // A PUT's answer is received too, and a GET sends nothing: one of the two is the object.
    if (sent > 0) observer_.sent(confirmed_ + sent);
    else if (received > 0) observer_.received(received);
}

void observeTransfer(CURL* handle) noexcept {
    if (!installedObserver) return;
    curl_easy_setopt(handle, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(handle, CURLOPT_XFERINFOFUNCTION, reportTransfer);
}

}
