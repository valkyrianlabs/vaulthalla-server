#pragma once

#include <curl/curl.h>

#include <chrono>
#include <cstdint>

// Progress inside one object's transfer, for whoever shows it (sync::progress). A thread that installed a
// ScopedTransferObserver hears how much of the object it is sending or receiving has moved, taken from what libcurl
// counts anyway: no request, no log line and no database write is made for it. Every other thread is unchanged.
namespace vh::storage::s3 {

// A part that failed in passing and is sent again after `pause`.
struct PartRetry {
    std::uint64_t part{}, parts{};       // 1-based, of how many
    unsigned attempt{}, attempts{};      // this retry, of how many the part may have
    std::chrono::milliseconds pause{};
    bool connection{};                   // the connection failed; false: the provider answered that it is busy
};

class TransferObserver {
public:
    virtual ~TransferObserver() = default;
    // Of the object, from its start: the parts the provider confirmed and what of the running request went to the
    // connection. It falls back when a part has to be sent again. At most every kTransferInterval, except when a part
    // is confirmed. Called on the transferring thread; must not throw or wait.
    virtual void sent(std::uint64_t bytes) noexcept = 0;
    virtual void received(std::uint64_t bytes) noexcept = 0;
    virtual void retrying(const PartRetry& retry) noexcept = 0;
};

inline constexpr std::chrono::milliseconds kTransferInterval{250};

// Installs `observer` on the calling thread for the transfer of one object.
class ScopedTransferObserver {
public:
    explicit ScopedTransferObserver(TransferObserver& observer) noexcept;
    ~ScopedTransferObserver();
    ScopedTransferObserver(const ScopedTransferObserver&) = delete;
    ScopedTransferObserver& operator=(const ScopedTransferObserver&) = delete;

    // The calling thread's; null without one.
    [[nodiscard]] static ScopedTransferObserver* current() noexcept;

    // The multipart driver: `bytes` of the object are confirmed, and the next part follows them.
    void confirmed(std::uint64_t bytes) noexcept;
    void retrying(const PartRetry& retry) noexcept;
    // libcurl's counts for the running request.
    void moved(std::uint64_t received, std::uint64_t sent) noexcept;

private:
    TransferObserver& observer_;
    ScopedTransferObserver* previous_;
    std::uint64_t confirmed_{};
    std::chrono::steady_clock::time_point next_{};
};

// Makes a request report to the thread's observer; nothing without one. It takes CURLOPT_XFERINFOFUNCTION, and keeps
// what that is used for otherwise: a request still ends when the thread's work is cancelled (curl/Http.hpp).
void observeTransfer(CURL* handle) noexcept;

}
