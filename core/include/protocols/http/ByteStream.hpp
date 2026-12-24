#pragma once

#include <boost/asio.hpp>
#include <boost/system/system_error.hpp>

#include <chrono>
#include <cstddef>
#include <functional>

namespace vh::protocols::http {

using tcp = boost::asio::ip::tcp;

// Blocking I/O with real deadlines over a connection's byte stream: plain TCP (TimedStream) or TLS on the device
// listener. Satisfies Beast's SyncReadStream/SyncWriteStream; each call moves at most one buffer of the sequence
// (read_some/write_some may be partial).
class ByteStream {
public:
    virtual ~ByteStream() = default;

    void setTimeout(const std::chrono::milliseconds timeout) { timeout_ = timeout; }

    template<class MutableBufferSequence>
    std::size_t read_some(const MutableBufferSequence& buffers, boost::system::error_code& ec) {
        for (auto it = boost::asio::buffer_sequence_begin(buffers); it != boost::asio::buffer_sequence_end(buffers); ++it)
            if (const boost::asio::mutable_buffer b(*it); b.size() > 0) return readSome(b, ec);
        ec = {};
        return 0;
    }
    template<class MutableBufferSequence>
    std::size_t read_some(const MutableBufferSequence& buffers) {
        boost::system::error_code ec;
        const auto n = read_some(buffers, ec);
        if (ec) throw boost::system::system_error(ec);
        return n;
    }
    template<class ConstBufferSequence>
    std::size_t write_some(const ConstBufferSequence& buffers, boost::system::error_code& ec) {
        for (auto it = boost::asio::buffer_sequence_begin(buffers); it != boost::asio::buffer_sequence_end(buffers); ++it)
            if (const boost::asio::const_buffer b(*it); b.size() > 0) return writeSome(b, ec);
        ec = {};
        return 0;
    }
    template<class ConstBufferSequence>
    std::size_t write_some(const ConstBufferSequence& buffers) {
        boost::system::error_code ec;
        const auto n = write_some(buffers, ec);
        if (ec) throw boost::system::system_error(ec);
        return n;
    }

protected:
    virtual std::size_t readSome(boost::asio::mutable_buffer buffer, boost::system::error_code& ec) = 0;
    virtual std::size_t writeSome(boost::asio::const_buffer buffer, boost::system::error_code& ec) = 0;

    std::chrono::milliseconds timeout_{std::chrono::seconds(30)};
};

// The accepted socket, non-blocking, every read/write waiting with poll() bounded by the current deadline
// (SO_RCVTIMEO/SO_SNDTIMEO are ignored by Asio's blocking ops).
class TimedStream final : public ByteStream {
public:
    explicit TimedStream(tcp::socket& socket) : socket_(socket) {}

protected:
    std::size_t readSome(boost::asio::mutable_buffer buffer, boost::system::error_code& ec) override;
    std::size_t writeSome(boost::asio::const_buffer buffer, boost::system::error_code& ec) override;

private:
    std::size_t io(bool reading, const std::function<std::size_t(boost::system::error_code&)>& op,
                   boost::system::error_code& ec);

    tcp::socket& socket_;
};

} // namespace vh::protocols::http
