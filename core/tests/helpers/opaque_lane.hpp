#pragma once

// The encrypted mirror's object lane without a socket (#554; peer/OpaqueClient.hpp, protocols/device/PeerOpaque.hpp):
// a Transport that hands each request to the host's handler functions as the HTTP session would (the body pulled only
// when the store asks for it, as the 100 Continue does), and the answer back as header and body chunks. Used by
// OpaqueLaneDbTest and the publisher's tests (OpaquePublisherDbTest), which rewrite the target's vault uid because one
// database can't hold a vault and its opaque copy under the same uid.

#include "peer/OpaqueClient.hpp"
#include "peer/Peer.hpp"
#include "protocols/device/PeerOpaque.hpp"

#include <boost/beast/http.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace vh::test::opaque_lane {

namespace lane = vh::peer::opaque;
namespace object = vh::peer::object;
namespace po = vh::protocols::device::peer_opaque;
namespace bhttp = boost::beast::http;

// What the client sent, as the host would see it on the wire (target and headers; a generation's introduced list).
struct Captured {
    std::string method;
    std::string target;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string introduces;
};

// The HTTP session's part, without the socket: the request built from the client's, the body pulled through a
// BodyStream only when the store asks for it, the response handed back as header and body chunks.
class HandlerTransport final : public lane::Transport {
public:
    explicit HandlerTransport(vh::peer::Principal caller) : caller_(std::move(caller)) {}

    std::function<std::string(const std::string&)> rewriteTarget{};   // the target as the host sees it
    std::function<void(const lane::Request&)> beforeRequest{};          // a hook before each request reaches the host

    std::optional<uint64_t> cutAfter{};         // the answer's body breaks off after this many bytes
    std::optional<uint64_t> failBodyAfter{};    // the request's body: the connection fails after this many bytes
    uint64_t lastPulled{0};                     // request body bytes the host read last time
    std::vector<Captured> captured{};

    lane::Exchange exchange(const lane::Request& request, const object::HeaderSink& onHeader,
                            const object::BodySink& onBody) override {
        if (beforeRequest) beforeRequest(request);
        const auto target = rewriteTarget ? rewriteTarget(request.target) : request.target;
        bhttp::request<bhttp::string_body> req{bhttp::string_to_verb(request.method), target, 11};
        for (const auto& [k, v] : request.headers) req.set(k, v);
        req.keep_alive(true);
        captured.push_back({request.method, request.target, request.headers, {}});

        lane::Exchange ex{.status = object::FetchStatus::Complete, .address = "handler"};
        vh::protocols::http::model::preview::Response response;
        if (request.method == "PUT") {
            const auto length = request.bodyLength.value_or(0);
            uint64_t sent = 0;
            std::string introduces;
            const auto statedIntroduces = std::stoull([&] {
                for (const auto& [k, v] : request.headers)
                    if (k == lane::kIntroducesHeader) return v;
                return std::string("0");
            }());
            po::BodyStream body([&](const std::span<char> out) -> std::size_t {
                if (failBodyAfter && sent >= *failBodyAfter) throw std::runtime_error("connection reset");
                auto want = std::min<uint64_t>(out.size(), length - sent);
                if (failBodyAfter) want = std::min<uint64_t>(want, *failBodyAfter - sent);
                if (want == 0) return 0;
                const auto n = request.body(std::span<uint8_t>(reinterpret_cast<uint8_t*>(out.data()), want));
                if (introduces.size() < statedIntroduces)
                    introduces.append(out.data(), std::min<std::size_t>(n, statedIntroduces - introduces.size()));
                sent += n;
                return n;
            });
            response = po::put(req, caller_, length, body);
            lastPulled = body.pulled();
            captured.back().introduces = introduces;
            if (body.failed()) {
                ex.status = object::FetchStatus::Interrupted;   // the session drops the connection
                return ex;
            }
        } else {
            response = po::serve(req, caller_);
        }
        const bool head = request.method == "HEAD";
        return std::visit(
            [&](auto& res) -> lane::Exchange {
                using T = std::decay_t<decltype(res)>;
                lane::Header h{.status = res.result_int()};
                for (const auto& f : res) h.fields.emplace_back(std::string(f.name_string()), std::string(f.value()));
                ex.http_status = h.status;
                if constexpr (std::is_same_v<T, vh::protocols::http::model::preview::StreamResponse>) {
                    h.contentLength = res.length;
                    if (!onHeader(h) || head || !res.reader) return ex;
                    std::vector<uint8_t> chunk(64 * 1024);
                    uint64_t done = 0;
                    while (done < res.length) {
                        if (cutAfter && done >= *cutAfter) {
                            ex.status = object::FetchStatus::Interrupted;
                            return ex;
                        }
                        auto want = std::min<uint64_t>(chunk.size(), res.length - done);
                        if (cutAfter) want = std::min<uint64_t>(want, *cutAfter - done);
                        const auto n = res.reader->read(res.offset + done, std::span<uint8_t>(chunk.data(), want));
                        if (n == 0) break;
                        done += n;
                        ex.received += n;
                        if (!onBody(std::span<const uint8_t>(chunk.data(), n))) return ex;
                    }
                    return ex;
                } else if constexpr (std::is_same_v<T, vh::protocols::http::string_response>) {
                    h.contentLength = res.body().size();
                    if (!onHeader(h) || head || res.body().empty()) return ex;
                    ex.received = res.body().size();
                    (void)onBody(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(res.body().data()),
                                                          res.body().size()));
                    return ex;
                } else {
                    ADD_FAILURE() << "unexpected response type";
                    return ex;
                }
            },
            response);
    }

private:
    vh::peer::Principal caller_;
};


}
