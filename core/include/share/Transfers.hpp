#pragma once

#include "concurrency/AsyncService.hpp"
#include "db/Fwd.hpp"
#include "share/Fwd.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <nlohmann/json_fwd.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// Whether what was given really arrived (#673, design/sharing/transfers.md): one record per download through a share link or a
// package, over however many connections and restarts it takes. share_transfer (migration 219) keeps it.
namespace vh::share {

// Which bytes of a download were sent. Sorted, and what touches is one.
class ByteRanges {
public:
    void add(uint64_t from, uint64_t to);  // [from, to)
    void remove(uint64_t from, uint64_t to);
    [[nodiscard]] uint64_t size() const;
    [[nodiscard]] bool covers(uint64_t total) const;
    [[nodiscard]] bool has(uint64_t at) const;
    // Where the last range that begins before `at` ends; 0: there is none.
    [[nodiscard]] uint64_t endBefore(uint64_t at) const;
    // How much from `at` on went out in one piece; 0: `at` itself didn't.
    [[nodiscard]] uint64_t after(uint64_t at) const;
    [[nodiscard]] std::string text() const;  // "0-100,200-300"
    [[nodiscard]] static ByteRanges parse(std::string_view text);

    // A client that asks for more scattered pieces than this isn't kept count of piece by piece.
    static constexpr std::size_t kMaxPieces = 2048;

private:
    std::map<uint64_t, uint64_t> ranges_;  // from -> to
};

struct Transfer {
    enum class State { Running, Interrupted, Complete };
    // Why it stopped, as far as this server can tell.
    enum class Reason { None, Left, Stalled, LinkClosed, ServerStopped, Unreadable };

    uint64_t id{};
    std::string share_id;
    std::string event;       // what the audit trail calls it: the event its start is recorded as
    std::string visitor;     // who, for telling one from another: a session, or a digest of link, address and browser
    std::optional<std::string> email{};       // the address they confirmed
    std::optional<std::string> user_agent{};
    std::optional<uint32_t> entry_id{};
    std::string path;        // in the vault
    std::string name;        // what it is called at the other end
    std::string etag;
    uint64_t size{};
    ByteRanges sent{};
    uint64_t served{};       // how many bytes went out in all, those that went out twice included
    uint64_t speed{};        // bytes a second; the last known one, unless it runs
    State state{State::Running};
    Reason reason{Reason::None};
    uint32_t resumes{};
    std::time_t started_at{};
    std::time_t moved_at{};  // when the last byte went out
    std::optional<std::time_t> ended_at{};
    // The link it belongs to, where a query says so.
    std::string link_name{};
    uint32_t vault_id{};
    bool package{false};
    // What its sender was told, and when.
    std::optional<State> notice{};
    std::optional<std::time_t> noticed_at{};

    Transfer() = default;
    explicit Transfer(pqxx::row_ref row);

    // What went out more than once.
    [[nodiscard]] uint64_t again() const { return served - std::min(served, sent.size()); }

    // Management JSON (ShareTransfer). Never the visitor's key.
    [[nodiscard]] nlohmann::json toJson() const;
};

[[nodiscard]] std::string to_string(Transfer::State state);
[[nodiscard]] std::string to_string(Transfer::Reason reason);
[[nodiscard]] Transfer::State transfer_state_from_string(std::string_view text);
[[nodiscard]] Transfer::Reason transfer_reason_from_string(std::string_view text);

namespace transfers {

// A download or an upload of a link that never began: the linked server it opens at has a quota for links, and no room for it
// (share/Quota.hpp, over there). As that server told it.
struct Refusal {
    std::string node_id{};
    std::time_t at{};
    bool upload{false};
    uint64_t needs{}, left{}, volume{};
    std::string period{};                // 1d, 1w, 1m
    std::optional<std::time_t> room{};   // none: never, with the setting it has
    std::string reference{};
};
[[nodiscard]] nlohmann::json toJson(const Refusal& refusal);
// nullopt for anything that is none.
[[nodiscard]] std::optional<Refusal> refusalFrom(const nlohmann::json& j);

// The downloads of one link in short.
struct Summary {
    uint64_t running{}, interrupted{}, complete{};
    std::optional<Transfer> latest{};  // one that runs, else the one that moved last
    std::optional<Refusal> refused{};  // the last one of a week, unless something has begun since or the link opens elsewhere now
};
[[nodiscard]] nlohmann::json toJson(const Summary& summary);

// What somebody is about to get.
struct Request {
    std::shared_ptr<Principal> principal;
    std::string client;   // as access::ShareContext::client; empty: the visitor's session says who it is
    std::string event;
    std::optional<uint32_t> entry_id{};
    std::string path, name, etag;
    uint64_t size{};
};

// The service: what runs is counted in memory, and written down every few seconds. All of it is one process's.
class Tracker : public concurrency::AsyncService {
public:
    using Clock = std::chrono::steady_clock;

    static constexpr std::chrono::seconds kTick{2};
    static constexpr std::chrono::seconds kSave{6};
    // A connection that ends isn't an interruption while another follows within this time: programs that fetch in pieces.
    static constexpr std::chrono::seconds kSettle{30};
    // Its sender hears of an interruption only when nobody went on for this long, and of none that had hardly begun.
    static constexpr std::chrono::minutes kNoticeAfter{30};
    static constexpr std::chrono::seconds kWorthANotice{10};
    static constexpr unsigned kNoticesADay = 20;  // for one link
    // One that is complete and asked for again within this time is the same download, as the link counts it.
    static constexpr std::chrono::minutes kSameDownload{30};
    // Its end can still be asked for this long: what a proxy or a socket had taken, and the visitor never got.
    static constexpr std::chrono::hours kLateEnd{24};
    // What may go out a second time before it is another download. A connection that breaks costs what was on its way, a few MB at
    // most, over and over for a small file. So: as much again as the download is, or ten times that up to 256 MB.
    [[nodiscard]] static constexpr uint64_t freeAgain(const uint64_t size) {
        constexpr uint64_t kSmall = 256ULL << 20U;
        return std::max(size, size < kSmall / 10 ? size * 10 : kSmall);
    }

    // One connection's part.
    class Connection {
    public:
        // Counts: what goes out is news. Repeats: somebody asks once more for parts of what is complete. Nothing: for all of it.
        enum class Kind { Counts, Repeats, Nothing };

        Connection(Tracker& tracker, uint64_t id, uint64_t first, uint64_t length, Kind kind);
        ~Connection();  // without an end: as if the visitor had left
        Connection(const Connection&) = delete;
        Connection& operator=(const Connection&) = delete;

        void sent(uint64_t total);
        void ended(uint64_t total, Transfer::Reason why);  // None: everything it was asked for

    private:
        Tracker& tracker_;
        const uint64_t id_, first_, length_;
        const Kind kind_;
        uint64_t sent_{0};
        bool over_{false};
    };

    Tracker();
    [[nodiscard]] static const std::shared_ptr<Tracker>& instance();

    // Bytes [first, first + length) are about to go out.
    [[nodiscard]] std::shared_ptr<Connection> begin(const Request& request, uint64_t first, uint64_t length);
    // Whether a request from `first` on goes on with a download that is on record: it is not another one, for max_downloads either.
    [[nodiscard]] bool goesOn(const Request& request, uint64_t first);

    // What is known of links, the latest state included.
    [[nodiscard]] std::unordered_map<std::string, Summary> summaries(const std::vector<std::string>& shareIds);
    [[nodiscard]] std::vector<Transfer> ofLink(const std::string& shareId, unsigned limit);
    // What the maker of links was told since then, oldest first.
    [[nodiscard]] std::vector<Transfer> noticesFor(uint32_t userId, std::time_t since, unsigned limit);

    // One look at `now`: speeds, what has stopped, what is due to be written or told. The loop calls it; tests call it.
    void tick(Clock::time_point now);
    // What a process that ended without a word left behind: nothing of this one's runs yet.
    void recover();
    // A server that stops: whatever still runs is interrupted by that.
    void settleAll();

    void start() override;
    void stop() override;

    // Tests: notices go to `sink`.
    using Sink = std::function<void(const Transfer&)>;
    void setSinkForTesting(Sink sink);
    void forgetForTesting();  // what is in memory, as a crash does

protected:
    void runLoop() override;

private:
    struct Live {
        Transfer transfer;
        unsigned connections{0};
        uint64_t moved{0}, measured{0};
        Clock::time_point measuredAt{}, savedAt{}, quietSince{};
        Transfer::Reason why{Transfer::Reason::None};
        bool dirty{false};
        std::shared_ptr<Principal> principal{};
    };

    [[nodiscard]] std::optional<Transfer> find(const Request& request, const std::string& visitor,
                                               const std::optional<std::string>& email, uint64_t first);
    void moved(uint64_t id, uint64_t from, uint64_t to, bool news);
    void over(uint64_t id, uint64_t first, uint64_t length, uint64_t sent, Transfer::Reason why);
    void settle(Live& live, Transfer::Reason why, std::vector<std::function<void()>>& after);
    void save(const std::vector<Transfer>& transfers);
    void overlay(Transfer& transfer);

    mutable std::mutex mutex_;   // live_ and sink_; never held while the database is asked
    std::mutex beginning_;       // one at a time finds or makes its record
    std::mutex saving_;          // what is written is never older than what was
    std::unordered_map<uint64_t, Live> live_;
    Clock::time_point noticesAt_{};
    Sink sink_;
};

}

}
