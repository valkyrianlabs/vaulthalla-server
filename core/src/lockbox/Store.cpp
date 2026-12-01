#include "lockbox/Store.hpp"

#include "db/query/lockbox/Lockbox.hpp"

namespace vh::lockbox {
namespace store_detail {

using Query = db::query::lockbox::Lockbox;

class QueryStore final : public Store {
public:
    Lockbox insert(const NewLockbox& row) override { return Query::insert(row); }
    std::optional<Lockbox> get(const std::string& id) override { return Query::get(id); }
    std::optional<Lockbox> getByLookupId(const std::string& lookupId) override { return Query::getByLookupId(lookupId); }
    std::vector<Lockbox> listForOwner(const uint32_t ownerId) override { return Query::listForOwner(ownerId); }
    std::vector<Lockbox> listAll() override { return Query::listAll(); }
    uint64_t countLive(const uint32_t ownerId) override { return Query::countLive(ownerId); }
    std::optional<Lockbox> seal(const SealInput& input) override { return Query::seal(input); }
    std::optional<Lockbox> transition(const std::string& id, const std::vector<State>& from, const State to,
                                      const std::time_t at) override {
        return Query::transition(id, from, to, at);
    }
    std::vector<Lockbox> expireDue(const std::time_t now) override { return Query::expireDue(now); }
    std::vector<Lockbox> markAllSealedLost(const std::time_t at) override { return Query::markAllSealedLost(at); }
    bool removeTerminal(const std::string& id) override { return Query::removeTerminal(id); }
};

}

std::shared_ptr<Store> makeQueryStore() { return std::make_shared<store_detail::QueryStore>(); }

}
