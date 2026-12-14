#include "rbac/identities/Group.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/Timestamp.hpp"
#include "rbac/role/Vault.hpp"

#include <nlohmann/json.hpp>

#include <stdexcept>

namespace vh::rbac::identities {

Group::Group(const unsigned int id, std::shared_ptr<const GroupState> initial, const bool detached)
    : id(id), state_(std::move(initial)), detached_(detached) {}

std::shared_ptr<Group> Group::detached(const unsigned int id, GroupState state) {
    return std::shared_ptr<Group>(new Group(id, std::make_shared<const GroupState>(std::move(state)), true));
}

void Group::replaceDetachedState(GroupState next) {
    if (!detached_) throw std::logic_error("canonical groups change only through identities::Manager");
    publish(std::make_shared<const GroupState>(std::move(next)));
}

std::string Group::name() const { return state()->name; }
std::optional<unsigned int> Group::linuxGid() const { return state()->linux_gid; }
std::optional<std::string> Group::description() const { return state()->description; }
bool Group::deleted() const { return state()->deleted; }
bool Group::remote() const { return state()->remote; }

nlohmann::json to_json(const Group& g, const std::vector<GroupMember>* members) {
    const auto s = g.state();
    nlohmann::json list = nlohmann::json::array();
    if (members)
        for (const auto& member : *members) list.push_back(member);

    nlohmann::json j = {
        {"id", g.id},
        {"name", s->name},
        {"description", s->description},
        {"created_at", rbac::formatTimestamp(s->created_at)},
        {"members", list}
    };

    if (s->linux_gid) j["gid"] = *s->linux_gid;
    if (s->updated_at.has_value()) j["updated_at"] = rbac::formatTimestamp(*s->updated_at);
    return j;
}

void to_json(nlohmann::json& j, const GroupMember& gm) {
    j = {
        {"user", to_public_json(gm.user)},
        {"joined_at", rbac::formatTimestamp(gm.joined_at)}
    };
}

nlohmann::json to_json(const std::vector<GroupMember>& members) {
    auto j = nlohmann::json::array();
    for (const auto& member : members) j.push_back(member);
    return j;
}

std::string to_string(const std::shared_ptr<Group>& g, const std::vector<GroupMember>& members) {
    const auto s = g->state();
    std::string out;
    out += "Group Name: " + s->name + "\n";
    out += "Group ID: " + std::to_string(g->id) + "\n";
    if (s->description) out += "\nDescription: " + *s->description;
    out += "\nCreated at: " + rbac::formatTimestamp(s->created_at);
    if (s->updated_at) out += "\nUpdated at: " + rbac::formatTimestamp(*s->updated_at);

    out += "\nMembers:\n";
    for (const auto& member : members)
        out += "  - " + member.user->name() + " (ID: " + std::to_string(member.user->id) + "), Joined at: " +
               rbac::formatTimestamp(member.joined_at) + "\n";

    return out;
}

std::string to_string(const GroupMember& gm) {
    return "Member: " + gm.user->name() + " (ID: " + std::to_string(gm.user->id) + "), Joined at: " +
           rbac::formatTimestamp(gm.joined_at);
}

std::string to_string(const std::vector<GroupMember>& members) {
    if (members.empty()) return "No members found";

    std::string out = "Group Members:\n";
    for (const auto& member : members) out += "  - " + to_string(member) + "\n";
    return out;
}

}
