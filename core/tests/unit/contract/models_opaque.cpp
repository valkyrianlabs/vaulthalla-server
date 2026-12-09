// Contract models: opaque vaults (#553, #554) against their serializer (see model_suites.hpp): a vault with a head (and so
// every generation field, a parent hash included) and one before its first generation.

#include "model_suites.hpp"

#include "mirror/opaque/Publisher.hpp"
#include "ops/OpaqueMirrors.hpp"
#include "vault/opaque/Model.hpp"

#include <nlohmann/json.hpp>

namespace vh::test::contract_models {

void checkOpaqueVaultModels(Checker& c) {
    namespace opq = vh::vault::opaque;
    const std::string hash(64, 'a');
    opq::Readout withHead{.vault_id = 12, .vault_uid = {}, .display_name = "Finance",
                          .owner = {.node_id = "node-a", .key_fingerprint = "fp-a"}, .storage_bytes = 4096,
                          .object_count = 3, .staged_count = 1,
                          .last_generation = opq::Generation{.generation = 2, .parent_hash = std::string(64, 'b'),
                                                             .hash = hash, .size = 512, .received_at = 1800000000},
                          .retention = {.owner = 8, .effective = 5}, .created_at = 1799990000,
                          .closed_at = 1800000300};   // #554 slice G1: its link ended, kept here
    c.check(nlohmann::json(withHead), "OpaqueVaultReadout", "vault.opaque.get (with a head)");
    c.check(nlohmann::json(withHead.owner), "OpaqueVaultKeyOwner", "the key owner");
    c.check(nlohmann::json(*withHead.last_generation), "OpaqueVaultGeneration", "a later generation");
    c.check(nlohmann::json(opq::Generation{.generation = 1, .hash = hash, .size = 10, .received_at = 1}),
            "OpaqueVaultGeneration", "generation 1 (no parent)");
    c.check(nlohmann::json(withHead.retention), "OpaqueVaultRetention", "the retention");
    c.check(nlohmann::json(opq::Readout{.vault_id = 13, .display_name = "Empty", .owner = {"n", "f"},
                                        .retention = {.owner = 1, .effective = 1}}),
            "OpaqueVaultReadout", "vault.opaque.list opaque_vaults[] (no generation yet)");

    // #554: an opaque copy offer as each side records it, open (nulls) and finished (every optional field set).
    namespace om = vh::ops::opaque_mirrors;
    om::OpaqueLink open{.id = 4, .link_uid = "0b6f5e1c-3d2a-4c8b-9e7f-1a2b3c4d5e6f", .side = "core", .peer_id = 2,
                        .vault_uid = {}, .vault_id = 3, .display_name = "Finance", .size_bytes = 4096, .retention = 5,
                        .owner_node_id = "node-a", .owner_key_fingerprint = hash, .state = "offered", .notify = true,
                        .created_at = 1800000000, .updated_at = 1800000000, .expires_at = 1800600000};
    vh::peer::Record peer;
    peer.id = 2;
    peer.node_id = "node-b";
    peer.name = "vps";
    c.check(om::toJson(open, peer), "OpaqueMirrorLink", "mirror.opaque.offer link (open)");
    om::OpaqueLink done = open;
    done.side = "host";
    done.vault_id.reset();
    done.state = "declined";
    done.notify = false;
    done.retention_override = true;
    done.reason = "opaque_fingerprint_mismatch";
    done.detail = "the key fingerprint the offer states is not of a key this server pinned";
    done.attempts = 2;
    done.last_error = "peer.opaque.answer: no answer from the linked server";
    done.linked_at = 1800000100;
    done.finished_at = 1800000200;
    done.remove_copy = false;          // #554 slice G1: ended by its owner, the copy kept
    done.copy_outcome = "kept";
    done.purge_copy = "keep";
    c.check(om::toJson(done, std::nullopt), "OpaqueMirrorLink", "mirror.opaque.list links[] (finished, server unknown)");
    c.check(om::boundaryJson(), "OpaqueCopyBoundary", "the boundary an offer states");

    // #554 slice E: an accepted copy's publish status, never published (nulls) and behind a busy host (all set).
    namespace pub = vh::mirror::opaque::publisher;
    om::OpaqueLink linked = open;
    linked.state = "linked";
    linked.linked_at = 1800000100;
    const auto never = pub::statusJson(linked, {.link_id = 4}, {}, std::nullopt);
    c.check(never, "OpaqueCopyPublish", "an accepted copy never published");
    const auto busy = pub::statusJson(
        linked,
        {.link_id = 4, .state = "behind", .reason = "host_busy", .detail = "generation 3: the copy is busy (a dump)",
         .head_generation = 2, .incomplete_through = 1, .retention_sent = 4, .reconciled = true, .objects_sent = 12, .bytes_sent = 40960,
         .published_at = 1800000300, .not_before = 1800000330, .behind_since = 1800000290, .attempts = 2,
         .next_attempt_at = 1800000390},
        {.objects = 12, .bytes = 40960}, 3);
    c.check(busy, "OpaqueCopyPublish", "a copy behind a busy host");
    EXPECT_EQ(busy.at("next_attempt_at"), 1800000390);
    EXPECT_EQ(busy.at("attempts"), 2);
    EXPECT_EQ(busy.at("behind_since"), 1800000290);
    EXPECT_TRUE(never.at("next_attempt_at").is_null());
    auto withPublish = om::toJson(linked, peer);
    withPublish["publish"] = busy;
    c.check(withPublish, "OpaqueMirrorLink", "mirror.opaque.get links[] (core, linked, publishing)");
}

}
