// Contract models: packages against their declared shapes (see model_suites.hpp), through the handlers' own builders.

#include "model_suites.hpp"

#include "fs/model/File.hpp"
#include "protocols/ws/handler/share/Packages.hpp"
#include "share/Packages.hpp"
#include "share/Transfers.hpp"

namespace vh::test_contract_models_packages {

std::shared_ptr<share::Package> package(const bool sent) {
    auto p = std::make_shared<share::Package>();
    p->link = std::make_shared<share::Link>();
    auto& l = *p->link;
    l.id = "0b9c6a40-5d3e-4a39-9a43-6f1e7f2c1d11";
    l.vault_id = 4;
    l.name = "Christmas 1999";
    l.created_at = 1760000000;
    p->packed_at = 1760000000;
    if (!sent) return p;
    l.expires_at = 1790000000;
    l.access_count = 3;
    l.download_count = 2;
    p->recipient = "Oma";
    p->sender = "Alex";
    p->message = "Have fun!";
    p->emails = {"oma@example.com"};
    p->published_at = 1760000100;
    p->last_download_at = 1760000200;
    return p;
}

}

namespace vh::test::contract_models {

void checkPackageModels(Checker& c) {
    namespace pm = test_contract_models_packages;
    using protocols::ws::handler::share::Packages;
    using protocols::ws::handler::share::PackageVisitor;
    const std::vector<share::PackageItem> items{{.name = "films", .directory = true, .files = 2, .size_bytes = 7},
                                                {.name = "notes.txt", .files = 1, .size_bytes = 5}};
    c.check(Packages::packageJson({.package = pm::package(true), .items = items, .missing = 1, .owner = "alex",
                                   .via = share::packages::Front{.node_id = "a-node", .name = "front", .url = "https://files.example.com"}, .mine = true},
                                  {.complete = 1, .latest = share::Transfer{}}),
            "Package", "package.get (its sender, sent)");
    c.check(Packages::packageJson({.package = pm::package(false), .items = items, .owner = "alex",
                                   .via = share::packages::Front{.node_id = "a-node", .name = "front", .url = {}}}, {}), "Package",
            "package.list packages[] (somebody else's, a draft)");

    auto film = std::make_shared<fs::model::File>();
    film->size_bytes = 7;
    const share::PackageContents contents{.members = {{.path = "films"}, {.path = "films/a.mkv", .file = film}}};
    for (const bool sent : {true, false})
        c.check(PackageVisitor::packageJson({.package = pm::package(sent), .contents = contents}, "vhs_token"),
                "PackageForRecipient", "package.public.open package");
}

}
