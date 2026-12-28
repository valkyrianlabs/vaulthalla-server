// vh-test-tier: db-only
//
// What an S3 gateway bucket holds: the vault's files as they are at the time of the request
// (db::query::s3::ObjectState), on every surface of the gateway (LIST, HEAD, GET) and for every kind of vault.
//
// Before these tests existed the listing was read from s3_gateway_object, a table filled before each listing with the
// rows it lacked and never corrected:
//   - a file replaced on another surface kept the size and ETag it was first listed with (a film listed while it was
//     still being copied stayed at 0 bytes for good), a renamed file stayed listed under its old name as well, and a
//     folder emptied elsewhere stayed a prefix;
//   - a vault whose provider keys are opaque names (opaque_v1) listed `o/<uid>` from the provider's index and none of
//     its files, uploaded or not.
//
//   S3GatewayNamespaceDbTest.*   real engines and vaults (a local vault; S3 vaults over a fake versioned bucket, with
//                                real sync passes), through protocols::s3::ObjectStore

#include "../helpers/bytes.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/s3_gateway.hpp"
#include "../helpers/versioned_bucket.hpp"

#include "db/Transactions.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/s3/Gateway.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "ops/Vaults.hpp"
#include "protocols/s3/Error.hpp"
#include "protocols/s3/ObjectStore.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "sync/model/RemotePolicy.hpp"

#include <gtest/gtest.h>
#include <pqxx/pqxx>

#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace vh::test_s3_namespace {

using test_support::versioned::Versioning;
using vh::test::bin::bytes;
using vh::test::bin::randomBytes;
using Bytes = std::vector<uint8_t>;
using Strategy = sync::model::RemotePolicy::Strategy;
using Upstream = db::query::s3::Gateway::Upstream;

// What a client sees of one listing: every key with its size, and the common prefixes.
struct Listing {
    std::map<std::string, uint64_t> sizes;
    std::map<std::string, std::string> etags;
    std::set<std::string> prefixes;

    [[nodiscard]] std::vector<std::string> keys() const {
        std::vector<std::string> out;
        for (const auto& [key, size] : sizes) out.push_back(key);
        return out;
    }
};

class S3GatewayNamespaceDbTest : public vh::test::db::Suite {
protected:
    static void SetUpTestSuite() { (void)setUpDbSuite("test_s3_gateway_namespace"); }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        db::Transactions::exec("S3GatewayNamespaceDbTest::clear", [](pqxx::work& txn) {
            txn.exec("DELETE FROM s3_gateway_bucket");
            txn.exec("DELETE FROM s3_gateway_object");
        });
    }

    // A bucket of the gateway on one vault, as its owner uses it.
    struct Bucket {
        std::shared_ptr<storage::Engine> engine;
        std::string name;

        [[nodiscard]] uint32_t vault() const { return engine->vault->id; }
        [[nodiscard]] protocols::s3::ResolvedBucket resolved() const {
            return protocols::s3::ObjectStore{}.resolveBucket(name, superUser);
        }
    };

    static Bucket bind(const std::shared_ptr<storage::Engine>& engine, const std::string& mode) {
        Bucket out{.engine = engine, .name = "ns-" + std::to_string(engine->vault->id)};
        db::query::s3::Gateway::bindBucket({.vault_id = engine->vault->id, .bucket_name = out.name,
                                            .api_exclusive = false, .mode = mode, .created_by = superUser->id});
        return out;
    }

    // A local vault with its engine, and a bucket on it.
    static Bucket localBucket() {
        const auto vault = ops::vaults::create(superUser, {.name = "ns_local_" + vh::test::uniqueTag('n')});
        return bind(runtime::Deps::get().storageManager->getEngine(vault->id), "local");
    }

    // An S3 vault over a fake versioned bucket (its keys opaque names, or paths), and a gateway bucket on it.
    struct CloudBucket {
        test_support::versioned::CloudVault vault;
        Bucket bucket;
    };
    static CloudBucket cloudBucket(const bool opaque, const Strategy strategy = Strategy::Mirror) {
        auto vault = test_support::versioned::makeCloudVault(superUser, "ns", Versioning::Enabled, opaque, strategy);
        vault.engine->remote_policy()->conflict_policy = sync::model::RemotePolicy::ConflictPolicy::KeepLocal;
        auto bucket = bind(vault.engine, "remote_cache");
        return {.vault = std::move(vault), .bucket = std::move(bucket)};
    }

    // ── the vault's other surfaces (the mount, the web console, a sync pass write through these) ──────────────────

    static std::shared_ptr<fs::model::File> write(const Bucket& b, const std::string& path, const Bytes& content) {
        // As a copy through the mount would: the folders first (mkdir creates what is missing, like `mkdir -p`).
        if (const auto parent = std::filesystem::path(path).parent_path(); parent != "/") b.engine->mkdir(parent, superUser);
        return fs::Filesystem::createFile({.path = path, .fuse_path = b.engine->vaultPathToFusePath(path),
                                           .buffer = content, .engine = b.engine, .user = superUser, .overwrite = true});
    }
    static void rename(const Bucket& b, const std::string& from, const std::string& to) {
        ASSERT_EQ(fs::Filesystem::rename(b.engine->vaultPathToFusePath(from), b.engine->vaultPathToFusePath(to),
                                         superUser), 0);
    }
    static void remove(const Bucket& b, const std::string& path) { b.engine->remove(path, superUser->id); }

    // ── the gateway ───────────────────────────────────────────────────────────────────────────────────────────

    static Listing list(const Bucket& b, const std::string& prefix = {}, const std::string& delimiter = {}) {
        const protocols::s3::ObjectStore objects;
        db::query::s3::ObjectListParams params;
        params.prefix = prefix;
        if (!delimiter.empty()) params.delimiter = delimiter;
        Listing out;
        for (;;) {
            const auto page = objects.listObjects(b.resolved(), params);
            for (const auto& object : page.objects) {
                EXPECT_FALSE(out.sizes.contains(object.object_key)) << object.object_key << " is listed twice";
                out.sizes[object.object_key] = object.size_bytes;
                out.etags[object.object_key] = object.etag;
            }
            out.prefixes.insert(page.common_prefixes.begin(), page.common_prefixes.end());
            if (!page.is_truncated) return out;
            params.after = page.next_after;
        }
    }
    static db::query::s3::ObjectState head(const Bucket& b, const std::string& key) {
        return protocols::s3::ObjectStore{}.headObject(b.resolved(), key);
    }
    static protocols::s3::ObjectBody get(const Bucket& b, const std::string& key) {
        return protocols::s3::ObjectStore{}.getObject(b.resolved(), key);
    }
    static db::query::s3::ObjectState put(const Bucket& b, const std::string& key, const Bytes& content,
                                          const std::map<std::string, std::string>& metadata = {},
                                          const std::string& contentType = "video/x-matroska") {
        const protocols::s3::ObjectStore objects;
        protocols::s3::PutObjectOptions options;
        options.content_type = contentType;
        options.content_type_explicit = true;
        options.metadata = metadata;
        return objects.putObject(b.resolved(), key, content, options);
    }
    // The S3 error code a call answers with ("" when it answers).
    template <typename Call>
    static std::string refusal(Call&& call) {
        try {
            call();
        } catch (const protocols::s3::S3Error& e) {
            return e.code;
        }
        return {};
    }

    // LIST, HEAD and GET say the same of every object: its size, its ETag and, for GET, bytes of that size.
    static void expectOneAnswer(const Bucket& b) {
        const auto listed = list(b);
        for (const auto& [key, size] : listed.sizes) {
            if (key.ends_with('/')) continue;
            SCOPED_TRACE(key);
            const auto state = head(b, key);
            EXPECT_EQ(state.size_bytes, size);
            EXPECT_EQ(state.etag, listed.etags.at(key));
            const auto body = get(b, key);
            EXPECT_EQ(body.state.etag, state.etag);
            EXPECT_EQ(body.bytes().size(), size);
        }
    }

    static std::vector<std::string> indexedKeys(const uint32_t vaultId) {
        return db::Transactions::exec("S3GatewayNamespaceDbTest::indexedKeys", [&](pqxx::work& txn) {
            std::vector<std::string> out;
            for (const auto& row : txn.exec("SELECT object_key FROM remote_object_index WHERE vault_id = $1 "
                                            "ORDER BY object_key", pqxx::params{vaultId}))
                out.push_back(row[0].as<std::string>());
            return out;
        });
    }

    static std::vector<std::string> recordedKeys(const uint32_t vaultId) {
        return db::Transactions::exec("S3GatewayNamespaceDbTest::recordedKeys", [&](pqxx::work& txn) {
            std::vector<std::string> out;
            for (const auto& row : txn.exec("SELECT object_key FROM s3_gateway_object WHERE vault_id = $1 "
                                            "ORDER BY object_key USING ~<~", pqxx::params{vaultId}))
                out.push_back(row[0].as<std::string>());
            return out;
        });
    }
};

// ── a local vault, changed on its other surfaces ───────────────────────────────────────────────────────────────

TEST_F(S3GatewayNamespaceDbTest, AFileWrittenElsewhereIsAnObjectAtOnce) {
    const auto b = localBucket();
    EXPECT_TRUE(list(b).sizes.empty());

    write(b, "/films/first.mkv", randomBytes(1000, 1));
    EXPECT_EQ(list(b).sizes, (std::map<std::string, uint64_t>{{"films/first.mkv", 1000}}));

    // A second one, after the bucket has been listed: nothing is left over from the first listing to hide it.
    write(b, "/films/second.mkv", randomBytes(2500, 2));
    write(b, "/notes.txt", bytes("hello"));
    EXPECT_EQ(list(b).sizes, (std::map<std::string, uint64_t>{{"films/first.mkv", 1000}, {"films/second.mkv", 2500},
                                                               {"notes.txt", 5}}));
    EXPECT_EQ(list(b, "films/").keys(), (std::vector<std::string>{"films/first.mkv", "films/second.mkv"}));
    const auto top = list(b, "", "/");
    EXPECT_EQ(top.keys(), (std::vector<std::string>{"notes.txt"}));
    EXPECT_EQ(top.prefixes, (std::set<std::string>{"films/"}));
    expectOneAnswer(b);
}

// The case that made a media library unusable: a film listed while it was still being copied in stayed at the size
// it had then, in LIST, for good, and the client (rclone takes sizes from LIST) served it empty.
TEST_F(S3GatewayNamespaceDbTest, AReplacedFileShowsItsNewSizeAndANewETag) {
    const auto b = localBucket();
    const auto final = randomBytes(5000, 3);

    write(b, "/films/copying.mkv", {});   // the copy has only been started
    const auto begun = list(b);
    EXPECT_EQ(begun.sizes.at("films/copying.mkv"), 0u);

    write(b, "/films/copying.mkv", randomBytes(1000, 4));
    const auto partly = list(b);
    EXPECT_EQ(partly.sizes.at("films/copying.mkv"), 1000u);
    EXPECT_NE(partly.etags.at("films/copying.mkv"), begun.etags.at("films/copying.mkv"));

    write(b, "/films/copying.mkv", final);
    const auto done = list(b);
    EXPECT_EQ(done.sizes, (std::map<std::string, uint64_t>{{"films/copying.mkv", 5000}}));
    EXPECT_NE(done.etags.at("films/copying.mkv"), partly.etags.at("films/copying.mkv"));
    EXPECT_EQ(head(b, "films/copying.mkv").size_bytes, 5000u);
    EXPECT_EQ(get(b, "films/copying.mkv").bytes(), final);
    expectOneAnswer(b);

    // The same bytes written again are a new generation of the file, and the bucket says so: a client that kept the
    // ETag is told to read again (an ETag that is not a PUT's MD5 names the generation, not the content).
    write(b, "/films/copying.mkv", final);
    EXPECT_NE(list(b).etags.at("films/copying.mkv"), done.etags.at("films/copying.mkv"));

    // Unchanged, it keeps its answer from one request to the next.
    EXPECT_EQ(list(b).etags, list(b).etags);
}

TEST_F(S3GatewayNamespaceDbTest, ARenamedOrMovedFileIsListedUnderItsNewKeyOnly) {
    const auto b = localBucket();
    const auto content = randomBytes(3000, 5);
    write(b, "/films/a.mkv", content);
    write(b, "/films/kept.mkv", randomBytes(10, 6));
    b.engine->mkdir("/archive", superUser);
    ASSERT_EQ(list(b).keys(), (std::vector<std::string>{"films/a.mkv", "films/kept.mkv"}));

    rename(b, "/films/a.mkv", "/films/b.mkv");
    EXPECT_EQ(list(b).keys(), (std::vector<std::string>{"films/b.mkv", "films/kept.mkv"}));
    EXPECT_EQ(refusal([&] { (void)head(b, "films/a.mkv"); }), "NoSuchKey");
    EXPECT_EQ(refusal([&] { (void)get(b, "films/a.mkv"); }), "NoSuchKey");
    EXPECT_EQ(get(b, "films/b.mkv").bytes(), content);

    rename(b, "/films/b.mkv", "/archive/b.mkv");   // into another folder
    EXPECT_EQ(list(b).keys(), (std::vector<std::string>{"archive/b.mkv", "films/kept.mkv"}));
    EXPECT_EQ(list(b, "", "/").prefixes, (std::set<std::string>{"archive/", "films/"}));

    rename(b, "/films", "/movies");                // a folder, with what is under it
    EXPECT_EQ(list(b).keys(), (std::vector<std::string>{"archive/b.mkv", "movies/kept.mkv"}));
    EXPECT_EQ(list(b, "", "/").prefixes, (std::set<std::string>{"archive/", "movies/"}));
    EXPECT_TRUE(list(b, "films/").sizes.empty());
    expectOneAnswer(b);
}

TEST_F(S3GatewayNamespaceDbTest, ADeletedFileLeavesTheBucketAndItsFolderWithIt) {
    const auto b = localBucket();
    write(b, "/films/only.mkv", randomBytes(100, 7));
    write(b, "/top.txt", bytes("x"));
    ASSERT_EQ(list(b, "", "/").prefixes, (std::set<std::string>{"films/"}));

    remove(b, "/films/only.mkv");
    const auto after = list(b, "", "/");
    EXPECT_EQ(after.keys(), (std::vector<std::string>{"top.txt"}));
    EXPECT_TRUE(after.prefixes.empty()) << "a folder with no file under it is not a prefix";
    EXPECT_EQ(refusal([&] { (void)head(b, "films/only.mkv"); }), "NoSuchKey");
    EXPECT_EQ(refusal([&] { (void)get(b, "films/only.mkv"); }), "NoSuchKey");

    // A new file at the old name is that new file.
    write(b, "/films/only.mkv", randomBytes(7, 8));
    EXPECT_EQ(list(b).sizes.at("films/only.mkv"), 7u);
}

// A web upload stages its bytes as a file in the folder it uploads to until it commits. That is the server's scratch
// on every other surface (snapshots, archives, sync), and no object either.
TEST_F(S3GatewayNamespaceDbTest, AnUploadsStagingFileIsNotAnObject) {
    const auto b = localBucket();
    write(b, "/films/done.mkv", randomBytes(10, 30));
    const std::string staging = "/films/.upload-http-0123456789abcdef.part";
    ASSERT_TRUE(fs::isUploadStagingName(std::filesystem::path(staging).filename().string()));
    write(b, staging, randomBytes(500, 31));
    write(b, "/films/.upload-http-looks-alike.mkv", bytes("a file of the user's"));

    EXPECT_EQ(list(b).keys(), (std::vector<std::string>{"films/.upload-http-looks-alike.mkv", "films/done.mkv"}));
    EXPECT_EQ(refusal([&] { (void)head(b, staging.substr(1)); }), "NoSuchKey");
    EXPECT_EQ(refusal([&] { (void)get(b, staging.substr(1)); }), "NoSuchKey");
    expectOneAnswer(b);
}

// ── what a PUT stated, and for how long it holds ───────────────────────────────────────────────────────────────

TEST_F(S3GatewayNamespaceDbTest, APutsETagAndMetadataHoldWhileTheFileIsWhatItWrote) {
    const auto b = localBucket();
    const auto content = randomBytes(4096, 9);
    const auto stored = put(b, "films/put.mkv", content, {{"mtime", "1766500000.5"}});
    const auto md5 = "\"" + protocols::s3::ObjectStore::md5Hex(content) + "\"";
    ASSERT_EQ(stored.etag, md5);

    auto listed = list(b);
    EXPECT_EQ(listed.etags.at("films/put.mkv"), md5);
    auto state = head(b, "films/put.mkv");
    EXPECT_EQ(state.etag, md5);
    EXPECT_EQ(state.content_type, std::optional<std::string>{"video/x-matroska"});
    EXPECT_EQ(get(b, "films/put.mkv").metadata, (std::map<std::string, std::string>{{"mtime", "1766500000.5"}}));

    // Replaced on another surface by a file of the very same size: no longer that PUT's object.
    const auto other = randomBytes(4096, 10);
    write(b, "/films/put.mkv", other);
    listed = list(b);
    EXPECT_NE(listed.etags.at("films/put.mkv"), md5) << "an MD5 that is not the content's fails a client's check";
    state = head(b, "films/put.mkv");
    EXPECT_EQ(state.etag, listed.etags.at("films/put.mkv"));
    EXPECT_NE(state.content_type, std::optional<std::string>{"video/x-matroska"});
    const auto body = get(b, "films/put.mkv");
    EXPECT_TRUE(body.metadata.empty()) << "the modification time a client stored is the replaced file's";
    EXPECT_EQ(body.bytes(), other);
    expectOneAnswer(b);

    // A PUT of it again is a record of the file as it is now.
    const auto again = put(b, "films/put.mkv", other, {{"mtime", "1766600000"}});
    EXPECT_EQ(again.etag, "\"" + protocols::s3::ObjectStore::md5Hex(other) + "\"");
    EXPECT_EQ(head(b, "films/put.mkv").etag, again.etag);
    EXPECT_EQ(get(b, "films/put.mkv").metadata, (std::map<std::string, std::string>{{"mtime", "1766600000"}}));

    // Renamed elsewhere: the object under the new key was never PUT, and nothing is left under the old one.
    rename(b, "/films/put.mkv", "/films/moved.mkv");
    EXPECT_EQ(list(b).keys(), (std::vector<std::string>{"films/moved.mkv"}));
    EXPECT_NE(head(b, "films/moved.mkv").etag, again.etag);
    EXPECT_TRUE(get(b, "films/moved.mkv").metadata.empty());
    // Another file written at the old key does not inherit the record that is still stored under it.
    write(b, "/films/put.mkv", randomBytes(4096, 11));
    EXPECT_NE(head(b, "films/put.mkv").etag, again.etag);
    EXPECT_TRUE(get(b, "films/put.mkv").metadata.empty());
}

// A key rotation or a format conversion re-seals the same plaintext under a new IV. What the PUT said of the content
// is as true as before, so its record goes along (the statement those use, compare_and_set_file_encryption_iv_*).
TEST_F(S3GatewayNamespaceDbTest, AReSealOfTheSameContentKeepsWhatAPutStated) {
    const auto b = localBucket();
    const auto content = randomBytes(2048, 12);
    const auto stored = put(b, "films/sealed.mkv", content, {{"mtime", "1766500000"}});

    auto file = db::query::fs::File::getFileByPath(b.vault(), "/films/sealed.mkv");
    ASSERT_TRUE(file);
    const auto oldIv = file->encryption_iv;
    ASSERT_FALSE(oldIv.empty());
    const auto oldVersion = file->encrypted_with_key_version;

    for (const bool withHash : {false, true}) {
        SCOPED_TRACE(withHash ? "a key rotation (new sealed-bytes hash)" : "a conversion");
        const auto before = file->encryption_iv;
        file->encryption_iv = withHash ? "cm90YXRlZC1pdi0wMDAwMDAwMA==" : "Y29udmVydGVkLWl2LTAwMDAwMA==";
        ASSERT_TRUE(db::query::fs::File::compareAndSetEncryptionIVAndVersion(
            *file, before, oldVersion, withHash ? std::make_optional<std::string>(std::string(128, 'a')) : std::nullopt));
        const auto state = head(b, "films/sealed.mkv");
        EXPECT_EQ(state.etag, stored.etag);
        EXPECT_EQ(state.file_generation, std::optional<std::string>{file->encryption_iv});
        EXPECT_EQ(protocols::s3::ObjectStore{}.lookupObject(b.resolved(), "films/sealed.mkv").state.etag, stored.etag);
        EXPECT_EQ(db::query::s3::Gateway::listObjectMetadata(b.vault(), "films/sealed.mkv"),
                  (std::map<std::string, std::string>{{"mtime", "1766500000"}}));
        EXPECT_EQ(list(b).etags.at("films/sealed.mkv"), stored.etag);
    }

    // A re-seal that lost its race (the row is no longer the generation it re-sealed) changes neither.
    auto stale = *file;
    stale.encryption_iv = "bG9zdC10aGUtcmFjZS0wMDAwMDAwMA==";
    EXPECT_FALSE(db::query::fs::File::compareAndSetEncryptionIVAndVersion(stale, oldIv, oldVersion));
    EXPECT_EQ(head(b, "films/sealed.mkv").etag, stored.etag);
}

TEST_F(S3GatewayNamespaceDbTest, ADirectoryMarkerIsAnObjectOfItsOwn) {
    const auto b = localBucket();
    (void)put(b, "empty-folder/", {}, {{"made-by", "a client"}}, "application/x-directory");
    write(b, "/films/a.mkv", randomBytes(10, 13));

    EXPECT_EQ(list(b).keys(), (std::vector<std::string>{"empty-folder/", "films/a.mkv"}));
    EXPECT_EQ(list(b, "", "/").prefixes, (std::set<std::string>{"empty-folder/", "films/"}));
    EXPECT_EQ(head(b, "empty-folder/").size_bytes, 0u);
    EXPECT_EQ(db::query::s3::Gateway::listObjectMetadata(b.vault(), "empty-folder/"),
              (std::map<std::string, std::string>{{"made-by", "a client"}}));

    protocols::s3::ObjectStore{}.deleteObject(b.resolved(), "empty-folder/");
    EXPECT_EQ(list(b).keys(), (std::vector<std::string>{"films/a.mkv"}));
}

// ── an S3 vault whose provider keys are opaque names ───────────────────────────────────────────────────────────

// The vault as the report had it: opaque_v1, mirror strategy, keep_local, bound with --mode remote_cache. One file is
// in the bucket already, two are on the server's disk only.
TEST_F(S3GatewayNamespaceDbTest, AnOpaqueVaultIsListedByItsFilesNeverByObjectNames) {
    const auto c = cloudBucket(true);
    const auto& b = c.bucket;
    const auto uploaded = randomBytes(6000, 14);
    const auto waiting = randomBytes(700, 15);

    write(b, "/VHS Originals/cooper-misc.mp4", uploaded);
    const auto pass = test_support::versioned::runSyncPass(c.vault.engine, {.expectOk = true});
    ASSERT_TRUE(pass.ok);
    write(b, "/VHS Originals/not-uploaded-yet.mp4", waiting);
    write(b, "/readme.txt", bytes("three files"));

    // What the provider's index holds: object names, which the listing used to copy.
    const auto indexed = indexedKeys(b.vault());
    ASSERT_FALSE(indexed.empty());
    for (const auto& key : indexed) ASSERT_TRUE(key.starts_with("o/") || key.starts_with(".vaulthalla/")) << key;

    const auto all = list(b);
    EXPECT_EQ(all.sizes, (std::map<std::string, uint64_t>{{"VHS Originals/cooper-misc.mp4", 6000},
                                                           {"VHS Originals/not-uploaded-yet.mp4", 700},
                                                           {"readme.txt", 11}}));
    EXPECT_EQ(list(b, "VHS Originals/").keys(),
              (std::vector<std::string>{"VHS Originals/cooper-misc.mp4", "VHS Originals/not-uploaded-yet.mp4"}));
    const auto top = list(b, "", "/");
    EXPECT_EQ(top.keys(), (std::vector<std::string>{"readme.txt"}));
    EXPECT_EQ(top.prefixes, (std::set<std::string>{"VHS Originals/"}));
    EXPECT_TRUE(list(b, "o/").sizes.empty());
    EXPECT_TRUE(list(b, ".vaulthalla/").sizes.empty());

    EXPECT_EQ(get(b, "VHS Originals/cooper-misc.mp4").bytes(), uploaded);
    EXPECT_EQ(get(b, "VHS Originals/not-uploaded-yet.mp4").bytes(), waiting);
    expectOneAnswer(b);

    // An object name is not a key of the bucket: not listed, not answered, not readable, and not deletable.
    for (const auto& key : indexed) {
        SCOPED_TRACE(key);
        EXPECT_EQ(refusal([&] { (void)head(b, key); }), "NoSuchKey");
        EXPECT_EQ(refusal([&] { (void)get(b, key); }), "NoSuchKey");
        EXPECT_FALSE(db::query::s3::Gateway::getObjectState(b.vault(), key, Upstream::ByPath))
            << "the query itself leaves an opaque vault's index out, whatever its caller asks";
        protocols::s3::ObjectStore{}.deleteObject(b.resolved(), key);
    }
    EXPECT_EQ(indexedKeys(b.vault()), indexed) << "deleting a key the bucket doesn't have touches nothing";
    db::query::s3::ObjectListParams everything;
    for (const auto& object : db::query::s3::Gateway::listObjectStates(b.vault(), everything, Upstream::ByPath).objects)
        EXPECT_FALSE(object.object_key.starts_with("o/") || object.object_key.starts_with(".vaulthalla/"))
            << object.object_key;

    // Changes on the vault's other surfaces show as they do for a local vault, uploaded or not.
    rename(b, "/VHS Originals/cooper-misc.mp4", "/VHS Originals/cooper-1994.mp4");
    remove(b, "/readme.txt");
    write(b, "/VHS Originals/not-uploaded-yet.mp4", randomBytes(900, 16));
    EXPECT_EQ(list(b).sizes, (std::map<std::string, uint64_t>{{"VHS Originals/cooper-1994.mp4", 6000},
                                                               {"VHS Originals/not-uploaded-yet.mp4", 900}}));
    EXPECT_EQ(get(b, "VHS Originals/cooper-1994.mp4").bytes(), uploaded);
    ASSERT_TRUE(test_support::versioned::runSyncPass(c.vault.engine, {.purgeTrash = true, .expectOk = true}).ok);
    EXPECT_EQ(list(b).sizes, (std::map<std::string, uint64_t>{{"VHS Originals/cooper-1994.mp4", 6000},
                                                               {"VHS Originals/not-uploaded-yet.mp4", 900}}));
    expectOneAnswer(b);
}

// ── an S3 vault whose provider keys are paths ──────────────────────────────────────────────────────────────────

TEST_F(S3GatewayNamespaceDbTest, AnObjectOnlyTheProviderHasIsStillListedWhereKeysArePaths) {
    const auto c = cloudBucket(false, Strategy::Mirror);
    const auto& b = c.bucket;
    ASSERT_FALSE(c.vault.engine->opaqueLayout());

    write(b, "/docs/local-and-uploaded.txt", bytes("in both places"));
    ASSERT_TRUE(test_support::versioned::runSyncPass(c.vault.engine, {.expectOk = true}).ok);
    write(b, "/docs/local-only.txt", bytes("not uploaded"));
    const auto remoteId = db::Transactions::exec("S3GatewayNamespaceDbTest::remote", [&](pqxx::work& txn) {
        const auto id = txn.exec("SELECT id FROM vault_remote WHERE vault_id = $1 ORDER BY id LIMIT 1",
                                 pqxx::params{b.vault()}).one_field_ref().as<uint32_t>();
        txn.exec("INSERT INTO remote_object_index (vault_id, object_key, size_bytes, etag, storage_class, source, "
                 "remote_id) VALUES ($1, 'docs/provider-only.txt', 42, '\"provider-etag\"', 'GLACIER', 'manifest', $2)",
                 pqxx::params{b.vault(), id});
        return id;
    });
    ASSERT_GT(remoteId, 0u);
    const auto indexed = indexedKeys(b.vault());
    ASSERT_TRUE(std::ranges::find(indexed, "docs/local-and-uploaded.txt") != indexed.end())
        << "the uploaded file is in the provider's index under its path";

    const auto listed = list(b);
    EXPECT_EQ(listed.sizes, (std::map<std::string, uint64_t>{{"docs/local-and-uploaded.txt", 14},
                                                              {"docs/local-only.txt", 12},
                                                              {"docs/provider-only.txt", 42}}))
        << "a file that is in the index as well is one object, the file";
    const auto remoteOnly = head(b, "docs/provider-only.txt");
    EXPECT_EQ(remoteOnly.etag, "\"provider-etag\"");
    EXPECT_EQ(remoteOnly.storage_class, std::optional<std::string>{"GLACIER"});
    EXPECT_FALSE(remoteOnly.file_generation);
    // A file's answer is its own, not the provider's (whose ETag is of the bytes as they are stored there), but for
    // the class its object is stored in: a read that has to fetch it is priced by that.
    db::Transactions::exec("S3GatewayNamespaceDbTest::class", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_object_index SET storage_class = 'STANDARD_IA' "
                 "WHERE vault_id = $1 AND object_key = 'docs/local-and-uploaded.txt'", pqxx::params{b.vault()});
    });
    const auto both = head(b, "docs/local-and-uploaded.txt");
    EXPECT_TRUE(both.etag.starts_with("\"vh-meta-")) << both.etag;
    EXPECT_EQ(both.size_bytes, 14u);
    EXPECT_EQ(both.storage_class, std::optional<std::string>{"STANDARD_IA"});
    EXPECT_FALSE(head(b, "docs/local-only.txt").storage_class);
    EXPECT_EQ(get(b, "docs/local-and-uploaded.txt").bytes(), bytes("in both places"));
    EXPECT_EQ(get(b, "docs/local-only.txt").bytes(), bytes("not uploaded"));
}

// ── the upgrade ───────────────────────────────────────────────────────────────────────────────────────────────

// Migration 206 over rows as 1.42.0 left them (nothing recorded which file a row described): the PUT records whose
// file still has the recorded size are kept and bound to it, and everything a listing derived is deleted, the opaque
// object names with it.
TEST_F(S3GatewayNamespaceDbTest, TheUpgradeKeepsPutRecordsAndRemovesWhatListingsDerived) {
    const auto local = localBucket();
    const auto c = cloudBucket(true);
    const auto& opaque = c.bucket;

    const auto kept = put(local, "films/kept.mkv", randomBytes(3000, 17), {{"mtime", "1766500000"}});
    (void)put(local, "films/replaced.mkv", randomBytes(3000, 18), {{"mtime", "1766500001"}});
    write(local, "/films/replaced.mkv", randomBytes(3500, 19));        // replaced elsewhere since, another size
    write(local, "/films/never-put.mkv", randomBytes(10, 20));
    (void)put(local, "empty-folder/", {}, {}, "application/x-directory");
    (void)put(local, "films/gone.mkv", randomBytes(5, 21), {{"mtime", "1766500002"}});
    remove(local, "/films/gone.mkv");                                   // deleted elsewhere since

    write(opaque, "/VHS Originals/cooper-misc.mp4", randomBytes(6000, 22));
    ASSERT_TRUE(test_support::versioned::runSyncPass(c.vault.engine, {.expectOk = true}).ok);
    const auto indexed = indexedKeys(opaque.vault());
    ASSERT_FALSE(indexed.empty());

    db::Transactions::exec("S3GatewayNamespaceDbTest::asBeforeTheUpgrade", [&](pqxx::work& txn) {
        // No row said which generation it described.
        txn.exec("UPDATE s3_gateway_object SET file_generation = NULL");
        // A listing of the local bucket had derived a row for the file that was never PUT ...
        txn.exec("INSERT INTO s3_gateway_object (vault_id, object_key, etag, size_bytes, content_type) "
                 "VALUES ($1, 'films/never-put.mkv', '\"vh-meta-0123456789abcdef0123456789abcdef\"', 10, 'video/x-matroska')",
                 pqxx::params{local.vault()});
        // ... and a listing of the opaque vault's bucket had copied the provider's index.
        txn.exec("INSERT INTO s3_gateway_object (vault_id, object_key, etag, size_bytes, storage_class, last_modified) "
                 "SELECT vault_id, object_key, COALESCE(etag, '\"\"'), size_bytes, 'DEEP_ARCHIVE', CURRENT_TIMESTAMP "
                 "FROM remote_object_index WHERE vault_id = $1", pqxx::params{opaque.vault()});
    });
    ASSERT_EQ(recordedKeys(opaque.vault()), indexed);
    ASSERT_EQ(recordedKeys(local.vault()),
              (std::vector<std::string>{"empty-folder/", "films/gone.mkv", "films/kept.mkv", "films/never-put.mkv",
                                        "films/replaced.mkv"}));

    std::ifstream in(std::filesystem::path(VH_PSQL_TEST_SCHEMAS_PATH) / "206_s3_gateway_object_generation.sql");
    ASSERT_TRUE(in) << "the migration is in deploy/psql";
    std::ostringstream migration;
    migration << in.rdbuf();
    for (int run = 0; run < 2; ++run)   // a second run finds nothing more to do
        db::Transactions::exec("S3GatewayNamespaceDbTest::migrate", [&](pqxx::work& txn) { txn.exec(migration.str()); });

    EXPECT_TRUE(recordedKeys(opaque.vault()).empty()) << "the opaque object names are gone";
    EXPECT_EQ(recordedKeys(local.vault()), (std::vector<std::string>{"empty-folder/", "films/kept.mkv"}));

    EXPECT_EQ(list(opaque).keys(), (std::vector<std::string>{"VHS Originals/cooper-misc.mp4"}));
    const auto listed = list(local);
    EXPECT_EQ(listed.sizes, (std::map<std::string, uint64_t>{{"empty-folder/", 0}, {"films/kept.mkv", 3000},
                                                              {"films/never-put.mkv", 10}, {"films/replaced.mkv", 3500}}));
    EXPECT_EQ(listed.etags.at("films/kept.mkv"), kept.etag) << "an unchanged PUT keeps its MD5";
    EXPECT_EQ(get(local, "films/kept.mkv").metadata, (std::map<std::string, std::string>{{"mtime", "1766500000"}}));
    EXPECT_TRUE(listed.etags.at("films/replaced.mkv").starts_with("\"vh-meta-"));
    EXPECT_TRUE(get(local, "films/replaced.mkv").metadata.empty());
    expectOneAnswer(local);
    expectOneAnswer(opaque);
}

} // namespace vh::test_s3_namespace
