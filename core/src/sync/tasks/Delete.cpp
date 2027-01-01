#include "sync/tasks/Delete.hpp"

#include "db/encoding/u8.hpp"
#include "fs/model/Path.hpp"
#include "log/Registry.hpp"
#include "recovery/local/Backlog.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/ETagProof.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "sync/Stop.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/ScopedOp.hpp"

#include <exception>
#include <stdexcept>
#include <utility>

using namespace vh::sync::tasks;
using namespace vh::storage;
using namespace vh::fs::model;

Delete::Delete(std::shared_ptr<Engine> eng,
                       Target tgt,
                       std::shared_ptr<model::ScopedOp> op,
                       Type type,
                       const Remote* from)
    : engine(std::move(eng)),
      target(std::move(tgt)),
      op(std::move(op)),
      type(type),
      remote(from) {}

namespace {

template <class... Ts>
struct Overloaded : Ts... { using Ts::operator()...; };
template <class... Ts>
Overloaded(Ts...) -> Overloaded<Ts...>;

// Under a readable name somebody may have saved another object since the plan was made, which stays: the index learns of it,
// and the next pass decides. False: nothing is there any more.
bool isStillThere(const Remote& remote, const File& planned) {
    const auto key = vh::db::encoding::to_utf8_string(makeAbsolute(planned.path).u8string());
    const auto head = remote.headObjectKeyStrict(key);
    if (!head) return false;
    if (s3::etag::unquoted(head->etag) == s3::etag::unquoted(*planned.remote_etag)) return true;
    (void)remote.relearnObject(key);
    throw vh::sync::model::SyncStalled(key + " changed in the bucket before it was deleted there; the next pass decides what "
                                             "becomes of it", {.code = vh::diag::Code::S3Changed, .stage = vh::diag::Stage::Delete});
}

} // namespace

void Delete::operator()() {
    auto getSizeBytes = [&](const Target& t) -> uint64_t {
        return std::visit(Overloaded{
            [](const std::shared_ptr<File>& f) -> uint64_t {
                return f ? f->size_bytes : 0;
            },
            [](const std::shared_ptr<file::Trashed>& f) -> uint64_t {
                return f ? f->size_bytes : 0;
            }
        }, t);
    };

    auto getPathString = [&](const Target& t) -> std::string {
        return std::visit(Overloaded{
            [](const std::shared_ptr<File>& f) -> std::string {
                return f ? f->path.string() : std::string{"<null file>"};
            },
            [](const std::shared_ptr<file::Trashed>& f) -> std::string {
                return f ? f->path.string() : std::string{"<null trashed file>"};
            }
        }, t);
    };

    std::exception_ptr waits;
    try {
        if (!op)
            throw std::runtime_error("DeleteTask: null scoped operation");
        op->start(getSizeBytes(target));

        if (!engine)
            throw std::runtime_error("DeleteTask: null storage engine");

        // Local engine path: just remove locally regardless of File vs TrashedFile.
        if (engine->type() == StorageType::Local) {
            std::visit(Overloaded{
                [&](const std::shared_ptr<File>& f) {
                    if (!f) throw std::runtime_error("DeleteTask: null File");
                    engine->removeLocally(f->path);
                },
                [&](const std::shared_ptr<file::Trashed>& f) {
                    if (!f) throw std::runtime_error("DeleteTask: null TrashedFile");
                    engine->removeLocally(f);
                }
            }, target);
        }
        // Cloud engine path: needs CloudStorageEngine, and the API differs slightly.
        else if (engine->type() == StorageType::Cloud) {
            auto cloud = std::static_pointer_cast<CloudEngine>(engine);
            if (!cloud)
                throw std::runtime_error("DeleteTask: failed to cast to CloudStorageEngine");

            const auto source = [&]() -> const Remote& { return remote ? *remote : cloud->onlyRemote(); };

            // Local versioning's backlog for the key goes upstream before the delete marker does (recovery.md).
            const auto replayBeforeRemoteDelete = [&](const std::filesystem::path& path, const std::string& key) {
                if (type != Type::PURGE && type != Type::REMOTE) return;
                if (const auto replay = vh::recovery::local::backlog::replayBeforeRemoteDelete(*cloud, path, key);
                    replay.blocked)
                    throw vh::diag::Error(replay.why, "earlier versions could not be replayed upstream: " +
                                             replay.error.value_or("unknown"));
            };

            std::visit(Overloaded{
                [&](const std::shared_ptr<File>& f) {
                    if (!f) throw std::runtime_error("DeleteTask: null File");
                    if (type == Type::REMOTE && !cloud->opaqueLayout() && f->remote_etag && !isStillThere(source(), *f)) return;
                    if (type != Type::LOCAL) replayBeforeRemoteDelete(f->path, cloud->objectKeyOf(*f));

                    if (type == Type::PURGE)      cloud->purge(f->path);
                    else if (type == Type::LOCAL) cloud->removeLocally(f->path);
                    else if (type == Type::REMOTE) cloud->removeRemotely(source(), f->path);
                    else throw std::runtime_error("DeleteTask: unknown delete type");
                },
                [&](const std::shared_ptr<file::Trashed>& f) {
                    if (!f) throw std::runtime_error("DeleteTask: null TrashedFile");
                    if (type != Type::LOCAL) replayBeforeRemoteDelete(f->path, cloud->objectKeyOf(*f));

                    // Mirrors your existing DeleteTask behavior for trashed files.
                    if (type == Type::PURGE)      cloud->purge(f);
                    else if (type == Type::LOCAL) cloud->removeLocally(f);
                    else if (type == Type::REMOTE) cloud->removeRemotely(source(), f);
                    else throw std::runtime_error("DeleteTask: unknown delete type");
                }
            }, target);
        }
        else throw std::runtime_error("DeleteTask: unsupported storage engine type");

        op->success = true;
    } catch (const storage::s3::RequestBudgetExceeded& e) {
        if (op) op->not_done = true;
        log::Registry::sync()->debug("[DeleteTask] Not deleted (request budget): {} - {}", getPathString(target), e.what());
    } catch (const model::SyncStalled&) {
        if (op) op->not_done = true;
        waits = std::current_exception();   // no failure: the pass says what it waits for (Local::processFutures)
    } catch (const std::exception& e) {
        if (remote && vh::sync::isCutOff(e, remote->ref())) {
            if (op) op->cutOff();   // counted for the run (Local::processFutures)
        } else {
            if (op) op->failed(e, vh::diag::Stage::Delete);
            log::Registry::sync()->error(
                "[DeleteTask] Failed to delete file: {} - {}",
                getPathString(target),
                e.what()
            );
        }
    }

    if (op) op->stop();
    if (waits) promise.set_exception(waits);
    else promise.set_value(op && op->success);
}
