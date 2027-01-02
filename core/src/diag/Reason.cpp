#include "diag/Reason.hpp"

#include "db/DBPool.hpp"
#include "ops/Error.hpp"

#include <pqxx/except>

#include <algorithm>
#include <cerrno>
#include <exception>
#include <new>
#include <system_error>

namespace vh::diag {

namespace {

// "AccessDenied", "4TX9…/=": a word of the provider's, or nothing. What it answered is text from outside.
std::string providerWord(const std::string_view text, const std::size_t longest) {
    const auto fits = [](const unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '+' ||
               c == '/' || c == '=' || c == ':';
    };
    return text.size() > longest || !std::ranges::all_of(text, fits) ? std::string{} : std::string(text);
}

Code codeOfSqlState(const std::string_view state) {
    if (state.starts_with("08") || state.starts_with("57P")) return Code::DbUnavailable;   // the connection, a shutdown
    if (state == "53100") return Code::DbFull;
    if (state.starts_with("53")) return Code::DbBusy;                                      // connections, memory
    if (state.starts_with("40") || state == "55P03") return Code::DbConflict;              // a rollback, a lock that is held
    return Code::DbFailed;
}

Reason reasonOfType(const std::exception& e) {
    if (dynamic_cast<const db::DatabaseUnavailable*>(&e)) return {.code = Code::DbUnavailable};
    if (dynamic_cast<const db::PoolAcquireTimeout*>(&e)) return {.code = Code::DbBusy};
    if (dynamic_cast<const pqxx::too_many_connections*>(&e)) return {.code = Code::DbBusy};
    if (dynamic_cast<const pqxx::broken_connection*>(&e)) return {.code = Code::DbUnavailable};
    if (const auto* sql = dynamic_cast<const pqxx::sql_error*>(&e)) return {.code = codeOfSqlState(sql->sqlstate())};
    if (dynamic_cast<const pqxx::failure*>(&e)) return {.code = Code::DbFailed};

    if (dynamic_cast<const ops::ReadOnly*>(&e)) return {.code = Code::FsReadOnly};
    if (dynamic_cast<const ops::Denied*>(&e)) return {.code = Code::FsDenied};
    if (dynamic_cast<const ops::NotFound*>(&e)) return {.code = Code::FsNotFound};
    if (dynamic_cast<const ops::Conflict*>(&e)) return {.code = Code::FsExists};

    if (const auto* system = dynamic_cast<const std::system_error*>(&e)) {   // std::filesystem::filesystem_error is one
        const auto& category = system->code().category();
        return category == std::generic_category() || category == std::system_category() ? reasonOf(system->code().value()) : Reason{};
    }
    if (dynamic_cast<const std::bad_alloc*>(&e)) return {.code = Code::SystemResources};
    if (dynamic_cast<const std::logic_error*>(&e)) return {.code = Code::InternalError};
    return {};
}

}

Upstream upstream(const long httpStatus, const std::string_view code, const std::string_view requestId, const std::string_view region) {
    return {.http_status = httpStatus >= 100 && httpStatus <= 599 ? std::optional(static_cast<int>(httpStatus)) : std::nullopt,
            .code = providerWord(code, 64), .request_id = providerWord(requestId, 128), .region = providerWord(region, 32)};
}

Reason reasonOf(const int error, const std::optional<Stage> stage) {
    const auto code = [&] {
        switch (error) {
        case ENOSPC:
        case EDQUOT: return Code::DiskFull;
        case EACCES:
        case EPERM: return Code::DiskPermission;
        case EROFS: return Code::DiskReadOnly;
        case ENOENT:
        case ENOTDIR: return Code::DiskMissing;
        case EIO: return Code::DiskIo;
        case EMFILE:
        case ENFILE:
        case ENOMEM: return Code::SystemResources;
        default: return Code::DiskFailed;
        }
    };
    return {.code = code(), .stage = stage};
}

Reason reasonOfTransfer(const int error) {
    switch (error) {
    case ENOENT: return {.code = Code::FsNotFound};
    case EEXIST: return {.code = Code::FsExists};
    case ENOTEMPTY: return {.code = Code::FsNotEmpty};
    case EXDEV: return {.code = Code::FsCrossVault};
    case EINVAL: return {.code = Code::FsIntoItself};
    case EACCES:
    case EPERM: return {.code = Code::FsDenied};
    case EROFS: return {.code = Code::FsReadOnly};
    case ENODATA: return {.code = Code::ContentUnavailable};
    case EBUSY:
    case EAGAIN: return {.code = Code::ContentChanged};
    default: return reasonOf(error);
    }
}

Reason reasonOf(const std::exception& e) {
    const auto* said = dynamic_cast<const Reasoned*>(&e);
    if (said && said->reason().code != Code::Unknown) return said->reason();
    if (const auto* nested = dynamic_cast<const std::nested_exception*>(&e); nested && nested->nested_ptr()) {
        try {
            nested->rethrow_nested();
        } catch (const std::exception& inner) {
            if (auto reason = reasonOf(inner); reason.code != Code::Unknown) return reason;
        } catch (...) {
        }
    }
    auto reason = reasonOfType(e);
    if (said) {   // what it knows without a code
        if (!reason.stage) reason.stage = said->reason().stage;
        if (!reason.upstream) reason.upstream = said->reason().upstream;
    }
    return reason;
}

}
