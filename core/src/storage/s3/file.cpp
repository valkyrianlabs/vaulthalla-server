#include "storage/s3/Controller.hpp"
#include "storage/s3/curl/helpers.hpp"
#include "log/Registry.hpp"
#include "storage/s3/Reasons.hpp"

#include <cerrno>
#include <fstream>

using namespace vh::storage::s3;
using namespace vh::storage::s3::curl;

void Controller::uploadLargeObject(const std::filesystem::path& key,
const std::filesystem::path& filePath,
const uintmax_t partSize,
const std::unordered_map<std::string, std::string>& metadata) const {
    RequestOptions options;
    options.metadata = metadata;
    uploadLargeObject(key, filePath, partSize, options);
}

void Controller::uploadLargeObject(const std::filesystem::path& key,
const std::filesystem::path& filePath,
const uintmax_t partSize,
const RequestOptions& options) const {
    resetLastPutOutcome();
    std::ifstream file(filePath, std::ios::binary | std::ios::ate);
    const auto end = file.tellg();
    if (end <= 0 || !file.seekg(0))
        throw vh::diag::Error({.code = vh::diag::Code::DiskMissing, .stage = vh::diag::Stage::LocalRead},
                          "Failed to open nonempty multipart source: " + filePath.string());

    const auto size = static_cast<uint64_t>(end);
    uploadMultipart(key, size, partSize, options, [&](const uint64_t offset, const std::span<uint8_t> out) {
        file.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
        const auto got = static_cast<std::size_t>(file.gcount());
        if (got == out.size() && offset + got == size) {
            if (file.peek() != std::char_traits<char>::eof() || file.bad())
                throw vh::diag::Error({.code = vh::diag::Code::ContentChanged, .stage = vh::diag::Stage::LocalRead},
                                  "Multipart source changed size during upload");
        }
        return got;
    });
}

void Controller::uploadObject(const std::filesystem::path& key, const std::filesystem::path& filePath) const {
    uploadObjectWithMetadata(key, filePath, RequestOptions{});
}

void Controller::uploadObjectWithMetadata(
    const std::filesystem::path& key,
    const std::filesystem::path& filePath,
    const std::unordered_map<std::string, std::string>& metadata) const {
    RequestOptions options;
    options.metadata = metadata;
    uploadObjectWithMetadata(key, filePath, options);
}

void Controller::uploadObjectWithMetadata(
    const std::filesystem::path& key,
    const std::filesystem::path& filePath,
    const RequestOptions& options) const {
    resetLastPutOutcome();
    enforceRequestPolicy(RequestOp::Put, key.string(), &options);
    recordRequest(RequestKind::Put);

    std::ifstream fin(filePath, std::ios::binary);
    if (!fin) throw vh::diag::Error(vh::diag::reasonOf(errno, vh::diag::Stage::LocalRead), "Failed to open file for upload: " + filePath.string());

    fin.seekg(0, std::ios::end);
    const curl_off_t sz = fin.tellg();
    fin.seekg(0);
    if (sz > 0) recordUploadBytes(static_cast<uint64_t>(sz));

    const std::string fileContents = slurp(fin);
    const std::string payloadHash = sha256Hex(fileContents);

    fin.clear();
    fin.seekg(0);

    CurlEasy tmpHandle;
    const auto [canonical, url] = constructPaths(static_cast<CURL*>(tmpHandle), key);

    auto hdrMap = buildHeaderMap(payloadHash);
    hdrMap["content-type"] = "application/octet-stream";
    applyRequestOptions(hdrMap, options);

    const std::string authHeader = buildAuthorizationHeader(apiKey_, "PUT", canonical, hdrMap, payloadHash);

    SList hdrs;
    hdrs.add("Authorization: " + authHeader);
    for (const auto& [k, v] : hdrMap) hdrs.add(k + ": " + v);
    hdrs.add("Expect:");

    HttpResponse resp = performCurl([&](CURL* h) {
        curl_easy_setopt(h, CURLOPT_URL, url.c_str());
        curl_easy_setopt(h, CURLOPT_UPLOAD, 1L);
        curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs.get());
        curl_easy_setopt(h, CURLOPT_READDATA, &fin);
        curl_easy_setopt(h, CURLOPT_INFILESIZE_LARGE, sz);
        curl_easy_setopt(h, CURLOPT_READFUNCTION,
            +[](char* buf, const size_t sz, const size_t nm, void* ud) -> size_t {
                auto* fp = static_cast<std::ifstream*>(ud);
                fp->read(buf, static_cast<std::streamsize>(sz * nm));
                return static_cast<size_t>(fp->gcount());
            });
    });

    if (!resp.ok()) throw vh::diag::Error(
        reasons::of(resp.curl, resp.http, resp.body, resp.hdr),
        fmt::format("Failed to upload file to S3 (HTTP {}): {}", resp.http, resp.body));
    recordPutResponse(resp.hdr);
}

void Controller::downloadObject(const std::filesystem::path& key,
                                const std::filesystem::path& outputPath) const {
    enforceRequestPolicy(RequestOp::Get, key.string());
    recordRequest(RequestKind::Get);

    CURL* curl = curl_easy_init();
    if (!curl) throw vh::diag::Error(vh::diag::Code::SystemResources, "Failed to init curl for S3 download");

    std::ofstream file(outputPath, std::ios::binary);
    if (!file) {
        const auto why = vh::diag::reasonOf(errno, vh::diag::Stage::LocalWrite);
        curl_easy_cleanup(curl);
        throw vh::diag::Error(why, "Failed to open output file for S3 download: " + outputPath.string());
    }

    const auto [canonicalPath, url] = constructPaths(curl, key);

    const std::string payloadHash = "UNSIGNED-PAYLOAD";
    auto hdrMap = buildHeaderMap(payloadHash);
    const std::string authHeader =  buildAuthorizationHeader(apiKey_, "GET", canonicalPath, hdrMap, payloadHash);

    HeaderList headers;
    headers.add("Authorization: " + authHeader);
    for (const auto& [k, v] : hdrMap) headers.add(fmt::format("{}: {}", k, v));

    struct WriteCtx {
        const Controller* controller;
        std::ofstream* fout;
        uint64_t bytes{};
        std::string budgetError;
        std::string budgetKind;
    } writeCtx{this, &file, 0, {}, {}};

    auto writeFn = +[](const char* ptr, const size_t size, const size_t nmemb, void* userdata) -> size_t {
        auto* ctx = static_cast<WriteCtx*>(userdata);
        const auto bytes = size * nmemb;
        try {
            ctx->controller->recordRequest(RequestKind::DownloadBytes, bytes);
        } catch (const RequestBudgetExceeded& e) {
            ctx->budgetError = e.what();
            ctx->budgetKind = e.kind();
            return 0;
        }
        ctx->fout->write(ptr, bytes);
        ctx->bytes += bytes;
        return bytes;
    };

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.list);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeFn);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &writeCtx);
    curl::boundWait(curl);
    std::string answered;
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, curl::writeToString);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &answered);

    const CURLcode res = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_cleanup(curl);
    file.close();

    if (!writeCtx.budgetError.empty()) throw RequestBudgetExceeded(writeCtx.budgetError, writeCtx.budgetKind);

    if (res != CURLE_OK) throw vh::diag::Error(
        reasons::ofTransport(res),
        fmt::format("Failed to download file from S3: CURL error {}", res));

    // An error answer's body is never the object's content.
    if (status / 100 != 2) {
        std::string body(4096, '\0');
        std::ifstream in(outputPath, std::ios::binary);
        in.read(body.data(), static_cast<std::streamsize>(body.size()));
        body.resize(static_cast<std::size_t>(in.gcount()));
        in.close();
        std::error_code ec;
        std::filesystem::remove(outputPath, ec);
        throwGetFailed(key.string(), status, body, answered);
    }
}
