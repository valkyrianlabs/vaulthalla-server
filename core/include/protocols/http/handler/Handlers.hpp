#pragma once

#include "protocols/http/Router.hpp"
#include "protocols/ws/Fwd.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>

namespace vh::protocols::http::handler {

// GET|HEAD /download            files: streamed original bytes (attachment, Range-capable); dirs: streamed STORE ZIP
// GET|HEAD /download/content    files only; disposition=inline|attachment (default inline)
[[nodiscard]] model::preview::Response content(request&& req);

// GET|HEAD /download/link       ?t=<public share token>: the shared file, or the shared folder as a ZIP, as an
//                               attachment. No cookie and no page; a refusal is one line of text.
[[nodiscard]] model::preview::Response directLink(request&& req, const std::optional<std::string>& front = std::nullopt);

// GET|HEAD /download/package    ?t=<token>: a package (share/Packages.hpp) as one ZIP, or the one file it is. The token is
//                               the package's public one, or the session of a visitor who confirmed their address. With
//                               &via=<node id> it is a linked server's, which is asked for it (protocols/proxy/Front.hpp).
// `front`: asked for by the linked server with that node id, for a visitor who came to it.
[[nodiscard]] model::preview::Response package(request&& req, const std::optional<std::string>& front = std::nullopt);

// Any ?share=1 request of a page that was opened with a linked server's link: that server answers it (protocols/proxy/Front.hpp),
// and the header is written here. `length` and `upload`: the body of an upload's part, which isn't in `req`.
[[nodiscard]] model::preview::Response throughPage(const request& req, const ws::Through& through, uint64_t length = 0,
                                                   const std::function<std::size_t(std::span<char>)>& upload = {});

// GET|HEAD /preview             lossy JPEG render of RenderedImage files (image, PDF page); never original bytes
[[nodiscard]] model::preview::Response preview(request&& req);

// POST /preview/batch           thumbnail readiness for a page of rows
[[nodiscard]] model::preview::Response previewBatch(request&& req);

// GET|HEAD /preview/derived     derived artifacts (GLB from STEP, posters, probes, transcodes)
[[nodiscard]] model::preview::Response derived(request&& req);

// GET|HEAD /download/conflict   one side of an open sync conflict (#187): conflict_id, side=local|remote. Needs
//                               resolve_conflicts + filesystem Read; the remote side is fetched on demand
//                               (price-preflighted, metered, at most kConflictPreviewMaxBytes, never stored).
inline constexpr uint64_t kConflictPreviewMaxBytes = 32ull * 1024 * 1024;
[[nodiscard]] model::preview::Response conflictSide(request&& req);

// PUT /upload/text              save a text document with optimistic concurrency (If-Match)
[[nodiscard]] model::preview::Response saveText(request&& req);

}
