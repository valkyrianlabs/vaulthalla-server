#pragma once

#include <nlohmann/json_fwd.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The preview contract (core/include/preview/contract): what kind of preview a file gets, the thumbnail sizes and the
// photo-details document, whoever renders it. It includes only other contract headers, the standard library,
// nlohmann/json and fmt: no daemon state, no I/O, no globals. How this daemon renders (preview/render, derive, cache)
// lives outside it.
namespace vh::preview::contract {

// How a file can be consumed in the console. Server-authoritative: the web renders whatever plan the server
// attaches to the file JSON instead of re-deriving it from MIME types.
enum class PreviewKind {
    RenderedImage,    // server renders JPEG (images, PDF pages); thumbnails
    NativeMedia,      // the browser consumes the original bytes (video, audio, SVG, WebP)
    ClientModel,      // the browser renders the original 3D bytes (GLB, glTF, STL, OBJ)
    TextDocument,     // UTF-8 text the console can show and (with Overwrite) edit
    DerivedArtifact,  // the browser needs a server-derived artifact (STEP -> GLB)
    Unsupported
};

// What the viewer must be allowed to do. Preview = lossy server renders only. Download = original bytes or a
// full-fidelity derivative of them.
enum class Capability { Preview, Download };

// Where the still image behind a plan's thumbnail and large render comes from. Not serialized: clients only see
// `thumbnail` and use the same routes whatever the source.
enum class StillSource {
    None,
    Decoded,      // the original bytes, decoded directly (on the server: in process, stb_image / TurboJPEG / PDFium)
    VideoPoster,  // a frame of the video (on the server: the vaulthalla-preview-media helper's `poster`)
    CameraRaw     // the RAW's embedded preview or a half-size decode (on the server: vaulthalla-preview-raw `still`)
};

struct PreviewPlan {
    PreviewKind kind{PreviewKind::Unsupported};
    std::string renderer{"none"};
    Capability capability{Capability::Preview};
    bool thumbnail{false};
    std::vector<std::string> derived;  // derived artifact kinds this file can have (first = primary)
    StillSource still{StillSource::None};   // not serialized
};

// The plan of a file by its name (only its extension is read) and its MIME type (parameters after ';' ignored).
[[nodiscard]] PreviewPlan classify(std::string_view name, const std::optional<std::string>& mimeType);

// Camera RAW formats the RAW helper is asked about, by file extension (".rw2", lowercase, with the dot).
[[nodiscard]] bool isCameraRawExtension(std::string_view extension);

[[nodiscard]] std::string_view to_string(PreviewKind kind);
[[nodiscard]] std::string_view to_string(Capability capability);

// Derived artifact kinds and the capability each requires.
[[nodiscard]] std::optional<Capability> derivedKindCapability(std::string_view kind);

void to_json(nlohmann::json& j, const PreviewPlan& plan);

}
