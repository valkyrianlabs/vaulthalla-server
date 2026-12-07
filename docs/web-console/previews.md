---
title: File Previews
navTitle: Previews
description: What the web console can preview, play, view and edit, which optional packages add video posters, camera RAW previews, STEP models and media conversion, and what preview-only and download share links allow.
order: 125
status: published
tags:
  - web
  - web-console
  - previews
  - sharing
---

# File Previews

Opening a file in **Files** (double-click or Enter), or on a share link, shows it in the preview sheet. The daemon decides how each file can be shown from its name and type, and the console follows that decision. Every request goes through the same Vaulthalla permissions as downloads, and nothing decrypted is written to disk on the server to show it.

:::toc[On this page]{depth="3" theme="compact"}
:::

## What Opens In The Browser

::docs-table[What opens in the browser]{kind="generic"}
| File type | How it is shown | Needs |
| --- | --- | --- |
| Photos and raster images (JPEG, PNG, GIF, BMP, PNM) | Server-rendered JPEG preview, plus thumbnails in the file list | Preview |
| Camera RAW (RW2, CR2, CR3, CRW, NEF, NRW, ARW, SRF, SR2, DNG, RAF, ORF, PEF, SRW, RWL, 3FR, IIQ, MRW) | Server-rendered JPEG preview and thumbnails, like a photo. Needs the `vaulthalla-preview-media` package | Preview |
| PDF | Server-rendered pages: Previous/Next buttons or PageUp/PageDown, fit to page or width | Preview |
| SVG, WebP, AVIF, ICO | The original image, shown as is | Download |
| Video (`video/*`) | Native browser player with seeking, never autoplays. Its poster frame is the file's thumbnail (needs `vaulthalla-preview-media`) | Download (thumbnail: Preview) |
| Audio (`audio/*`) | Native browser player with seeking | Download |
| 3D models: GLB, glTF, STL, OBJ | Interactive 3D viewer | Download |
| 3D models: STEP, STP | Converted to glTF on the server, then shown in the 3D viewer. Needs the optional `vaulthalla-preview-cad` package | Download |
| Text, code, config and log files | Text view; editable in the console | Download (Overwrite to save) |
| Markdown | Rendered view; editable in the console | Download (Overwrite to save) |

Anything else shows its details and a Download button.

**Preview** means the file only ever leaves the server as a lossy, server-rendered JPEG. **Download** means the browser receives the original bytes (or, for STEP models and converted video, a full-fidelity conversion of them). For your own vaults both come from your vault **Read** permission. For share links they are separate operations; see [Share Links](#share-links).

### Images And PDFs

The server renders images and PDF pages to JPEG and caches the result encrypted. Renders are capped: an image or page whose source file is larger than `http_preview_server.max_preview_size_mb`, or whose pixel count exceeds `preview.max_render_pixels`, is refused instead of rendered. Download the file to view it. See [Configuration](/reference/configuration#rich-previews).

### Camera RAW Photos

RAW files show a preview and thumbnails like any photo, from the image the camera embedded in the file. Only when that preview is missing, or smaller than the size being shown, does the server decode the RAW itself, at half resolution. The camera's orientation is applied, so portrait shots stand upright. Files stored before RAW previews existed get them too: the server recognises RAWs by name as well as by content, so nothing has to be uploaded again.

RAW files are read by a separate, sandboxed helper from the `vaulthalla-preview-media` package (built on LibRaw); the server itself never parses them. Without the package RAWs show a file icon and can be downloaded. A RAW larger than `http_preview_server.max_preview_size_mb` is not previewed.

### Photo Details

Photos and camera RAWs also have details: the size as displayed (after the camera's orientation) and, when the file records them, the camera make and model, the lens, the date and time taken (exactly as the camera wrote it, without a time zone), ISO, exposure time, aperture and focal length. Vaulthalla Desktop shows them in the Files info sidebar. They are fetched like any other derived artifact, from `GET /preview/derived?kind=image-meta-json` for files whose preview plan lists `image-meta-json`, made once per file version and cached encrypted, and they need only the **Preview** permission, like the preview itself.

The server reads a JPEG's Exif itself with a bounded parser that looks only at the file's headers (never the image data); a RAW's details come from the same sandboxed helper as its preview. PNG, GIF, BMP and PNM files report only their size. The details never include a location (GPS), a serial number, or an owner's or artist's name: those fields are not read at all. A RAW's details need `vaulthalla-preview-media`, like its preview.

### Video And Audio

Every video's thumbnail in the file list, grid and gallery is a poster frame taken about a tenth of the way in, made once per file version by the `vaulthalla-preview-media` helper and cached encrypted. The helper reads only the parts of the file it needs (the index, which may sit at the end of the file, and the frames around that point), never the whole video. Thumbnails of files that are only in cloud storage are never fetched for browsing; with `preview.media.remote: ranged` a poster requested directly reads only those parts, and with the default `hydrate` a cloud-only video gets no poster until it is stored locally.

Video and audio stream from the encrypted vault with seeking, the same way a media server would serve them. Whether a file plays depends on your browser's codecs: H.264 in MP4 or QuickTime (`.mov`) plays in every current browser, HEVC (H.265, what iPhones record) plays in Safari. When the browser can't decode a format, the sheet says "This format can't play in your browser", or, when it can play only the sound, "No picture?", and offers Download and, when the server has the optional `vaulthalla-preview-media` package, **Convert for playback**. Conversion produces an H.264/AAC MP4 on the server (once per file version, then cached encrypted) and plays it; long videos take a while.

### 3D Models

GLB, glTF, STL and OBJ files open in an interactive viewer: drag to orbit, right-drag or Ctrl-drag to pan, scroll or pinch to zoom, with Fit, Reset, a ground grid, a wireframe toggle and a readout of meshes, triangles, vertices, materials and size. glTF files with separate buffers and textures, and OBJ files with a `.mtl` material library, load those files from the same folder. Draco and meshopt compression work offline, and the viewer never contacts another host.

The viewer refuses models over 512 MiB, over 20 million triangles, and glTF files that require KTX2/Basis textures, with an explanation instead of freezing the tab.

STEP and STP files are converted to glTF on the server by the optional `vaulthalla-preview-cad` helper, once per file version. Without that package the sheet says the 3D converter isn't installed and offers Download. See [Install On Linux](/linux/installation#optional-preview-packages).

### Text And Markdown

Text files up to 2 MiB open as text. Larger files, and files that are not valid UTF-8 (or contain NUL bytes), show "This file is too large to preview" or "Binary or unsupported encoding" with a Download button. Markdown is rendered without embedded HTML and without loading remote images.

In the console (not on share links) you can **Edit** a text file in place and save it with the Save button or Ctrl+S (Cmd+S). Saving needs your vault **Overwrite** permission for the file; without it the save is refused and the editor turns read-only. Unsaved edits are guarded when you switch files, close the sheet or leave the page.

:::callout[Conflicts are never silent]{variant="info"}
A save only succeeds if the file is still the version you opened. If someone saved it in the meantime, or the file is open through the mounted filesystem at `/mnt/vaulthalla`, the console says "This file changed since you opened it" and lets you reload their version, overwrite it with yours, or copy your text first.
:::

The server limit for saved text is `preview.text.max_edit_bytes` (2 MiB by default). The console opens text files up to 2 MiB regardless of that setting.

## Share Links

A share link carries its own operations. The two that matter for previews:

::docs-table[What share link recipients can see]{kind="generic"}
| Link allows | Recipients can see |
| --- | --- |
| Preview only | Image and camera RAW previews, PDF pages, and thumbnails including video posters (server-rendered JPEGs), and the photo details of images and RAWs. Nothing else: no original bytes. |
| Download | Everything in the table above except editing: originals, SVG/WebP, video and audio, 3D models, STEP conversions, text and Markdown. |

On a preview-only link, opening a video, model or text file shows "Preview not available with this link's permissions" with the file details; the browser never receives the original. The **Browse & download** preset grants both. Share links never allow editing text in place.

See [Sharing](/sharing) for download counting and link limits.

## Downloads

Downloading a file streams it directly at any size; the console checks the download with a lightweight request first instead of starting it twice. Folders download as a ZIP that streams the same way, at any size: files are stored uncompressed (most content is already compressed), names keep their Unicode characters, and the browser shows the archive's exact size and progress from the start. A folder with more than 50,000 files and subfolders is refused as one archive; download its subfolders instead. If a file in the folder can't be read while the archive streams (for example a cloud file the server may not fetch), the download stops and the browser reports it as failed rather than saving an incomplete archive as finished.

## When A Preview Fails

::docs-table[Preview problems]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| "The 3D converter isn't installed" or "Server-side conversion isn't available" | The optional helper package is not installed on the server. | Install it ([Install On Linux](/linux/installation#optional-preview-packages)) or download the file. |
| Videos or camera RAWs show a file icon instead of a thumbnail, and a RAW's preview "could not be loaded" | `vaulthalla-preview-media` is not installed, or its sandbox can't start on this kernel (the server log says so once). A file the helper rejected keeps its icon until it changes. | Install the package (`vaulthalla` recommends it); for the sandbox, see [General Troubleshooting](/troubleshooting/general-troubleshooting#previews-and-media). |
| "This model could not be converted" or "The conversion failed" | The converter rejected or could not finish this file. It is not retried until the file changes or the failure expires. | Download the file, or replace it with a fixed version. |
| "The server is busy" | Too many renders or conversions at once, or the HTTP connection limit was reached. | Try again shortly. |
| A remote-only file in a cloud vault won't open | The server policy does not allow fetching it for a preview, or a request or price budget refused the fetch. | Check the vault's [cost controls](/cost-control), or download the file. |

:::related
- [General Troubleshooting](/troubleshooting/general-troubleshooting#previews-and-media) The operator side of preview problems.
- [Sharing](/sharing) Link operations, download counting and limits.
- [Configuration](/reference/configuration#rich-previews) The `http_preview_server` and `preview` settings.
:::
