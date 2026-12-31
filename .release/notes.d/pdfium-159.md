## Previews

- **One malformed PDF can no longer stop the server.** Showing the preview of a PDF with a certain kind of invalid image ended
  the whole server process, not just that preview. Vaulthalla now requires a newer PDFium, which leaves such an image out. On
  Linux the upgrade brings the new `libpdfium8059` along, and the macOS package includes it.
