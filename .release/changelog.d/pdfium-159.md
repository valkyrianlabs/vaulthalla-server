- Previews: PDFium 159, which refuses images with a Pattern color space instead of aborting the daemon. Building needs
  `libpdfium-dev` 159.8154.0, so the package now depends on `libpdfium8059` of at least that version; the macOS package
  bundles 159.0.8152.0 (was 156.0.8066.0).
