## macOS

- The macOS server package is published again: the packaging step that checks the bundled web console for native files of another platform now reads each file's binary header instead of its name, so a JavaScript chunk whose generated name contains `.so.` no longer stops the package. 1.33.0 shipped without a macOS package for that reason.
