- Packaging and setup scripts read a command's output to the end before matching it: under pipefail, `cmd | grep -q` could
  report a failure on a loaded machine, and the pdfium archive's unsafe-path check could pass wrongly
