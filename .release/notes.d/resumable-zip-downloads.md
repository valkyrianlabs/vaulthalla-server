## Sharing

- **ZIP downloads can be continued.** A folder download that breaks off goes on where it stopped, however large
  it is, in browsers and with `curl -C -`. If anything in it changed in the meantime, the browser gets the new ZIP from the
  start, never a mix of both. Continuing isn't counted as another download.
- Revoking, disabling or rotating a share link now also stops downloads that are already running. Before, they ran to their
  end.
