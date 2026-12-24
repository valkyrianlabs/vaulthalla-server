- Limit how deeply JSON may be nested (64 levels) wherever the daemon and `vh` read it from outside: websocket and CLI
  frames, HTTP and MCP bodies, linked servers, provider answers. Deeper text is refused as malformed.
- Build the redacted copy of a websocket message only when the debug line it is for is written.
