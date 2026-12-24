## Server

- The server limits how deeply the JSON in a message may be nested, to 64 levels. This covers the web console's and Desktop's
  connections, `vh`, the HTTP endpoints, linked servers, and the answers of storage and email providers. A message past the
  limit is answered like any other malformed one. No client comes near it, so there is nothing to change.
