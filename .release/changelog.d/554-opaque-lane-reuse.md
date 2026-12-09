- Keep the opaque object lane's connection between requests (HTTP/1.1 keep-alive): one delivery or recovery sends its
  lane requests over one pinned TLS connection instead of one per request; the keyed sealed lane is unchanged (#554).
- Resolve every request on a kept lane connection afresh (the peer row, the vault, its owner and pinned key, a closed
  copy); close it after a peer_revoked answer, after 1000 requests, after 20 s idle, and after a PUT whose body was not
  read to its end; unlinking still closes it (#554).
- Send a lane request once more on a new connection when its kept one turns out closed before any byte of the answer
  (GET, HEAD, and a PUT before its body); report every other failure as before (#554).
