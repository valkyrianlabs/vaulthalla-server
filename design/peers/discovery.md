# Discovering signed price catalogs

Server #556, first two changes. A server can discover and request a signed price catalog over **existing links**.
Automated source selection, introductions and new link roles are separate changes.

## What travels

The two servers negotiate `service_discovery` in `peer.hello.features`. Only the kept connection, after hello,
with matching major protocol and the feature present, includes `services` in its `peer.ping` answer. Each end
asks on its first tick and every 30 seconds thereafter. A server without the feature gets the usual time alone.

An example entry in the answer's `services` array follows.

```json
{
  "service": "prices",
  "publisher_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "hops": 2,
  "max_hops": 3,
  "valid_for_seconds": 57
}
```

The publisher id is the existing price signing key id. A locally cached, verified bundle counts as a source
even if this server did not sign it. The catalog worker checks the cached bundle against the existing trust
store and source policy, checks for rollback and uses the earliest signed profile expiry. The link threads read
only publisher ids and expirations from that snapshot. No additional provider requests are made.

## Distance and expiry

Both limits apply across the node. Set them in Settings → Service discovery or in `config.yaml`.
They are inclusive integers from 0 to 16, both defaulting to 3. A direct neighbor is one hop.

| Setting | Meaning | Example |
| --- | --- | --- |
| `discovery.max_hops` | Furthest allowed recipient, measured from the server offering a bundle. Each relay takes the smaller of its limit and the received limit. | 1 sends local offers to direct neighbors only. 0 stops all outgoing offers. |
| `discovery.accept_max_hops` | Longest route the node accepts, checked again before forwarding. | 1 accepts only direct offers. 0 ignores incoming offers. |

If A has a bundle, B receives distance 1, C receives 2 and D receives 3. With the defaults D stops there.
If B lowers its outgoing limit to 2, C can still learn about the bundle but cannot pass the announcement on.
If C accepts only direct offers, it drops B's announcement even when A allows three hops.

Each successful reply replaces the connection's whole list. Missing or oversized lists mean no offers.
Unknown services, extra fields and invalid entries are discarded. Closing or replacing the connection removes
its routes. A failed ping cannot renew a route. The lifetime starts at the local monotonic time the ping
was sent. A local offer lasts at most 120 seconds and never past the observed catalog expiry. A relay spends
the elapsed time and rounds down to whole seconds. Old offers elsewhere can therefore survive a withdrawal
briefly. A server never sends a route straight back along the link it came from. The hop limit and expiry also
bound circulation in longer cycles. Each reply carries at most 32 publishers, preferring nearer routes, then
longer remaining lifetime. A local offer takes precedence over relayed offers for the same publisher.

## Trust and disclosure

The peer learns a stable publisher id, reported distance, distance ceiling and remaining lifetime. These can
correlate availability across links. No additional server name, address, identity key, route, upstream selection
or vault information travels in an entry. A dishonest peer can invent distances and ids, hide routes or renew
false claims. Hop limits constrain reported routes and cooperative relays. They cannot prove topology.

The existing pairing and access rules are unchanged. A route never authorizes a publisher, changes an estimate
or grants access. Disabled and undecided pricing suppress both acceptance and announcements. Full Sovereignty
also excludes the pinned hosted publishers.

## Reading a bundle

Both ends must also advertise `price_artifact` in hello. A discovery-only link can carry hints but cannot
serve bytes. The following request asks for the first chunk over a route of at most three links.

```json
{
  "command": "peer.prices.artifact",
  "requestId": "p4",
  "payload": {
    "publisher_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "hops": 1,
    "max_hops": 3,
    "offset": 0
  }
}
```

`hops` counts links from the requester through the current recipient. A server checks its outgoing
limit even for a local bundle. If no local bundle is available, it can ask one other live link advertising
that publisher. The advertised distance must fit the server's acceptance limit and the total distance
must fit all three ceilings (request, outgoing setting and received offer). The server increments
`hops` and narrows `max_hops` to the total distance of that route. A relay never contacts a provider,
broadcasts the request, or discloses the next link or upstream error. Each transfer runs outside the
socket threads, using background transfer slots and a 30 second deadline for upstream reads.

The response data contains `offset`, `total` (1 to 16777216 bytes), the whole bundle's lowercase hex
`sha256`, and `bytes_base64` (standard padded base64). Request successive 262144 byte chunks starting
at zero. Only the last chunk can be shorter. Discard a partial transfer on any gap, changed size or
digest, invalid encoding or failed check. The digest detects mixed generations. It cannot authenticate a
publisher. Each relay and consumer needs independent trust in the requested publisher. Each verifies the
signed manifest, every listed profile and hash, publisher identity, origin policy, rollback and earliest
signed expiry. Relays preserve the original bytes.

The relay keeps one verified bundle per trusted publisher in memory until its earliest profile expires.
A hit still requires the same live next connection at the same distance, an unexpired advertisement,
and the current limits and trust policy. A relay copy never becomes a new one-hop offer or an estimate
source. A peer can observe which publishers are requested, when, and the size of each response.
The request names no storage provider, vault, account or route.
