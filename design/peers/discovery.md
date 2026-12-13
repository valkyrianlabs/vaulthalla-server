# Discovering signed price catalogs

Server #556. A server can discover, relay and use a signed price catalog over **existing links**.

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

## Choosing a source for estimates

The catalog worker tries a direct offer before a longer route. Each peer advertises its best distance to
each publisher. The worker orders these distances without collecting a topology. For equal distances it
prefers more remaining offer lifetime, longer uninterrupted local connection time, lower measured round
trip time and finally stable peer and publisher ids. Offer lifetime is a route hint. The signed publication
and retrieval times decide catalog freshness.

On startup a linked server allows ten seconds for discovery before HTTP fallback. The first offer wakes
the worker. A missed heartbeat, withdrawal, changed policy or replaced connection invalidates the path.
The worker tries candidates serially with a ten-second budget per candidate and thirty seconds in total.
An incomplete catalog, corrupt reply or rejected signature moves the search to the next path. Provider
coverage is checked locally against all priced upstreams. No provider list travels in the request.

A successful read stores the verified files for estimates and rollback checks, without storing a new
servable bundle. After restart these files are checked again and still cannot generate a direct offer.
A later independent acquisition of the same release can supply its bundle. Selection uses the same
freshness rules as other catalogs. While the peer result is current the worker waits for its next refresh.
Otherwise the configured HTTP source and mirrors remain subject to the existing authorization and backoff.
Full Sovereignty never accepts a hosted signer, including over a peer. Nodes with no priced upstream,
disabled pricing or an undecided policy do not start an acquisition.

## Scraper standby

A circle here consists of directly linked servers able to verify each other's relevant independent
catalogs. A healthy running bot with a current local offer may send `price_scraper` on a ping reply
only to a neighbor with `price_standby`, discovery and artifact support. It carries the local signing
key id and the server's start time in Unix seconds. This discloses approximate uptime to that neighbor.
A relay never repeats the field. The earliest server start wins, then the lexicographically smaller
signing id. A stable total order keeps two honest neighbors from both yielding to each other. Clock
skew can change the winner. A dishonest neighbor can lie about its uptime.

A hint must match a direct offer and a successful consumer fetch on the same connection. The independent
key must be configured locally or authorized through the direct pair. Every required profile must have a successful latest check, with more than
12 hours until first expiry. Hosted keys can never suppress scraping. A failed read cancels eligibility.
The supervisor checks every two seconds. The hint expires at the earlier of the advertisement deadline or
90 seconds from the ping, and is lost on withdrawal, unlink or connection replacement. After that the
normal supervisor starts the local bot if still needed. The existing process lock and child reaping prevent
overlap on one node. During startup, partitions or asymmetric trust, independent groups can scrape in parallel.
This scheduling preference provides no distributed lock and grants no publisher or server permissions.

## Introductions and their threat model

Discovery alone never publishes a device address. A super admin can opt in per direct link with
`peer.introduction.set {peer, address}`. A nonempty host and port require device.trust in the console.
An empty string withdraws the opt-in. Migration 199 stores it on that link. A fresh link starts with
no permission. The link service reloads rows on change and at least every ten seconds.

With `price_introductions` negotiated, K may include `introduction_address` alongside its own direct
scraper hint to Z. Z may introduce K to a second direct scraper X by including `price_introductions`
in X's ping response. Each entry carries the address, the existing price offer's publisher id and
a remaining duration of at most 90 seconds. Z needs a matching two-hop advertisement and a live
scraper at each end. A received introduction cannot itself be relayed. The ordinary discovery
limits, split horizon and offer cap apply. The recipient discards extra fields, malformed addresses
and unmatched hints. A successful ping replaces the list and disconnect drops it. A link to a
direct scraper with that publisher suppresses the suggestion. The console also coalesces addresses.

X learns that Z reports a direct link to a scraper reachable at this address. Z can lie about the
relationship, keep or redistribute the address, omit a suggestion or suggest an unrelated host.
The price offer already identifies the signer. The introduction contains no server key, node id,
server name, pairing credential, provider list or route. Reviewing a suggestion does no DNS lookup,
opens no listener and makes no connection. X must verify the address before dialing and compare the
code and requested trust with K over a channel independent of Z. Only K can open K's pairing window.
Two active scrapers are an opportunity. A suggestion makes no claim that their coverage or trust agrees.

## Pairing and upgrade

The normal pairing request and receipt carry `trust`. Omitting it means the existing full pairing.
The dialler requires an exact echo for `api` and `upgrade` before revealing its nonce. The accepting
operator must approve the pending request with the same mode. Console step-up targets include that
choice. TLS protects these messages. The existing number comparison covers both keys, cards and
nonces as before. No intermediary participates in this handshake.

The durable `peer.api_only` flag defaults to false for existing rows. A low-trust session allows
protocol discovery, hello, heartbeat, endpoint updates, signed pin rotation, unlink and price reads.
The endpoints exchanged after pairing are visible to the new direct peer. The router, outbound RPC
calls, sealed and opaque HTTP lanes, local role grants and mirror operations enforce the restriction.
No identity sharing, vault key delivery or object access follows from the card exchange.

To upgrade, the dialler pins the live API row's existing key. The listener accepts `/ws/peer-upgrade`
only for a live API pin and permits only the pairing exchange and protocol handshake. A fresh window,
card, code and approval are required. Each update checks the same live row, node id, key and API flag.
Old sessions keep their original capabilities until closed. Reconnection reloads the row. The two
databases commit separately, as with first pairing. If the final answer is lost, one side may still
show API only. That side continues to deny sharing. Unlink and pair again before granting access.

## Device price policy and publisher identity (#566)

The device module uses the same ModuleSet and PermissionTraits templates as other permission modules.
Migration 200 adds a bitset on each existing link. Request (1), accept (2) and relay (4) start clear.
The per-link radius starts at three. Global discovery, acceptance and price pairing limits cap it.
Price acquisition has its own limit. Zero keeps recommendations visible when only acquisition is disabled.

The negotiated `price_publishers` feature allows a one-hop offer to carry its own public Ed25519 SPKI
in `price_publisher`. The public key must hash to that offer's id. A direct API pair or a full link with
a local request grant and automatic discovery can authorize that publisher. Trust ends when the live binding
does. Never use it for HTTP, an unknown upstream signer, or to override the local Cloud policy.

The separate `price_pairs` field is opt-in. Consumers advertise the TLS fingerprint needed to check
the reverse route. Publishers also offer a device address and a matching catalog id. A relay needs grants
on both edges. It forwards the original limit or a lower one, increments distance and shortens the
remaining lifetime (at most 90 seconds). It never forwards a TLS certificate, publisher key or vault grant.
The shortest eligible introduction wins. Retry at most once a minute and wait ten minutes per target.

These distances are local policy applied to reports from permitted neighbors. They are not cryptographic
proofs of a route. An authorized introducer can misreport a distance or direct a connection to an address.
The dialler pins the referred fingerprint. The listener checks its own live route to the actual client TLS
fingerprint and rechecks after the normal nonce exchange. Both must allow this direct pair. Neither
accepts a hop count from the pairing request. Automatic approvals skip human code comparison only for
API-only rows, record `compared_by=price_policy`, and cannot broker more automatic links. A revoked key
or node id cannot be recreated by policy. Upgrades use the existing manual process on both ends.

A publisher signs a manifest containing the hashes and optional Ed25519 profile key for that generation.
The public publisher identity remains stable across profile-key rotation. The original manifest is verified
before using that key, which can authenticate only the listed profiles. Relays preserve the whole bundle.
