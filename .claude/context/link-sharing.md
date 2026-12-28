# Link sharing

How share links and gifts relate, and the one address a link has: `design/sharing/links.md`. Merged to `main` in PR #61 (`7786acae`). Later HTTP upload/download convergence landed with PR #78.
The full per-PR history (44 specs) lives in the gitignored `.claude/scratch/link_share/`. Read it only
for archaeology, because parts of it are stale (for example, it says uploads stay on `/ws/share`, which is no longer true).

## Model

- Public/email-validated recipients are constrained **`rbac::Actor::Share`** actors
  (`rbac/Actor.hpp`, `Kind{Human,Share}`). They are never synthetic users.
- Share links assign **persisted vault role templates** to `public` or `actor` subjects, with
  per-assignment filesystem overrides (`072_share_vault_role_assignments.sql`).
  `link_share_vault_role` is legacy and read-only.
- Core: `core/include/share/*`: `Manager`, `TargetResolver`, `PrincipalResolver`, `Scope`, `RateLimiter`.
- Web: `/share#<token>[/<path>]` renders `features/share/SharePage.tsx`. The token and folder live in the URL fragment
  (`features/share/shareLocation.ts`, #327), so they never reach access logs or `Referer`. `middleware.ts` redirects
  pre-#327 `/share/<token>/<path>` links to that form. `share::kPublicSharePath` builds `public_url_path`. The page reuses the console
  `features/files/FileBrowser` with a share `FsSource` (`features/files/source.ts`: share caps, `share=1` URLs, no
  `edit`). `features/share/shareSession.ts` (zustand) holds **only** bootstrap, session and email-challenge state and
  its own `WsClient`.

## Invariants

- **Operator switches (`sharing.*`, #164) are enforced by `share::policy` (`share/Policy.hpp`), fail closed with
  `ops::Denied` (ws code `denied`, HTTP 403).** `enabled` gates every link; `enable_anonymous` gates access mode
  `public`; `enable_email_validated` (formerly `enable_public_links`, still read as an alias) gates
  `email_validated`. Signed-in vault users' access is RBAC policy, not a switch. Checked in `share::Manager` on
  create, update (an update can't move a link into a disabled kind), `resolvePublicLink`/`openPublicSession`, both email-challenge steps and
  `resolvePrincipal`, and in `share::TargetResolver::resolve` on every file access, so principals cached by the HTTP
  lane (and live ws share sessions) stop too. `Principal::access_mode` carries the link's mode for that. Management
  (get/list/revoke/rotate) is never gated. A settings change that touches `sharing` bumps `rbac::policyEpoch()`.
  The console reads the switches from `settings.policy.get` (any signed-in user) and hides what would be refused.
  There is no CLI for share links, so there is no CLI/web parity surface here.
- Share sessions never set `Session::user`. Admin/superadmin bypass is human-only (`canUseHumanPrivileges()`).
- ws Router allowlists are exact per session mode. Adding a share-callable command means an explicit allowlist edit.
- Link creation (`canGrant`) requires the human creator to hold every delegated filesystem permission.
- **Overwrite goes through filesystem RBAC `FilesystemAction::Overwrite`** and must never become a
  share-only boolean or shortcut (`Grant.cpp`).
- Public preview, download, media and derived requests use `/preview*?share=1` and `/download*?share=1` with the
  `Secure` `share_refresh` cookie. The server forgets that session when its socket closes (`ws::Session::close` →
  `Manager::remove`) and over a restart: 401 then, and a browser's Resume throws away what it had. `download()` opens the
  link again on 401/404 (`FsSource.reopen`). The page of a Download only link therefore downloads from `/download/link?t=`
  with the public token, or with the session token of a visitor who confirmed their address
  (`features/share/recipient.ts`, `access::authenticateDirectLink`, #669), which needs no socket and no cookie. Manual QA therefore needs the HTTPS origin (Caddy, `https://vh.home.arpa:8443`).
- Uploads use the HTTP lane `/upload/session?share=1` (`features/files/transfers.ts`, `http/upload/Coordinator.cpp`).
- Resumable uploads (`/upload/sessions?share=1`, `http/upload/Resumable.cpp`) keep the same share rules: share-relative
  paths, reject / create-only only (no replace), `startUpload` limits at create (`max_upload_size_bytes` → 403),
  `recordUploadChunk` once per stored part, re-resolved principal + scope at commit as the link creator,
  `finishUpload`. A session belongs to one share session (others: 404). The 6 h stale share-upload sweep still fails
  an idle share file.
- Directory thumbnails use scoped HTTP preview, never per-row ws preview.
- Upload-only ("dropbox") shares never list or preview beyond what they were granted. A share upload needs only the
  `upload` op (parent resolves as Write → directory Upload, the file as Write → file Upload); no `metadata`/`list`.
  The seeded `share_upload_dropbox` role has no directory List on installs seeded after #151 (older installs keep
  their row; `vh role vault update share_upload_dropbox --deny-dirs-list` fixes one). The web dropbox preset should
  send `allowed_ops: ['upload']`.
- HTTP upload sessions (`http/upload/Coordinator.cpp`) expire 30 minutes after the owning session's last request or
  body chunk (sliding), with a 24 h ceiling; `Coordinator::setClockForTesting` drives the tests.
- Download `Content-Disposition` is `attachment; filename="<ASCII fallback>"; filename*=UTF-8''<pct-encoded>`
  (`Router::attachmentContentDisposition`); leading dots are kept. Single-file downloads stream with no size cap:
  positioned reads authenticate only the 64 KiB VHF1 chunks they need (legacy GCM files: the requested ciphertext
  with the GCM CTR keystream, the whole message authenticated once per file version through `IntegrityRegistry`;
  see `architecture.md` "Byte-serving spine"). Folder ZIPs
  stream too (STORE, exact `Content-Length`, ≤ 50,000 entries, no byte cap; `architecture.md` "Folder ZIPs"), on the
  same path with share scoping and one `max_downloads` unit per logical GET. A chunked AEAD at-rest format would only be needed for
  *authenticated* random access to remote-only objects (`preview.media.remote: ranged`).
- **Preview ≠ Download.** The share op `preview` gets only lossy server renders (`/preview` JPEGs, PDF pages,
  `poster-jpg`) and photo details (`/preview/derived` `image-meta-json`: size, camera, exposure; never location,
  serials or names); `download` gets original bytes and full-fidelity derivatives (`/download`, `/download/content`
  inline media/models/text, SVG/WebP originals, `/preview/derived` `model-glb`/`transcode-*`/`probe-json`). The
  capability per file comes from the server's preview plan (`preview::contract::classify`, `"requires"`); the web shows
  "Preview not available with this link's permissions" instead of fetching. Share editing (`PUT /upload/text`) is
  refused (403) for every share session.
- **Accounting and `max_downloads`.** `http::access::recordShareAccess` coalesces per share session × entry × source id
  × event type (`share.preview.http`, `share.content.http`, `share.download.http`, `share.derived.http`) per 30 min:
  one audit event, and for Download-capability accesses one `max_downloads` unit via `share::Manager::consumeDownload`
  (a single conditional UPDATE; previously stored but never enforced). Over the limit: HTTP 403
  `max_downloads_reached` and a `share.download.limit` Denied audit. HEAD, 304 and further ranges of the same
  playback don't count. The resolved share principal is cached 15 s keyed to `rbac::policyEpoch()`, which share link
  update/revoke/rotation bump. An update that takes the link away from somebody (`locksOut`) also revokes its sessions.

**Share-token pepper (#322).** The keyed BLAKE2b pepper behind every token hash is sealed under the host master key by
`crypto::secrets::Manager` as `share.token.pepper.sealed.v1`. Releases before #322 kept it in plaintext as
`share.token.pepper.v1`; `share/Token.cpp` converts it once (seal, read back identical, then delete the plaintext;
resumes if interrupted) and fails closed if the sealed copy can't be unsealed or disagrees with a leftover plaintext
one. It is generated only when neither exists. Downgrading below this release breaks share links (the old code
generates a fresh plaintext pepper). Restore without the master key: the operator deletes the sealed row on purpose
(docs/vaults/backup-and-recovery.md).

## Where links open (#670)

`share/Address.{hpp,cpp}`: `sharing.public_urls` is a list, the first is the default (validated by `config::publicUrls`; a bad one in
config.yaml is logged and ignored), `console()` is for `meta.hello`'s `console_url`, `check()` is `share.address.check`: a one-time number
asked for at the address as `/download/link?t=`, answered by `http::handler::directLink` before it looks for a link.
`share::packages::address(Link|Package)` gives `origin` and the node id for `Link::path`. `share/Through.{hpp,cpp}` is the one place that says
where a link can open and why it can't (`share.through.options`, the `through` of a link or package): console, `vh share` and Desktop show
its reasons and add none. A link keeps its server (`Link::front`, column `share_link.via_node_id`) and its address (`share_link.address`,
migration 220). Another server or address means a new token (`Links::updateFor`, `Package::update`). In the console,
`features/shares/{linkAddress.ts,ShareThrough.tsx}` serve share links and gifts. `vh share` calls the same `Links::*For` as the console, and
is kept from agents (`mcp::exclusions`).

## Whether it arrived (#673)

`design/sharing/transfers.md` is the spec. `share/Transfers.hpp` `Tracker` (service `ShareTransfers`) counts what goes out, by range, and
keeps one `share_transfer` row per download. It is fed by `ServeSpec::follow` in `http/handler/Content.cpp` (`counted`), which sets
`StreamResponse::onSent`/`onFinish`; `protocols/proxy/Home.cpp` calls both for what goes through a linked server. A new way to send a share's
download has to go through them. A range that starts later than the first byte is free only while `Tracker::goesOn` says so: what goes
out twice is limited, and another visitor has to go on about where it stopped. `StreamEnd::Why` says why a body ended. "Complete" is a promise: when in doubt, it isn't. The link's
`notify` switches the notices off; `notifications/ShareDownloads.cpp` sends them.

## Packages ("gifts" in the console)

`design/sharing/packages.md` is the spec: a feature of its own whose `share_link` row (`target_type` package, `allowed_ops` 0)
is only the key. What must stay true:

- Nothing that serves share links serves a package, and the other way round: `allowed_ops` 0 (held by
  `share_link_package_check`), `share::LinkKind` on `Manager::resolvePublicLink`/`openPublicSession`/the email challenge, and
  `share.link.*` answering NotFound.
- The contents are fixed when packed (`share_package_member`); `share::packages::visit` is the one place that says what is sent
  now, by the rights of `packed_by`. `Filesystem::rename` passes a replaced file's place on (`Package::passEntry`), next to
  `LocalSpace::passPin`.
- Its sender is told what is missing, changed (`rewritten_at`, set by a trigger on `files`) and moved (`source`): from
  `contentsOf`, the same answer the download gives, which the list keeps per package (`standingOf`).
- `package.public.*` are stateless on `/ws/share` (`Router::isPackageVisitorCommand`), so a linked server can ask them for its
  visitor. One refusal, `package_unavailable`, for everything that doesn't open.
- The token is derived (`Token::forPackage`), so a link can be copied again; only its sender may (`requireSender`).
- Whatever lets somebody new have the files, or have them longer, asks for the sender's rights then (`requireMaySend`); saving
  applies the changes to the locked row, not to what was read before (`Query::update`); picks are resolved by entry and by place
  (`picksNow`), so a replaced file that was left out stays out; the polled list never runs the identity gate (`listsSharing`).

**Proxy Mirror** (`design/sharing/proxy-mirror.md`; never just "mirror", which is a vault's copy or a sync strategy): a linked server with a
public address hands out links and packages of one that has none (`peer/ProxyLane`, `protocols/proxy/{Front,Home}`). The home server decides
everything and is the only one that dials; the front passes bytes through one 256 KiB buffer, builds the response header itself, and can ask
for nothing but a link that was given to it (`share::packages::requireFront`). It holds no vault, account or file of home's, and nothing of
this may show up among its vaults. The share page is the same one there: with `via` its three opening commands go to home, and what it asks for
afterwards follows (`ws::Session::through`, `http/handler/Content.cpp` `throughPage`), run at home as that visitor (`access::ShareVisitorScope`).
**What goes out through front is counted and can be ended there** (`peer/ProxyLinks`, `ops/ProxyMirror`, `share/Traffic`): every new answer of home's that
hands something out needs `link` in it, every new way to hand it out needs the stop looked at and `traffic::add`; own links are counted in `Router::route`.
**The quota** (`share/Quota`, `sharing.*max_share_bandwidth*`, off by default) refuses at front only, before the first byte, and only for linked
servers. Whatever sends or takes bytes for a linked server's visitor in `Front.cpp` has to go through `take`, and give its `Hold` what passed;
whatever is said about a refusal has its numbers from `quota::Shortage`, in the header `X-Vaulthalla-Quota` too.
**Anything new that page asks for needs a line in `proxy_lane::askOf`, and a new parameter one in `passesOn`**, or it works at home only. Two answers of its own on each server's `peer` row (`proxy_serve`, `proxy_allow`; NULL is "nobody has
answered", and a yes at the other end makes it a request: `ws/handler/PeerProxy.cpp`), and a right of the sender beside the one to share
(`share.through_server`, vl-rbac `SharePermissions::ThroughServer`; in no built-in vault role, granted to nobody by the upgrade), asked for
when a link is given to front and on everything front asks (`stillGoesThrough`, `frontGuard`). Proof with two real daemons and the packaged
nginx: `sudo tools/harness/vhh.sh drill packages --build build`.

## Open items (verified 2026-09-30)

1. ~~Email-challenge codes are never delivered.~~ Fixed (#317): `startEmailChallenge` sends the code through
   `share::ChallengeCodeSender` (default: the operator's `email::Provider`, `share/CodeDelivery.hpp`) to listed
   recipients only, with the same reply for any address. Without email delivery, creating or switching to an
   email-validated link and starting a challenge fail with `ops::Refused{"share_email_unavailable"}`. A failed
   send is logged and audited (`share_email_delivery_failed`), not reported to the visitor.
2. Actor-native RBAC is incomplete. `rbac/resolver/vault/Context.hpp` and `rbac/fs/Decide.hpp` (`rbac::fs::Request`)
   still carry `shared_ptr<identities::User>`.
3. `fs.dir.create` isn't in the share allowlists, so share mkdir is unsupported.
4. Duplicate policy: `rename` and `overwrite` throw "not supported in this pass"
   (`ws/handler/share/Upload.cpp`, `http/upload/Coordinator.cpp`); only `reject` works.
5. The legacy `share.fs.*`, `share.download.*`, `share.upload.*`, and `share.preview.get` ws commands are still
   registered but unused by the frontend. They can be retired.
