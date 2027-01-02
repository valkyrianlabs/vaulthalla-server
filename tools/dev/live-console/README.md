# Walking the console against a live daemon

A private daemon, the built console and a fake S3 on one Linux test box, and scripts that make trouble on purpose. The offline
browser specs (`web/tests/e2e`) prove the console's own rules with scripted answers; this shows what a real server says.
It isn't part of CI.

Needs: sudo, a one-time `tools/harness/bootstrap.sh` (the harness database role and actor accounts), `node`, `caddy`, `curl`, `python3`
and Playwright's Chromium. The account's second factor takes the `websockets` package, here from a venv in `S`. Nothing
installed is touched: the daemon runs in test mode on its own database and in `/tmp/vhi_console`.

`T` is the checkout, `S` a private directory of your own for logs and pictures. Every script takes both.

```bash
T=$PWD; S=$(mktemp -d); D=$T/tools/dev/live-console
meson setup build && meson compile -C build      # or BUILD=<dir> for up.sh
(cd web && pnpm install && pnpm build)           # from web/: corepack takes the version of pnpm from its package.json

bash $D/up.sh $T $S                              # the daemon
bash $D/web.sh $T $S                             # the console on http://localhost:3391, and the fake S3
bash $D/seed.sh $T $S
# An admin with a second factor, for walk.mjs:
python3 -m venv $S/venv && $S/venv/bin/pip -q install websockets
WS=$(sed -n 's/^websocket_server:.* port: \([0-9]*\).*/\1/p' /tmp/vhi_console/config.yaml)
(umask 077; VAULTHALLA_E2E_PYTHON=$S/venv/bin/python VH_BIN=/tmp/vhi_console/vh-admin VAULTHALLA_E2E_WS_URL=ws://127.0.0.1:$WS/ws \
  VAULTHALLA_E2E_RESULT_DIR=$S/e2e bash tools/e2e/provision_e2e_user.sh --fresh-user --print-exports > $S/cred.env)

bash $D/act1.sh $T $S       && node $D/walk.mjs $T $S
bash $D/trouble1.sh $T $S   && node $D/walk.mjs $T $S
bash $D/trouble2.sh $T $S   && node $D/walk.mjs $T $S /health /sync '/health?trend=operations_failed'
bash $D/down.sh $T $S && rm -rf "$S"             # $S holds a signed-in session and the account
```

That account is an admin. The settings and notifications pages are for a super admin: set a password for the instance's built-in one with
`VAULTHALLA_CLI_SOCKET=/tmp/vhi_console/cli.sock /tmp/vhi_console/bin/vaulthalla-cli setup set-super-admin-password` (it asks at the
terminal, which `vh-admin` refuses to), enroll a second factor with `tools/e2e/enroll_totp.py`, and name `admin` in a `cred.env` of its
own directory, for `walk.mjs`.

| Script | What it makes |
|---|---|
| `seed.sh` | A provider, the vaults Reels, Archive, Broken and Budgeted with a bucket each, and Photos without one; keys exported |
| `act1.sh` | Files and syncs, nothing wrong: the page should say so |
| `trouble1.sh` | Archive's bucket refuses (403), Broken's is overloaded (503), Budgeted reaches its limit of two uploads, five file operations fail because the name is taken |
| `trouble2.sh` | The daemon is killed during a slow upload of Reels (that run ends as cancelled), Broken's bucket refuses, Budgeted's takes 40 seconds for each answer, seven more operations fail |

`walk.mjs` keeps the whole page and its text, `<page>-<width>.png` and `.txt`. `SIZES=1440x900,1024x768` picks the windows and
`SHOTS=<dir>` the directory, one for each state. `vh health` and `vh vault sync runs <id>` (`/tmp/vhi_console/vh-admin`) should say
the same as the pages.

Other trouble: write a line such as `archive slow:50000` into `$S/mode`; `fakes3.py` lists the modes and reads the file on every
request. Stopped with SIGTERM and started again with the same mode file and port, it still has its buckets, as after an outage; killed,
it has none, and each vault then says that its bucket isn't the one it knew.
`sudo bash $D/inst.sh status` says what runs, `restart [--kill]` stops and starts the daemon on the same data.
Ports: `WEB_PORT`, `PROXY_PORT`, `S3_PORT`, `DEVICE_PORT`; a second instance: `VHI_RUN=/tmp/<name>`. Set them for every script alike,
and `BASE` for `walk.mjs`.
