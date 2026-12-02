## Identity checks on vaults

- A vault can ask for an identity check before its files open: a person proves again who they are (a passkey, a
  password with an authenticator code, or Touch ID on a paired Mac), and agents (MCP, scoped devices) can't open it at
  all. Protect one vault in the web console under the vault's **Settings › Identity check** (or
  `vh vault identity set <vault> --required on`), or every vault under **Settings › Security**
  (`auth.identity_check.all_vaults`). Off by default: nothing changes until you turn it on.
- One check opens every protected vault for that sign-in until it goes unused for `auth.identity_check.idle_seconds`
  (10 minutes by default), you choose **Lock now** or the Mac locks. Vault lists and headers show which protected
  vaults are locked. Cancelling the check never signs you out; wrong answers don't either, and five in 15 minutes
  pause checks for 15 minutes.
- The FUSE mount hides protected vaults; the S3 gateway and share links are refused on them unless allowed, with a
  warning wherever they are configured. Turning a check off needs a session that just passed one.
