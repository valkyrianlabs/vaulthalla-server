### Remote accounts in the user list, and vault owners

- The user list (and every user answer over the websocket) now says whether an account is a remote account, another server's person kept for attribution on mirrored vaults, and which linked server it belongs to: `remote`, `home_node`, `home_id` and `home_node_name`. Two `admin` rows on a mirror are no longer indistinguishable.
- A vault created on this server is owned by an account of this server: creating a vault, recovering a bucket into a new vault and transferring a vault refuse a remote account as the owner. Mirrored copies keep their home server's owner as before.
