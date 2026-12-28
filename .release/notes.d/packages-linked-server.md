## Sharing

- **Proxy Mirror: links and gifts of a server that nobody can reach from outside.** Any linked server with a public address can hand out
  the links and gifts of another one: downloads, folders to browse, and folders to upload into. Nothing is stored there, no vault appears
  there, and the server with the files opens no port: it makes every connection. While that one is off, the page says that it can't be reached
  right now and that the link still works. Switch it on under **Linked servers › Proxy Mirror** on either server, and the other one
  asks its admins to allow it; or use `vh peer proxy-mirror`. The files pass through the public server's memory decrypted, so use one
  you control.
- **Share through** is one menu for links and gifts: every public address of this server and of each linked one, by server. An address that
  can't be used right now says why. You can move a link or gift to another address later; it gets a new link then.
- **Sharing through a linked server takes a permission of its own**, "Share through a linked server"
  (`share.through_server`, for files and folders). The upgrade gives it to nobody. Super admins may do it anyway; others,
  including existing `admin` accounts, need a vault role that includes it. Ordinary gifts and links don't need it: whoever can
  share today still can.
- **The public server stays in charge of what it hands out.** Its admins see every link and gift of a linked server that opens there, with how
  much went through, on **Shares**, **Gifts** and **Linked servers**, and can stop one or all of them. A stop lasts until they allow it
  again. The server with the files can limit how fast it sends through the public one.
- **A quota for what a server hands out for others**, for one with a traffic allowance: under **Settings › Sharing**, or
  `sharing.enable_max_share_bandwidth` in `config.yaml`. Off by default. A download that doesn't fit is refused before it starts, with a page that
  says what it needs, what is left, when there is room again and what to tell the administrator. What has started always ends, and the
  server's own links are never refused.
- **`vh share`** makes, lists, moves and ends links at the command line: `vh share create photos /trip.zip --through files.example.com`.
