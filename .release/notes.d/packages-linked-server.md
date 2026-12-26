## Sharing

- **Gifts from a server that nobody can reach from outside.** A linked server with a public address can hand out the gifts of
  your server at home. The download passes through it without being stored there, and your home server opens no port: it makes
  every connection. Switch it on on both servers under **Linked servers › Gifts** or with `vh peer packages`, then choose the
  server under **Link opens at** when you wrap up a gift. The files pass through the public server's memory decrypted, so use one
  you control.
- **Sending gifts through a linked server takes a permission of its own**, "Send gifts through a linked server"
  (`share.through_server`, for files and folders). The upgrade gives it to nobody. Super admins may do it anyway; others,
  including existing `admin` accounts, need a vault role that includes it. Ordinary gifts and links don't need it: whoever can
  share today still can.
