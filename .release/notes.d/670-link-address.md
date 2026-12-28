## Sharing

- Links and gifts can have your server's public address wherever you make them. Set it under Settings, Sharing, "Public addresses"
  (`sharing.public_urls`). There can be several, and you choose one for each link. Without one, links have the address you are
  using, and the dialog now says that they may only work in your network. (#670)
- Before you copy a link, the server checks that it opens at its address, and says what is wrong if it doesn't: an unknown name, a
  certificate that isn't valid, something else that answers there, or a linked server that isn't connected. Where it can't tell, as
  behind many home routers, it says that too. (#670)
- New in the documentation: how to let only links through your own reverse proxy, and nothing of the console. (#670)
