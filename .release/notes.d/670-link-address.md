## Sharing

- Links and gifts can have your server's public address wherever you make them. Set it under Settings, Sharing, "Public address"
  (`sharing.public_url`). Without one, links have the address you are using, and the dialog now says that they may only work in your
  network. (#670)
- Before you copy a link, the server checks that it opens at its address, and says what is wrong if it doesn't: an unknown name, a
  certificate that isn't valid, something else that answers there, or a linked server that isn't connected. Where it can't tell, as
  behind many home routers, it says that too. (#670)
- A linked server that hands out your gifts can now hand out share links too, if they are "Just the download". That includes links for
  people you name. Its address is already chosen when your own server has no public one. Both servers need this version. (#670)
- The permission "Send gifts through a linked server" is now called "Send files through a linked server", because it covers both. Who
  has it doesn't change. (#670)
- New in the documentation: how to let only links through your own reverse proxy, and nothing of the console. (#670)
