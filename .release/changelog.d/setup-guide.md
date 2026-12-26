- Setup guide: the web console leads the first super admin of a new server through 13 questions about its settings, saved one
  by one; an upgraded server offers it in one line (`setup.guide.*`, capability `setup.guide`, migration 210).
- `vh setup guide`: the same guide in a terminal; without one it prints what is set and what is still open.
- Paired devices: a full-access device connected directly saves the guide's answers on its own session; weaker sign-in rules
  and the open device port still need an approval. Audited as `setup.guide.change`.
