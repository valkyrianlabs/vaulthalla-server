## Vaults

- **Opaque vaults and opaque copies are the names, and "sealed vaults" are gone.** The earlier design for vaults whose
  keys only your devices hold ("sealed vaults") was never built and is replaced by the opaque vault design: one node
  owns a vault's keys, and another node can hold the vault as ciphertext only. The command line, the web console and
  the documentation say "opaque vault" for a vault a server holds that way and "opaque copy" for one a linked server
  holds for you.
- Wherever the command line and the console describe what a server holding an opaque copy has, they now say it holds
  **no usable keys**, rather than no keys: it does hold the vault's recovery envelopes, which only your recovery kit
  opens.
