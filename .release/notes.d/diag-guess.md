## Health

**Vaulthalla says what is most likely behind a problem.** A health finding now names up to three likely causes, each with what speaks
for it and the first place to look: "The API key was changed shortly before, and the provider doesn't accept it now." It weighs why
things failed, which buckets still work and what changed just before. It is a guess and says so, and where too little is known it says
"Not enough to go on." Nothing leaves your server for this.

**`vh diag` finds out what is wrong.** `vh diag` lists the problems with their likely causes, `vh diag explain` takes one of them
apart, and `vh diag run`, `operation`, `around`, `logs` and `config` show the details. All of them only read, so an AI agent you connected
can use them to look into a problem for you without asking at each step.

**A log you can pass on.** `vh diag logs` replaces the names of vaults, buckets, accounts, servers, addresses and paths with words like
`vault-1`, and removes passwords, keys, tokens and signed links.
