## Audit trail

- **Looking at Health leaves no event.** Every load of its pages was recorded as a view of the audit trail. Opening the trail itself, in
  the console or with `vh audit list`, is recorded as before.
- **What an event says is easier to read.** A week is "7d" and no longer "1w", a secret that changed isn't said to have changed twice,
  and a quote inside a vault's description is written `\'`, so that the old text and the new one can be told apart.
