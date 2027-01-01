## Health

- **Health warnings mean something now.** Several of them came from how the server measured, not from a problem:
  - A vault whose syncs all succeed is healthy. Every successful sync used to count as an error (#698). Runs already stored
    are counted right, too; charts keep the wrong numbers they recorded before the upgrade.
  - The database's cache hit ratio covers the last hour and never raises a warning. It says so while there are too few reads.
  - Database deadlocks warn for 24 hours, not forever, and temporary files show what was written in the last 24 hours, not since
    PostgreSQL's statistics began.
  - The filesystem's error rate covers the last hour, from 100 operations on. An old burst of errors no longer keeps the
    warning, and a long quiet history no longer hides a new one.
  - A cancelled operation is not a problem any more, and a stalled one no longer hides others that failed.
- **A card that isn't healthy says why.** A check that can't run is a finding of its own, such as "Storage could not be
  checked". These findings notify nobody. Budget problems are told once, on the card they belong to.
- The database findings name what is wrong: connections in use, a transaction left open, deadlocks.
- **Queued or running work is normal.** It no longer turns the Operations card yellow or raises a finding. If you silenced that
  finding (`system.operations.active_work`), the upgrade removes the silence.
