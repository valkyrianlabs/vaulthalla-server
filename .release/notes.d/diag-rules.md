## Health

**The server fixes some failed syncs by itself.** When a provider or the network was down, the next sync runs as soon as it answers
again, instead of up to an hour later. When AWS refuses a temporary sign-in, the server signs in again with its certificate. When
another server wrote to the bucket at the same time, it reads the bucket's state again and goes on. Each is tried once, changes
none of your settings and no file, and is told where you look: on the finding ("Fixed by itself at 14:03: …"), under **What
happened**, in `vh health` and in the audit trail.

**Other fixes are one click away.** When AWS says that a bucket is in another region than its API key has, the finding offers the right
one. A sync that has moved nothing for an hour is a finding of its own now and offers to restart it. In a terminal: `vh diag fix`.

`vh diag rules` lists what the server knows. Switch a rule or all automatic fixes off under **Settings › Monitoring › Fixes**.
