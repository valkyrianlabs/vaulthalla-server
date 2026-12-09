## Vaults

- **Fewer connections while publishing to and recovering from an opaque copy.** Publishing a vault to its opaque copy,
  and recovering it over the link, now reuse one connection to the other server instead of opening one per object: a
  first publish of 1,000 small files that took 1,002 connections takes 2. The other server still checks every request
  on its own, and closes the connection after 1,000 requests or 20 seconds without one.
