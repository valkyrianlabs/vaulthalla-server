- Rebuild the web console's Health overview: a headline, the findings, one row per check, an inspector for a finding with a
  chart of its metric, and up to three pinned trends per account.
- Rebuild the Runtime, Filesystem, Storage and Activity pages, and give the database its own at `/health/database`
  (`/health/storage#database` leads there): one sentence, a few figures with a trend, the findings, the rest in sections.
- Add a trend explorer (`?trend=`, `range=`, `with=`) with ranges up to 30 days, finding marks, gaps and a comparison.
- Animate the header's gate with WebGL, following the server's state; it pauses while scrolling, hidden or folded.
- Show the server's uptime in the Health header when the server reports `uptime_seconds`.
- Remove the dashboard card customizer and its stored layouts.
- Show every status on the Health pages with an icon and a word; the server's "info" is no longer shown as a state of its own.
- Keep a linked section such as `/health/storage#trash` open and in view while the page above it loads.
