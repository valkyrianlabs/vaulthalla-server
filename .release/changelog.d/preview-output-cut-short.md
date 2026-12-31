- Fix converted previews losing the end of their output when the converter exited before the daemon had read it all; the
  shortened preview was cached as complete.
- Treat a converter stopped at its thread limit as failed even if it exited just before it was stopped.
