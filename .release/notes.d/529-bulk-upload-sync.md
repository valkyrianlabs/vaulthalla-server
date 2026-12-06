## Sync

- Bulk uploads and filesystem changes share a short sync delay per vault. Resumable uploads request sync when the session finishes, with periodic checkpoints during long sessions. A sync already underway can finish before the next pass starts.
