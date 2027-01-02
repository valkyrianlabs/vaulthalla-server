- Multipart uploads to a vault's bucket are recorded while they run (migration 231, sync_open_upload); the bucket's next pass aborts the
  recorded ones no run owns any more, within the pass's request budget
- Fix: aborting a multipart upload that the provider refused (HTTP 4xx/5xx) was taken for done
- Fix: operations cut off by a pause, sync turned off or a server stop are one info line for the run instead of an error each, and are not
  counted as failed; what fails of something else in a stopped run now is
