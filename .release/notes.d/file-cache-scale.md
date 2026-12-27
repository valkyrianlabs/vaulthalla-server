## Performance

- **Taking in files no longer gets slower the more files a server holds.** Every new, changed or first-read file made the
  server walk through all the files it knew. With 40,000 files that added up to more than a minute of pure searching for one
  large copy or a first sync; it is now a fraction of a second. Nothing about how files are stored or shown changed.
