- vault::recover::plan: a failed read of the manifest root while choosing among candidate keys for its version (a
  transport or HTTP error; only a missing object is "missing") now refuses the restore instead of going on with a
  guessed key that could fail the root and fall to a blind rebuild (#554).
