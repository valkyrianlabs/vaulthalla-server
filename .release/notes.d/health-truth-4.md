## Command line

- **`--yes` no longer stands in the way of a secret.** `vh email provider resend set --yes` always failed: it turned off the question
  for the key as well. Now `--yes` only confirms. At a terminal the key is still asked for, without an echo, and in a script it is read
  from standard input: `vh email provider resend set --yes < resend.key`. The same goes for `vh email provider ses set --access --secret`,
  `vh setup set-super-admin-password` and `vh upstream admin enable --provider-token`.
- **`vh vault sync runs` shows the bucket** each run worked with, where it had the remote's name ("s3" for nearly everybody). It stays
  right when the vault gets another bucket or the bucket is removed.
