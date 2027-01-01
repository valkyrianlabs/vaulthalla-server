## Command line

- **Breaking for scripts: a secret is never part of a command line.** The shell history and the process list would show it. `vh api-key
  create|update --secret <value>` is refused now. At a terminal the command asks for the secret access key, without an echo; a script gives it on
  standard input: `vh api-key create r2-main --type s3 --access <id> --endpoint <url> < r2.secret` and `vh api-key update r2-main --secret <
  r2.secret`. Change your scripts before you upgrade. `vh secret set mfa-pepper --code <recovery code>` asks for the code in the same way.
- `vh email provider … set --api-key|--access|--secret <value>` and `vh upstream admin enable --provider-token <value>` ignored the value
  without a word. They refuse it now and say how to give it.
