# Agent instructions

`CLAUDE.md` is the full project guide (map, commands, hard rules, conventions); every rule there applies to any agent
working in this repository. This file states the rule that is checked on every push, and points to the declaration and
the compatibility policy every change follows.

## Cryptographic sovereignty

`DECLARATION_OF_SOVEREIGN_INTENT.md` is binding, and it decides the questions you would otherwise decide by default.
*Vox Populi, Vox Vaulthalla*: the voice of the people is the voice of Vaulthalla.

> Our objective remains cryptographic sovereignty, not CNSA compliance or adoption of algorithms merely because an
> institutional authority recommends them.
>
> Minimize direct dependencies on government-selected cryptographic parameters and agency-designed primitives wherever
> practical. Retain mature, independently developed cryptography regardless of subsequent government standardization.

In practice: compliance or an authority's recommendation is never the reason for a cryptographic choice; prefer
independently designed, publicly analysed cryptography with explained parameters; keep sound mathematics whoever
standardized it; infer nothing without documented evidence; use published constructions only; record forced
dependencies as named exceptions; never downgrade silently; and change no existing algorithm, default, key custody or
trust boundary on your own initiative. Read the declaration before any work that touches cryptography.

## Compatibility policy

Security and data recoverability take precedence over backward compatibility. Without a verified customer
dependency, build the cleanest secure design (no transitional releases, legacy fallbacks or downgrade paths); breaking
changes are allowed, but customer data, keys and recovery material must stay recoverable. Escalate only for
irreversible data or decryptability risk, a disrupted verified customer, a product-level security trade-off, or a
change to key custody or trust boundaries. Full policy: `docs/contributors/compatibility-policy.md`; summary in
`CLAUDE.md`.

## Builds are silent

**Any code pushed to GitHub, to a branch or a pull request, must compile with zero output other than the build
progress.** On Linux (GCC) and macOS (Apple clang), `meson setup` prints no WARNING/DEPRECATION lines and the
build prints nothing but ninja's `[n/N]` progress lines: no compiler or linker warnings, no notes, no script chatter.

- Check before pushing: `meson setup <dir> -Dwerror=true … 2>&1 | tee setup.log` then
  `bash tools/dev/quiet-build.sh <dir> setup.log`. CI runs the same script on both platforms and fails on any other
  line (`.github/actions/build/action.yml`, `.github/workflows/macos.yml`).
- On macOS, `source tools/macos/env.sh` first: it keeps Homebrew headers out of the warning set the way Linux's
  `/usr/include` already is.
- Fix the cause. Never silence a warning in our code with a pragma, a weaker `-W` set, or by dropping `-Werror`; a
  third-party header is the only thing that may be treated as a system header (`include_type: 'system'`).
- A warning you didn't introduce is still yours to fix if your change is the first to see it.
