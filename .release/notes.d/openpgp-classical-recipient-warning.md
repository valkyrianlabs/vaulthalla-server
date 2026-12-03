### A warning for classical OpenPGP recipients

- `vh vault keys export --recipient`, `vh secret export --recipient` and `vh vault read-grant issue` now warn, in their output and in the log, when the recipient's encryption key uses a classical algorithm (such as `cv25519` or RSA), not a post-quantum one: the export is then protected only by that key's algorithm. Nothing is refused; the export is written as before.
