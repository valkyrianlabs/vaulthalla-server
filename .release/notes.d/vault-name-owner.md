## Fixes

`vh vault sync`, `vh vault leave` and `vh vault replica remove` accept a vault name with `--owner`, as their help says.
They only worked with the vault's ID. `vh pricing budget set-vault` and `disable-vault` can name another user's vault the
same way.
