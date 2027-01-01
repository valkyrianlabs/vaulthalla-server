# Vaulthalla icons

Vaulthalla's own line icons (24x24), built from the `vaulthalla/icons` repository at version 0.1.1. `src/components/ui/icons.ts`
exports every one of them. The files are committed: no build step fetches or generates them.

To refresh them, build the set, copy its `icons/regular/*.svg` over this directory, update the version above and add
an export to `icons.ts` for each new icon. Change artwork in the set, never here.
`tools/contracts/test_web_icons_contract.py` checks that files and exports match.
