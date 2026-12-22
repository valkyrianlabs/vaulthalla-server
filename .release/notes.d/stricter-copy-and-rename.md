## Security

Two more checks keep path overrides from being escaped. They hold everywhere: the web console, `vh fs`, the mount,
changes a linked server submits and AI agents.

- Renaming a file or folder within its folder now needs Rename at the new name too, for everything a folder holds.
  Before, a rename could put an entry where an override forbids renaming it, so it could not be renamed back.
- A copy is refused if the user could list, preview or download something at the copy that they may not where it is
  now. Before, a copy checked Copy on each entry and Download on each file, so a file an override keeps from being
  previewed, or a folder one keeps from being listed, could be copied to where it could be.

Accounts without path overrides see no difference.
