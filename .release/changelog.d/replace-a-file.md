- Replaced content waits in the trash like deleted files (`files_trashed.content_of`, migration 210); `vh trash restore --in-place`.
- ws `fs.replace.check`; `/upload/sessions` takes `modified_at` and `confirmed`; the web console asks before it replaces a file.
- ws `fs.replace.ask.get|set` and `users.ask_before_replace`: a person's choice not to be asked.
- `content_facts`: a keyed fingerprint of each content and the file's own modification date.
- `fs.replace.ask.set` takes a `vault_id`: no question in that vault even where the trash can't keep the old content
  (`replace_unasked`, migration 216); `fs.replace.ask.get` lists these vaults.
