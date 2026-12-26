### An encrypted vault opens from its bucket after a full listing

After `vh vault sync reconcile`, the encrypted manifest in the bucket no longer said which content each object holds. The server
itself wasn't affected, but a vault recovered from such a bucket showed all of its files and could open none of them.

- A full listing or an imported inventory now keeps what the server knew.
- A manifest that has already lost it is completed by the next sync, without a download, for every file whose object is proven
  unchanged.
- `vh vault recover` opens such a vault too: it reads the missing information from the start of each object. An archived file
  opens once the provider has restored it. Only a bucket that has lost its manifest altogether needs its archived objects
  restored before the recovery.

If you have ever run a reconcile on an encrypted vault, let it sync once after the update.
