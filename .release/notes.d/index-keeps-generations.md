### An encrypted vault opens from its bucket after a full listing

After `vh vault sync reconcile`, the list that Vaulthalla keeps in the bucket no longer said which content each object holds.
The server itself wasn't affected, but a vault recovered from such a bucket showed all of its files and could open none of
them. A listing now keeps what the server knew. A list that has already lost it is completed by the next sync, without a
download, for every file whose object is proven unchanged.

If you have ever run a reconcile on an encrypted vault, let it sync once after the upgrade.
