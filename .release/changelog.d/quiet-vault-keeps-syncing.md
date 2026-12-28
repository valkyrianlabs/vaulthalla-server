- Sync: the object index of an encrypted vault counts as current when its bucket's manifest root was checked, not when the last
  object was uploaded. Such a vault without event-driven sync stalled ("remote index is stale") once nothing had been uploaded for
  `max_remote_index_age` (24 h), and uploaded nothing more until a `vh vault sync reconcile`.
