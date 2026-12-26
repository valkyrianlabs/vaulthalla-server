- A full listing or an imported inventory of an encrypted bucket keeps the generation of each object, and a sync completes an index
  that lost them.
- `vh vault recover` reads the generation from an object's header when the manifest doesn't name it; an archived object no longer
  stops a recovery that has to read its header, unless the bucket has no manifest (refused as `archived_objects`).
