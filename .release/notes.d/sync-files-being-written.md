## Storage

- A file that is still being copied into a cloud vault through the mount is left to the next sync pass. A pass that
  started meanwhile could send an empty object for it, or log `Key version mismatch` and end as failed.
- A file that changes while a pass works through earlier uploads is sent as it is when its turn comes, instead of
  failing the pass.
