## Audit trail

- **A stopped device listener forgets its last error.** After the device server had once failed to take a port, turning it off
  and changing one of its settings later was still told as "saved but doesn't work yet", in the audit trail and in what the
  settings page answered. The error now ends with the listener it was about.
