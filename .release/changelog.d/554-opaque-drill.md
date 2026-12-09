- Opaque copy publisher service: start the deliveries a finished chain publish or delivery makes due at once; the
  service's loop had kept waiting until its next 5-minute refresh, so a change reached an accepted copy only by luck
  of another wake-up (found by the new two-daemon drill, `vhh drill opaque`) (#554).
- Log the replay check a linked server's link coming up runs for each opaque copy it holds (debug) (#554).
