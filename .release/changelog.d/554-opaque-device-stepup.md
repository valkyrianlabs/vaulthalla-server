- Step-up: a full-access, directly connected paired device's own session satisfies the step-up of exactly
  mirror.opaque.offer (keys), mirror.opaque.end with remove_copy and mirror.opaque.remove (data.destroy), named by
  action (auth::stepup::deviceSessionSatisfiesAction), after the recovery cooldown gate; audited auth.stepup.grant
  method device_session. Scoped devices, agents and relayed devices are refused as before; no other keys or
  data.destroy action changes (#554).
- Contract: the step_up notes and descriptions of mirror.opaque.offer, mirror.opaque.end and mirror.opaque.remove say
  a paired device's session confirms them; docs (opaque copies, device approvals, MFA) updated.
