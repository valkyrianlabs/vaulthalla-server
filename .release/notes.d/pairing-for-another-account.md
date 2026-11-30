## Paired devices

- A super admin can pair a new device into another account, from the web console or from a paired Mac:
  `device.pairing.open` and `device.pairing.approve` take `user_id`. The device belongs to that account and has its
  permissions, never the approver's; the usual `device.trust` approval applies, and the audit names both the super
  admin and the account. No other role may, and never an agent, a scoped device or a relayed one.
  `device.pairing.open` and `.pending` say whether the signed-in account may (`may_pair_for_others`).
