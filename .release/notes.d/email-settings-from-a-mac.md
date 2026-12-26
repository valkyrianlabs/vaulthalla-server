## Paired devices

### A paired Mac can change the server's email settings

A super admin's Mac, paired with full access and connected directly, can now set up and change the server's email: the
provider, the sender, who gets alerts, the weekly recap and security notices, and whether each is sent. The Mac's pairing
and the account's rights decide, as they already do for the provider's key. Before, every change needed an approval that no
page of the web console offered. Vaulthalla Desktop needs a version with an **Email** page.

- **What stays closed:** every other setting, and the address Resend is reached at, because the stored API key is sent
  there. AI agents, devices with limited access and devices connected through Vaulthalla Cloud can't change email settings
  at all.
- **It leaves a trace.** Every change to the email settings, from a Mac, the web console or `vh`, is now in the audit trail
  as `email.settings.change`, with the device it came from and the settings it changed. A removed
  security recipient, or security notices that reach nobody any more, are logged as a warning. Addresses and keys are never
  in it.
