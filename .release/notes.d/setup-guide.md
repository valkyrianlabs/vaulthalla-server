## Setup guide

### A new server asks what it should know

The first super admin who signs in to a new server is led through a short guide: 14 questions about deleted files and vaults, who can
get in, cost and disk space, the first vault, and what happens if the server breaks. Each one says what the setting does,
what is set now, what is recommended, and what people often don't expect.

- **Every answer is saved at once** and changes only the setting it is about. Stop at any point: the place is kept, for every
  super admin.
- **Use recommended settings** answers the rest. It never lowers a protection that is on.
- **What is still open** is listed at the end: a backup of the keys, a copy of the server elsewhere, email.

**On a server you already use,** nothing changes. The console offers the guide in one line, which you can send away. It opens
with your own settings chosen. Later you find it under **Settings → Change something step by step**, as the last choice.

**In a terminal,** `vh setup guide` asks the same questions and goes on at the same place.

### A paired Mac can save the guide's answers

A super admin's Mac, paired with full access and connected directly, can answer the guide without an approval in the web
console. This covers the guide's settings and nothing else. Keeping deleted vaults or the history for less time, asking
fewer people for a second step at sign-in, changing anything about passkeys or how long the trash keeps files, and letting
Vaulthalla Desktop connect from other computers still need one. Each change is in the audit trail as `setup.guide.change`, with the device it came from.
