- Paired devices: a full-access device connected directly changes the server's email settings on its own session
  (`email.config.update`, capability `email.settings.device`); a new `email.resend.endpoint` still needs an approval.
- Audit trail: every change to the email settings is recorded (`email.settings.change`), with the paired device it came
  from.
