## Security

The managed software TPM (`vaulthalla-swtpm.service`, used on hosts without a hardware TPM) no longer opens network
ports. It serves the daemon on two Unix sockets, `/run/vaulthalla-swtpm/swtpm.sock` and its control channel
`swtpm.sock.ctrl`, both `0600` in a `0700` directory owned by the `vaulthalla` account, and the unit may create Unix
sockets only. Ports 2321 and 2322 are closed after the upgrade.

- **Upgrade:** the package moves `TSS2_TCTI` in `/etc/systemd/system/vaulthalla.service.d/tpm-backend.conf` from
  `swtpm:host=127.0.0.1,port=2321` to `swtpm:path=/run/vaulthalla-swtpm/swtpm.sock`. A `TSS2_TCTI` you set there to
  anything else is left as it is, and a TCTI on port 2321 in another drop-in or in `/etc/vaulthalla/vaulthalla.env` is
  reported, not edited. On Ubuntu the swtpm AppArmor profile's local override gains the socket directory. A running
  `vaulthalla.service` stops while the software TPM restarts on its sockets and starts again afterwards. The software
  TPM's state and the sealed secrets are not touched.
- On the managed software TPM, the daemon turns `TPM2_Clear` off and disables the platform hierarchy until the software
  TPM next restarts; Vaulthalla uses only the owner hierarchy. Hardware TPMs are never changed.
- Sealed secret blobs (`/var/lib/vaulthalla/.sealed_*.blob/`) are written `0600` in `0700` directories, and the daemon
  tightens blobs from earlier releases when it starts, without rewriting them.
- Tools that talked to the managed software TPM on `127.0.0.1:2321` use `swtpm:path=/run/vaulthalla-swtpm/swtpm.sock`
  instead (as root or the `vaulthalla` account).
