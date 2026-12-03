- Move the managed software TPM to Unix sockets: vaulthalla-swtpm.service serves /run/vaulthalla-swtpm/swtpm.sock and
  swtpm.sock.ctrl (0600, 0700 RuntimeDirectory), RestrictAddressFamilies=AF_UNIX, and is started only once both
  sockets exist; nothing listens on 2321/2322.
- postinst moves the tpm-backend.conf TSS2_TCTI from swtpm:host=127.0.0.1,port=2321 to
  swtpm:path=/run/vaulthalla-swtpm/swtpm.sock (an operator's other value stays), reports the old endpoint elsewhere,
  adds the socket directory to the swtpm AppArmor local override before the restart, and on upgrade stops a running
  daemon, restarts swtpm, checks its sockets and starts the daemon again (a configure run that ends in between leaves
  a marker, so the re-run starts the daemon).
- The daemon turns TPM2_Clear off and disables the platform hierarchy on the managed swtpm only (owner hierarchy is
  all it uses), and auto-detects the managed swtpm by its socket.
- Tighten sealed blob permissions: new blobs 0600 in 0700 directories; existing ones tightened at daemon start, never
  rewritten.
