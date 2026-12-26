# Confines the rehearsal servers (vhh drill upgrade). They run a whole system with FUSE and mounts, which podman's default
# profile forbids. Unconfined is no option: /usr/bin/swtpm inside a server would then run under this host's own swtpm
# profile, and the package would try to change that profile. Here every program stays in this profile (ix), and none
# may touch AppArmor. Loaded by the drill, removed with its last server.
abi <abi/3.0>,
include <tunables/global>

profile vhh-upgrade-rehearsal flags=(attach_disconnected,mediate_deleted) {
  file,
  network,
  capability,
  deny capability mac_admin,
  deny capability mac_override,
  deny capability sys_module,
  deny capability sys_rawio,
  deny capability sys_boot,
  mount,
  remount,
  umount,
  pivot_root,
  signal,
  ptrace,
  unix,
  dbus,
  deny /sys/kernel/security/** rwklx,
  deny /dev/tpm* rwklx,
}
