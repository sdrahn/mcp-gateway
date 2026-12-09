- The gateway's log line at start names the security module that
  confines the instances (`security_module=selinux`, `apparmor` or
  `none`) instead of `selinux=true` or `false`. A host with AppArmor runs
  its instances in systemd's sandbox only, as before: the servers'
  AppArmor profiles are not there yet (D26, #496).
