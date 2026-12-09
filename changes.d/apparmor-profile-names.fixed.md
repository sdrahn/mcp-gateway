- `confinement.apparmor` must name a server's profile,
  `mcp-server-<name>`: it accepted any profile, the gateway's own
  (`mcp-gateway`, with its state and sockets), OPA's and `unconfined`
  among them, unlike `confinement.selinux`, which must be a server's
  domain. The log line of a session's start also names the client's
  security label and module (`security_label`, `security_module`), which
  `selinux` leaves empty on a host with AppArmor (#502).
