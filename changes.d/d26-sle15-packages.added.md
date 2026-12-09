- SLES 15 SP7 packages, confined with AppArmor: the spec builds
  `mcp-gateway-apparmor` there (the profiles of the gateway, OPA and the
  servers in `/etc/apparmor.d`, loaded on installation; `make
  install-apparmor`) instead of `mcp-gateway-selinux`, no Cockpit page,
  no functional tests and, of the server setups, systemd-mcp's only. The
  units start the gateway and OPA in their profiles (`AppArmorProfile=`,
  ignored where they are not loaded); the gateway, which may not read the
  list of loaded profiles, knows them loaded by running in its own. As
  systemd 254 names no unit to
  polkit when a transient unit starts, SLES 15 gets
  `50-mcp-gateway-sle15.rules`, which lets the gateway's account make the
  manage-units requests that name no unit. The CI builds the packages on
  the SP7 base container and runs the gateway with them under AppArmor
  and Landlock (D26, #496).
