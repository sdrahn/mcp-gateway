- Server definitions name their confinement per security module:
  `confinement.selinux` (the SELinux domain, as `selinux_type` did) and
  `confinement.apparmor` (the AppArmor profile, for hosts with AppArmor;
  not used yet). `selinux_type` is deprecated: it is still read as
  `confinement.selinux`, with a warning, and goes in the next minor
  release; a definition that sets both is refused. The shipped
  definitions use `confinement`, and `mcp-gateway-admin profile` drafts
  it (D26, #496).
