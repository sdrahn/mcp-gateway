- AppArmor profiles for the servers' instances (`apparmor/`):
  `mcp-server-generic`, `-http` (the connector of servers defined with
  `url`), `-oauth` (the sign-in helper), `-fs`, `-exec` (each command in
  a child profile of its own, in `local/mcp-server-exec`), `-restarts`,
  `-storage` and `-systemd`, written from their SELinux domains, which
  deny and log a server's access to the gateway's configuration, state
  and sockets; `make apparmor-check` compiles them. On a host with AppArmor whose
  profiles are loaded, the gateway starts each instance in its server's
  `confinement.apparmor` (`AppArmorProfile=`), logs the servers whose
  profile is missing, and needs Landlock and checks ports as said below.
  Without them, a host with AppArmor runs as before, and the gateway
  warns (D26, #496).
