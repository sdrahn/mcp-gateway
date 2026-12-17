- AppArmor (SLES 15): the `mcp-server-systemd` profile lets
  `systemd-mcp` run `rpm`, reading its database only, and `getfacl`,
  which its tools use for the package that owns a unit file and for a
  file's ACLs; both were refused before (#602).
