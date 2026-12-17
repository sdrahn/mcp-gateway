- AppArmor (SLES 15): the child profiles `mcp-gateway-admin exec
  apparmor` and `profile` write for commands have
  `flags=(attach_disconnected)` and include `abstractions/nameservice`,
  as the shipped ones do: with nscd running, a command looking up
  accounts was refused nscd's descriptors, and the doctor counted the
  denials. A second `exec apparmor --write` rewrites the rules it wrote
  before (#606).
