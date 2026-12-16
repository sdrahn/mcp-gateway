- AppArmor (SLES 15): `mcp-server-restarts` may list `/proc` and read a
  process's `comm`, which it needs to find the processes using replaced
  files; `pending_restarts` listed none before (#598).
