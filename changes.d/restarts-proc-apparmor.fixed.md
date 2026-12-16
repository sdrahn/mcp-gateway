- AppArmor (SLES 15): `mcp-server-restarts` may list `/proc` again, which
  it reads to find the processes using replaced files; `pending_restarts`
  listed none before (#598).
