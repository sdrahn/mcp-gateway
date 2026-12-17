- AppArmor (SLES 15): the gateway refuses connections to its sockets
  (`mcp.sock`, the control socket) from clients that run in a server's
  profile, OPA's or the renderer's, and logs them (`local client
  refused`). SP7's kernel does not apply AppArmor to connecting to a
  Unix socket, so a server instance running as a member of `mcp-users`
  could connect and call the gateway as its user. The gateway reads the
  client's label from its process (#601).
