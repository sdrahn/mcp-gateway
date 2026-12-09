- The gateway's AppArmor profile ran `mcp-landlock` unconfined (`Ux`),
  for development mode, which let the gateway leave its profile: in
  development mode its instances now run in `mcp-server-generic` (#503).
