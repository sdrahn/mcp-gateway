- SLES 15 SP7: `mcp-policy-render`, which renders the role data for OPA
  as root, runs in an AppArmor profile of its own (`mcp-policy-render`,
  in `mcp-gateway-apparmor`): the role data read, its rendering in
  `/run/mcp-opa` written, the gateway's secrets and the bundle's signing
  key denied, no network. The doctor checks that it is loaded. Restart
  `mcp-policy-render.service` after the update to enter it (#525).
