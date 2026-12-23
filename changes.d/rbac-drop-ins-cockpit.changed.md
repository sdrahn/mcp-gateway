- Cockpit's Policy tab and `mcp-gateway-admin policy write` no longer copy
  the shipped role data to `data.yaml` when you save a binding while no
  `data.yaml` of yours exists: they write only the difference, to the
  drop-in `rbac.d/50-mcp-gateway-admin.yaml`, so the shipped default stays in
  force and follows the package. Where `data.yaml` exists, saving writes it as
  before. The list names the file of each role it does not write itself, and
  `policy show` reports `mode`, `merged` and `sources`. Chapters 6, 8 and 11.
