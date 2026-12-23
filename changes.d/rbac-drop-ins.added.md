- Role data: files `*.yaml` in `/etc/mcp-gateway/policy/rbac.d/` add to
  the role data in force (your `data.yaml`, or the shipped default),
  instead of replacing it as a whole: `bindings` add roles, `roles` and
  `approvers` replace by name or key, `remove` takes away. The shipped
  default stays in force and keeps following the package. `mcp-opa.service`
  skips `rbac.d` (`--ignore rbac.d`). A signed bundle built
  where `mcp-policy-render` is installed carries them merged in. Chapter 6,
  "Drop-ins".
