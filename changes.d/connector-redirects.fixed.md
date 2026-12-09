- `mcp-http-connector` followed redirects to any origin: on a host with
  AppArmor, where the gateway checks a server's port and the instance's
  IP allowlist keeps only the host, a server could lead it to another
  port of its host, a local server to any port on the local host. It now
  follows redirects within the `url`'s scheme, host and port only, on
  every host (#505).
