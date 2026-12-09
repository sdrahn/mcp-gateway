- `servers.http_ports` in `gateway.yaml`. On a host with AppArmor,
  whose profiles name no ports, the gateway checks the ports of servers
  defined with `url` itself, as SELinux's policy bounds them elsewhere:
  80 and 443, for a `proxy` also the proxy ports SELinux allows (3128,
  3401, 4827, 8080, 8118, 8123, 10001 to 10010), and those the key adds.
  A definition with another port is refused (`--check`, start, reload),
  and so is a sign-in step to one. On a host with SELinux the key is
  ignored, with a warning (D26, #496).
