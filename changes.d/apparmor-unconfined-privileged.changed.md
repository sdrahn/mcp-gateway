- SLES 15 SP7: on a host with AppArmor whose gateway profiles are not
  loaded (`mcp-gateway-apparmor` not installed), privileged servers no
  longer start, as no profile would confine them: their start fails, and
  the gateway's warning at start and the doctor say so. The new key
  `supervisor.allow_unconfined_privileged: true` runs them as root in
  systemd's sandbox only, as before. Hosts with SELinux, also with
  SELinux turned off, are not affected (#523).
