- SLES 15 SP7: the instructions the command server (`exec`) gives
  agents said its commands are confined by SELinux (`mcpsrv_exec_t`);
  on SLES 15 they now name AppArmor (`mcp-server-exec`, a profile per
  command). The text is filled in at build time (`EXEC_CONFINEMENT`)
  (#521).
