- `mcp-gateway --check` no longer reads the HTTPS listener's
  certificate and key or the mail password, which only a reload needs.
  On SLES 15, run as root in the `mcp-gateway` AppArmor profile, it was
  refused them (`dac_override`, `dac_read_search`), and the doctor
  counted the denials as failures (#603).
