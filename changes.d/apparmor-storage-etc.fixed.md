- AppArmor: `mcp-server-storage`, which reads with
  `CAP_DAC_READ_SEARCH`, could read every file in `/etc`, the host's
  secrets among them (SSH host keys, keytabs, repository and registration
  credentials). Reading `/etc` moved from `abstractions/mcp-server` into
  `abstractions/mcp-server-etc`, which every server profile but
  `mcp-server-storage` includes (#504).
