- SLES 15 SP7: `mcp-gateway-admin profile` drafts AppArmor profiles
  where AppArmor confines the servers. The server runs in a temporary
  profile in complain mode (`mcp-server-prof-NAME`, a copy of its own
  or the shipped abstractions); the profile in force is not touched.
  From what complain mode logged it drafts:
  - a new server's whole profile (`mcp-server-NAME`), or additions for
    `/etc/apparmor.d/local/` to an existing one;
  - for exec, a child profile for each command that has none;
  - a definition naming the profile.

  `--verify` runs in the server's own profile, enforcing, and fails on
  a denial (#524).
