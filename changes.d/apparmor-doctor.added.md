- SLES 15 SP7: `mcp-gateway-admin doctor` checks AppArmor where the
  gateway confines with it, in place of the SELinux checks:
  - the profiles of the gateway, OPA, each server and the sign-in
    helper, loaded and enforcing (`apparmor-profiles`,
    `apparmor-profile`);
  - a child profile for each exec command (`exec-profiles`);
  - AppArmor's denials of these profiles in the audit log
    (`apparmor-denials`).

  The Landlock check names the server's profile there. Where the
  gateway's Cockpit page is not installed, the doctor's hints no longer
  point at Cockpit (#522).
