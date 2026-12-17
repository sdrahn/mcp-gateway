# Changelog

All notable changes to mcp-gateway. Versions follow
[Semantic Versioning](https://semver.org/). From 0.4 on, configuration,
role data and APIs change compatibly: what goes away is deprecated in one
minor release (with a warning) and removed in the next.

The changes since the last release are not in this file: each is a
file in `changes.d/` ([changes.d/README.md](changes.d/README.md)),
added by the pull request that makes the change. `tools/changelog show`
prints them as the next release's section; a release writes them here.
The sections below are released and stay as they are.

## v2.3.2 — 2026-12-17

Fixes for SLES 15 SP7 with AppArmor, found by testing the confinement
on SP7 itself (#526), one of them a security fix: SP7's kernel does not
apply AppArmor to connecting to a Unix socket, so a server's instance
could connect to the gateway's socket and call the gateway as its user.
The gateway now refuses such clients itself. Nothing changes on a host
with SELinux (SLES 16, Leap 16).

Upgrading from 2.3.1 needs no changes to the configuration. The update
reloads the AppArmor profiles; restart `mcp-gateway.service` so the
gateway runs the new check. Rules `mcp-gateway-admin exec apparmor`
wrote before are rewritten in the new form by its next `--write`.

### Fixed

- `mcp-gateway --check` no longer reads the HTTPS listener's
  certificate and key or the mail password, which only a reload needs.
  On SLES 15, run as root in the `mcp-gateway` AppArmor profile, it was
  refused them (`dac_override`, `dac_read_search`), and the doctor
  counted the denials as failures (#603).
- AppArmor (SLES 15): the child profiles `mcp-gateway-admin exec
  apparmor` and `profile` write for commands have
  `flags=(attach_disconnected)` and include `abstractions/nameservice`,
  as the shipped ones do: with nscd running, a command looking up
  accounts was refused nscd's descriptors, and the doctor counted the
  denials. A second `exec apparmor --write` rewrites the rules it wrote
  before (#606).
- AppArmor (SLES 15): `mcp-server-restarts` may list `/proc` and read a
  process's `comm`, which it needs to find the processes using replaced
  files; `pending_restarts` listed none before (#598).
- AppArmor (SLES 15): the `mcp-server-systemd` profile lets
  `systemd-mcp` run `rpm`, reading its database only, and `getfacl`,
  which its tools use for the package that owns a unit file and for a
  file's ACLs; both were refused before (#602).

### Security

- AppArmor (SLES 15): the gateway refuses connections to its sockets
  (`mcp.sock`, the control socket) from clients that run in a server's
  profile, OPA's or the renderer's, and logs them (`local client
  refused`). SP7's kernel does not apply AppArmor to connecting to a
  Unix socket, so a server instance running as a member of `mcp-users`
  could connect and call the gateway as its user. The gateway reads the
  client's label from its process (#601).

## v2.3.1 — 2026-12-16

One fix for SLES 15 SP7 with AppArmor: gateway-admin's
`explain_decision`, which failed for every call there, works. Nothing
changes on a host with SELinux (SLES 16, Leap 16).

Upgrading from 2.3.0 needs no changes to the configuration. The update
reloads the profile `mcp-server-admin`; gateway-admin's next instance
runs OPA in it.

### Fixed

- SLES 15 SP7: gateway-admin's `explain_decision` failed for every call
  ("evaluating the policy: fork/exec /usr/bin/opa: permission denied"):
  its AppArmor profile `mcp-server-admin` did not let it run OPA, which
  evaluates the policy files. It does now (#582).

## v2.3.0 — 2026-12-15

A server can now speak for itself before an approval: a tool's
**preview** (#511, #512). Before the gateway asks anyone to approve a
call, it calls the preview the server's definition names for that tool,
with the call's arguments. An error result refuses the call with its
text, so nobody is asked about a call that cannot succeed. Any other
result goes with the approval as the server's account of the call,
beside the agent's own (user guide, chapter 7, "The server's account of
a call: previews").

2.3.0 includes the fixes of 2.2.1, 2.2.2 and 2.2.3.

Upgrading from 2.2.x needs no changes to the configuration. A server
definition that still uses `selinux_type` keeps working, with the same
warning as in 2.2. Its removal moves to 2.4: use
`confinement.selinux`.

### Added

- A server's preview of a call before its approval (#511, #512). A
  definition's `approval_preview` names, for a tool, another tool of the
  same server that changes nothing. Before the call's approval is asked
  for, the gateway calls it with the call's arguments. An error result
  refuses the call with its text and asks no one, so approvers are not
  asked about calls that cannot succeed. Any other result is shown with
  the approval as the server's account: on the approval page, in
  Cockpit, `approvals show`, the mail, the notification and the control
  API's `preview`. The preview is a call of the principal's: policy must
  allow it outright, its obligations apply, and it is audited with
  `preview_of`. One that cannot be made leaves the approval as before.
  With `server_approval_previews: true` the server names its previews
  itself, in its tools' `_meta`
  (`io.github.sdrahn.mcp-gateway/approvalPreview`). The doctor warns
  about a preview the server does not mark read-only.

### Deprecated

- `selinux_type` in server definitions: still read as
  `confinement.selinux`, with a warning, and goes in 2.4. 2.2.0 said it
  would go in 2.3. A definition that sets both is refused (D26).

## v2.2.3 — 2026-12-15

Two sets of fixes. On SLES 15 SP7, the shipped AppArmor profiles allow
what they were denied, and gateway-admin's doctor checks AppArmor
instead of SELinux. On every host, the gateway speaks to a legacy MCP
server the version that server supports, whatever version the agent
speaks.

Upgrading from 2.2.2 on SLES 15 SP7: if you edited
`/etc/apparmor.d/local/mcp-server-exec`, the update keeps your file
and installs the new one as `.rpmnew`. Carry its rules for `uptime`,
`free` and `rpm` over by hand; the block that `mcp-gateway-admin exec
apparmor` generated stays in your file. Elsewhere,
`agents.max_version: 2025-11-25`, the workaround for #510, can go.

### Fixed

- SLES 15 SP7: AppArmor denials from the shipped profiles, which
  `mcp-gateway-admin doctor` reported (#572). The gateway may read
  `/etc/login.defs`: it had fallen back to the UID range
  1000–60000 for sign-ins mapped to local accounts. gateway-admin's
  doctor checked SELinux on SLES 15 SP7: its profile denied AppArmor's
  `enabled` parameter, so it took AppArmor for disabled. Its profile now
  allows the parameter. Where a profile denies it, a confined process
  goes by its own label, and an unconfined one by the kernel's list of
  active modules. A doctor that finds neither module no longer runs
  SELinux's checks. Every server may use nscd's maps
  and netconfig's `resolv.conf` for glibc's lookups, and the MIME types
  (`/usr/share/mime/globs2`). In `local/mcp-server-exec`, `uptime` may
  lock `/run/utmp`, `free` may read the kernel's release, and `rpm` may
  look up accounts and hosts and read `/etc/rpm/` and `/etc/popt.d/`. If
  you edited that file, the update installs the new one as `.rpmnew`;
  carry these rules over by hand.
- An agent on MCP 2026-07-28 without a handshake (Claude Code 2.1.x)
  made the gateway speak 2026-07-28 to a legacy server behind it too.
  The agent's protocol fields went along with each request, and
  `mcp-http-connector` turned them into an `MCP-Protocol-Version`
  header. A server that stops at 2025-11-25 refused it ("Unsupported
  protocol version"), and each of its tools failed. The gateway now
  speaks to a legacy server the version its `initialize` agreed on,
  whatever the agent speaks. The workaround `agents.max_version:
  2025-11-25` is no longer needed (#510).

## v2.2.2 — 2026-12-15

Two fixes for SLES 15 SP7 with AppArmor, found right after 2.2.1.
Nothing changes on a host with SELinux (SLES 16, Leap 16).

Upgrading from 2.2.1 on SLES 15 SP7: the update loads the new profile
`mcp-server-admin`; gateway-admin's next instance runs in it. If you
wrote rules with `mcp-gateway-admin exec apparmor --learn`, run it
again: commands whose scripts use shell variables (`${VAR}`) and
commands with a `dir` get theirs now.

### Fixed

- SLES 15 SP7: the gateway-admin server's doctor failed at once
  ("open /etc/mcp-gateway/gateway.d: permission denied"): with no
  AppArmor profile of its own it ran in `mcp-server-generic`, which
  denies the gateway's configuration. It now runs in `mcp-server-admin`
  (in `mcp-gateway-apparmor`), as `mcpsrv_admin_t`: the configuration
  without the credentials and the bundle's signing key, OPA's rendering
  of the role data, the journal and the audit log, `systemctl` (#568).
- `mcp-gateway-admin exec apparmor --learn` took a shell's `${VAR}` in
  a script argument for a placeholder and did not run the command
  without an `-arg` for it; placeholders are exec's, `{name}` in lower
  case, only. A command whose program already has a rule outside the
  generated block (the shipped `df`, `free`, `rpm`, …) is now named,
  with the child profile it runs in, which to widen if the command is
  refused; it was left out without a word. A command's working
  directory (`dir`), which `rpm` opens ("Unable to open current
  directory: Permission denied"), gets a rule, or for a command left to
  an existing rule, the note names it; `--learn` runs a command in its
  `dir` (#565).

## v2.2.1 — 2026-12-14

Fixes and completions for SLES 15 SP7 with AppArmor, measured on SP7
itself, and two fixes for rolling updates of several replicas in
Kubernetes. Nothing changes on a host with SELinux (SLES 16, Leap 16).

Upgrading from 2.2.0 on SLES 15 SP7:

- **Turn Landlock on.** A default SP7 installation boots with
  `security=apparmor`, which leaves Landlock out. Servers whose
  definitions have `landlock`, among them the shipped `exec` and
  `systemd`, then do not start. Replace it with
  `lsm=lockdown,capability,landlock,apparmor,bpf` and reboot (user
  guide, chapter 2). `mcp-gateway-admin doctor` names the line for your
  host.
- **Privileged servers need the gateway's profiles.** On a host with
  AppArmor but without `mcp-gateway-apparmor`, they no longer start.
  `supervisor.allow_unconfined_privileged: true` starts them as before,
  as root in systemd's sandbox only.
- **exec's commands need rules in the new form.** In 2.2.0 every
  command failed with "operation not permitted". For the shipped
  commands the update brings the rules; if you edited
  `/etc/apparmor.d/local/mcp-server-exec`, the update keeps your copy:
  change your rules to the stacked form (chapter 4, "Commands on SLES
  15"). For commands of your own, `mcp-gateway-admin exec apparmor
  --learn --write` writes theirs.
- **Restart** `mcp-policy-render.service` and `mcp-gateway.service`
  after the update, so that they run in their profiles.

### Added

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
- SLES 15 SP7: `mcp-policy-render`, which renders the role data for OPA
  as root, runs in an AppArmor profile of its own (`mcp-policy-render`,
  in `mcp-gateway-apparmor`): the role data read, its rendering in
  `/run/mcp-opa` written, the gateway's secrets and the bundle's signing
  key denied, no network. The doctor checks that it is loaded. Restart
  `mcp-policy-render.service` after the update to enter it (#525).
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
- `mcp-gateway-admin exec apparmor` writes the AppArmor rules exec's
  commands need on SLES 15, from the command files: for each program
  without a working rule, the stacked rule, a child profile and what
  the server's profile must allow too, between generated lines in
  `/etc/apparmor.d/local/mcp-server-exec` that each run writes anew.
  `--learn` runs each read-only command once in complain mode and adds
  what it did, which is how a shell script's needs are found; `--write`
  writes the rules and reloads the profile. The doctor's `exec
  profiles` hint names it (#561).

### Changed

- SLES 15 SP7: on a host with AppArmor whose gateway profiles are not
  loaded (`mcp-gateway-apparmor` not installed), privileged servers no
  longer start, as no profile would confine them: their start fails, and
  the gateway's warning at start and the doctor say so. The new key
  `supervisor.allow_unconfined_privileged: true` runs them as root in
  systemd's sandbox only, as before. Hosts with SELinux, also with
  SELinux turned off, are not affected (#523).

### Fixed

- Approval mail without a link to the approval page told approvers to
  decide in Cockpit, also where the gateway's Cockpit page is not
  installed, as on SLES 15, which has no Cockpit. It now names the
  `mcp-gateway-admin approvals approve` line there (#531).
- The hint agents see on tools that need an `oob` approval named
  Cockpit, desktop notifications and mail, which are not the channels
  of every host. It now says "out of band, by an approver outside this
  session" (#532).
- `mcp-gateway-admin doctor -h` and chapter 11 name AppArmor denials as
  well: on SLES 15, `-since` and `-previous-boots` set their window (#546).
- SLES 15 SP7: the instructions the command server (`exec`) gives
  agents said its commands are confined by SELinux (`mcpsrv_exec_t`);
  on SLES 15 they now name AppArmor (`mcp-server-exec`, a profile per
  command). The text is filled in at build time (`EXEC_CONFINEMENT`)
  (#521).
- SLES 15: exec's commands ran into "fork/exec …: operation not
  permitted". The server runs with `no_new_privs`, under which AppArmor
  refused the plain `Cx -> child` transitions of
  `local/mcp-server-exec`. Each command is now stacked on the server's
  profile, `Pix -> &mcp-server-exec//<child>`, and the server's profile
  allows what the shipped commands need too. If you edited
  `/etc/apparmor.d/local/mcp-server-exec`, the update keeps your copy
  (the shipped one is `.rpmnew`): change your rules likewise (chapter 4,
  "Commands on SLES 15") and reload. The doctor now names rules that
  fail under `no_new_privs`, and `profile` drafts stacked rules (#557).
- Without `approvals.page.client_id`, the gateway answers `/approvals/`
  and `/console/` with a 404 that says the approval page is not set up
  and how to set it up, not a bare "404 page not found"; `setup http`
  and the doctor show the approval page as skipped, with the same hint
  (#552).
- The approval page, opened under another host name than the origin of
  `http.audience` (the machine's own name, an address), sends the
  browser there before signing in. The sign-in failed after the identity
  provider with "This sign-in is unknown, used or expired", as the login
  cookie was set for the other name; that message now names the address
  to open the page at (#555).
- Kubernetes, several replicas: during a rolling update a call
  sometimes failed:
  - "backend unavailable": a replica deleted the instance pods of a new
    replica it had not listed yet, as if that replica were gone. It now
    lists the replicas again before it deletes another replica's pods.
  - HTTP 404 for a session just opened: a draining replica gave its
    principal up between accepting a request and the session the
    request opened. A principal is now kept while a request of it is
    served (#541).
- SLES 15 SP7: the packages did not build on OBS, whose file list check
  found no owner for `/etc/apparmor.d` (with `abstractions/` and
  `local/`) and `/usr/libexec`. The build now requires
  `apparmor-abstractions`, which owns the former, and the packages that
  install into `/usr/libexec` own it on SLE 15, which has none. CI runs
  the same check (`tools/check-dir-owners`) (#518).
- SLES 15 SP7: a default installation boots with `security=apparmor`,
  which leaves Landlock out of the modules the kernel runs. On a host
  with AppArmor, servers whose definitions have `landlock` then do not
  start, among them the shipped `exec` and `systemd`. Chapter 2 now says
  how to turn Landlock on (`lsm=lockdown,capability,landlock,apparmor,bpf`
  in place of `security=apparmor`, tested on SP7), and the doctor's
  Landlock check names the `lsm=` line for the host's own list. It no
  longer tells you to add Landlock to an `lsm=` parameter the command
  line does not have. The docs also say that the SP7 kernel does not
  mediate Unix sockets beyond their paths, nor D-Bus (#527).
- The TLS check of `doctor`, `setup http` and the gateway's self-check
  names the directory when the gateway cannot enter the one holding
  `cert_file` or `key_file`: `chgrp mcp-gateway DIR && chmod 0750 DIR`
  under `/etc/mcp-gateway`, else a move to `/etc/mcp-gateway/tls`. It
  named only the file, which left the directory as it was (#548).

## v2.2.0 — 2026-12-10

SLES 15 SP7, with AppArmor confining the gateway and its servers where
SLES 16 has SELinux (D26, `docs/architecture.md` §5.8):

- **AppArmor profiles** for the gateway, OPA and each shipped server, in
  the new package `mcp-gateway-apparmor`. Each instance starts in its
  server's profile (`confinement.apparmor`), Landlock keeps a server's
  instances apart as SELinux's category pairs do, and the gateway
  checks the ports of servers defined with `url` itself
  (`servers.http_ports`), as no profile names ports.
- **SLES 15 SP7 packages** from the same spec: no Cockpit page, no
  functional tests and, of the server setups, systemd-mcp's only; `opa`
  comes from the OBS project that builds mcp-gateway (user guide,
  chapter 2, "SLES 15 SP7 and AppArmor").
- **Confinement per security module**: server definitions name
  `confinement.selinux` and `confinement.apparmor`; `selinux_type` is
  deprecated. The policy input names a local client's label with its
  module (`input.principal.security_label`).

Also fixes from the security review before 2.2.0 (#502 to #505). 2.2.0
includes the fixes of 2.1.1 and 2.1.2.

Upgrading from 2.1.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies on a host with SELinux:
`selinux_type` is still read, with a warning, until 2.3 (write
`confinement.selinux` instead, as the shipped definitions do), and
`input.principal.selinux` stays there. One change applies to every
host: `mcp-http-connector` follows redirects within its server's `url`
only (scheme, host and port). On a host, restart the gateway after the
update (`systemctl restart mcp-gateway.service`); the package does not.
In a cluster, the chart's version is 0.3.0, with no new values.
Building needs Go 1.25 or later.

### Added

- AppArmor profiles for the servers' instances (`apparmor/`):
  `mcp-server-generic`, `-http` (the connector of servers defined with
  `url`), `-oauth` (the sign-in helper), `-fs`, `-exec` (each command in
  a child profile of its own, in `local/mcp-server-exec`), `-restarts`,
  `-storage` and `-systemd`, written from their SELinux domains, which
  deny and log a server's access to the gateway's configuration, state
  and sockets; `make apparmor-check` compiles them. On a host with
  AppArmor whose profiles are loaded, the gateway starts each instance
  in its server's `confinement.apparmor` (`AppArmorProfile=`), logs the
  servers whose profile is missing, and needs Landlock and checks ports
  as said below.
  Without them, a host with AppArmor runs as before, and the gateway
  warns (D26, #496).
- `servers.http_ports` in `gateway.yaml`. On a host with AppArmor,
  whose profiles name no ports, the gateway checks the ports of servers
  defined with `url` itself, as SELinux's policy bounds them elsewhere:
  80 and 443, for a `proxy` also the proxy ports SELinux allows (3128,
  3401, 4827, 8080, 8118, 8123, 10001 to 10010), and those the key adds.
  A definition with another port is refused (`--check`, start, reload),
  and so is a sign-in step to one. On a host with SELinux the key is
  ignored, with a warning (D26, #496).
- The policy input names a local client's label with its security
  module: `input.principal.security_label`, `{"module": "selinux",
  "label": "<context>"}` or, on a host with AppArmor,
  `{"module": "apparmor", "label": "<profile> (<mode>)"}`. It is also
  in the approvals, reviews and events of the control API.
  `input.principal.selinux` stays, but only on a host with SELinux: on
  one with AppArmor it was the AppArmor label, and is now empty
  (D26, #496).
- SLES 15 SP7 packages, confined with AppArmor: the spec builds
  `mcp-gateway-apparmor` there (the profiles of the gateway, OPA and the
  servers in `/etc/apparmor.d`, loaded on installation; `make
  install-apparmor`) instead of `mcp-gateway-selinux`, no Cockpit page,
  no functional tests and, of the server setups, systemd-mcp's only. The
  units start the gateway and OPA in their profiles (`AppArmorProfile=`,
  ignored where they are not loaded); the gateway, which may not read the
  list of loaded profiles, knows them loaded by running in its own. As
  systemd 254 names no unit to polkit when a transient unit starts,
  SLES 15 gets `50-mcp-gateway-sle15.rules`, which lets the gateway's
  account make the manage-units requests that name no unit. The CI
  builds the packages on the SP7 base container and runs the gateway
  with them under AppArmor and Landlock (D26, #496).

### Changed

- Server definitions name their confinement per security module:
  `confinement.selinux` (the SELinux domain, as `selinux_type` did) and
  `confinement.apparmor` (the AppArmor profile, for hosts with
  AppArmor). The shipped definitions use `confinement`, and
  `mcp-gateway-admin profile` drafts it (D26, #496).
- On a host with AppArmor, where Landlock keeps the instances of a
  server apart, an instance of a definition with `landlock` does not
  start on a kernel without Landlock (`required` or not; a kernel that
  applies part of the rules is enough). `mcp-gateway-admin doctor`'s
  `landlock` check fails for such definitions there, and warns about a
  kernel without Landlock even when no definition asks for it. Hosts
  with SELinux are unchanged (D26, #496).
- The gateway's log line at start names the security module that
  confines the instances (`security_module=selinux`, `apparmor` or
  `none`) instead of `selinux=true` or `false`. On a host with AppArmor
  without the gateway's profiles it says so, and the instances run in
  systemd's sandbox only, as before (D26, #496).
- `mcp-gateway-profile-systemd` recommends `mcp-server-systemd`, the
  package of the program `systemd-mcp`, instead of `systemd-mcp`; the
  user guide installs it by that name (chapters 2, 10 and 13) (#495).

### Deprecated

- `selinux_type` in server definitions: it is still read as
  `confinement.selinux`, with a warning, and goes in 2.3. A definition
  that sets both is refused (D26, #496).

### Fixed

- The gateway's AppArmor profile ran `mcp-landlock` unconfined (`Ux`),
  for development mode, which let the gateway leave its profile: in
  development mode its instances now run in `mcp-server-generic` (#503).
- `confinement.apparmor` must name a server's profile,
  `mcp-server-<name>`: it accepted any profile, the gateway's own
  (`mcp-gateway`, with its state and sockets), OPA's and `unconfined`
  among them, unlike `confinement.selinux`, which must be a server's
  domain. The log line of a session's start also names the client's
  security label and module (`security_label`, `security_module`), which
  `selinux` leaves empty on a host with AppArmor (#502).
- AppArmor: `mcp-server-storage`, which reads with
  `CAP_DAC_READ_SEARCH`, could read every file in `/etc`, the host's
  secrets among them (SSH host keys, keytabs, repository and registration
  credentials). Reading `/etc` moved from `abstractions/mcp-server` into
  `abstractions/mcp-server-etc`, which every server profile but
  `mcp-server-storage` includes (#504).
- `mcp-http-connector` followed redirects to any origin: on a host with
  AppArmor, where the gateway checks a server's port and the instance's
  IP allowlist keeps only the host, a server could lead it to another
  port of its host, a local server to any port on the local host. It now
  follows redirects within the `url`'s scheme, host and port only, on
  every host (#505).
- User guide, chapter 8: `cockpit` is installed with
  `mcp-gateway-cockpit`, which requires only `cockpit-bridge`; without
  it `cockpit.socket` does not exist (#495).
- User guide, chapter 10: a server program the doctor does not find
  may belong to a package that a setup package only recommends (#495).
- User guide, chapter 2 and quick start: the group `dev`, which the
  shipped role data binds to `developer`, is created if missing before
  a user is added to it (#495).
- User guide, quick start: it registered a server `mcp-git` that does
  not exist. It installs `mcp-gateway-fs-server` and uses its server
  `fs`, which its package registers, and says where packaged servers
  live and that a server of one's own is registered only by a file in
  `/etc/mcp-gateway/servers.d/` (also chapter 4) (#495).
- `mcp-gateway-admin doctor`'s "SELinux types" check and chapter 10 named
  the deprecated key `selinux_type`; they name `confinement.selinux`
  (#500).

## v2.1.2 — 2026-11-29

A fix for 2.1.1: signing in to the approval page and the console with
the sign-in issuer's `ca_file` failed against an identity provider that
speaks HTTP/2, such as Keycloak (#484). Upgrading from 2.1.1 needs no
changes; restart the gateway after the update (on a host,
`systemctl restart mcp-gateway.service`; the package does not).

### Fixed

- With the sign-in issuer's `ca_file` (#476), the approval page and the
  console could not reach an identity provider that speaks HTTP/2, such
  as Keycloak: "malformed HTTP status code", while tokens were accepted
  and the key set was fetched. The client that trusts the `ca_file`
  offered HTTP/2 to the provider and then spoke HTTP/1.1 (#484).

## v2.1.1 — 2026-11-29

Fixes for 2.1.0: signing in to the approval page and the console with
an identity provider whose certificate a private CA signed (#476), and
the Leases of replicas that are gone (#478). Upgrading from 2.1.0 needs
no changes; restart the gateway after the update (on a host,
`systemctl restart mcp-gateway.service`; the package does not).

### Fixed

- The approval page and the console reached the issuer people sign in
  with trusting the system's CAs only, not that issuer's `ca_file` (the
  first of `http.issuers` without `http.issuer`): with an identity
  provider whose certificate a private CA signed, tokens were accepted
  but signing in failed with "Sign-in unavailable". They trust it as
  the token checks do, with its `ca_file` too. The doctor's
  `approval-page` check does the same, and asks the sign-in issuer
  rather than only `http.issuer`; its hint for an unknown CA names
  `ca_file` (#476).
- A replica's Lease could stay in the gateway's namespace after its
  replica was gone: a replica deleted its own Lease only, when it
  stopped, with a version that a renewal at the same time could have
  made stale (Run's and Drain's), and a replica that never stopped
  cleanly (killed, its node lost) left its Lease for good. Renewals are
  serialized, a conflicted give-up is retried with the current version,
  and the replicas delete the Leases of others that ran out a minute ago
  or more (with the version listed, so a renewed one is kept). The kind
  job's check that the replicas hand their Leases over failed on it
  once (#478).

## v2.1.0 — 2026-11-28

A cluster gateway as several replicas, and MCP servers found in the
cluster (`docs/architecture.md` §5.12):

- **Several replicas** (D24, roadmap step 49): on the shared store in
  the Kubernetes API (`replication.store: kubernetes`) the grants,
  pending approvals, notices, reviews, sign-in tokens, clients seen and
  keys are Secrets in the gateway's namespace, imported from the volume
  at the first start. Each principal is served by one replica, which
  holds its Lease; the others forward its requests there over a peer
  listener with mTLS, and take its principals over when it is gone.
  Approvals, the console, the event streams and `mcp-gateway-admin
  instances` see every replica; a replica told to stop drains first,
  and the chart rolls the replicas one by one (user guide, chapter 16,
  "Several replicas").
- **Servers discovered in the cluster** (D25, roadmap step 50): with
  `server_discovery`, labelled Services of the namespaces it names
  become servers that speak HTTP, named with the namespace's prefix.
  Discovery grants no access: a permission names the server, or says
  `discovered: true` with a glob (chapter 16, "Servers discovered in
  the cluster").

Also security fixes for what 2.1 adds (#469). 2.1.0 includes the fixes
made on `release-2.0` since 2.0.0 (#450, #464).

Upgrading from 2.0.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies: `replication` and
`server_discovery` are off unless set, and one replica keeps its state
on the volume as before. The SELinux modules and the systemd units do
not change. On a host, restart the gateway after the update
(`systemctl restart mcp-gateway.service`); the package does not. In a
cluster, the chart's version is 0.2.0, with the values `replication`
and `serverDiscovery` new and off. Building needs Go 1.25 or later.


### Added

- A shared store for several replicas of a cluster gateway (roadmap
  step 49, D24): `replication.store: kubernetes` keeps the
  grants of scope `duration` and the stored `once` grants, the pending
  approvals, notices and review items, the sign-in tokens (encrypted as
  before), the clients seen and the keys of the tokens and of the audit
  as Secrets in the gateway's namespace (`replication.namespace`)
  instead of the files in `state_dir`, which it imports at its first
  start with the store. The chart's `replication.enabled` and the
  manifests' `deploy/kubernetes/replication` component add the Role for
  them; the doctor checks the store (`shared-store`). A `once` grant is
  taken by one call only; while the gateway cannot follow the store, its
  grants count as absent (#436).
- Replicas that know each other (roadmap step 49 stage B):
  on the shared store each replica holds a Lease of its own
  (`replication.replica`, by default the pod's name), and the instance
  pods of the Kubernetes launcher name their replica; the replicas
  delete the pods of a replica that is gone instead of every pod at the
  start. The Role adds Leases. With `replication.listen` and the
  replicas' certificate (`replication.peer_*`), each principal is
  served by one replica, which holds its Lease, and the others forward
  its requests there over mTLS; sign-in callbacks go to the replica that
  started the sign-in. The replicas keep their pending approvals,
  notices, reviews and clients seen side by side in the store, each list
  showing all, and take over those of a replica that is gone; an
  approval, a notice's dismissal or a review's verdict decided on any
  replica is carried out by the replica that holds it, the first
  decision counting. The chart runs several replicas with
  `replication.replicas`, `replication.peerSecret` and
  `persistence.enabled: false` (user guide, chapter 16, "Several
  replicas") (#441).
- With several replicas each audit record carries `replica`, the
  replica that wrote it; `GET /v1/status` names the replica that
  answers and the live ones (`replica`, `replicas`), and the console's
  status page shows them; the doctor's report names the replica that
  ran the checks (`replica`), on the console's Doctor page and in
  `doctor --gateway` (roadmap step 49 stage C) (#452).
- With several replicas a browser's sign-in on the approval page and the
  console is served by the replica that holds it: its cookies name the
  replica, and the others forward the browser's requests there. Before,
  a browser was signed in on one replica only, and a sign-in's callback
  could fail on another (#452).
- With several replicas the console and the control API list every
  replica's instances, tasks and clients (`replica` on each, the id of
  another replica's `<replica>~<id>`), and an action on one is carried
  out by the replica that holds it, decided by the approver rules where
  it is asked; the doctor's report has the other replicas' reports
  (`replicas`), shown on the Doctor page and by `doctor --gateway`,
  whose exit status counts them all (#452).
- With several replicas the event streams (`GET /v1/events`, the
  approval page's and the console's) carry the other replicas'
  approvals, notices and review items as they change, not only when a
  page loads; mail and webhooks announce them where they are held, and
  an approval a replica adopts from one that is gone is not announced
  again (#452).
- With several replicas a replica told to stop (`SIGTERM`) drains first,
  for `replication.drain_timeout` (30 s) at most: it takes no new
  principals (its Lease is marked draining, and the others take them),
  gives up those with nothing running at once, and serves the busy ones
  until they are done; `/readyz` fails meanwhile (#452).
- `mcp-gateway-admin instances` lists the instances of the servers you
  may manage, with the replica that runs each when there are several,
  and `instances stop ID` stops one, as Cockpit's Servers tab and the
  console's Servers page do. `clients`, `tasks` and `instances` take
  `--gateway URL`, a gateway's console API (signed in with `approvals
  login`), for a gateway in a cluster. The kind job lists and stops an
  instance of one replica through another (#452).
- With several replicas the chart updates them one by one
  (`RollingUpdate`, a new pod ready before an old one drains), adds a
  PodDisruptionBudget (one replica disrupted at a time) and spreads them
  over the nodes (`topologySpreadConstraints`, which the values may
  set). A draining replica now keeps only the principals with an open
  session or a running task (an idle instance ends with it either way)
  and serves 5 s at least, and a replica whose forward reaches an owner
  that has just gone or given the principal up sends it again to the
  new one, instead of answering 502 or 421: a client with short
  sessions sees no failed call while the replicas roll. The kind job
  calls through the Service from a pod during a rolling update. OPA and
  `mcp-policy-render` are now sidecars of the gateway's pod (init
  containers that keep running; Kubernetes 1.29 or later), in the chart
  and the manifests: they stop after the gateway, where before OPA
  stopped with it, and a replica that drained denied the calls it
  decided meanwhile. OPA starts once the role data is rendered (a
  startup probe on `mcp-policy-render -check`): before, it could start
  with none and deny every call while the pod counted as ready. A
  replica that finds a principal's Lease held by a replica it has not
  listed yet (one a rolling update just started) lists the replicas
  again instead of taking the principal over: two replicas served it,
  and a session made on one was unknown on the other. A replica that a
  principal's request reaches as its owner or taker reads the Lease
  again before refusing it (421), instead of trusting an owner it
  remembered from moments before (#452).
- Servers discovered in the cluster (roadmap step 50, D25): with `server_discovery` (container mode), the Services of the
  namespaces it names that carry its label (`mcp-gateway.io/server=true`
  by default) become servers that speak HTTP at the Service's cluster
  address, named with the namespace's prefix (`<namespace>-` by
  default); the annotations `mcp-gateway.io/name`, `mcp-gateway.io/port`
  and `mcp-gateway.io/path` set the name, the port and the path, and
  nothing else. A Service added, changed or deleted adds, changes or
  removes its server; a server file of the same name wins, and an empty
  one masks the name. Discovery grants no access: in the shipped policy
  a permission whose `server` is a glob matches a discovered server only
  with `discovered: true` (the policy's input has
  `resource.discovered`), so the default `viewer` reaches none. The
  chart's `serverDiscovery` values add a Role per namespace (get, list
  and watch Services), the manifests' `deploy/kubernetes/discovery`
  component one to copy (user guide, chapter 16, "Servers discovered in
  the cluster"). `mcp-gateway-admin servers` lists the servers and
  where each comes from, the console's Servers page and `GET /v1/servers`
  name a discovered server's Service, the doctor's `server discovery`
  check names the Services that give no server and the namespaces not
  followed, and the audit records each discovered server that comes,
  changes or goes (`mcp-server-discovered`). The kind job discovers,
  serves, refuses and removes servers of labelled Services (#465).

### Fixed

- A deny whose `server` is a glob did not hold for a discovered server
  without `discovered: true`: a deny now matches it as any server. The
  prefixes of `server_discovery.namespaces` may no longer start one
  another (`team-` with `team-a-`), nor `""` go with another namespace,
  so one namespace's Service cannot take another's server names. The
  replicas' peer listener accepts only a client certificate for
  `replication.peer_server_name`, not any certificate of its CA (#469).
- With several replicas a replica's event streams could miss another
  replica's approvals, notices and review items made just after it
  started, until they changed again: what it had seen first was taken
  when its follower started, not when the replica did (#452).
- The package `mcp-gateway-container` conflicts with `mcp-gateway` and
  `mcp-gateway-tools`, whose files it shares: without that, OBS's
  post-build check refused the build ("found conflict of mcp-gateway
  with mcp-gateway-container"). CI runs the same check on the RPMs it
  builds (`tools/check-packaged-twice`) (#448).
- The image built in OBS (`packaging/container/obs`): the build failed
  with "tag sdrahn/mcp-gateway:2.0.0-%RELEASE%: invalid reference
  format", since nothing replaced `%RELEASE%`. `_service` runs
  `kiwi_metainfo_helper` for it and `docker_label_helper` for the
  image's own label prefix (`org.opensuse.mcp-gateway`); the built file
  is named after the version (`#!BuildVersion`), not `latest`. The
  README names the container-build-checks warnings to expect in a home
  project (#462).

## v2.0.0 — 2026-11-27

The gateway in containers and in front of a Kubernetes cluster's MCP
servers, as the same program (D23, `docs/architecture.md` §5.12):

- **Container mode** (`deployment: container`): remote principals only,
  servers that speak HTTP through their connectors, audit to standard
  error, and the doctor's checks run in the gateway. It is the
  container image on SLES 16's BCI-Micro, with manifests (`kubectl
  apply -k`) and a Helm chart (chapter 16).
- **Several identity providers** (`http.issuers`): a cluster's
  ServiceAccount tokens for agents beside the organization's provider
  for people.
- **A Kubernetes launcher for stdio servers**
  (`supervisor.mode: kubernetes`): each instance a pod of its own, the
  systemd sandbox translated into its security context and a
  NetworkPolicy, `mcp-stdio-bridge` carrying its stdio.
- **The console** at `/console/`, beside the approval page: the
  gateway's status, servers, instances, sessions, tasks, sign-ins,
  policy and doctor, and the actions the approver rules allow, through
  the control API's routes on the listener. Probes on the metrics
  listener.
- **The gateway's containers on one host**: Podman (`kube play`,
  Quadlet) and Docker Compose (chapter 17). An OBS build of the image
  from the packages (`packaging/container`).

Also security fixes for what 2.0 adds (#408, #412, #413). 2.0.0 includes
1.17.3.

Upgrading a host from 1.17.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies (chapter 10, "From 1.x to
2.0"): `deployment` defaults to `host`, `http.issuer` stays as the
one-issuer form of `http.issuers`, and nothing deprecated in 1.x is
removed. The SELinux modules and the systemd units do not change. After
the update, restart the gateway (`systemctl restart
mcp-gateway.service`); the package does not. Where the approval page is
set up, the console is new at `/console/`, showing and doing what the
approver rules allow. Building needs Go 1.25 or later.


### Added

- The container image and Kubernetes manifests (2.0, D23, roadmap step
  46; chapter 16; #375): `make image` builds the gateway's image on
  SUSE's BCI; `deploy/kubernetes` (`kubectl apply -k`) and the Helm
  chart `deploy/helm/mcp-gateway` run it with OPA and the role data
  renderer in one pod, configured from ConfigMaps. CI deploys both to a
  kind cluster and calls a server in it as a ServiceAccount
  (`test/kind/run.sh`).
- In container mode, `url` may be plain `http://` to a cluster's
  Service (`name.namespace.svc`, `….svc.cluster.local`); a server
  definition's `ca_file` and an issuer's (`http.issuers[].ca_file`)
  name CA certificates besides the system's; an issuer's `token_file`
  is the gateway pod's own token for the cluster's key set, sent to the
  issuer's origin only (#375).

- Several identity providers, `http.issuers` (2.0, D23, roadmap step
  46; chapter 3, "Remote access"; #373): tokens of each are validated
  with its own key set, audience (any string, as a projected
  ServiceAccount token's), groups claim and scopes (`[]` for none),
  picked by the token's `iss`. `subject_prefix` keeps the names of two
  issuers apart in the role data (`k8s:`). People sign in with
  `http.issuer`, which may now be left out for the first of
  `http.issuers`. Instances are kept apart by issuer too.

- Container mode, `deployment: container` (2.0, D23, roadmap step 46;
  chapter 3, "Deployment"; #369): the gateway in a container or a
  Kubernetes pod serves remote principals over HTTPS and servers that
  speak HTTP, whose connectors run as child processes. It has no Unix
  socket, and kernel audit is off. Stdio servers and the keys of a
  host's sandbox (`run_as`, `selinux_type`, `sandbox.*`,
  `network_view`, `landlock`, `requires`) are refused with the reason,
  as are `socket`, `socket_group`, `supervisor.mode: systemd`,
  `audit.kernel: "on"` and `http.local_user_claim`. The default,
  `deployment: host`, changes nothing.

- The definition keys of the Kubernetes launcher (2.0, D23, roadmap
  step 47; chapter 4; #380): `image`, `resources`, `node_selector`,
  `tolerations`, checked as definitions are, and refused until the
  launcher is in place; the translation of a definition to its pod,
  NetworkPolicy and Secret, the systemd sandbox property by property.
- The Kubernetes launcher, `supervisor.mode: kubernetes` (container
  mode; chapter 3 and 16; #382): instances of stdio servers in pods of
  their own, their stdio carried by `mcp-stdio-bridge`, which an init
  container copies in from the gateway's image; connectors of servers
  that speak HTTP stay child processes. The gateway speaks the
  Kubernetes API over REST as its ServiceAccount and deletes the pods of
  an earlier run at start. The manifests and the chart set it up (the
  namespace `mcp-instances`, the gateway's Role there; the chart's
  `kubernetesLauncher`), and the kind job runs a stdio server in pods of
  their own (#384).

- Probes on the metrics listener (2.0, D23, roadmap step 48; chapter 3;
  #386): `GET /healthz`, and `GET /readyz` while the policy engine
  answers. The manifests and the chart probe there and serve the
  metrics on the Service's `metrics` port; the chart's
  `serviceMonitor.enabled` adds a ServiceMonitor.
- The console's API (2.0, D23, roadmap step 48; chapter 7, "The
  console's API", and chapter 11; #388): with the approval page set up,
  the HTTPS listener serves the control API below `/console/api/v1/`
  to people signed in on the page (session cookie and CSRF token) or
  with `approvals login` (bearer ID token). The approver rules decide as
  on the control socket (`remote-user:`, `remote-group:`); decisions are
  audited with `via=console`, changes with `mcp-console-action`.
- The console (2.0, D23, roadmap step 48; chapter 7, "The console";
  #390): the gateway's management page at `/console/`, signed in as on
  the approval page: the status and reload errors, servers and their
  instances, sessions, tasks, sign-ins, the policy and its what-if, with
  the actions the approver rules allow (stop, end, cancel, sign out).
  CI goes through it in a headless browser: each view, a stop and the
  what-if (#405).
- The doctor in the gateway (2.0, D23, roadmap step 48; chapter 16,
  "Operating"; #391): in container mode the gateway runs its own checks
  (configuration, policy engine, certificate, identity providers' key
  sets, approval page, webhooks, servers' URLs, state volume, the
  Kubernetes API) at the start, after reloads and on request, and logs
  what fails. `GET`/`POST /v1/doctor`, the console's Doctor page and
  `mcp-gateway-admin doctor --gateway URL` show them; the plain doctor
  asks the gateway when its configuration is of container mode.

- The gateway's containers on one host (2.0; chapter 17, "Containers on
  one host"): `deploy/podman` is the pod for `podman kube play` with a
  Quadlet unit for systemd, `deploy/docker/compose.yaml` the same for
  Docker Compose, both configured from a directory of the host that the
  gateway reloads.
- The chart's `secrets` (chapter 16): Secrets mounted read-only into
  the gateway's container for the files `gateway.yaml` and the server
  definitions name (the approval page's client secret, webhooks'
  secrets, the mail password, servers' credentials), readable by the
  gateway's account only.
- Chapter 16 walks through a gateway in a cluster step by step, from an
  empty cluster to an agent's first call and an operator's approval,
  with a troubleshooting table.

- The container image from the packages (2.0; `packaging/container`,
  "Building in OBS"): the subpackage `mcp-gateway-container` holds the
  image's files, the stdio bridge among them, without services or
  dependencies; `packaging/container/obs/Dockerfile` installs it into
  BCI-Micro in an OBS container repository. `packaging/container/README.md`
  is the guide to building, verifying and publishing the image on SUSE
  systems.

### Changed

- The sign-ins of the control API (`GET /v1/sign-ins`, also on the
  console's API) list no pending sign-ins for an approver signed in
  without a local account; they listed root's (uid 0), with their
  links (#408).
- `mcp-gateway --check`, the gateway's log at start and both doctors
  warn when, without `http.issuer`, the first of `http.issuers` (the
  issuer people sign in with) looks like a cluster's: no scopes, or a
  `token_file` (#412). The doctor in the gateway shows gateway.yaml's
  warnings under "configuration".
- `GET /v1/status` (also on the console's API) gives why the last
  change of the configuration was refused to root, the gateway's own
  account and those who may review policy changes, as the doctor's
  results; others are told that it was refused. A caller may have up to
  8 event streams (`GET /v1/events`) open, all callers 256; beyond
  that, 429 (#413).
- Chapter 10 says what upgrading a host from 1.x to 2.0 changes:
  nothing in its configuration, role data or policy; the console is new
  where the approval page is set up.
- The container image builds on SLES 16's BCI-Micro
  (`registry.suse.com/bci/bci-micro:16.0`) by default, instead of SLE 15
  SP7's (`IMAGE_BASE`).

- `mcp-policy-render` skips hidden directories below the role data's
  directory (a ConfigMap's `..<timestamp>` directory, `.git`): they are
  not role data of their own (#375).

## v1.17.3 — 2026-11-27

Security fixes. What agents send is shown to the people who decide on it
as it is: escape sequences in a client's self-reported name no longer
reach the terminal of whoever runs `mcp-gateway-admin clients` or
`approvals`, and bidirectional and zero-width characters in a call's
arguments are shown as escapes, so an argument cannot read as other than
it is on the approval page, in approval mail, in the CLI or in Cockpit
(#409, #410). Approval mail with a long argument is no longer refused for
its line length (#411). The gateway is built with Go 1.26.11, which fixes
49 vulnerabilities of the standard library of Go 1.24.7 that govulncheck
found the gateway reaching (#422).

Upgrading from 1.17.2 needs no changes to `gateway.yaml`, server
definitions, role data or custom policies. After the update, restart the
gateway (`systemctl restart mcp-gateway.service`); the package does not.
The SELinux modules do not change. Building from source now needs Go
1.25 or later.

### Changed

- Built with Go 1.26.11 (`toolchain`), and `golang.org/x/sys` v0.47.0
  and `golang.org/x/text` v0.41.0: govulncheck found 49 vulnerabilities
  of Go 1.24.7's standard library that the gateway's code reaches (in
  `net/http`, `crypto/tls`, `crypto/x509`, `net/url` and others), and
  some in the two modules it does not call; none are left. Go 1.24 no
  longer has fixes. Building now needs Go 1.25 or later (`go 1.25.0`;
  the spec's `golang(API) >= 1.25`; SLES and Leap 16 ship 1.27)
  (#422).
- What a client says of itself (`clientInfo`, of an `initialize` or a
  modern agent's `_meta`) is kept without control and format characters,
  each field up to 128 characters; `mcp-gateway-admin` writes control
  and format characters to a terminal as escapes (`\u001B`). Escape
  sequences in a client's name reached the terminal of whoever listed
  clients or approvals (#409).
- A call's arguments, where approvers read them (the approval page and
  its reviews, approval mail, `mcp-gateway-admin approvals show` and
  `reviews show`, Cockpit's Approvals tab), show characters that do not
  show as themselves, bidirectional controls and zero-width ones among
  them, as escapes (`\u202E`): an agent could make an argument read as
  other than it was (#410). `tools/check-tree` refuses such characters
  in the sources.
- Approval and notice mail is quoted-printable instead of 8bit, so its
  lines stay within what SMTP allows: a long argument (with
  `include_args`) or notice text could make a line longer than 998
  characters, and a mail server refuse the mail (#411).

## v1.17.2 — 2026-11-26

A tool call may be sent again without running twice: a client names it
with an idempotency key, and the same call sent again with the key is
answered from the first. An agent whose connection is cut while a call
runs (OpenShell's proxy at every token renewal) can ask for the outcome
instead of reporting a failure that may in fact have run (Custos R8,
#363).

Upgrading from 1.17.1 needs no changes to server definitions, role data
or custom policies; `gateway.yaml` may set `idempotency.window`. After
the update, restart the gateway (`systemctl restart
mcp-gateway.service`); the package does not.

### Added

- Idempotency keys for `tools/call` (chapter 5, "Calls sent again:
  idempotency keys"; Custos R8): a client names a call with
  `io.github.sdrahn.mcp-gateway/idempotencyKey` in its `_meta`. Sent
  again with the key, the same call by the same user is not run again
  but answered from the first, waiting for it while it runs (a pending
  approval stays the one approval); the key with another call is
  refused. A call with a key runs to its end when the client goes away.
  Outcomes are kept for `idempotency.window` (10 min). The decision and
  `mcp-result` name the key; a repeat is the event `mcp-repeat` (#363).

## v1.17.1 — 2026-11-26

A server instance is told whom it serves: `MCP_GATEWAY_PRINCIPAL` names
the principal, local or remote with its issuer, whatever account the
instance runs as. A server under a fixed account, such as Custos's
delegation between agents, can then act for a remote agent it knows by
issuer and subject (#359).

Upgrading from 1.17.0 needs no changes to role data or custom policies.
A server definition whose `env` names a variable starting with
`MCP_GATEWAY_` is refused now: that prefix is the gateway's. After the
update, restart the gateway (`systemctl restart mcp-gateway.service`);
the package does not.

### Added

- Every server instance is told whom it serves: `MCP_GATEWAY_PRINCIPAL`,
  compact JSON with `kind` (`local`, `remote`, or `none` for an instance
  that runs for no one, such as the shared discovery instance), `sub`,
  `iss` (remote principals) and `uid` (with a local account), whatever
  account the instance runs as (chapter 4, "Whom an instance serves").
  It informs and grants nothing. The prefix `MCP_GATEWAY_` is the
  gateway's: a definition whose `env` names such a variable is refused
  (#359).

## v1.17.0 — 2026-11-26

Storage health for agents, read-only: the new server `storage` reports
the disks, the SMART health of NVMe and SATA disks, the error counters
of the mounted btrfs file systems and their last scrub. Every call reads
the devices itself; smartd need not run. For it, a server definition
may now let an instance read device classes (`sandbox.read_devices`)
instead of hiding `/dev`.

Upgrading from 1.16.x needs no changes to server definitions, role data
or custom policies. The SELinux module `mcp_gateway` adds the domain
`mcpsrv_storage_t`. The server `storage` is a new, optional package; on
a transactional system, install it in the same transaction as the
update of `mcp-gateway-selinux`, or reboot in between (chapter 2), and
link its profile into `/etc/mcp-gateway/servers.d` to offer it (chapter
13). After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not.

### Added

- The server `storage`, package `mcp-gateway-storage-server` (chapter
  13, "Storage health"): four read-only tools, `storage_devices`,
  `device_health` (NVMe SMART / Health log, SATA SMART status and
  attributes, with a verdict), `btrfs_device_stats` and
  `btrfs_scrub_status`. Every call reads the devices itself; smartd is
  not needed. It resets no counter, starts no scrub or self-test and
  writes to no disk. Its definition is a profile to link into
  `/etc/mcp-gateway/servers.d`; the shipped role `storage-reader`
  allows the tools. The SELinux module `mcp_gateway` adds the domain
  `mcpsrv_storage_t` (#354).
- The definition key `sandbox.read_devices` (chapter 4, "Servers with a
  capability"): device classes an instance may read, instead of a
  private `/dev`; the kernel's device control refuses writes. Accepted
  in `/etc/mcp-gateway/servers.d` only; the server is treated as a
  privileged one. `GET /v1/servers` shows it.

### Fixed

- `mcp-gateway-selinux` requires `selinux-policy` by its date only
  (`>= 20260826`), where it required the build's version with its git
  snapshot (`>= 20260826+git190.1d6a6b164`): a build against a newer
  snapshot of the same policy, not yet released to hosts, could not be
  installed.
- `mcp-gateway-tools` requires `selinux-policy-devel` only where
  `selinux-policy-targeted` is installed, as the main package does with
  `mcp-gateway-selinux`. It used to pull the policy toolchain onto hosts
  without the targeted policy, where `profile`, the only command that
  needs it, does not run.

## v1.16.1 — 2026-11-10

A server is no longer started for principals it cannot work for: the
podman setup is offered only to users whose Podman socket exists, so
agents' accounts that never log in no longer leave a failed
`mcp-podman-*` unit on every listing (#348).

Upgrading from 1.16.0 needs no changes to server definitions, role data
or custom policies; a definition may now use `requires`. The gateway's
unit changes (`ProtectHome=tmpfs` and `/run/user` read-only), and the
SELinux module `mcp_gateway` lets the gateway search `/run/user`. After
the update, restart the gateway (`systemctl restart
mcp-gateway.service`); the package does not.

### Added

- The definition key `requires` (chapter 4, "Servers some principals
  cannot use"): paths that must exist for a principal (`${UID}`,
  `${USER}`), outside home directories. To a principal for whom one does
  not, the server is not offered: left out of its lists, its calls
  refused naming the missing path, no instance started and none failed.
  The podman setup requires the user's Podman socket, so agents' accounts
  that never log in no longer start an instance that fails on every
  listing (#348). `GET /v1/servers` shows `requires`, and the doctor
  names such servers ("requires *name*").

### Changed

- The gateway's unit gives it empty home directories
  (`ProtectHome=tmpfs`, was `yes`) and `/run/user` read-only, so that it
  sees whether a user's runtime directory exists; inside one, the
  user's own (0700), it sees nothing.

## v1.16.0 — 2026-11-09

What an update left waiting, for Custos's update status and any agent:
the commands of the server `exec` see whether an update waits for a
reboot (`/run/reboot-needed`), and the new server `restarts` lists,
read-only, the services that still run code an update replaced, with
the reboot flag and the kernels.

Upgrading from 1.15.x needs no changes to server definitions, role data
or custom policies. The SELinux module `mcp_gateway` adds the domain
`mcpsrv_restarts_t` and lets `mcpsrv_exec_t` see whether a file in
`/run` exists. The server `restarts` is a new, optional package; on a
transactional system, install it in the same transaction as the update
of `mcp-gateway-selinux`, or reboot in between (chapter 2), and link its
profile into `/etc/mcp-gateway/servers.d` to offer it (chapter 13).
After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not.

### Added

- Exec commands see whether an update waits for a reboot (chapter 4,
  "What a command sees of the host"): the domain `mcpsrv_exec_t` may
  see whether a file in `/run` exists (`stat`, `test -e`, not read it),
  so the flag `/run/reboot-needed` that zypper and transactional-update
  leave is seen, also when it appears after the instance started. The
  example command `reboot_needed` shows it, and `mcp-server-exec
  --check` ends with the host's trees the commands see (Custos #345).
- The server `restarts`, package `mcp-gateway-restarts-server` (chapter
  13, "Pending restarts after an update"): one read-only tool without
  arguments, `pending_restarts`, lists the services and processes that
  still use files an update replaced or removed (as `zypper ps -s`),
  with the packages that own those files now; whether an update waits
  for a reboot (`/run/reboot-needed`); and the running and installed
  kernels. It holds `CAP_SYS_PTRACE` and nothing else, as a throwaway
  account in its own domain `mcpsrv_restarts_t`, so its definition is a
  profile to link into `/etc/mcp-gateway/servers.d`; the role
  `restarts-reader` names the tool (Custos #345).

## v1.15.0 — 2026-11-06

What an approver sees and when an agent is asked, for Custos 0.4 and any
policy: the agent's own account of a call (its proposal) goes with the
approval, marked as its claim; over a rate a promoted agent is asked
again instead of stopped (the obligation `approval_over_rate`);
Cockpit shows which clients and agents used the gateway over a chosen
time frame; and a server without network may see the host's network
to report on it (`network_view: host`).

Upgrading from 1.14.x needs no changes to server definitions, role data
or custom policies; the SELinux modules do not change. The clients'
history is kept in `/var/lib/mcp-gateway/clients.json`, starting with
the update. A `_meta` key of a call that differs from
`io.github.sdrahn.mcp-gateway/proposal` only in case is now refused, as
a case variant of `progressToken` already is. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not.

### Added

- The agent's account of a call, shown with its approval (chapter 7, "The
  agent's account of a call"): a client may send a proposal with a
  `tools/call`, in `_meta` under `io.github.sdrahn.mcp-gateway/proposal`
  (summary, impact, steps, context, warnings; plain text, bounded). The
  gateway shows it with the approval the call raises, on the approval
  page, in Cockpit, `mcp-gateway-admin approvals show`, the mail, the
  desktop notification, `GET /v1/approvals` and the event stream, and
  with the call's review item, marked as the client's claim. It is never
  forwarded to the server, policy never sees it, and the decision and
  `mcp-approval` records carry its digest (`proposal_digest`). A
  malformed or oversized proposal is dropped, not the call
  (`mcp-proposal-dropped`).
- The definition key `network_view` (chapter 4, "Seeing the host's
  network"): with `host`, a server without `network` runs in the host's
  network namespace, to read its interfaces, addresses, routes and
  sockets through netlink, with no IP traffic (`AF_UNIX` and
  `AF_NETLINK` sockets only, `IPAddressDeny=any`); the rest of the
  sandbox stays. `none`, the default, keeps the private network
  namespace. Refused with `network: true`, `url` or `privileged`, and
  for an unknown value, by `--check` and by a reload. Shown by the
  doctor ("network view *name*"), `GET /v1/servers` (`network_view`)
  and Cockpit.
- The obligation `approval_over_rate` (chapter 6, "Obligations"): rates
  counted as `rate_limit`'s, but a call over one waits for an approval
  instead of being denied: out of band, scope `once`, its prompt and
  item naming the rate (`over_rate`). Approved, the call runs and is not
  counted. With `rate_limit` too, that is the hard cap and denies first.
  The decision record and `mcp-approval` carry `over_rate`. The shipped
  policy merges it from matching permissions as it merges `rate_limit`;
  an older gateway ignores the key.
- A history of the clients and agents that used the gateway (chapter 8,
  "Clients"): Cockpit's Clients tab lists those connected at some time in
  a time frame (the last hour, 24 hours, 7 or 30 days, or a range), with
  the tool calls the gateway forwarded for each and how it ended (it
  disconnected, was ended and by whom, an agent was not seen for an hour,
  the gateway stopped). From `GET /v1/sessions/history?since=&until=`,
  which shows the caller whom `manage_session` lets them see. Kept for 30
  days in `/var/lib/mcp-gateway/clients.json`.

## v1.14.0 — 2026-11-05

What a deployment that lets agents act on their own needs from the
gateway, written for Custos but open to any policy: the outcome of every
call in the gateway's own audit, so that it need not rest on what an
agent reports; reasons a policy module gives for its denials; notices a
trusted local service sends to an agent's approvers; and reviews, by
those approvers, of calls that ran without asking anyone.

Upgrading from 1.13.x needs no changes to server definitions, role data
or custom policies; the SELinux modules do not change. The journal gets
one more record per tool call (`mcp-result`), and a decision allowed by
a stored grant now names it (`grant`). Notices and review items are kept
in `/var/lib/mcp-gateway/` (`notices.json`, `reviews.json`). After the
update, restart the gateway (`systemctl restart mcp-gateway.service`);
the package does not.

### Added

- A policy module can give the reason for a denial: texts in
  `mcp.authz.deny_reasons` become the reason of a denial (`denied`)
  instead of "denied by policy", and texts in
  `mcp.authz.unmatched_reasons` that of a request that matches no
  permission instead of "no matching permission"; several are sorted
  and joined with "; ". The agent, the audit record and the kernel audit
  message get them as other reasons. Without them, decisions are as
  before (chapter 12, "Reasons for denials").
- The outcome of each tool call the gateway forwards is audited, in the
  journal: event `mcp-result` with `ok`, `tool_error`, `error`,
  `cancelled` or `timeout`, the decision id, the approval and grant that
  allowed the call, its duration and the client's progress token; a short
  error text only with the obligation `audit: "full"` (chapter 11, "Audit
  records"). It is written when the server answers, whatever the client
  does with the result. Grants name the approval they were made for
  (`approval_id`), and the decision record names a stored grant that
  allowed a call (policy reason `approved`) as `grant`.
- Notices to approvers from a trusted local service (chapter 7,
  "Notices"): `POST /v1/notices` on the control socket, by root or whom
  the approver rule `post_notice` allows, about a principal and its
  servers. The approvers of that principal's requests on those servers
  read it (rule `allow`, as for a pending request), the `notify`
  recipients get one mail, the event stream has it (`"type": "notice"`,
  so `mcp-gateway-notify` shows it), and the approval page lists it
  until the reader dismisses it or it expires after 7 days. Each post
  is audited (`mcp-notice`).
- Reviews of calls that ran without asking anyone (chapter 7,
  "Reviews"): the obligation `review: true`, on a permission or by a
  policy module's rule `review_wanted`, makes a tool call a review item
  once it ran, with its outcome and what allowed it. Who may decide on
  that call as an approval reviews it: on the approval page, with
  `mcp-gateway-admin reviews`, through `GET`/`POST /v1/reviews` and the
  event stream. A verdict is `ok` or `incident` (with a reason); a later
  one replaces it; each is audited (`mcp-review`). `ok` on one's own call
  that only `self` lets one review needs one's password, as approving
  one's own request does. Items are kept for 7 days.

## v1.13.0 — 2026-11-04

Approvals an agent can match to its calls, and a user guide for running
the gateway with Keycloak day to day. The approval notice an agent gets
while a call waits names that call: an agent with two calls of one tool
waiting at once can tell which approval is whose. The user guide says
how long agents and approvers stay signed in with Keycloak and how to
extend it, and how to run root jobs (refreshing the repositories) as
units an agent starts through the systemd server.

Upgrading from 1.12.x needs no changes to server definitions, role data
or custom policies; the SELinux modules do not change. After the
update, restart the gateway (`systemctl restart mcp-gateway.service`);
the package does not.

### Added

- The approval notice (the `oob` channel's log message, "Waiting for
  approval of … (id a-…)") names the call it is for in its `_meta`:
  `io.github.sdrahn.mcp-gateway/approval` with the approval `id`, the
  call's JSON-RPC `requestId` and, if the call's `_meta` had one, its
  `progressToken`. An agent with two calls of one tool waiting at once
  can now tell which one an approval is for. The text is unchanged.
- User guide, chapter 15: token lifetimes (Keycloak's access token,
  SSO session idle and max), offline tokens for the agents' client
  (`offline_access` as a *Default* scope), and how long a sign-in on the
  approval page lasts (`approvals.page.session_ttl`, *Remember me*).
- User guide, chapter 13: root jobs as units. A job a sandbox cannot
  hold (`zypper refresh`) runs as a systemd unit that agents start with
  the systemd server's `change_unit_state`, with a permission for that
  one unit.

### Fixed

- User guide, chapter 5: Kit takes its prompt as an argument (`kit
  "prompt"`); it has no `-p`.

## v1.12.4 — 2026-10-29

Agents of MCP 2026-07-28 that send their next request as soon as they
have an answer are no longer refused at the per-principal instance or
request limit, and `mcp-gateway-admin doctor` reports OPA 1.22's
errors on one line. Upgrading from 1.12.3 needs no changes; the SELinux
modules do not change. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not.

### Fixed

- An agent of MCP 2026-07-28 (no session) that sends its next request
  as soon as it has an answer could be refused with "instance limit
  reached" or "request limit reached" at `limits.instances_per_principal`
  or `limits.requests_per_principal`: the gateway let go of the
  request's instances and its place among the principal's requests only
  after writing the answer. It now does so before.
- `mcp-gateway-admin doctor` (`policy listing`) keeps OPA's error on one
  line with OPA 1.22, which names a rule's conflicting values on lines of
  their own ("rule … produced conflicting values").

## v1.12.3 — 2026-10-27

The tool error that tells an agent such as Kit at once that a call
waits for an approval names the command for other hosts too, and asks
the model to pass the commands on as plain text: Kit showed "Command
line on <host>:" with nothing after it. Upgrading from 1.12.2 needs no
changes; the SELinux modules do not change. After the update, restart
the gateway (`systemctl restart mcp-gateway.service`); the package does
not.

### Fixed

- The tool error that tells an agent such as Kit at once that a call
  waits for an approval (`approvals.no_wait`) also names the command for
  other hosts, `mcp-gateway-admin approvals approve ID --gateway URL`
  (and the sign-in for it), when the gateway's approval page serves the
  command line on other hosts (`approvals.page.device_client_id`), and
  asks the model to give the commands as plain text: Kit showed "Command
  line on <host>:" and left the command out.

## v1.12.2 — 2026-10-27

Cockpit asks for your password again when you approve your own request
(where only the approver rule `self` lets you); since 1.11.0 it said
"Talking to mcp-gateway failed: Forbidden". The fix is in
`mcp-gateway-cockpit`; upgrading from 1.12.1 needs no changes, the
gateway and the SELinux modules do not change, and the gateway needs no
restart. Reload the Cockpit page after the update.

### Fixed

- Cockpit: approving your own request (only the approver rule `self`
  lets you) asks for your password again. Since 1.11.0 the page showed
  "Talking to mcp-gateway failed: Forbidden" instead: `cockpit.http`
  hands the page a JSON error body beside the error, not in it, so the
  page never saw the gateway's `password_required`. The page reads the
  body there, shows the gateway's error text for any refusal, and
  answers polkit's prompt in the C locale. Until then, approve in a
  terminal: `mcp-gateway-admin approvals approve ID`.

## v1.12.1 — 2026-10-27

The HTTP listener logs the requests it refuses. An agent often reports
no more than "4xx" when the gateway refuses it (Kit: "server returned
4xx for initialize POST, likely a legacy SSE server"); until now the
journal said why only for a rejected token. Upgrading from 1.12.0
needs no changes; the SELinux modules do not change. After the update,
restart the gateway (`systemctl restart mcp-gateway.service`); the
package does not.

### Fixed

- Requests the HTTP listener refuses with a `4xx` are logged
  (`HTTP request refused`, with the status, the reason, the path and
  the client's address; five a minute per reason): no token, a token
  without a scope of `http.scopes`, an `Origin` not allowed, a path that
  is no server's endpoint, a request that is no MCP, an unknown session.
  Only a rejected token was logged, so an agent that reported a bare
  "4xx" left nothing to go by. The missing scope's error names the
  token's subject, client and scopes; `mcp-gateway-admin setup http
  --token` says where to add the scope in Keycloak.

## v1.12.0 — 2026-10-27

Conversations of their own, and messages, mail and policy that arrive
where and when they should. Agents of MCP 2026-07-28, which have no
session, can open contexts on servers that keep state per conversation
(a browser, say), each an instance of its own, instead of sharing one per
user. A server that speaks HTTP keeps each call's log messages and
requests on that call's stream. Approval mail finds directory users
whose primary group is an approver group through SSSD's InfoPipe. With
a bundle server, OPA tells the gateway of each bundle it activates. And
the user guide has a chapter on Keycloak for one or more gateways.

Upgrading from 1.11.x needs no changes to server definitions, role data
or custom policies. After the update, restart the gateway (`systemctl
restart mcp-gateway.service`); the package does not. The SELinux module
changes (the gateway may talk to SSSD over D-Bus; the new port type
`mcp_opa_status_port_t`): update `mcp-gateway-selinux` with the gateway.
Things to know:

- **What is new is off until you turn it on**: contexts with
  `contexts: true` on a definition with `isolation: session` (chapter
  4), approval mail through InfoPipe with `mcp-gateway` in
  `allowed_uids` of `[ifp]` in `sssd.conf` (chapter 7), OPA's reports
  with `policy.status_listen` and a port labelled
  `mcp_opa_status_port_t` (chapter 6).
- **With `sssd-dbus` installed**, the gateway asks InfoPipe for approver
  groups' primary members; SSSD refuses it until `allowed_uids` names
  it, and the gateway logs that once as a warning. Run
  `mcp-gateway-admin doctor`: its `approver group` check says which
  members only InfoPipe finds.
- **Custom policies** that list every resource field: tools of the
  gateway now have `resource.context` (the context tools) besides
  `resource.builtin` and `resource.sign_in`; the shipped policy decides
  them in the new `mcp/contexts.rego`.

### Added

- User guide, chapter 15: Keycloak for one or more gateways. Keycloak in
  a container (a Podman Quadlet), the realm, the clients for agents, the
  approval pages and the command line, a client scope per gateway so
  that a token is valid at one gateway only, and each gateway's
  configuration and role data.
- Contexts for agents of MCP 2026-07-28, which have no session: a server
  with `isolation: session` and `contexts: true` offers them the tools
  `gateway_new_context` and `gateway_end_context` and an optional
  argument `gateway_context` on its tools, so that each conversation can
  have an instance, and state, of its own instead of sharing the user's.
  A context is its user's, ends after `supervisor.idle_timeout` without
  a call, and is bounded by `limits.contexts_per_principal` (8). Policy
  sees the two tools as `resource.context`; the shipped policy lets them
  follow the server's tools. Journal event `mcp-context`.
- `policy.status_listen`: with a bundle server, OPA reports each bundle
  it activates to the gateway (its status plugin; the example
  configuration names the gateway), which then tells agents at once
  instead of within `policy.watch_interval`. SELinux port type
  `mcp_opa_status_port_t`, which OPA reaches with `mcpopa_can_network`.

### Fixed

- A log message or request of a server that speaks HTTP, while an agent
  has several calls in flight on it, goes with the call it belongs to:
  on HTTP, that call's stream, no longer the most recent one. The
  connector names the request a message came with.
- Approval mail reaches directory users whose primary group is an
  approver group also when SSSD does not enumerate users and they never
  used the gateway: the gateway asks SSSD's InfoPipe (package
  `sssd-dbus`), where `allowed_uids` in the `[ifp]` section of
  `sssd.conf` names `mcp-gateway`. The doctor's `approver group` check
  counts them, and warns about members only InfoPipe finds while SSSD
  does not let the gateway ask. The SELinux module lets the gateway talk
  to SSSD over D-Bus.

## v1.11.0 — 2026-10-27

Security hardening from a review of the whole code base (2026-10-26),
whose most urgent findings 1.10.2 fixed already. Above all, an agent
that runs commands as its user (a shell tool) can no longer approve its
own calls: approving your own request over the control socket, where
only the approver rule `self` lets you, asks for your password (polkit,
every time), on the command line in its terminal and in Cockpit on the
page. And the sign-in helper no longer follows a server's metadata into
the gateway's network, the HTTPS listener bounds what clients without a
token can hold, approval mail to another host needs TLS, secrets written
into server definitions are found and masked, and the polkit rule no
longer covers the gateway's own units.

Upgrading from 1.10.x needs no changes to server definitions, role data
or custom policies. After the update, restart the gateway (`systemctl
restart mcp-gateway.service`); the package does not. The SELinux module
changes (the gateway asks polkit over D-Bus): update
`mcp-gateway-selinux` with the gateway. Things to know:

- **Approving your own requests asks for your password**, on the command
  line and in Cockpit, where only `self` lets you (the default approver
  rules: `[self, 'role:admin']`). Denying, other rules, root and the
  approval page ask nothing. Scripts that approved their own requests
  without a terminal are refused now (`password_required`); accounts
  without a password (SSH keys only) use the approval page or another
  approver. `approvals.self_needs_password: false` keeps 1.10's
  behaviour, with a warning of the doctor (`own approvals`). The polkit
  action is new (`io.github.sdrahn.mcp-gateway.policy`).
- **Approval mail to a mail server on another host needs STARTTLS** by
  default. One that offers no TLS gets nothing until `starttls: auto` is
  set (chapter 3); the gateway logs "approval mail not sent".
- **Authorization servers on the local network**, named by a server's
  metadata on another host than the server's: list them in
  `sign_in.private_hosts`, or the sign-in fails naming the address.
- **`${USER}` in server definitions** starts instances only for
  principals with a plain name; a remote principal whose token subject
  has other characters is refused for such a server.
- **Run `mcp-gateway-admin doctor`** after the update: `own approvals`,
  `secrets <server>` and `approval reach` (mail without TLS) are new or
  changed.

### Security

- Approving your own request over the control socket (`mcp-gateway-admin
  approvals approve`, Cockpit's Approvals tab), where only the approver
  rule `self` lets you, asks for your password (polkit, every time): an
  agent that runs commands as you, such as one with a shell tool, could
  otherwise approve its own calls (D21, roadmap step 40). The command
  line asks in its terminal; without one the approval is refused and
  stays pending. Cockpit asks on the page. Denying, other approver rules
  (`role:`, `group:`, `user:`), root and the approval page need no
  password. `approvals.self_needs_password: false` approves without it,
  with a warning of the doctor's new `own approvals` check.
- The sign-in helper reaches the hosts a server's metadata names (its
  authorization server, registration and token endpoints) at public
  addresses only, so that a server cannot send it to addresses of the
  gateway's network. The server's own host is always allowed, and
  `sign_in.private_hosts` lists authorization servers on the local
  network.
- The HTTPS listener gives request bodies 30 seconds, closes idle
  connections after 2 minutes and accepts at most
  `http.max_connections` connections (default 1024); response streams
  are not limited.
- `show_config` of the gateway-admin server masks every header value and
  more forms of secrets (names such as `GITHUB_PAT` or `OPENAI_KEY`,
  flow mappings, block scalars). The doctor warns about secrets written
  into server definitions (`secrets <server>`), which every local user
  can read.
- A server definition that names `${USER}` starts only for principals
  with a plain name (letters, digits and `._@-`): a remote principal's
  name is the identity provider's.
- The polkit rule lets the gateway start and stop only units named as
  its instances (`mcp-<server>-<id>.service`), no longer its own units
  (`mcp-opa.service`, `mcp-gateway.service`).

### Changed

- Approval mail to a mail server on another host requires STARTTLS by
  default (`notifications.email.starttls: always`); `auto` stays the
  default for one on the local host. Set `starttls: auto` to keep
  sending to a remote server that offers no TLS; the doctor's `approval
  reach` warns about it.

## v1.10.2 — 2026-10-27

Security fixes from a review of the whole code base. A token whose
`http.local_user_claim` names root or a system account is now refused,
and an HTTP session applies the token of each request, not only the one
that opened it. Upgrading from 1.10.1 needs no changes, unless tokens
are meant to map to accounts below `UID_MIN` (they are refused now). The
SELinux modules do not change. Read chapter 7, "`self` and agents that
run commands", if agents with a shell tool run as the users whose calls
they ask approval for. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not.

### Security

- A token whose `http.local_user_claim` names root, a system account or
  `nobody` is refused (401 `invalid_token`, logged with "not an account
  of a person"), also at the approval page's sign-in: the gateway used
  to map it, so that anyone who could choose their name at the identity
  provider (self-registration, an editable `preferred_username`) could
  run instances as root. Tokens map only to accounts between `UID_MIN`
  and `UID_MAX` of `/etc/login.defs` (or `/usr/etc/login.defs`;
  1000–60000 without one).
- An HTTP session follows the tokens of its requests: groups, scopes,
  account and expiry of each request's token apply to it. A session
  used to keep the groups and scopes of the token that opened it until
  it went idle, so that a group taken away at the identity provider, or
  a narrower token, applied only to new sessions (D20, amended).
- Documented: an agent that runs commands as the requesting user (a
  shell tool) can decide that user's own approvals over the control
  socket (`mcp-gateway-admin approvals approve`) wherever the approver
  rules allow `self`, the shipped default. Chapter 7 says how to leave
  `self` out where that must not happen; from 1.11 such decisions ask
  for the user's password (roadmap step 40, D21 amended).

## v1.10.1 — 2026-10-26

A fix to `mcp-gateway-admin setup http`: its SELinux port check reported
FAIL for a listener port the policy labels `http_port_t`, such as 8443,
after it was relabeled `mcp_port_t` with semanage as the check suggests,
while the gateway listened on it. Upgrading from 1.10.0 needs no
changes, and the SELinux modules do not change. After the update,
restart the gateway (`systemctl restart mcp-gateway.service`); the
package does not.

### Fixed

- `mcp-gateway-admin setup http` reported FAIL for a listener port the
  policy labels `http_port_t` (8443, 443, 9000, …) after it was relabeled
  `mcp_port_t` with `semanage port -m`, as the check suggests: `semanage
  port -l` lists the port under both types, and the check took the
  policy's. The labels added with semanage (`semanage port -l -C`) now
  win, as in SELinux (#307).

## v1.10.0 — 2026-10-26

Approvals without Cockpit, supported. What 1.9.0 brought ahead of this
release is now part of one recommended for use, and its configuration
keys, commands and webhook format are kept compatible from here on: an
out-of-band approval is decided wherever the approver is, on the command
line over the control socket (also over SSH), on the gateway's own
approval page on its HTTPS listener (signed in with the identity
provider), from another host (`mcp-gateway-admin approvals --gateway`,
the device flow) or by a webhook's receiver on a signed callback, each
identifying the approver on its own, under the same approver rules, and
audited with `via`. Agents that show nothing while a call waits, such as
Kit, are told at once what it waits for.

Testing the 1.9.x releases brought fixes (two approvable permissions
with different channels failed every listing, 1.9.1; the approval page
decided nothing in a browser, 1.9.2; its *Sign out* left the identity
provider's sign-in in place, 1.9.3) and hardening: a listing the policy
cannot decide hides only what fails, not every tool of every server; the
doctor's new check `policy listing` finds such role data before a client
does; and the approval page looks like the gateway's Cockpit page, with
the system's logo, name and host name.

Upgrading from 1.9.3 needs no changes. Upgrading from 1.8.x (or an
earlier 1.9.x) needs no changes to `gateway.yaml`, server definitions,
role data or custom policies. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. The
SELinux modules do not change. Things to know:

- **From 1.8.x**, the things to know of 1.9.0 (below): Kit is told at
  once (`approvals.no_wait` defaults to `[kit]`; `[]` keeps its calls
  waiting); the doctor's check `approval reach` warns where out-of-band
  approvals reach no approver by themselves; the approval page, the
  approval API and webhooks are off until configured; approvers without
  a local account (`remote-user:`, `remote-group:`) and what a custom
  approvals policy sees of them; the control API's optional `via`.
- **The approval page's *Sign out*** ends the sign-in at the identity
  provider too. The page's client there needs
  `https://<host:port of http.audience>/approvals/signed-out` as post
  logout redirect URI (Keycloak: *Clients →* the client *→ Settings →
  Access settings → Valid post logout redirect URIs*); without it the
  provider refuses the sign-out. The page's own sign-in ends either way,
  and the next sign-in asks for the password.
- **"filtering failed; hiding everything"** in the journal now means OPA
  did not answer (or failed for every server); a listing the policy
  cannot decide for some tools logs "filtering failed; hiding what the
  policy cannot decide" with the server, the tools and OPA's error.
  Alerts on the first should match both.
- **Run `mcp-gateway-admin doctor`** after the update: `policy listing`
  (id `policy-listing`) fails, naming the principal, the servers and
  tools and OPA's error, for role data the policy cannot decide for a
  principal it binds.

### Added

- The approval page looks like the gateway's Cockpit page (its colors,
  light or dark as the browser prefers, cards, tables and buttons) and,
  as Cockpit's login page does, shows the system's logo from Cockpit's
  branding and, to the signed-in, the system's name and host name.
- The doctor's check `policy listing` decides a listing for each
  principal the role data binds (the members of `socket_group` and the
  users bound by name, with their groups, and a member of each bound
  group) over the servers' tools, as the gateway does, and fails naming
  the principals whose listing the policy cannot decide, the servers
  and OPA's error. Issue #298's role data failed every listing of its
  principal while the `policy` check, which decides for an unknown
  principal, reported OK.

### Changed

- A listing the policy cannot decide (OPA answers with an error, such
  as issue #298's `eval_conflict_error`) no longer hides every tool of
  every server: the gateway decides it again server by server, and for
  each server that fails tool by tool, and hides only what fails (still
  failing closed), logging "filtering failed; hiding what the policy
  cannot decide" with the server, the hidden tools and OPA's error.
  When every server fails, or OPA does not answer, it hides everything
  as before. The doctor's `policy listing` check reports the servers
  and tools it hides.

## v1.9.3 — 2026-10-26

A fix to the gateway's approval page: signing out left the sign-in at
the identity provider in place, so signing in again did not ask for the
password. Like 1.9.0 to 1.9.2, 1.9.3 is published but not marked as the
latest release; 1.8.0 stays the one recommended for use. Upgrading from
1.9.2 needs no changes to the gateway's configuration, and the SELinux
modules do not change; for the sign-out at the identity provider, add
`https://<host:port of http.audience>/approvals/signed-out` to the
page's client as post logout redirect URI (Keycloak: *Clients →* the
client *→ Settings → Access settings → Valid post logout redirect
URIs*). After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not.

### Fixed

- Signing out of the approval page left the sign-in at the identity
  provider in place: signing in again signed the approver in without
  asking for the password. *Sign out* now ends the sign-in at the
  provider too, where it offers that (`end_session_endpoint`, OpenID
  Connect RP-Initiated Logout, as Keycloak does), and comes back to
  `/approvals/signed-out`, which the page's client must have as its post
  logout redirect URI (Keycloak: *Valid post logout redirect URIs*).
  Either way, the browser's next sign-in asks for the password again
  (`prompt=login`).

## v1.9.2 — 2026-10-26

A fix to the gateway's approval page: in a browser it took no decision
("This request came from another site (null); nothing was decided").
Like 1.9.0 and 1.9.1, 1.9.2 is published but not marked as the latest
release; 1.8.0 stays the one recommended for use. Upgrading from 1.9.1
needs no changes, and the SELinux modules do not change. After the
update, restart the gateway (`systemctl restart mcp-gateway.service`);
the package does not.

### Fixed

- The approval page decided nothing in a browser: every Approve or Deny
  was refused with "This request came from another site (null); nothing
  was decided." The page's referrer policy, `no-referrer`, makes
  browsers send its forms with `Origin: null`, which its check against
  requests from other sites refuses. It is `same-origin` now: browsers
  send the page's own origin, and still no referrer to other sites.
  The page's tests posted the form with an `Origin` they chose; a new
  e2e test decides in a headless browser (Chrome, through Playwright).

## v1.9.1 — 2026-10-25

A fix to the policy: a principal holding two permissions that ask for
approval of one tool through different channels (a member of `wheel`
also bound to a server setup's operator role, for example) was offered
no tools at all. Like 1.9.0, 1.9.1 is published but not marked as the
latest release; 1.8.0 stays the one recommended for use. Upgrading from
1.9.0 needs no changes, and the SELinux modules do not change. After the
update, restart the gateway (`systemctl restart mcp-gateway.service`);
the package does not.

### Fixed

- No tools listed for a principal holding two permissions that ask for
  approval of the same tool through different `approval_channel`s, for
  example a member of `wheel` (the shipped `admin` role, which asks on
  privileged servers through `url`) also bound to a server setup's
  operator role asking `oob`: the policy failed with
  `eval_conflict_error` ("complete rules must not produce multiple
  outputs", `authz.rego` line 235), and the gateway hid every tool of
  every server ("filtering failed; hiding everything"). The strictest
  channel now decides: `oob`, then `url`, then `form` (#298).

## v1.9.0 — 2026-10-25

Approvals without Cockpit. An out-of-band approval is decided wherever
the approver is: on the command line over the control socket (also over
SSH), on the gateway's own approval page on its HTTPS listener (signed
in with the identity provider), from another host with
`mcp-gateway-admin approvals --gateway` (the device flow), or by a
webhook's receiver (a chat bot, a ticket system, one inbox for many
gateways), on a signed callback. Each way identifies the approver on
its own, applies the same approver rules, and is audited with `via`.
Agents that show nothing while a call waits, such as Kit, are told at
once what the call waits for.

1.9.0 is published but not marked as the latest release: 1.8.0 stays
the one recommended for use. These features may still change, their
configuration keys, commands and the webhook format included; 1.10 is
the release that supports them and keeps them compatible.

Upgrading from 1.8.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies. After the update, restart
the gateway (`systemctl restart mcp-gateway.service`); the package does
not. The SELinux modules do not change. Things to know:

- **Kit is told at once.** `approvals.no_wait` defaults to `[kit]`: an
  out-of-band approval of a Kit call is answered at once with a tool
  error naming the approval and how to decide it, and Kit's next
  attempt runs once it is approved. `approvals.no_wait: []` keeps Kit's
  calls waiting as before.
- **The doctor's new check `approval reach`** warns on a gateway where
  out-of-band approvals reach no approver by themselves (no mail, no
  approval page, no webhook, no desktop notifications). It is a
  warning, not a failure (with `--strict` the doctor exits 3 on it).
- **The approval page, the approval API and webhooks** are off until
  configured (`approvals.page`, `approvals.page.device_client_id`,
  `approvals.webhooks`; `mcp-gateway-admin setup http --client-id`,
  `--device-client-id`), and take effect at the next start.
- **Approvers who are not a local account.** The shipped approver rules
  add `remote-user:` and `remote-group:`; `user:`, `group:`, `role:`
  and `self` match local accounts only, as before. A custom approvals
  policy (chapter 12) sees approvers signed in on the page, through the
  API or named by a webhook with `"remote": true` and an `issuer`, and
  without `uid` when they have no local account: check `remote` before
  matching such an approver by name. Nothing changes until one of those
  ways is set up.
- **The control API** takes an optional `via` with a decision
  (`POST /v1/approvals/{id}`) and a revocation
  (`DELETE /v1/grants/{id}?via=`); Cockpit sends `via=cockpit`, and the
  audit records it.

### Added

- Approval webhooks (`approvals.webhooks`): each new pending approval
  is posted to a receiver (a chat bot, a ticket system, one inbox for
  many gateways), signed with the webhook's secret
  (`X-MCP-Gateway-Signature: t=…,v1=…`, HMAC-SHA256 over the timestamp
  and the body) and without the call's arguments unless `include_args`;
  `servers` limits a webhook to some servers' approvals, posted and
  decided. Decided or gone, it is posted again (`resolved`); posts
  follow no redirect. The receiver decides on a callback to
  `/approvals/webhook/<name>` on the HTTPS listener, signed over
  `callback.<t>.<body>` (so no post's signature is a callback's), naming
  the approver (`remote-user:<name>`, or with `local_accounts` a local
  `user:<name>`, never root); the gateway takes it only with a valid
  signature at most five minutes old, only once, only for an approval of
  the webhook's servers, and only for an approver the rules allow.
  Callbacks are audited (`mcp-webhook-callback`, refused signed ones
  too), decisions with `via=webhook`. The doctor's new check `webhook
  <name>` posts a signed ping and fails for a secret file others may
  read; `approval reach` counts webhooks (user guide, chapter 7,
  "Webhooks"; roadmap step 39 stage E).
- A secret file others may read (a webhook's, `approvals.page`'s client
  secret): the gateway warns at start, and the doctor fails.
- Deciding from another host: `mcp-gateway-admin approvals` and `grants`
  take `--gateway https://host:port` and work on that gateway, as signed
  in there with `approvals login --gateway` (the OAuth device flow at the
  gateway's identity provider, as the public client
  `approvals.page.device_client_id`; no browser needed where it runs).
  The sign-in is kept per gateway in `~/.config/mcp-gateway-admin/`,
  readable by the user only, and renewed with its refresh token. The
  gateway's approval API (`/approvals/api/v1/…` on the HTTPS listener)
  takes only that client's ID tokens, and decides under the same approver
  rules; decisions are audited with `via=remote-cli`. `setup http
  --device-client-id` sets it up, and the doctor's `approval page` check
  tries the device authorization (user guide, chapter 7, "Deciding from
  another host"; roadmap step 39 stage D).
- The gateway's own approval page on its HTTPS listener
  (`/approvals/`): approvers sign in with the identity provider of
  `http.issuer` (OpenID Connect, authorization code with PKCE, as the
  client `approvals.page.client_id`) and decide the approvals the
  approver rules give them, and revoke grants, without Cockpit.
  `approvals.url_template` defaults to it, so URL elicitations, mail and
  desktop notifications lead there. A sign-in is a session cookie of the
  page (`approvals.page.session_ttl`, 1 h), never an agent's token; the
  sign-in in progress is a sealed cookie, so the page keeps nothing for
  requests without a sign-in; decisions need the page's CSRF token and
  origin; the page is never framed.
  Sign-ins are audited (`mcp-approver-sign-in`), decisions with
  `via=page`. `mcp-gateway-admin setup http --client-id` sets it up and
  checks the client (user guide, chapter 7, "The gateway's approval
  page"; roadmap step 39 stage C). A remote approver is never root, and
  approver rules see `remote` and `issuer` (chapter 12). Without a local
  account it matches only the new approver rules `remote-user:<sub>`
  and `remote-group:<group>`, never `user:`, `group:` or `role:` (chapter
  6).
- Doctor checks `identity provider` (discovery, issuer, key set, clock
  skew; also run by `doctor` now, not only `setup http`) and `approval
  page` (the identity provider takes the page's client and redirect
  URI).
- Agents told at once about an out-of-band approval: for the clients
  `approvals.no_wait` names (`[kit]` by default; `"*"` for all), such an
  approval is not waited for. The call is answered at once with a tool
  error ("approval needed: …") naming the approval, until when it is
  open and how to decide it (`mcp-gateway-admin approvals approve ID` on
  the host, or the approval page); the agent's next attempt runs once
  approved, or is refused with "declined by an approver" (user guide,
  chapter 7, "Agents told at once"; roadmap step 39 stage A). Kit, which
  shows nothing while a call waits, no longer seems stuck. The doctor's
  new check `approval reach` warns when out-of-band approvals reach no
  approver by themselves (no mail, no approval page, no desktop
  notifications).
- `mcp-gateway-admin approvals` (list, `show`, `approve`, `deny`,
  `watch`) and `grants` (list, `revoke`): approvals decided and grants
  revoked on the command line, also over SSH, without Cockpit, as the
  user who runs them and with the same approver rules (user guide,
  chapter 7, "Deciding from the command line"; roadmap step 39 stage B).
  The control API takes an optional `via` with a decision or revocation,
  recorded in the audit (`via=cli`, `via=cockpit`).
- `snapper-root.yaml` (mcp-gateway-profile-snapper, in
  `/usr/share/mcp-gateway/profiles`): mcp-server-snapper as root in the
  sandbox, for `set_config` without the privileged definition. Rolling
  back still needs `snapper-privileged.yaml` (chapter 13).
- `mcp-gateway-admin doctor` warns when polkit does not know
  `com.suse.gatekeeper.readlog` (no action file) while the systemd
  server reports systemd-mcp 0.3.4, which checks every read with it:
  reads fail with "Action com.suse.gatekeeper.readlog is not
  registered". For a server that reported no version, a note.

## v1.8.0 — 2026-10-24

Servers that need one capability run in the sandbox. A server that
needs a single right of root, such as mcp-server-tukit (tukitd answers
only callers holding CAP_SYS_ADMIN), no longer has to be `privileged:
true`, without any sandbox: `sandbox.capabilities` names what its
instances keep, and the rest of the sandbox stays.

Upgrading from 1.7.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies. After the update, restart
the gateway (`systemctl restart mcp-gateway.service`); the package does
not. The SELinux modules do not change. Things to know:

- **A server you run as `privileged: true` only for one capability** can
  move to `sandbox.capabilities` (chapter 4, "Servers with a
  capability"). SELinux still decides whether its domain may use the
  capability; calls through wildcard permissions ask, as for privileged
  servers.
- **`GET /v1/servers`** lists a server's `capabilities` (a new, optional
  field).

### Added

- **Servers with a capability.** `sandbox.capabilities` (for example
  `[CAP_SYS_ADMIN]`) lets a server keep the named capabilities and the
  rest of the sandbox, for a server that needs one right but not the
  rights of a root service, such as mcp-server-tukit, which calls
  tukitd. Only `/etc/mcp-gateway/servers.d` may define one; the policy,
  the audit and the pool treat it as a privileged server, and the
  servers list, `--check` and Cockpit show its capabilities (user guide,
  chapter 4, "Servers with a capability").

## v1.7.0 — 2026-10-23

Small hosts and the end of configuration in JSON. On a Raspberry Pi 4
the first listing after a start no longer outlasts an agent's timeout:
the aggregated endpoint asks its servers at the same time, the filtering
of a listing takes about a third of the time it took, servers may take
longer to start (`supervisor.start_timeout`) and can be started with the
gateway (`supervisor.warm_up`), and chapter 14, "Tuning", says what to
measure and set. Role data and the data of custom Rego in JSON,
deprecated in 1.6, are no longer read.

Upgrading from 1.6.x needs no changes to `gateway.yaml` or server
definitions. After the update, restart the gateway (`systemctl restart
mcp-gateway.service`); the package does not. The SELinux modules do not
change. Things to know:

- **Convert configuration in JSON first.** On 1.6, `mcp-gateway-admin
  doctor` names every file (`json-policy-data`) and `mcp-gateway-admin
  policy convert FILE` converts it. A file left over after the update
  makes the gateway deny every request and list nothing until it is
  converted; the update, the journal, the doctor and Cockpit name it
  (chapter 6, "YAML, not JSON"). A `data.json` next to a `data.yaml`
  stays ignored, as before.
- **Custom additions to `mcp.authz.roles` or `perms`** are taken from the
  principal alone in a listing (chapter 12); additions to `denied` are
  decided per entry, as before.
- **Small hosts**: chapter 14 has starting points; on a slow host look
  at `mcp_gateway_opa_query_duration_seconds` (now up to 30s) before
  raising `policy.timeout`.

### Added

- User guide chapter 14, "Tuning": what to measure first (log lines and
  metrics), the settings for slow server starts, policy decisions, many
  users, remote clients and approvals, and starting points for a small
  host (a Raspberry Pi), a typical server and many users.
- `supervisor.warm_up` (default `false`): the gateway starts every
  server's shared discovery instance when it starts, and those of servers
  a reload adds or changes, and fills their lists in the background, so
  that the first listing does not wait for them (log: `warm-up done`).
  For small hosts, with a longer `supervisor.idle_timeout`; user guide
  chapter 14, "Tuning".
- `supervisor.start_timeout` (default `30s`, as fixed until now): how
  long a new instance may take to answer MCP's `initialize`. Raise it on
  small hosts (a Raspberry Pi), where interpreted servers start slowly;
  it reloads, applying to the next start. A start that takes longer
  fails with "*name* did not answer initialize within 30s
  (supervisor.start_timeout)" instead of "context deadline exceeded".

### Fixed

- A server's start no longer fails with "read unix
  @->/run/dbus/system_bus_socket: use of closed network connection" (or
  EOF) when the connection to systemd closes while the start waits for
  systemd's answer: it is made again on a new connection, as a start
  made after the close already was. Concurrent starts, as the aggregated
  endpoint now makes, share that connection.

### Changed

- The aggregated endpoint asks its servers for their lists at the same
  time, as many at once as the host has CPUs: a listing whose instances
  must start first takes as long as the slowest server, not as long as
  all of them together. On a small host (a Raspberry Pi 4) the first
  `tools/list` after a start or an idle time no longer outlasts the
  agent's request timeout.
- Listings are filtered in about a third of the time: the shipped
  `mcp.filter` works out the principal's roles, permissions and token
  ceilings once per listing instead of once per tool, prompt or
  template (`visible` and `hints` alike), and the decisions it asks for
  carry no obligations. What a listing shows is unchanged. Custom
  additions to `mcp.authz.roles` or `perms` are taken from the principal
  alone in a listing (user guide, chapter 12).
- `mcp_gateway_opa_query_duration_seconds` has buckets up to 30s (2.5,
  5, 10 and 30s added): on a small host the filtering of a listing can
  take seconds, which the highest bucket so far (1s) did not tell apart.

### Removed

- Configuration in JSON, deprecated in 1.6 (roadmap step 38): role data
  in `data.json` and data files of custom Rego in JSON below
  `/etc/mcp-gateway/policy` are no longer read; they are YAML
  (`data.yaml`). A file 1.6 still read is an error that names it and the
  command that converts it (`mcp-gateway-admin policy convert FILE`),
  and the policy fails closed while one is left over: OPA skips
  `*.json` (`mcp-opa.service`: `--ignore '*.json'`) and gets no role
  data from a `data.json` (not the shipped default either), and the
  gateway denies every request with that error as the reason and lists
  nothing (`mcp_gateway_policy_failures_total{reason="blocked"}`), until
  it is converted; not with signed bundles or a bundle server, which do
  not load the local policy. `mcp-gateway --check` and
  `--check-policy-data` fail, the doctor's `json-policy-data` and `role
  data` fail, `mcp-policy-render` exits with 3, `mcp-policy-bundle`
  builds no bundle, a package update names each file, and Cockpit's
  Policy tab shows the JSON converted, to save or convert. A `data.json`
  next to a `data.yaml` stays ignored, as before. `policy convert --to
  json` stays, for going back to an earlier release. The rendered role
  data in `/run/mcp-opa/rbac` is named `data.yaml`. Convert before
  updating: `mcp-gateway-admin doctor` on 1.6 names every file.

## v1.6.1 — 2026-10-23

A fix to the diagnosis of role data in JSON that does not parse: the
error names its line and column, and the doctor reports it once instead
of with the roles of every server. Upgrading from 1.6.0 needs no
changes, and the SELinux modules do not change. After the update,
restart the gateway (`systemctl restart mcp-gateway.service`); the
package does not.

### Fixed

- Role data in JSON that does not parse names the line and column of
  the error (`data.json: line 3, column 46: invalid character ']' …`),
  as YAML's errors name the line: in the doctor, `mcp-gateway
  --check-policy-data`, `mcp-policy-render` and Cockpit's role editor.
  The doctor no longer fails the roles of every server over it: one
  note says they were not checked.

## v1.6.0 — 2026-10-22

Configuration in JSON deprecated. Role data and the data of custom Rego
in JSON below `/etc/mcp-gateway/policy` are still read, but 1.7 no
longer reads them: everything administrators write is YAML from then on.
Each such file now warns with its name and the command that converts it,
at the gateway's start, with `mcp-gateway --check`, in the doctor and in
Cockpit, which converts the role data at a click. `mcp-gateway-admin
policy convert` converts the data of custom Rego too, and `--to json`
goes back, for an earlier release.

Upgrading from 1.5.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies. After the update, restart
the gateway (`systemctl restart mcp-gateway.service`); the package does
not. The SELinux modules do not change. Things to know:

- **Files in JSON warn** from now on, in the journal at every start of
  the gateway and in the doctor (`json-policy-data`; `doctor --strict`
  exits 3 with them): convert them before 1.7 (chapter 6, "YAML or
  JSON"; chapter 12, "Custom data"). Nothing converts them by itself; if
  configuration management writes them, convert them there.
- **Converting custom data removes its JSON**: OPA loads both files of a
  directory and refuses the same data twice. The role data's `data.json`
  stays, ignored, as in 1.5.
- **Going back to 1.4 or earlier** after converting the role data:
  `mcp-gateway-admin policy convert --to json`, then remove `data.yaml`
  (those releases load both and refuse them).

### Deprecated

- Role data and the data of custom Rego in JSON (`data.json` below
  `/etc/mcp-gateway/policy`; step 38): still read, but 1.7 no longer
  reads them. Each such file warns with its name and the command that
  converts it: the gateway at start, `mcp-gateway --check` and
  `--check-policy-data`, the doctor (new check `policy data in JSON`,
  `json-policy-data`; also in the `check_config` tool of gateway-admin)
  and Cockpit's Policy tab. Nothing converts your files by itself.

### Added

- `mcp-gateway-admin policy convert` converts the data files of custom
  Rego too; as OPA loads those itself and refuses the same data twice,
  the JSON is removed once the YAML is written. `--to json` converts YAML
  back, for going back to an earlier release.
- Cockpit's Policy tab offers **Convert to YAML** for role data in JSON.

## v1.5.0 — 2026-10-22

Role data in YAML. The role data, the one file administrators write by
hand, can be `data.yaml` now, with comments that say why a role allows
what it does or who asked for a binding; `data.json` keeps working, and
where both exist `data.yaml` is in force. OPA loads the role data as
`mcp-policy-render.service` renders it (as root, on every change), so
that it sees one file only, and neither the gateway nor OPA can change
what it decides by. The default role data is the package's, in
`/usr/share/mcp-gateway/rbac/data.yaml`, until you write your own.
Cockpit's role editor saves `data.yaml` and keeps its comments;
`mcp-gateway-admin policy convert` turns a `data.json` into YAML.

Upgrading from 1.4.x needs no changes to `gateway.yaml`, server
definitions or role data. The update restarts OPA, which then loads the
rendered role data; restart the gateway too (`systemctl restart
mcp-gateway.service`), which the package does not do. The SELinux
module changes (the type `mcpopa_rbac_t` of `/run/mcp-opa`). Things to
know:

- **Your `data.json`**: unchanged from an earlier package's default, it
  is removed on update, and the shipped default is in force from then
  on (the update says so). Changed, it stays in force, as JSON; convert
  it when you like (chapter 2, "Updating from 1.4 or earlier").
- **A drop-in that replaces `ExecStart=` of `mcp-opa.service`** for
  directory mode (chapter 12, approach B) needs `--ignore rbac` and
  `mcp.rbac:/run/mcp-opa/rbac`, as the shipped unit has them, or OPA
  loads no role data. The signed-bundle and bundle-server drop-ins need
  nothing.
- **Files below `/etc/mcp-gateway/policy/rbac`** other than `data.yaml`
  and `data.json` are no longer loaded (the doctor names them): move a
  `.rego` file there to `/etc/mcp-gateway/policy/`.
- **Scripts that read the setups' roles** as
  `/usr/share/mcp-gateway/policy/mcp/profiles/<setup>/data.json` find
  them as `data.yaml` now.
- **`setup http --config`**, deprecated in 1.4, is gone.

### Added

- Role data in YAML: `/etc/mcp-gateway/policy/rbac/data.yaml`, the same
  data and schema as `data.json`, with comments. Where both exist,
  `data.yaml` is in force and `data.json` is ignored (the doctor, `mcp-gateway
  --check-policy-data` and `mcp-policy-render` name it). `data.json`
  alone works as before. The same holds in each subdirectory of `rbac/`
  and for the setups' shipped roles. An error in YAML names its line;
  duplicate keys and merge keys (`<<`) are refused.
- `mcp-policy-render.service`: OPA no longer reads
  `/etc/mcp-gateway/policy/rbac` itself (it would merge both files) but
  `/run/mcp-opa/rbac`, where the renderer (as root) writes the file in
  force of each directory as JSON, before OPA starts and on every change
  below `rbac/`, which it watches. Role data that does not parse is not rendered, and the role
  data in force stays, as OPA kept its previous data before. Neither
  the gateway nor OPA can write `/run/mcp-opa` (SELinux type
  `mcpopa_rbac_t`).
- The doctor's check "role data for OPA" (`role-data-rendering`): the
  rendering is current, and no file below `rbac/` is left out.
- `mcp-gateway-admin policy convert [FILE]` writes role data in JSON as
  YAML (`data.yaml` next to `data.json`), the same data with the keys in
  their order; `data.json` stays, ignored, until you remove it. Role data
  in JSON keeps working; chapter 2 ("Updating from 1.4 or earlier")
  shows the conversion, chapter 6 the role data in YAML, with what to
  quote.
- The default role data is the package's: `/usr/share/mcp-gateway/rbac/data.yaml`,
  in force, taken whole, while `/etc/mcp-gateway/policy/rbac` has no role
  data. The package installs nothing there any more. Your own file
  replaces the default as before (no merging: a role you deleted stays
  deleted). Cockpit's role editor starts from the default then, and
  saving writes `data.yaml`.

### Changed

- **Updating from 1.4**: a `/etc/mcp-gateway/policy/rbac/data.json`
  unchanged from the default an earlier package installed is removed (the
  update says so), and the shipped default is in force from then on,
  with its future changes. A changed one stays, in force. The package
  owns the file without installing it, so rpm neither replaces it nor
  saves it as `.rpmsave`: on `rpm -e` your role data stays in place.
- The roles of the server setups and of the servers `gateway-docs`,
  `gateway-admin` and `exec` are YAML:
  `/usr/share/mcp-gateway/policy/mcp/profiles/<setup>/data.yaml`. A
  script that reads them as `data.json` needs the new name and a YAML
  reader, or the roles as OPA has them
  (`/v1/data/mcp/profiles/<setup>` on OPA's socket).
- `mcp-policy-bundle` puts the role data into the bundle as
  `mcp-policy-render` renders it, where it is installed: YAML read as
  the gateway reads it, as in directory mode; without role data in
  `/etc`, the shipped default (`-D`).
- Cockpit's role editor saves `data.yaml`: a change made on the page is
  merged into it, keeping its comments and the order of keys; the raw
  editor shows and saves YAML, as written. Where `data.json` was in
  force, saving writes `data.yaml` beside it, and the page names
  `data.json` as ignored; it does not delete it. The page leaves YAML to
  the new `mcp-gateway-admin policy show` and `policy write`
  (`--yaml`, `--dry-run`), which check the role data against the schema
  before writing.
- `mcp-opa.service` runs OPA with `--ignore rbac` and
  `mcp.rbac:/run/mcp-opa/rbac`. A drop-in that replaces `ExecStart=` for
  directory mode (chapter 12, approach B) needs both, or OPA loads no
  role data. Files other than `data.yaml` and `data.json` below `rbac/`
  are no longer loaded; the doctor names them.
- `explain_decision` (server `gateway-admin`) evaluates the role data as
  rendered for OPA; `mcp-policy-bundle` puts the file in force of each
  directory below `rbac/` into the bundle, and nothing else from there.

### Removed

- `mcp-gateway-admin setup http --config FILE`, deprecated in 1.4: setup
  http writes the `http` keys it changes to the drop-in
  `/etc/mcp-gateway/gateway.d/50-mcp-gateway-admin.yaml`, and reads the
  configuration in force (`gateway.yaml` with its drop-ins). A script
  that passes `--config` now fails with "flag provided but not defined:
  -config" (exit status 2): leave the flag out.

## v1.4.0 — 2026-10-22

Functional tests for openQA, and `setup http` in a drop-in. The package
`mcp-gateway-tests` holds the functional tests the CI runs in its VMs,
for openQA and other systems that test a product with the packages from
its repositories, and they cover much more now: the HTTPS listener for
remote agents, the obligations under the real OPA, the limits per
principal, failing closed and recovering, signed policy bundles,
uninstalling, users from a directory and e-mail approvals.
`mcp-gateway-admin setup http --write` sets only the `http` keys it
changes, in the drop-in `config set` writes, so that the rest of the
configuration still follows the package's default. 1.4.0 has the fixes
of 1.3.1 too.

Upgrading from 1.3.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies. After the update, restart
the gateway (`systemctl restart mcp-gateway.service`); the package does
not. The SELinux modules do not change. Things to know:

- **A `gateway.yaml` that `setup http` wrote before** stays as it is,
  and in force: a later `setup http --write` sets the keys it changes in
  the drop-in over it (the dry run names where each key is set now). To
  follow the package's defaults again, keep only your own settings in
  `/etc/mcp-gateway/gateway.yaml`, or move them to drop-ins and remove
  the file.
- **`setup http --config FILE`** still edits that file, but warns: it
  goes away in 1.5. Leave it out, or set keys with `mcp-gateway-admin
  config set`.
- **`mcp-gateway-tests` is for test systems only:** its tests change the
  system for good (users, role data, configuration, SELinux modules,
  packages).

### Added

- Package `mcp-gateway-tests`: the functional tests, for openQA and other
  test systems that test a product with the packages from its
  repositories. `/usr/libexec/mcp-gateway/tests/run-tests.sh --disposable
  --results DIR` runs them as root and writes TAP and JUnit results (a
  test suite per section, each check a test case); the server setups are
  tested when their packages are installed, and skipped otherwise. They
  change the system for good, hence `--disposable`. `test/openqa` has an
  openQA test module and proposals for more tests. The CI's VM test runs
  the same package, and now also tests the gateway's own HTTPS listener
  for remote agents: `setup http`, bearer tokens refused for expiry,
  audience, an unknown key or a missing scope, the scope ceiling with
  step-up, an agent of MCP 2026-07-28, and a certificate renewed without
  a restart; and the obligations as the shipped policy merges them under
  the real OPA: redaction, pseudonymization with the session's vault and
  re-identification, the size limit, the rate limit and full audit; and
  the limits per principal: sessions, instances and tasks refused at the
  limit and room again, idle HTTP sessions making room, the refusals
  counted and audited; and failing closed and recovering: OPA stopped
  denies every call, a killed instance is replaced, one that keeps
  dying is backed off, a killed gateway is started again by systemd
  and keeps its grants and pending approvals; and signed policy bundles:
  a change previewed with what-if, OPA in bundle mode, unsigned role data
  without effect, a tampered bundle and one signed with another key
  refused; and uninstalling: the services stopped by the packages'
  scripts, no instance left, the SELinux modules unloaded, the
  configuration and state kept; and a remote principal without a local
  account: servers working in the home not offered to it, others are;
  and users from a directory (389 Directory Server and SSSD): the
  socket's group a directory group, roles bound to it, approvals by a
  directory group; and e-mail approvals through a local postfix:
  approvers by group (a listed member and one by primary group) mailed
  once, without the call's arguments, and no mail without
  `mcpgw_can_send_mail`.

### Changed

- `mcp-gateway-admin setup http --write` sets the keys of the `http`
  block it changes in the drop-in
  `/etc/mcp-gateway/gateway.d/50-mcp-gateway-admin.yaml`, the one
  `config set` writes, instead of editing `/etc/mcp-gateway/gateway.yaml`:
  where there was none (the default on openSUSE), it copied the whole
  package default there, after which changed defaults of later packages
  no longer applied. Like `config set` it checks the configuration the
  drop-in makes, changes nothing when a later drop-in sets one of the
  keys too, and waits for the gateway to reload it; `config unset
  http.KEY` takes a key out again. It now also reads the `http` block in
  force with the drop-ins: it read `gateway.yaml` alone, so that keys set
  by a drop-in were not seen, and a value it wrote there could stay out
  of force under one.

### Deprecated

- `mcp-gateway-admin setup http --config FILE`, which edits that file as
  before, warns and goes away in 1.5.

### Fixed

- User guide chapter 3: `socket_group` other than `mcp-users` (a
  directory group, say) needs the group added to `mcp-gateway.service`
  (`SupplementaryGroups=`), or the gateway cannot give it the sockets
  and does not start.

## v1.3.1 — 2026-10-22

Fixes, one of them for security: a remote principal without a local
account no longer gets the servers that work in the user's home, where
the shipped file server served `/`. Upgrading from 1.3.0 needs no
changes. After the update, restart the gateway (`systemctl restart
mcp-gateway.service`); the package does not.

### Fixed

- A remote principal without a local account (a token whose
  `local_user_claim` names no account on the host) got the servers that
  work in the user's home with that home empty: the shipped `fs`
  (`--root ${HOME}`) then served its working directory, `/` for the
  dynamic user it ran as, so that roles allowing `read_*` without a path
  constraint (as the shipped ones do) let such a principal read what
  SELinux and the sandbox leave readable outside any home. A server
  whose `command`, `env` or `landlock` trees name `${HOME}` is no longer
  offered to a principal without a home: it is left out of its lists,
  and calls and sessions at its endpoint are refused ("server fs works
  in the user's home directory; a principal without a local account has
  none"). `mcp-server-fs` also refuses an empty `--root`.
- `mcp-policy-bundle` recorded the policy files under its temporary
  build directory (`/tmp/tmp.…/src/mcp/authz.rego`), which became part of
  every module id in OPA: each bundle built changed the gateway's policy
  fingerprint, so that even a rebuild of the same policy was announced to
  clients (`list_changed`) and audited as a policy change
  (`mcp-policy-change`), and OPA's messages named the temporary
  directory. The files are now at their paths in the bundle
  (`/mcp/authz.rego`).
- The file server could not list a home directory when built with Go 1.26
  or later (as openSUSE builds it): Go then examines each entry of a
  listed directory, and SELinux keeps the server from `~/.cache` and
  `~/.config` (without `mcpsrv_fs_manage_xdg`), so `list_directory` of
  the home failed with "…: permission denied", and so did
  `directory_tree`, `search_files` and the other searches starting there.
  Such entries are now listed by name, as `[?]` ("unknown" in
  `directory_tree`), and the rest as before.
- `mcp-gateway-admin setup http -write` on a system without
  `/etc/mcp-gateway/gateway.yaml` (the default on openSUSE, which keeps it
  in `/usr/etc`) created it readable by root only (0640, root:root): the
  gateway, which runs as `mcp-gateway`, then failed to start
  (`ExecStartPre` could not read its configuration). A new file is 0644
  now, as the default is; an existing one keeps its owner and mode.
- User guide chapter 2, "Uninstalling", now says to remove first what was
  built on the gateway's SELinux types (an administrator's modules for
  MCP servers, ports given `mcp_port_t` or `mcp_metrics_port_t`): the
  gateway's module cannot be removed while they use them. And that the
  role data, which comes with the package, is kept as
  `data.json.rpmsave` when changed: it said all of `/etc/mcp-gateway`
  stays.

## v1.3.0 — 2026-10-21

Settings without copying the whole default, and from the command line.
Drop-ins, the files `*.yaml` in `/etc/mcp-gateway/gateway.d`, are read
over the configuration in force key by key, so that one setting changes
and the others still follow the package's default.
`mcp-gateway-admin config` shows each setting in force and where it
comes from, and changes one in a drop-in of its own: it checks the whole
configuration first, waits for the gateway's reload and says whether the
change is in force or takes effect at the next start.

Upgrading from 1.2.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies. After the update, restart
the gateway (`systemctl restart mcp-gateway.service`); the package does
not. The SELinux modules do not change. Things to know:

- **Nothing changes by default:** `gateway.d` comes empty; a
  `/etc/mcp-gateway/gateway.yaml` of yours stays in force as before,
  with drop-ins over it once you add some.
- **`--config FILE` reads that file alone**, without drop-ins, as tests
  and the tools that name a file expect.
- **Going back to 1.2** ignores the drop-ins: 1.2 does not read
  `gateway.d`, so the settings there, those `mcp-gateway-admin config
  set` wrote included, no longer apply. Move them into
  `/etc/mcp-gateway/gateway.yaml` first if you need them.

### Added

- Drop-ins for `gateway.yaml`: the files `*.yaml` in
  `/etc/mcp-gateway/gateway.d` are read in the order of their names over
  the configuration in force (`/etc/mcp-gateway/gateway.yaml`, else the
  default), key by key: a section merges, any other value replaces. So a
  setting can be changed without copying the whole default, whose other
  settings then still follow package updates. A drop-in is checked as
  `gateway.yaml` is and reloads when it changes, is added or removed; an
  error names the file (the journal, `config_error`, the doctor, the
  audit's `file=gateway.d/NAME`). `--config FILE` reads that file alone.
  The doctor and `show_config` list the drop-ins (user guide, chapter 3,
  and roadmap step 36).
- `mcp-gateway-admin config get KEY`, `set KEY VALUE`, `unset KEY` and
  `show`: the settings in force and where each comes from (a file and
  line, or the default), and a change in a drop-in of the command's own,
  `/etc/mcp-gateway/gateway.d/50-mcp-gateway-admin.yaml`. `set` checks
  the whole configuration the change makes and writes nothing if it
  fails or a later drop-in sets the key too; it waits for the gateway's
  reload and says whether the setting is in force or takes effect at the
  next start. `--json` for scripts. Writing needs root; the gateway
  itself still never writes its configuration (user guide, chapter 3).
- Control API: `GET /v1/status` has `config_reloads`, how often
  `gateway.yaml` was reloaded since the start.

### Fixed

- User guide, chapter 3: the reload table names the task limit and the
  `tasks` section, which a reload applies too.

## v1.2.0 — 2026-10-20

The file server reaches a user's configuration if the administrator
allows it, and the gateway's documentation can be served by mcp-docs.
The SELinux boolean `mcpsrv_fs_manage_xdg` (off) lets the file server
read and change `~/.config`, `~/.cache` and `~/.local/share`; `~/.ssh`,
`~/.gnupg` and browser profiles stay out of reach either way.
`gateway-docs` can run on mcp-docs, which answers with outlines and
sections instead of whole files, and the documentation is an mcp-docs
collection for agents that run mcp-docs themselves. Instances no longer
fail to start now and then after the gateway's connection to systemd
closed.

Upgrading from 1.1.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies. After the update, restart
the gateway (`systemctl restart mcp-gateway.service`); the package does
not. The SELinux module `mcp_gateway` (package `mcp-gateway-selinux`)
changes; the update loads it and labels `/usr/bin/mcp-docs` if
installed. Things to know:

- **Nothing changes by default:** the boolean is off and `gateway-docs`
  stays on `mcp-server-fs` until you turn the one on
  (`setsebool -P mcpsrv_fs_manage_xdg on`) or copy the other's
  definition (user guide, chapters 4 and 10).
- **Going back to 1.1** needs, if you enabled them, removing
  `/etc/mcp-gateway/servers.d/gateway-docs.yaml` copied from the
  mcp-docs definition first (1.1 does not label `mcp-docs`); the
  boolean goes away with 1.2's module.

### Added

- SELinux boolean `mcpsrv_fs_manage_xdg` (off): the file server may
  read and change `~/.config`, `~/.cache` and `~/.local/share`, whose
  SELinux types (`config_home_t`, `cache_home_t`, `data_home_t`) its
  domain did not reach ("permission denied"). `~/.ssh`, `~/.gnupg` and
  browser profiles stay out of reach. The user guide (chapter 4, "A file
  server on the user's home") now says which parts of the home the
  server reaches.
- `gateway-docs` can run on mcp-docs (package `mcp-docs`,
  https://github.com/sdrahn/mcp-docs), a server for documentation:
  outlines with section ids, search that answers with sections, reads of
  one section, each call bounded. `mcp-gateway-fs-server` ships the
  definition, `/usr/share/mcp-gateway/profiles/gateway-docs-mcp-docs.yaml`,
  for the administrator to enable (chapter 10, "Asking an agent"); the
  default stays `mcp-server-fs`. `mcp-gateway-selinux` labels
  `/usr/bin/mcp-docs` as the entry point of `mcpsrv_docs_t`, and the
  doctor checks its label.
- The documentation is also an mcp-docs collection,
  `/usr/share/mcp-docs/collections.d/mcp-gateway.yaml`, for agents that
  run mcp-docs themselves.

### Fixed

- Instances failed to start now and then ("backend unavailable",
  logged as "dbus: connection closed by user") when the gateway's
  connection to systemd closed between two calls. Starting and stopping
  a unit now reconnect and try once more.
- When the gateway could not start its HTTP listener, the error it
  logged left out how the Unix socket server ended; it now names both.

## v1.1.1 — 2026-10-15

A fix for the podman setup: pulls and pushes with the user's registry
credentials. Upgrading from 1.1.0 needs no changes; an override of the
podman definition made as a workaround in
`/etc/mcp-gateway/servers.d/podman.yaml` can go. After the update,
restart the gateway (`systemctl restart mcp-gateway.service`); the
package does not. The SELinux module `mcp_podman` (package
`mcp-gateway-selinux`) changes; the update loads it.

### Added

- Server definitions: `${UID}`, the principal's numeric user id, in
  `command`, `env` and `landlock`, next to `${HOME}` and `${USER}`. For
  a principal without a local account, variables and Landlock trees
  naming it are left out (user guide, chapter 4).

### Fixed

- podman setup: pulls and pushes failed with "failed to stat file
  /run/containers/UID/auth.json: permission denied" once rootful Podman
  had made `/run/containers` root's: the instance had no
  `XDG_RUNTIME_DIR`, and Podman's library looked for credentials there.
  The instance now gets the user's runtime directory and socket
  (`XDG_RUNTIME_DIR`, `CONTAINER_HOST`), and reads the user's registry
  credentials: `podman login`'s in the runtime directory, and those
  kept in the home (Landlock, SELinux module `mcp_podman`; user guide,
  chapter 13).

## v1.1.0 — 2026-10-15

The clients and the agents' tasks from the command line, and a Cockpit
page that fits the window. `mcp-gateway-admin clients` lists the clients
using the gateway, with the MCP version each speaks, and ends one;
`mcp-gateway-admin tasks` lists the agents' tasks and cancels a running
one: what Cockpit's Clients and Tasks tabs do, for hosts without
Cockpit, over SSH and in scripts (`--json`). Who may do what is the
control API's, as for Cockpit: your own, and everyone's on the servers
you approve for. Cockpit's page shows one thing per tab (Approvals,
Servers, Clients, Tasks, Policy, Audit) with counts on the tabs, and is
listed above Tools.

Upgrading from 1.0.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies. After the update, restart
the gateway (`systemctl restart mcp-gateway.service`); the package does
not. Things to know:

- **Cockpit's page moved** from Tools to the end of the main list,
  above Tools (Cockpit has no sections of its own for packages). Its
  address stays `https://<host>:9090/mcp-gateway`. Kit's page follows
  it once Kit's package lists itself there too.
- **Going back to 1.0** needs nothing: 1.1 adds commands and changes
  Cockpit's page only.

### Added

- `mcp-gateway-admin clients` and `mcp-gateway-admin tasks`: the
  clients using the gateway and the agents' tasks from the command
  line, as Cockpit's Clients and Tasks tabs show them, for hosts
  without Cockpit and for scripts. `clients end ID` ends a client
  (after a question; `--yes` skips it), `tasks cancel ID` cancels a
  running task; `--json` prints the control API's JSON. Who may do what
  is the control API's, as for Cockpit (user guide, chapter 10,
  "Clients and tasks").

### Changed

- Cockpit: each tab shows one thing, so that it fits the window. Clients
  and Tasks are tabs of their own instead of the end of the Servers tab,
  with counts on the Approvals, Clients and Tasks tabs (pending
  approvals, clients, running tasks); Reload configuration and the
  self-check sit next to the servers' heading, the self-check folded to
  its summary unless a check failed; the Policy tab folds the roles.
- Cockpit: MCP Gateway is listed at the end of the main list, above
  Tools, instead of among the tools (manifest section `menu`, order 200;
  Cockpit has no sections of its own for packages). Kit's page follows it
  at order 201.

## v1.0.0 — 2026-10-14

The first stable release, for SLES 16 and openSUSE Leap 16, from the
second release candidate unchanged but for documentation. What 1.0
brings beyond 0.20 is in the sections of its candidates below: answers
replayed to a resuming HTTP client decided again (rc1); the compatibility
promise written down (user guide, chapter 10, "What stays compatible")
and each minor release tested with the configuration of the one before
it (rc1); the clients using the gateway, with the MCP version each
speaks, in the control API and Cockpit, where an administrator can end
one (rc2); and the setup package for podman-mcp-server, each user's own
rootless containers as that user (rc2). The compatibility promise holds
from 1.0 on as it has since 0.4: configuration, role data, the policy's
input and decision documents and the control API only grow within their
version, and what goes away is deprecated in one minor release and
removed in the next.

Upgrading from 0.20.x, 1.0.0-rc1 or 1.0.0-rc2 needs no changes to
`gateway.yaml`, server definitions, role data or custom policies; from
0.19.x, read the notes of v0.20.0 as well. After the update, restart the
gateway (`systemctl restart mcp-gateway.service`); the package does not.
The package version is `1.0.0`, which `zypper up` takes over the
candidates' `1.0.0~rcN`. OBS packages that follow a release copy the
spec, `_service` and `mcp-gateway-rpmlintrc` of the release's tag again
(packaging/suse/README.md): the spec of 1.0.0-rc1 lacks the podman
setup package.

### Changed

- packaging/suse/README.md: the spec, `_service` and
  `mcp-gateway-rpmlintrc` in an OBS package are copies, to be copied
  again from the release's tag on each update.

## v1.0.0-rc2 — 2026-10-14

The second release candidate for 1.0, published as a pre-release. It
adds what joined 1.0 after the first candidate, both decided on
2026-10-14: the clients using the gateway, with the MCP version each
speaks, in the control API and in Cockpit, where an administrator can
end one (roadmap step 34); and the setup package for podman-mcp-server,
which lets each user's agent manage the user's own rootless containers
(user guide, chapter 13). From this candidate to 1.0.0, the release
branch takes fixes only.

Upgrading from 1.0.0-rc1 or 0.20.x needs no changes to `gateway.yaml`,
server definitions, role data or custom policies: a custom approval
policy without the new rule `manage_session` decides who may see and
end a client as for instances. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. The
package version is `1.0.0~rc2`, which sorts before `1.0.0`.

### Added

- **Podman setup package** `mcp-gateway-profile-podman`:
  [podman-mcp-server](https://github.com/manusa/podman-mcp-server)
  behind the gateway, each user's instance running as that user against
  the user's own rootless Podman (`systemctl --user enable --now
  podman.socket`), in the SELinux domain `mcpsrv_podman_t`
  (`mcp-gateway-selinux`) and under Landlock. Roles `podman-reader`
  (containers, images, networks, volumes, logs) and `podman-operator`
  (also running, stopping and removing containers and pulling,
  building, pushing and removing images, each with approval). User
  guide, chapter 13.
- The gateway logs which client a session or modern agent is and the
  MCP version it speaks: "session initialized" with the client's name
  and version, the version it asked for, the one it got and a cap that
  lowered it (`agents.max_version`); "agent discovered" for clients of
  2026-07-28, "agent discovery refused" for one capped below it.
- The clients in the control API (roadmap step 34 stage A):
  `GET /v1/sessions` lists the clients the caller may manage, newest
  first. A session: its principal, transport, endpoint, the client's
  name and version as it gave them, the MCP version it asked for and
  the one it got, the cap that lowered it, when it started and was last
  active, and its instances. An agent of 2026-07-28 has no session: it
  is listed by principal, client and endpoint for an hour after its
  last request, with its open `subscriptions/listen` streams and
  requests in flight.
- Ending a client (roadmap step 34 stage B): `DELETE /v1/sessions/{id}`
  ends a session as if its client had gone: its calls are cancelled at
  their servers (a privileged server's instance runs until its call
  ends), its streams close, its session grants and instances go, and an
  HTTP client gets `404` for the session id and starts a new session.
  For an agent of 2026-07-28 it ends the open streams and requests in
  flight, which are answered with an error; its next request is served.
  Ending a client keeps nobody out. Audited `mcp-session-ended`, with
  who ended it.
- Clients in Cockpit (roadmap step 34 stage C): the Servers tab lists
  the clients you may manage, with the user, the client's name and
  version, the MCP version it speaks (marked when `agents.max_version`
  capped it), the endpoint, since when and when last active, and
  **End**.
- `data.mcp.approvals.manage_session`: who may see and end a client (input
  `session`: the principal, the endpoint and its servers, the client).
  By default the instances' approver rules of every server of the
  endpoint: the principal themself and the admin role.

### Changed

- `mcp-gateway-admin doctor` skips servers that list their
  tools per user (`discovery: instance`, as with `sign_in`): an
  instance for no one would not start, or tell whether a user's does.
- **Custom approval policies.** A policy without `manage_session`
  decides who may see and end a client by `manage_instance` for each server of
  its endpoint, so policies written for 1.0.0-rc1 keep working.

### Fixed

- A modern agent's `server/discover` cleared the client's name and
  version (`clientInfo`) for the rest of that request; it keeps them.

## v1.0.0-rc1 — 2026-10-14

The first release candidate for 1.0 (roadmap step 33), published as a
pre-release to be tested on SLES 16 and Leap 16; until 1.0.0 the
release branch takes fixes only. It closes the last gap of the delivery
check of 0.19: an answer replayed to an HTTP client that resumes its
stream is decided again, like every other result. The compatibility
promise holds as it has since 0.4, now written down (user guide,
chapter 10, "What stays compatible"), and each minor release is again
tested with the configuration of the one before it.

Upgrading from 0.20.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies; from 0.19.x, read the notes
of v0.20.0 as well. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. The
package version of a candidate is `1.0.0~rc1`, which sorts before
`1.0.0`, so `zypper up` moves on to 1.0.0 when it is released. Please
report what does not work as documented, on SLES 16 and Leap 16 above
all, as an issue on GitHub.

### Changed

- The user guide states what stays compatible from 1.0 on, as since 0.4
  (chapter 10, "What stays compatible"), and the decision counter
  `mcp_gateway_decisions_total` names the delivery decisions it has
  counted since 0.19 (roadmap step 33 stage C).
- The compatibility test reads the configuration of 0.20 (it read 0.4's
  since 0.5), and `tools/check-release` refuses a minor release whose
  tree has no snapshot of the minor release before it; CI fails while
  the snapshot is older (roadmap step 33 stage B, D10).
- A call's answer replayed to an HTTP client that resumes its stream
  (`Last-Event-ID`) is decided again for the token that resumes, as on
  delivery (roadmap step 33 stage A): a user whose role was removed
  since the answer was produced gets "result withheld" instead of the
  result, within the 5 minutes a stream stays resumable.

## v0.20.0 — 2026-10-13

Tasks report (roadmap step 32, D20). Every change of a task's status,
an approval it waits for and its end among them, reaches the agent at
once instead of at its next poll: agents of MCP 2025-11-25 get
`notifications/tasks/status` on the sessions that started, listed or
asked for the task, agents of 2026-07-28 get `notifications/tasks` on
the `subscriptions/listen` streams that name the task. A result in a
notification is decided again on delivery, as a fetched one is.
Polling keeps working as before. Who may see and cancel a task in the
control API and Cockpit is now a policy rule of its own,
`data.mcp.approvals.manage_task`, so a policy can let helpdesk staff
cancel a user's task without letting them stop the user's instances.

Upgrading from 0.19.x needs no changes to `gateway.yaml`, server
definitions, role data or custom policies; from 0.18.x, read the notes
of v0.19.0 as well. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- **Notifications agents did not ask for.** A session of MCP
  2025-11-25 that started, listed or asked for a task now gets
  `notifications/tasks/status` for it. The specification makes them
  optional to handle, and agents ignore notifications they do not know;
  the client suite runs a task with the TypeScript SDK, which handles
  them.
- **Custom approval policies.** A policy without `manage_task` decides
  who may see and cancel tasks by `manage_instance`, as 0.19 did; the
  shipped policy defines the rule with the same approver rules as for
  instances, so nothing changes by default (chapter 12).
- **Going back to 0.19** ignores a `manage_task` rule (the gateway asks
  `manage_instance` again) and accepts no `notifications.taskIds` on
  `subscriptions/listen`; agents fall back to polling.

### Added

- Task status notifications (roadmap step 32 stage A): each change of a
  task's status is sent to its agent besides polling,
  `notifications/tasks/status` to the sessions of MCP 2025-11-25 that
  started, listed or asked for the task, `notifications/tasks` on the
  `subscriptions/listen` streams of 2026-07-28 that name it in
  `notifications.taskIds` (accepted for the user's own tasks only), the
  result there decided again on delivery as a fetch is.
- `data.mcp.approvals.manage_task` (roadmap step 32 stage B): who may
  see and cancel a task in the control API and Cockpit is a rule of its
  own, with input `task` (server, tool, the principal's `sub`, `iss`,
  `uid`, `transport`); the shipped rule is the instances' approver
  rules, and a policy without it decides by `manage_instance` as
  before.

## v0.19.0 — 2026-10-13

Long calls outlive the agent's connection and token, and their results
reach only principals who may still have them (decision D20). An agent
that asks for a task gets its id at once; the gateway makes the call as
any other, keeps it running whatever happens to the connection and the
token, and holds the result for the user, to be fetched later with a
fresh token, from any of the user's sessions. No server needs to
support tasks; agents of MCP 2025-11-25 and of 2026-07-28 get the tasks
of their version. Every result is decided again before it goes: a user
whose role was removed meanwhile gets "result withheld" instead. A
token's expiry now ends a response, never the call: an update or an
installation is not stopped halfway because a token ran out. Cockpit
lists the tasks and cancels them. The user guide asks authors of
servers that change the system for changes that complete or do not
happen, and recommends `snapper-zypp-plugin` with the privileged `zypp`
server.

Upgrading from 0.18.x needs no changes to `gateway.yaml`, server
definitions or role data; from 0.17.x, read the notes of v0.18.0 as
well. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- **A response at the token's expiry.** A request of an agent of MCP
  2026-07-28, and a session's request answered as plain JSON, used to
  be answered even after the token that made it expired. They now end
  at the expiry with an error ("the token expired before the call
  ended; the call goes on at the server and its result is withheld",
  `data.reason` `token_expired`); the call runs on and its answer is
  withheld. Agents with calls that may outlast their token should ask
  for a task (chapter 5, "Long calls: tasks"). A session's SSE stream
  ends at the expiry as before and resumes with a fresh token.
- **Kit runs its calls as tasks.** Kit, capped at 2025-11-25 by
  default, sees that the gateway offers tasks and, with its default
  `tasksMode: auto`, makes each call a task and polls it (every 2 s, up
  to 15 minutes). `tasksMode: never` in Kit's configuration keeps plain
  calls.
- **Twice as many policy decisions.** Each call's result is decided
  again before it goes (`"phase": "delivery"` in the policy input), so
  OPA's decision log and `mcp_gateway_decisions_total` grow by about as
  many entries as there are calls. The shipped policy delivers while
  the principal holds a permission for the tool. A custom policy
  without a rule for `phase` decides as it did for the call, so its
  results go as before; one that asks (`ask`) for a call does not ask
  again on delivery (chapter 12, "Deciding again on delivery").
- **Tasks are kept in memory** for `tasks.retention` (1 h) after their
  call ended, at most `limits.tasks_per_principal` (32) per user, and
  not across a restart of the gateway: restarting it ends the tasks'
  calls as it ends all others.
- **Going back to 0.18** refuses a `gateway.yaml` in `/etc` that sets
  the new keys `tasks` or `limits.tasks_per_principal` (unknown keys);
  remove them first. Agents that hold task ids lose them.

### Added

- Tasks for long calls (decision D20, roadmap step 31 stage A): an
  agent that asks for one gets a task id at once, and the gateway makes
  the `tools/call` to the server as for any call, in a session of its
  own that ends neither with the agent's connection nor with its token.
  The result is kept for the user (`tasks.retention`, default 1 h;
  `tasks.max_result_bytes`, default 4 MiB; `limits.tasks_per_principal`,
  default 32) and fetched later, from any session of the same user,
  with a fresh token if need be. Agents of MCP 2025-11-25 get the tasks
  of that version (`tasks/get`, `tasks/result`, `tasks/list`,
  `tasks/cancel`), agents of 2026-07-28 the extension
  `io.modelcontextprotocol/tasks` (`tasks/get`, `tasks/update`,
  `tasks/cancel`). Approvals in the agent make the task
  `input_required`. No server needs to support tasks. Recorded in the
  journal as `mcp-task`. Kit, at its default 2025-11-25, now runs its calls as
  tasks (`tasksMode: auto`) and polls them; `tasksMode: never` in its
  configuration keeps plain calls.
- Results are decided again on delivery (D20, roadmap step 31 stage
  B): before a call's result goes to the agent (when the server
  answered, or for a task each time it is fetched), policy is asked with
  the call's input and `"phase": "delivery"`, for the principal as it is
  then. The shipped policy delivers while the principal holds a
  permission for the tool; a deny, or a role removed meanwhile,
  withholds the result ("result withheld: …", audited as
  `mcp-result-withheld`). The obligations of the delivery decision apply
  to the result. A custom policy without a rule for `phase` decides as
  it did for the call.

- Tasks in Cockpit and the control API: `GET /v1/tasks` lists the
  agents' tasks the caller may manage (as instances: their own,
  everyone's for administrators), `POST /v1/tasks/{id}/cancel` cancels a
  running one's call; the Servers tab lists them with **Cancel**.
- User guide: chapter 4, "Servers that change the system" (roadmap step
  31 stage D): changes that complete or do not happen, calls safe to
  repeat, `destructiveHint`, never relying on the connection. Chapter
  13 recommends `snapper-zypp-plugin` with the privileged `zypp`
  server, so that an installation cut off halfway can be undone.

### Changed

- A token's expiry ends a response, never the call (D20, roadmap step 31
  stage C). A request of an agent of MCP 2026-07-28, which used to be
  answered past its token's expiry, and a session's request answered as
  plain JSON, which used to be delivered after it, now end at the expiry
  with an error ("the token expired before the call ended; the call goes
  on at the server and its result is withheld", `data.reason`
  `token_expired`, audited as `mcp-token-expired`). The call runs on at
  the server; its answer is withheld and logged. A session's SSE stream
  ends as before and stays resumable. Agents that run calls which may
  outlast their token should ask for a task.

### Fixed

- A server definition or `exec` command file with a complex key beside a
  merge key (`? [1]` and `<<:` in one mapping) made the program reading
  it crash (`hash of unhashable type`) instead of naming the file: the
  gateway at startup, `mcp-gateway-admin doctor`, `inspect` and
  `profile`, and `mcp-server-exec`. YAML is now read with
  `go.yaml.in/yaml/v3` 3.0.5, the maintained continuation of
  `gopkg.in/yaml.v3` (unmaintained since April 2025), which reports such
  a file as an error.

## v0.18.0 — 2026-10-08

Server instances get a second wall: the kernel's Landlock keeps each
one to the files and ports its definition names, beside SELinux and
systemd's sandbox. The shipped `fs` reaches its user's home and nothing
else of `/home`, so another user's world-readable files are out of
reach; `gateway-docs`, `exec` and the `systemd`, `firewalld` and `zypp`
setup packages keep to the trees they need. The gateway's own servers
and its connector restrict themselves at startup, whatever starts them.
`mcp-gateway-admin inspect` runs new servers under Landlock,
`mcp-gateway-admin profile` drafts a definition's `landlock`, and the
doctor and Cockpit name Landlock when it is the likely reason a server
fails, since its refusals leave no audit record.

Upgrading from 0.17.x needs no changes to `gateway.yaml`, server
definitions or role data; from 0.16.x, read the notes of v0.17.0 as
well. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- **The kernel.** Leap 16 and SLES 16 (Landlock ABI 6) and Tumbleweed
  apply every restriction. A kernel without Landlock, or with it left
  out of its `lsm=` list, runs instances as before and the doctor warns
  (check `landlock`); a definition with `required: true` refuses to
  start there instead.
- **Commands of `exec` that use paths they do not name.**
  `mcp-server-exec` now writes only the paths a command's `dir` and
  `argv` name (or reads them, for `read_only` commands) and reads the
  system. A command whose program writes elsewhere (a cache, a state
  directory) fails with "permission denied"; add the trees to the
  command file's new `landlock` key (`write: [/var/cache/app]`).
- **Copied definitions** in `/etc/mcp-gateway/servers.d` replace the
  package's and have no `landlock`: they run as before, without the new
  restriction. Copy the `landlock` key from the shipped definition in
  `/usr/share/mcp-gateway/servers.d` to get it.
- **`get_file` of the `systemd` setup package** reads within the
  system's configuration and programs, the logs and the journal,
  `/run/systemd` and man's cache only.
- **A server that stops starting** after the update with "permission
  denied" and no SELinux denial: `mcp-gateway-admin doctor` names it
  (`landlock NAME`); widen its definition's `landlock` (chapter 10 of
  the user guide), or draft one with `mcp-gateway-admin profile`.
- **Going back to 0.17** refuses server definitions and `exec` command
  files with `landlock` (an unknown key); remove it first.

### Added

- Landlock as a second wall around server instances (roadmap step 30,
  D19). A server definition's new `landlock` key (`read`, `write`,
  `exec` trees with `${HOME}` and `${USER}`; `tcp_connect`, `tcp_bind`
  ports; `required`) restricts each instance with the kernel's Landlock
  LSM: it starts through the new `/usr/libexec/mcp-gateway/mcp-landlock`,
  which restricts itself (and a base: the system's programs and
  configuration, a few devices, private temporary directories,
  credentials), scopes signals and abstract unix sockets to the
  instance, and executes the server. It binds root too and stacks with
  SELinux and the sandbox. The shipped `fs` reaches its user's home and
  nothing else of `/home`, so another user's world-readable files are
  out of reach; `gateway-docs` reads only the documentation; `exec`
  reads the system and its state. Without Landlock in the kernel,
  instances run as before and the doctor warns (new check `landlock`);
  `required: true` refuses to start instead.
- The gateway's own programs restrict themselves with Landlock at
  startup, whatever starts them (step 30, stage B): `mcp-server-fs` to
  its `--root` directories, `mcp-server-exec` to the trees its commands
  name (the system read, their programs executed, the paths in `dir`
  and `argv` written, or read for `read_only` commands), and
  `mcp-http-connector` and `mcp-oauth-helper` to their credentials, the
  CA certificates and the TCP ports of their server or proxy. A command
  file's new `landlock` key (`read`, `write`, `exec`) widens the trees
  for its commands. The journal line at start says what was applied.
- `mcp-gateway-admin inspect` runs a server started by command, or a
  registered one with `--exec`, under Landlock (step 30, stage C): the
  system read-only, a directory of its own (removed afterwards) as its
  home and `TMPDIR`, its program and the paths on its command line
  readable and executable, no TCP. `--home` gives it your home,
  `--network` TCP, `--allow DIR` another tree. It needs
  `/usr/libexec/mcp-gateway/mcp-landlock` (package mcp-gateway).
- Diagnosis of Landlock (step 30, stage D): the doctor's `landlock`
  check tells a kernel built without Landlock from one that has it but
  not in its `lsm=` list, and names per server what the kernel leaves
  out of its rules (`required` rules it cannot apply in full fail). A
  server that does not start, runs restricted and was denied nothing by
  SELinux gets `landlock NAME`: Landlock is the likely cause, since its
  refusals leave no audit record. Cockpit shows "Landlock" among a
  server's facts and adds the hint under an instance's log that says
  "permission denied"; `GET /v1/servers` has `landlock`.
- The setup packages' definitions restrict their instances with
  Landlock (step 30): `systemd` reads the system's configuration and
  programs, the logs and the journal, `/run/systemd` and man's cache
  (`get_file` reads within these trees only); `firewalld` the
  configuration and programs; the unprivileged `zypp` also the
  repositories' caches and zypp's state. snapper, the
  privileged zypp and suseconnect have none (see the notes in their
  definitions).
- `mcp-gateway-admin profile` drafts the definition's `landlock` (step
  30, stage D): it samples the files, working directories and mapped
  programs of the instance's processes during the run, adds the paths
  of its SELinux denials, and keeps the trees beyond the base; the
  report lists them. The run goes without the definition's own
  `landlock`; `--verify` with the drafted definition runs under it.

### Changed

- The gateway's warning in development mode (`supervisor.mode: exec`)
  now reads "backends run as child processes without systemd's sandbox
  and SELinux, under their landlock only": definitions' `landlock`
  applies in that mode too.

## v0.17.1 — 2026-10-08

The gateway's own file and command servers tell agents how to use them,
and `gateway_capabilities` shows each user the instructions of their own
`fs`: in 0.17.0 it showed those of the shared discovery instance,
"Files below /". Upgrading from 0.17.0 needs no changes. After the
update, restart the gateway (`systemctl restart mcp-gateway.service`);
running `fs` and `exec` instances get the new texts when they next
start. A copy of the `exec` definition in
`/etc/mcp-gateway/servers.d/exec.yaml` keeps working, without the new
`--instructions` text; copy the shipped one
(`/usr/share/mcp-gateway/servers.d/exec.yaml`) again to get it.

### Changed

- `mcp-server-fs` tells agents how to use it: its instructions say which
  tool to use for what (search before reading whole files, then read the
  lines with `read_text_file`), that nothing outside its roots can be
  reached, and the limits of one call (read, write, entries), which the
  tool descriptions repeat.
- `mcp-server-exec` says what each tool runs and within which limits:
  after the administrator's description, a line from the definition
  ("Runs: /usr/bin/rpm -q {package}. Ends after 1 min; output … up to
  1 MiB."); tools have a title, `idempotentHint` when read-only, and an
  `outputSchema` for their structured result. Its instructions list the
  commands and say there are no others. A new `--instructions` option
  adds what the definition knows; the shipped one says the commands run
  as the user, without network, confined by SELinux.

### Fixed

- `gateway_capabilities` showed, for a server whose command names the
  user (`fs`: `--root ${HOME}`), the instructions of the shared discovery
  instance, which runs with the home `/`: "Files below /". It now asks
  the user's own instance, as it does for servers without shared
  discovery, which before had no instructions there at all.

## v0.17.0 — 2026-10-08

Agents learn what the user may do instead of finding out by trying.
Tool descriptions say what the user's roles allow (argument limits,
approvals) and carry the administrator's notes (`tool_notes`); denials
say which argument is outside the roles and where to look instead; and
on the aggregated endpoint the gateway's own tool `gateway_capabilities`
lists, per server, its instructions and its tools with those limits.
The `systemd` setup package notes the time format `list_log` takes,
and `mcp-gateway-admin inspect` suggests notes for arguments a server's
schema leaves unclear.

Upgrading from 0.16.x needs no changes to `gateway.yaml`, server
definitions or role data. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- **A new tool on the aggregated endpoint.** `gateway_capabilities` is
  listed for every principal holding a permission that is not a deny
  and needs no approval; agents that count or allow-list tools see one
  more. Policy decides on it as on any tool (`resource.builtin`).
- **A custom policy** (chapter 12, approaches B and C) gets none of
  this until it adds it: without `data.mcp.filter.hints` the
  descriptions have no "According to your roles" line, without a rule
  allowing `resource.builtin` the capabilities tool is hidden, and its
  own denial reasons stay as they are. The input contract stays at
  version 1; `resource.builtin` is a new field.
- **Denial texts changed.** Reasons that start with "no matching
  permission" keep that start; anything matching the whole text (log
  filters, scripts) needs a look.
- **A copied `systemd` definition** in
  `/etc/mcp-gateway/servers.d/systemd.yaml` replaces the package's and
  has no `tool_notes`; copy them from
  `/usr/share/mcp-gateway/servers.d/systemd.yaml`.
- **Going back to 0.16** refuses server definitions with `tool_notes`
  (an unknown key); remove them first.

### Changed

- The `systemd` setup package's definition has a tool note for
  `list_log`: `from` and `to` are RFC 3339 times with a time zone;
  relative times and other formats are refused. Agents no longer guess
  "-1h" or "2026-10-07 11:00:00". A definition of your own in
  `/etc/mcp-gateway/servers.d` replaces the package's: copy the note.
- Denials say why and what instead (roadmap step 29, part 2). A call a
  role allows, but not with these arguments, is denied with "no matching
  permission: the arguments are outside what your roles allow (path:
  ^/home/alice/)" (the patterns of each such permission; the values sent
  are not repeated). An `arg_constraints` obligation names the pattern
  too ("argument "path" violates a constraint: it must match ^/srv/").
  A denied call that names the gateway's own files through another
  server adds where to look instead: the `gateway-admin` server's
  `show_config`, or `gateway-docs` for the documentation. Reasons that
  start with "no matching permission" keep that start.

### Added

- `mcp-gateway-admin inspect` suggests tool notes: it lists string
  arguments that look like times but whose schema does not say the
  format (a Go `time.Time` has the schema `{"type": "string"}` and
  accepts RFC 3339 only), and string arguments without a description,
  with a draft note to complete; the draft definition of `--out` has
  them as comments. For a `--server`, it marks the tools that have a
  note already and lists notes for tools the server does not offer.
  Only the schemas are read; no tool is called.
- Agents on the aggregated endpoint are told what the user may do
  (roadmap step 29, part 3). The gateway's own tool
  `gateway_capabilities` returns, per server, its instructions and its
  tools with the limits of the user's roles, and where the gateway's
  configuration and documentation are; the instructions point to it.
  Policy decides on it as on any tool (`resource.builtin`, the shipped
  `mcp/builtin.rego`): everyone holding a role gets it. A custom policy without such a rule hides it.
- Tool descriptions tell the agent what the user's roles allow (roadmap
  step 29, part 1). In `tools/list`, a tool limited by the user's roles
  gets a line such as "[mcp-gateway] According to your roles, calls need
  path starting with /home/alice/. Each call needs a human approval, out
  of band …", from the shipped policy's new `data.mcp.filter.hints` and
  the same role data the decisions use. Agents pick a call their roles
  allow instead of finding out by trying; every call is still decided.
  A custom `mcp/filter.rego` without `hints` gives no such lines.
- `tool_notes` in a server definition: the administrator's notes on
  tools (up to 500 characters each), added to their descriptions, for
  what the server's own description does not say (an argument's format,
  for example). The doctor warns about a note for a tool the server does
  not offer.

## v0.16.2 — 2026-10-07

Agents find the gateway's configuration: `show_config` of the
`gateway-admin` server now also shows the exec servers' command files,
and the file server and the documentation tell agents to ask
`gateway-admin` for the gateway's configuration. Upgrading from 0.16.1
needs no changes. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`). A copy of the `fs`
definition in `/etc/mcp-gateway/servers.d` keeps its old command line;
copy the shipped one again
(`/usr/share/mcp-gateway/servers.d/fs-demo.yaml`) for the new
instructions.

### Changed

- `show_config` of the `gateway-admin` server also lists and shows the
  exec servers' command files (`/etc/mcp-gateway/exec.d/*.yaml`, or
  what an exec definition names with `--commands`), with secrets masked
  as in the other files. Agents had no tool that read them.
- The file server's shipped definition (`fs`) tells agents that the
  gateway's configuration is not among its files and that the
  `gateway-admin` server shows it; the documentation index
  (`docs/README.md`) says which server answers which question about the
  gateway, and which do not reach its files.

## v0.16.1 — 2026-10-07

Fixes for the systemd server's program label, the doctor's hints and
its scope with `--server`, and the health check agents run through the
`gateway-admin` server. Upgrading from 0.16.0 needs no changes. After
the update, restart the gateway (`systemctl restart
mcp-gateway.service`); the SELinux module is updated with the package,
and `/usr/bin/mcp-server-systemd` gets its label at the next relabel
(`restorecon -v /usr/bin/mcp-server-systemd`, on a transactional system
`transactional-update run restorecon -v /usr/bin/mcp-server-systemd`
and a reboot). The README, the user guide and the package description
now say that the gateway serves servers that speak Streamable HTTP as
well as stdio.

### Fixed

- The SELinux policy labels `/usr/bin/mcp-server-systemd` as the
  systemd server's program (`mcpsrv_systemd_exec_t`), as it does
  `/usr/bin/systemd-mcp`: the package `mcp-server-systemd` installs the
  program under both names. As hard links they share one label, and a
  relabel of the second name (`restorecon`, a full relabel) set it to
  `bin_t`, after which the shipped `systemd` server could not start.
- The doctor's check of a server's program names the domain when the
  program is labeled as another server's: a definition with the systemd
  program and `selinux_type: mcpsrv_generic_t` (or none, a definition
  written by hand) now gets "set selinux_type: mcpsrv_systemd_t" instead
  of "relabel it: restorecon", which would have let the program start
  in the generic domain without the system bus.
- The doctor run through the `gateway-admin` server (an agent's health
  check) reads snapper's configs for its snapper check: the
  `mcpsrv_admin_t` domain was denied `/etc/snapper/configs`
  (`snapperd_conf_t`), so the check was skipped and each run left a
  denial ("SELinux mcpsrv_admin_t: … snapperd_conf_t:dir { read }").
- `mcp-gateway-admin doctor --server NAME` (and the `doctor` tool of the
  `gateway-admin` server with `server`) checks only that server: the
  gateway's own checks (services, state files, policy, TLS, firewall,
  principals, approver groups) are left out, the configuration and the
  role data are shown only when they fail, SELinux denials only of the
  server's domain, and program labels only of its program and helpers.

## v0.16.0 — 2026-10-07

Agents look things up in the gateway's documentation for a small part
of the tokens it cost before. The file server, and with it the
`gateway-docs` server, searches text (`search_text`), reads a range of
lines (`read_text_file` with `offset` and `limit`) and lists a Markdown
file's headings with their line numbers (`outline_file`). The
`gateway-docs` instructions tell agents to search first, or read the
outline for a broad question, and then read only the section they need:
a lookup costs a few thousand tokens instead of whole chapters, or
about 40,000 for `architecture.md`.

Upgrading from 0.15.x needs no changes to `gateway.yaml`, server
definitions or role data. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- **New tools, so roles must allow them.** The shipped roles
  `gateway-docs-reader` and `viewer` allow every tool of `gateway-docs`.
  For `fs`, an installed `/etc/mcp-gateway/policy/rbac/data.json` is kept
  on update: add `{"server": "fs", "tool": "search_text"}` and
  `{"server": "fs", "tool": "outline_file"}` to the roles that should
  have them. Roles written as `read_*` do not gain them.
- **A copied `gateway-docs` definition** in
  `/etc/mcp-gateway/servers.d/gateway-docs.yaml` keeps its old
  instructions; copy the shipped one again
  (`/usr/share/mcp-gateway/servers.d/gateway-docs.yaml`) to get the new
  ones.

### Added

- The file server lists a Markdown file's headings: `outline_file`
  returns each heading with its line number and the lines and bytes of
  its section (`maxLevel` to leave out deeper ones; headings in fenced
  code are not headings). For a broad question without a precise term
  to search for, an agent reads the outline (under 1,000 tokens for
  `architecture.md`) and then the one section with `read_text_file`
  (`offset`, `limit`); the `gateway-docs` instructions say so (roadmap
  step 28). `outline_file` is a new tool: the shipped roles
  `gateway-docs-reader` and `viewer` allow it for `gateway-docs`, and the
  shipped role data's `developer` for `fs`. An installed
  `/etc/mcp-gateway/policy/rbac/data.json` is kept on update; to let
  users outline their files with `fs`, add
  `{"server": "fs", "tool": "outline_file"}` to their role.
- The file server (`mcp-server-fs`, and with it `gateway-docs`) finds
  text: `search_text` returns the matching lines below a path or in one
  file, with file, line number and context, capped (`maxResults`,
  `--max-read`). `read_text_file` reads a range of lines (`offset`,
  `limit`) and says which lines of how many it returned. The
  `gateway-docs` instructions tell agents to search first and read only
  around a match, so looking something up in the documentation costs a
  few thousand tokens instead of whole files (roadmap step 27).
  `search_text` is a new tool: the shipped roles `gateway-docs-reader`
  and `viewer` allow it for `gateway-docs`, and the shipped role data's
  `developer` for `fs`. An installed `/etc/mcp-gateway/policy/rbac/data.json`
  is kept on update; to let users search their files with `fs`, add
  `{"server": "fs", "tool": "search_text"}` to their role.

## v0.15.1 — 2026-10-07

A fix for the health check agents run through the `gateway-admin`
server. Upgrading from 0.15.0 needs no changes; restart the gateway
after the update (`systemctl restart mcp-gateway.service`), so that the
next `gateway-admin` instance runs the new program.

### Fixed

- The doctor run through the `gateway-admin` server (an agent's health
  check) now compares the programs' SELinux labels with the policy's:
  it looked for `matchpathcon` and `restorecon` only in the server's
  `PATH`, which has no `/usr/sbin`, and reported "install selinux-tools"
  although the package was installed. It now looks in `/usr/sbin` and
  `/sbin` too, likewise for `ausearch` (SELinux denials from the audit
  log instead of the journal) and `semanage`, and says why when the
  tools cannot be run. The SELinux package recommends `selinux-tools`.

## v0.15.0 — 2026-10-06

Token scopes can now narrow what a remote user's roles allow. An
optional `scopes` map in the role data gives each OAuth scope a ceiling
(roles, permissions, or unlimited); a request needs the user's roles
and the ceiling of one of the token's scopes. Outside it, the request is
denied, and over HTTPS answered with an `insufficient_scope` challenge
so that agents that support it ask the user for the wider scope.
Cockpit and `mcp-gateway-admin setup http --token` show the ceilings,
and the user guide shows how to set up scopes and roles in Keycloak.
Kit's approvals wait up to `approval_timeout` on every protocol version
(the cap of 0.14.1, and rounds that wait until decided).

Upgrading from 0.14.x needs no changes to `gateway.yaml`, server
definitions or role data: without a `scopes` map nothing is narrowed.
After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- **Ceilings apply to remote users only.** Local users (Unix socket)
  are never limited, and a token with none of the map's scopes is not
  limited unless the map has a `default`.
- **Streamed responses over HTTPS** (SSE) now send their headers with
  the first message, or after 2 s, instead of at once, so that a
  request outside the ceiling can still be answered with `403`.
- **New settings,** optional with defaults:
  - `agents.no_request_timeout` (`[kit]`);
  - `agents.max_version` (`{kit: "2025-11-25"}`), already in 0.14.1.
- **Policy input and decision:** `principal.scopes` (a remote
  principal's token scopes); a denial outside the ceiling carries
  `outside_scopes` and `required_scopes`. Custom policy can use them
  (chapter 12).

### Added

- `agents.no_request_timeout` names clients without a request timeout
  of their own (default `[kit]`): on MCP 2026-07-28 a round of an
  approval or a sign-in waits for them until it is decided, up to
  `approval_timeout`, instead of `approvals.retry_wait`. So Kit's
  approvals wait as long without the version cap as with it (roadmap
  step 26).

- Token scopes as a ceiling (D17): the optional `scopes` map in the role
  data limits what a token's scopes let remote principals do; the roles
  decide within it. A request outside it is denied (never asked) with
  `outside_scopes` and `required_scopes` in the decision, lists hide it,
  and the audit trail records the token's scopes. The policy input
  carries `principal.scopes`. Over HTTPS such a request is answered
  with `403` and an `insufficient_scope` challenge for the first of
  the scopes that would allow it, so that agents that support it step
  up; the denial's text names those scopes. Cockpit's Policy tab lists
  the ceilings next to the roles, and `mcp-gateway-admin setup http
  --token` shows a token's scopes and the ceiling they set (new flag
  `--policy-data`). The user guide shows Keycloak client scopes for the
  ceiling, and roles assigned in Keycloak through `http.groups_claim`.

## v0.14.1 — 2026-10-06

A fix for Kit's approvals. Upgrading from 0.14.0 needs no changes: the
cap for Kit is the default, also with a `gateway.yaml` kept from 0.14.0.
Restart the gateway after the update
(`systemctl restart mcp-gateway.service`).

### Fixed

- Kit's approvals wait up to `approval_timeout` again (a regression of
  0.14): mcp-go 1.1 gives up on a call after three answers in a row
  that ask for nothing, so on MCP 2026-07-28 an approval ended for Kit
  after about 75 s. The new setting `agents.max_version` caps the MCP
  version per client name (`clientInfo`); as shipped, Kit is capped at
  2025-11-25 and uses the handshake, with a session, as before 0.14.
  `{}` caps no client. The name chooses the protocol, never what is
  allowed.

## v0.14.0 — 2026-10-06

The gateway speaks MCP 2026-07-28 on both sides. Servers that dropped
the `initialize` handshake can be registered, started and reached with
`url`, and keep working with every agent. Agents of 2026-07-28 are
served without a session, beside the agents of earlier versions on the
same endpoints:
- approvals, sign-ins and what a server asks the user for become multi
  round-trip requests, so no call has to outlast an agent's timeout;
- list changes come on a subscription stream the agent opens;
- what a session held belongs to the user.

The Python SDK 2.3, mcp-go 1.1 (Kit) and the TypeScript SDK 2.3 are
tested on 2026-07-28 in CI; the TypeScript SDK 1.x (Claude Code) keeps
the handshake.

Upgrading from 0.13.x needs no changes to `gateway.yaml`, server
definitions or role data. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- **Agents that use 2026-07-28 now:** the Python SDK 2.x and mcp-go 1.1,
  and with it Kit. They used to fall back to the handshake. Without a
  session:
  - "session" grants are not offered to them; offer a duration
    (`approval_scopes`) where they need one;
  - servers with `isolation: session` give them one instance per user;
  - list changes reach them only on a `subscriptions/listen` stream they
    open (Kit opens none, as it acted on no `list_changed` before);
  - log messages reach them only for requests that ask for them.
- **Kit approvals:** an approval out of band or on the approval page
  ends for Kit after about 75 s, since mcp-go gives up after three rounds
  without input. Raise `approvals.retry_wait` (25 s) if Kit users need
  longer, for example to 40 s for two minutes; keep it below 60 s.
- **New settings,** all optional with defaults:
  - `http.list_ttl` (1 min);
  - `approvals.retry_wait` (25 s);
  - `pseudonymize.vault_idle` (1 h);
  - `limits.requests_per_principal` (64);
  - `limits.streams_per_principal` (16).
- **Policy input:** for a 2026-07-28 request, `context.protocol_version`
  is `2026-07-28` and the principal has no `session_id`. Custom policy
  that keys on the session needs another key for those requests.
- **`client` permissions** match the request's method
  (`sampling/createMessage`, `elicitation/create`, `roots/list`), as the
  role data schema now says too. Permissions written with the action
  names the documentation showed before (`sampling.create`, …) matched
  nothing and need the method names.
- **Servers** that keep the handshake are initialized with MCP
  2025-11-25. A server that exits on the `server/discover` probe is
  started again and initialized.

### Added

- Agents of MCP 2026-07-28 are served, on the socket and over HTTPS,
  beside agents of earlier versions on the same endpoints. They need
  no `initialize` and no session: every request carries the protocol
  version and the client's capabilities, and the gateway checks the
  2026-07-28 headers against the body. `server/discover` tells what an
  endpoint offers, and lists and reads carry `ttlMs` (`http.list_ttl`,
  1 min; 0 for a while after a policy or definition change) and
  `cacheScope: private`. Errors follow the version.
  - Approvals, sign-ins and what a modern server asks the user for are
    multi round-trip requests. The call is answered at once with the
    form, the approval page or the sign-in link to show, and the
    agent's SDK calls again with the answer. Retries wait for a decision
    up to `approvals.retry_wait` (25 s, new), so no round trip outlasts
    the agents' timeouts. The gateway's `requestState` is sealed and
    bound to the user, the call and 30 minutes.
  - List changes and resource updates come on a `subscriptions/listen`
    stream the agent opens. Subscribed resources are decided by policy
    (`resources.subscribe`).
  - Log messages go only to requests that ask for them.
  - What a session held belongs to the user:
    - pseudonyms per user and endpoint, dropped after
      `pseudonymize.vault_idle` (1 h, new);
    - limits on requests in flight and subscription streams per user
      (`limits.requests_per_principal`, 64; `limits.streams_per_principal`,
      16);
    - no "session" grants;
    - one instance per user for servers marked `isolation: session`.
  - The Python SDK 2.3 and mcp-go 1.1 (Kit) use 2026-07-28 with the
    gateway from now on, as does the TypeScript SDK 2.3 when it is asked
    to negotiate. The client suite runs all three. mcp-go gives up on a
    call after three rounds without input (about 75 s); raise
    `approvals.retry_wait` for longer approvals by Kit users.
- Servers of MCP 2026-07-28, which have no `initialize` handshake, can
  be registered, started as programs or reached with `url`.
  The gateway probes a definition's first instance with
  `server/discover` and uses a modern server without the handshake, with
  the protocol version and its identity in every request, the log level
  per request and the server's subscription stream for list changes and
  subscribed resources; agents see no difference. Other servers are
  initialized as before, now with MCP 2025-11-25; one that exits on the
  probe is started again and initialized. `mcp-gateway-admin inspect`
  and the doctor probe the same way. To a modern server with `url` the
  connector posts each request without a session and with the headers
  of the 2026-07-28 transport (`MCP-Protocol-Version`, `Mcp-Method`,
  `Mcp-Name`, `Mcp-Param-…` for parameters a tool marks with
  `x-mcp-header`), leaves out tools whose marks are invalid, retries
  once after a header mismatch, relays the server's errors, and cancels
  a call by closing its stream. A server unavailable when probed is
  probed again at its next start instead of being taken for an earlier
  version.
- A modern server that asks the client for input (a form, sampling,
  roots) gets it: the gateway asks the agent over its session, each
  request decided by policy as a legacy server's request is, and calls
  the server again with the answers; the agent sees one call. A refused
  elicitation is declined, a refused sampling or roots request ends the
  call; at most 8 rounds per call. Modern servers are told the
  capabilities the agent declared and policy lets them use.
- Signing in to a server checks that the authorization response comes
  from the authorization server the user was sent to (`iss`, RFC 9207,
  as MCP 2026-07-28 asks) before its code is used, and the gateway
  registers itself with `application_type` (`web`, or `native` for a
  gateway URL on the local host); the client ID metadata document names
  it too.
- CI tests the gateway with servers of MCP 2026-07-28 built with the
  official Go, Python and TypeScript SDKs, over stdio and HTTP: calls,
  a form the server asks for with a multi round-trip result, and a
  parameter mirrored into a header (`test/servers`).

### Fixed

- The user guide (chapters 6 and 13) and the role data schema named
  `client` permission patterns by the policy action
  (`sampling.create`, `elicitation.create`, `roots.list`); they match
  the request's method (`sampling/createMessage`, `elicitation/create`,
  `roots/list`), so a permission written as documented matched nothing
  and the server's request was refused. Permissions written that way
  need the method names.

## v0.13.0 — 2026-10-05

Signing in to servers lasts and works with every client, and remote
access is set up in one command. An instance of a server with `sign_in`
now outlives its access token: the gateway hands the running connector a
renewed one when the server refuses it, so calls go on in the same
session instead of the instance ending every hour. Clients without URL
elicitation get a short sign-in link the agent can show, so remote users
without a local account can sign in too. `mcp-gateway-admin setup http`
writes the `http` block from the public URL and the issuer and checks
the whole chain, the identity provider and a token included; the doctor
checks the listener's certificate and firewall. Connecting no longer
starts every server, and a release holds nothing but sources.

Upgrading from 0.12.x needs no changes to `gateway.yaml`, server
definitions or role data. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- Instances of servers with `sign_in` no longer get `RuntimeMaxSec=`
  from the token's expiry; they end when idle, like any other instance.
- The SELinux policy lets the gateway fetch the identity provider's
  keys on port 8080 (`http_cache_port_t`). A `semanage port -m -t
  http_port_t -p tcp 8080` made as a workaround can be undone with
  `semanage port -d -p tcp 8080` if nothing else needs it.
- `mcp-gateway-admin doctor` has two new checks, `tls` and `firewall`,
  and warns about a polkit `readlog` rule only for systemd-mcp before
  0.3.5.
- From 0.13.0 on, releases are published as full releases; only tags
  such as `v1.0.0-rc1` are pre-releases.

### Added

- `mcp-gateway-admin doctor` checks the HTTP listener's certificate and
  key (`tls`: they load, the gateway's account and SELinux domain can
  read them, the certificate names the host of `http.audience` and has
  not expired) and whether firewalld lets its port in (`firewall`). A
  key the gateway cannot read keeps it from starting although
  `mcp-gateway --check` passes; a closed port makes remote clients see
  "connection refused" while the gateway works on the host.
- An instance of a server with `sign_in` outlives its access token: when
  the server refuses it (401), the connector gets a renewed one from the
  gateway and the call goes on, in the same session with the server.
  Before, the instance ended at the token's expiry (typically hourly)
  and the next call started a new one, with a new session.
- Signing in to a server with `sign_in` works with clients without URL
  elicitation: the call ends at once with a short link to the gateway
  (`<origin>/oauth/start/…`) for the agent to show, instead of waiting
  up to `sign_in.timeout` while the user looked for the link in Cockpit.
  Remote users without a local account can now sign in with such
  clients. The page after signing in names the server and the user.
- `mcp-gateway-admin setup http` sets up remote access and checks it
  end to end: from the public URL and the identity provider's issuer it
  fills in the `http` block of `gateway.yaml` (with `-write`; it keeps
  the other keys and the comments), then checks the identity provider's
  metadata and keys as the gateway fetches them, the certificate, the
  SELinux labels of the listener's and the identity provider's ports,
  firewalld and the listener as a client reaches it. With `-token`, it
  shows whom a token makes the principal and with which groups, or why
  the gateway refuses it (for Keycloak: the Audience and Group
  Membership mappers).

### Changed

- `mcp-gateway-admin doctor` warns about a polkit rule without
  `com.suse.gatekeeper.readlog` only when the systemd server reports a
  version of systemd-mcp before 0.3.5 (or the doctor did not start it),
  and notes that the rule's `readlog` is no longer needed with 0.3.5 or
  later.
- CI and `tools/check-release` refuse a tree that holds a binary file
  (a program) or a file of more than 1 MiB, naming each
  (`tools/check-tree`): 0.12.0 and 0.12.1 shipped two programs built in
  the top directory, which are gone.

### Fixed

- The gateway's SELinux domain may fetch the identity provider's keys
  from a port labeled `http_cache_port_t` (8080, Keycloak's default):
  with an issuer on such a port, the gateway refused every token.
- Listing resources (`resources/list`, which clients such as Kit send
  when they connect) starts the principal's instance only of servers
  with `discovery: shared` that offer resources, as their discovery
  instance tells; before, connecting started the principal's instance of
  every server.

## v0.12.4 — 2026-10-05

A fix for clients that list resources when they connect. Upgrading from
0.12.x needs no changes.

### Fixed

- Listing resources (`resources/list`, which clients such as Kit send
  when they connect) starts the principal's instance only of servers
  with `discovery: shared` that offer resources, as their discovery
  instance tells; before, connecting started the principal's instance of
  every server.
- The source tarball no longer holds two programs (`mcp-gateway`,
  `mcp-http-connector`) built in the top directory and committed by
  mistake in 0.12.0; the package never used them.

## v0.12.3 — 2026-10-05

Two checks for the HTTPS listener in `mcp-gateway-admin doctor`.
Upgrading from 0.12.x needs no changes.

### Added

- `mcp-gateway-admin doctor` checks the HTTP listener's certificate and
  key (`tls`: they load, the gateway's account and SELinux domain can
  read them, the certificate names the host of `http.audience` and has
  not expired) and whether firewalld lets its port in (`firewall`). A
  key the gateway cannot read keeps it from starting although
  `mcp-gateway --check` passes; a closed port makes remote clients see
  "connection refused" while the gateway works on the host. The user
  guide's `semanage port` lines fall back to `-m` where the policy
  already labels the port.

## v0.12.2 — 2026-10-04

A fix for servers with `sign_in`. Upgrading from 0.12.x needs no
changes; restart the gateway after the update (`systemctl restart
mcp-gateway.service`). At that start it deletes the tokens kept for
servers that no longer have `sign_in` or a definition (tokens kept by
0.12.0 and 0.12.1 do not record the server's `url`, so a `url` changed
before the update is not noticed).

### Fixed

- Sign-ins no longer outlive their server's definition: removing it, its
  `sign_in`, or changing its `url` deletes the principals' tokens and
  revokes them at the authorization server, also for changes made while
  the gateway was not running. Before, they stayed in the token store,
  and discovered metadata was used for up to an hour after a change.
- `DELETE /v1/sign-ins/{server}` answers how many sign-ins the
  authorization server revoked (`revoked`), and Cockpit says when the
  tokens were only deleted; `GET /v1/sign-ins` names each sign-in's
  `resource`.

## v0.12.1 — 2026-10-04

A fix for the systemd setup with systemd-mcp 0.3.4. Upgrading from
0.12.0 needs no changes; the updated `mcp-gateway-profile-systemd`
brings the new polkit rule, which polkit reads at once, and running
`systemd` instances work from their next call.

### Fixed

- systemd-mcp 0.3.4 checks every read (`list_loaded_units`, `list_log`,
  `get_file`, …) with polkit as `com.suse.gatekeeper.readlog`, which the
  setup's rule did not allow: all reads failed with "calling method was
  canceled by user". The rule of `mcp-gateway-profile-systemd` now
  allows that action for `mcp-sysmgmt`, and `mcp-gateway-admin doctor`
  warns when polkit knows the action but no rule for the server's
  account allows it (user guide, chapter 13).

## v0.12.0 — 2026-10-04

Each user signs in to MCP servers with their own account, servers are
reached through a proxy, and policy changes reach agents at once. A
server defined with `url` may have each user sign in to it (OAuth 2.1
with PKCE): the gateway keeps their tokens, encrypted, and hands each
instance its user's access token, while every request to the
authorization server is made by a confined helper that reaches only
that host; the agent never sees a token. Such servers may also be
reached through an HTTP proxy. Local policy is watched, so agents see a
role change when it is saved. Releases check themselves before anything
is published.

Upgrading from 0.11.x needs no changes to `gateway.yaml`, server
definitions or role data. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- Saving role data or custom policy reaches agents within a second
  (they are told to list their tools again), not after
  `policy.watch_interval`; policy from a bundle server is still polled.
  Where a directory cannot be watched, the journal says "policy changes
  in a directory are noticed by polling only".
- `sign_in` needs the HTTP listener (`http.listen`, `http.audience`),
  reachable from the users' browsers: authorization servers send users
  back to `<origin of http.audience>/oauth/callback`. Without it, the
  gateway refuses such a definition.
- Policy that replaces the shipped logic (chapter 12) decides the tool
  `sign_in`, which the input marks `"resource": {"sign_in": true}`, and
  answers `data.mcp.approvals.manage_sign_in` for who may see and end
  sign-ins; without that rule only root may. The shipped policy covers
  `sign_in` wherever a permission names any tool of the server.
- New state: `/var/lib/mcp-gateway/tokens` (users' tokens and their key,
  made on the first sign-in; back it up with the rest, and keep the key
  with the tokens) and `/run/mcp-gateway/credentials` (tmpfiles). The
  SELinux module adds `mcpsrv_oauth_t`, `mcpgw_token_t` and
  `mcpgw_cred_run_t`, and lets servers defined with `url` connect to
  proxy ports (3128, 8080); each instance still reaches only its
  server's, or its proxy's, addresses.

### Added

- Releases check themselves: `tools/check-release vX.Y.Z` tells whether
  a release branch is ready to be tagged (the spec's `Version`, the first
  CHANGELOG.md section, `_service`); the Release workflow refuses a tag
  that fails it before building anything, and verifies the published
  files against `SHA256SUMS` and `git archive` of the tag.

- A server defined with an `https://` `url` may name an HTTP proxy
  (`proxy`, with `proxy_headers` for its credentials from
  `credentials`): the connector tunnels through it (`CONNECT`), TLS
  still ends at the server, and the instance may reach the proxy's
  addresses only. SELinux lets `mcpsrv_http_t` connect to the usual
  proxy ports (3128, 8080). No proxy is taken from the environment
  (user guide, chapter 4, Through a proxy).

- Each user signs in to a server with their own account there: with
  `sign_in` in a definition with `url`, a user who has not signed in
  sees one tool, `sign_in`; calling it (or any of the server's tools)
  sends them to the server's authorization server (OAuth 2.1 with PKCE)
  through a URL elicitation, or the Cockpit page, and back to the
  gateway's callback on its HTTP listener. The gateway keeps the
  tokens, encrypted, in `/var/lib/mcp-gateway/tokens`, renews them, and
  hands each instance its user's access token as a systemd credential;
  the agent never sees a token. Every request to the authorization
  server is made by the new `mcp-oauth-helper` in its own domain
  (`mcpsrv_oauth_t`), which reaches only that host. Users sign out, and
  administrators revoke sign-ins, in Cockpit or through the control API
  (`GET /v1/sign-ins`, `DELETE /v1/sign-ins/{server}`); sign-ins,
  refreshes and sign-outs are audited (user guide, chapter 4, Signing in
  for each user; architecture, decision D16).

### Changed

- Policy changes reach agents at once: the gateway watches the local
  policy trees (role data, shipped and custom rules) with inotify and
  checks OPA right after a change, instead of within
  `policy.watch_interval`. Policy from a bundle server is still checked
  every `policy.watch_interval`.

## v0.11.0 — 2026-10-04

MCP servers that speak HTTP, and a gateway that reacts at once and says
what to do. A server definition may give `url` instead of `command`:
its calls go through the same policy, approvals and audit, each
principal's instance is a confined connector that reaches only the
server's addresses, and the gateway itself makes no outbound
connection. Changes to the configuration take effect when the files are
written. The doctor warns only about what an administrator can change,
names the change, has a stable output for monitoring, and shows its
summary in Cockpit. Approval mail finds primary-group members of
approver groups also where the user database does not enumerate users.
It also carries the fix of 0.10.1 (servers read their credentials).

Upgrading from 0.10.x needs no changes to `gateway.yaml`, server
definitions or role data. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- Saving `gateway.yaml` or a server definition takes effect within a
  fraction of a second, not after `policy.watch_interval`. Check a file
  with `mcp-gateway --check` before putting it in place, or write it
  under another name and rename it; a file that does not load still
  changes nothing and is reported. Where a directory cannot be watched,
  the journal says "changes in a directory are noticed by polling only"
  and the old interval applies.
- `mcp-gateway-admin doctor` reports some former warnings as `OK` with
  a note: polkit for servers that do not act through polkit, a
  privileged server on a transactional system; missing role data
  (policy from a bundle) is skipped. Monitoring that counts `WARN`
  lines sees fewer. The exit status is unchanged; `--strict` adds 3 for
  warnings, and `--json` results get `id` and `subject` (user guide,
  chapter 11), which are the fields to match on from now on.
- The state directory has a new file, `principals.json` (the local users
  who used the gateway, for approval mail); back it up with the rest.
- A server defined with `url` needs `https://` (`http://` only to the
  local host), reaches its server on HTTP ports unless
  `setsebool -P mcpsrv_http_connect_any on`, and does not use a proxy.
  Secrets for its headers come from `credentials` (user guide, chapter
  4, "Servers that speak HTTP").

### Added

- MCP servers that speak Streamable HTTP: a definition gives `url`
  (`https://…`, `http://` only to the local host) instead of `command`,
  and `headers`, whose `${CREDENTIAL:name}` come from `credentials`. The
  calls go through the same policy, approvals, audit and limits. Each
  principal's instance is `mcp-http-connector` (in the main package),
  run by systemd as a dynamic user in the new SELinux domain
  `mcpsrv_http_t`, which may reach the server's addresses only
  (resolved by the gateway, `IPAddressAllow=`) on HTTP ports (any port
  with the boolean `mcpsrv_http_connect_any`). The gateway makes no
  outbound connection, and secrets reach only the connector (user
  guide, chapter 4, "Servers that speak HTTP").
- `mcp-gateway-admin doctor --strict` exits 3 when a check warned and
  none failed (the exit status stays 1 for a failure and 0 otherwise).
  With `--json`, each result has an `id` and a `subject` that stay the
  same across releases, for monitoring (user guide, chapter 11).
- Cockpit's Servers tab shows the self-check's counts and lists its
  warnings and failures with what to do (`mcp-gateway-admin doctor
  --no-start`, as root with administrative access), when the page opens
  and with **Run self-check**.

### Changed

- Approval mail to an approver group also reaches the users whose
  primary group it is where NSS does not enumerate users (SSSD, LDAP
  without `enumerate = true`): the gateway remembers the local users
  who connect or use Cockpit's pages (`principals.json` in `state_dir`)
  and looks them up by name. With mail on, the doctor warns about an
  approver group in which it finds nobody, or that does not exist.
- Changes to `gateway.yaml`, the server definitions, the TLS certificate
  and key and the SMTP password file take effect when the file is
  written (inotify), not within `policy.watch_interval`; a file replaced
  by rename (editors, certbot's symbolic links) counts, and several
  writes in a row are reloaded once. Directories that cannot be watched
  are logged ("changes in a directory are noticed by polling only") and
  checked every `policy.watch_interval` as before.
- The doctor warns only about what an administrator can change, and
  the warning names the change. A server running as an account no
  polkit rule names warns only if it acts through polkit (the systemd
  and firewalld setups); for other servers it is a note (`OK`). So is a
  privileged server on a transactional system ("read-only /usr"). Role
  data that does not exist (policy from a bundle) is skipped, not a
  warning. The warnings about servers without tools, users without a
  role and missing snapper configs say what to do.

## v0.10.4 — 2026-10-05

A fix for clients that list resources when they connect. Upgrading from
0.10.x needs no changes.

### Fixed

- Listing resources (`resources/list`, which clients such as Kit send
  when they connect) starts the principal's instance only of servers
  with `discovery: shared` that offer resources, as their discovery
  instance tells; before, connecting started the principal's instance of
  every server.

## v0.10.3 — 2026-10-05

Two checks for the HTTPS listener in `mcp-gateway-admin doctor`.
Upgrading from 0.10.x needs no changes.

### Added

- `mcp-gateway-admin doctor` checks the HTTP listener's certificate and
  key (`TLS`: they load, the gateway's account and SELinux domain can
  read them, the certificate names the host of `http.audience` and has
  not expired) and whether firewalld lets its port in (`firewall`). A
  key the gateway cannot read keeps it from starting although
  `mcp-gateway --check` passes; a closed port makes remote clients see
  "connection refused" while the gateway works on the host. The user
  guide's `semanage port` lines fall back to `-m` where the policy
  already labels the port.

## v0.10.2 — 2026-10-04

A fix for the systemd setup with systemd-mcp 0.3.4. Upgrading from
0.10.x needs no changes; the updated `mcp-gateway-profile-systemd`
brings the new polkit rule, which polkit reads at once, and running
`systemd` instances work from their next call. The package's version is
right again (0.10.1's spec said 0.10.0).

### Fixed

- systemd-mcp 0.3.4 checks every read (`list_loaded_units`, `list_log`,
  `get_file`, …) with polkit as `com.suse.gatekeeper.readlog`, which the
  setup's rule did not allow: all reads failed with "calling method was
  canceled by user". The rule of `mcp-gateway-profile-systemd` now
  allows that action for `mcp-sysmgmt`, and `mcp-gateway-admin doctor`
  warns when polkit knows the action but no rule for the server's
  account allows it (user guide, chapter 13).
- The spec file names the release's version (0.10.1 said 0.10.0).

## v0.10.1 — 2026-10-04

A fix for MCP servers given secrets. Upgrading from 0.10.0 needs no
changes; restart the gateway after the update (`systemctl restart
mcp-gateway.service`) so that new instances get the changed sandbox.

### Fixed

- MCP servers can read their secrets (`credentials:`) under SELinux: the
  files in `$CREDENTIALS_DIRECTORY` are labeled `init_var_run_t`, which
  no server domain could read, so a confined server given credentials
  failed to read them. Server domains may now read them; instances no
  longer see the transient unit files of other instances
  (`InaccessiblePaths=/run/systemd/transient`).

## v0.10.0 — 2026-10-04

The gateway's own configuration changes while it runs. `gateway.yaml`
is reloaded like the server definitions, when it changes and on
`systemctl reload`: approvals, mail notifications, limits and timeouts
apply without ending sessions, and a renewed TLS certificate or SMTP
password file is picked up without a restart. What a reload leaves
behind is visible: instances of a previous or removed definition, a
file that did not load, keys that wait for the next start, in
`GET /v1/status`, `GET /v1/servers`, the doctor and Cockpit, whose
Servers tab can now reload the configuration. Over HTTP, what belongs
to a request goes on that request's stream, and containers that take
an instance's MCS pair are noticed within 2 s.

Upgrading from 0.9.x needs no changes to `gateway.yaml`, server
definitions or role data. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- Changes to `/etc/mcp-gateway/gateway.yaml` now take effect within
  `policy.watch_interval` (10 s) of saving the file, not at the next
  restart, for the keys that can change while the gateway runs
  (user guide, chapter 3). Check the file with `mcp-gateway --check`
  before putting it in place. A file that does not load changes
  nothing and is reported (log, audit record `mcp-config-reload` with
  `file=gateway.yaml`, `config_error` in `GET /v1/status`, the doctor).
- Other keys (sockets, listeners and the identity provider, the
  supervisor's mode and MCS range, …) still need
  `systemctl restart mcp-gateway.service`. Until then the gateway logs
  them, `GET /v1/status` lists them in `restart_needed` and
  `mcp-gateway-admin doctor` warns.
- Replacing the files at `http.cert_file` and `http.key_file` is picked
  up the same way; connections opened before keep the old certificate.
  Hooks that restart the gateway after a certificate renewal can run
  `systemctl reload mcp-gateway.service` instead, which keeps sessions.
- HTTP clients now get a request's progress, approval dialog, and the
  server's log messages, elicitations and sampling requests on that
  request's stream, as the MCP specification describes; before, they
  could arrive on the stream of another request. A client that relied
  on the old behavior should read every stream it opens.

### Added

- The gateway reloads `gateway.yaml` while it runs, like the server
  definitions: when the file changes and on `systemctl reload
  mcp-gateway.service`. Approvals (`approval_timeout`,
  `approvals.url_template`, `progress_interval`), mail notifications,
  limits, `supervisor.idle_timeout` and the policy timeouts apply at
  once, without ending sessions; the TLS certificate and key and the
  SMTP password file are read again, also when only those files change,
  so that a renewed certificate needs no restart. Keys that take effect
  at the next start only (sockets, listeners, the identity provider,
  the supervisor's mode and MCS range, …) are logged, listed in
  `GET /v1/status` (`restart_needed`) and reported by the doctor. A file
  that does not load, a certificate or password file that cannot be
  read, changes nothing: it is logged, audited (`mcp-config-reload`,
  `file=gateway.yaml`) and reported (`config_error`).
- Instances that run from a server's previous definition, or of a server
  removed from the configuration, are marked in `GET /v1/servers`
  (`definition`: `previous`, `removed`; a removed server is listed with
  `removed: true` while instances of it run) and in Cockpit's Servers
  tab. The tab also shows a failed reload (`config_error`,
  `servers_error`) and the keys that need a restart, and its **Reload
  configuration** button runs `systemctl reload mcp-gateway.service`.

### Changed

- HTTP: what the gateway sends that belongs to a request goes on that
  request's stream while it is open: progress, the approval dialog, and
  a server's log messages, elicitations and sampling requests made while
  the session has that one call in flight on it. Before, such messages
  went to the most recently opened request stream, which could belong to
  another request. What belongs to no request (list changes, resource
  updates) goes on the GET stream if the client opened one.
- With `supervisor.mcs_avoid: auto`, running containers and virtual
  machines are checked for instances' MCS pairs every 2 s instead of
  every 30 s, so a container that takes an instance's pair shares it for
  at most about 2 s before the instance is replaced.

### Fixed

- `mcp-gateway-admin doctor` no longer warns `polkit dynamic` about
  servers with `run_as: dynamic`, such as `gateway-docs`: a dynamic
  user gets a new name for each instance, so no polkit rule could name
  it, and servers that act through polkit run as a fixed account.

## v0.9.0 — 2026-10-03

Server definitions that change while the gateway runs. The gateway
reloads `servers.d` when a file changes and on `systemctl reload`, so
that setup packages installed or updated with the gateway running take
effect without a restart and without ending sessions; a definition that
does not load never stops the gateway. The doctor checks the labels of
every program the SELinux modules give a type, approval mail reaches the
members of an approver group by primary group, agents asked about the
gateway's configuration are pointed to `gateway-admin`, and the
documentation starts with an index for people and agents.

Upgrading from 0.8.x needs no changes to `gateway.yaml`, server
definitions or role data. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- **Restart before the first `systemctl reload`.** The unit now has
  `ExecReload`, but a gateway still running 0.8 does not handle SIGHUP:
  `systemctl reload mcp-gateway.service` ends it, and systemd does not
  start it again (SIGHUP counts as a clean exit). Restart it once after
  the update; from then on, reload as often as needed.
- Changes to `/etc/mcp-gateway/servers.d` now take effect within
  `policy.watch_interval` (10 s) of saving the file, not at the next
  restart. Check a definition with `mcp-gateway --check` before putting
  it in place, or write it under another name (not ending in `.yaml`)
  and rename it. A definition that does not load is reported (log,
  audit record `mcp-config-reload`, `servers_error` in
  `GET /v1/status`, the doctor) and changes nothing.
- When a server's definition changes, each session moves to an instance
  of the new definition at its next call; the old instance runs until
  no session uses it and no call on it is running. Instances of a
  removed server stop once their calls are answered.
- `mcp-gateway-admin doctor` may report `FAIL program …` for helper
  programs it did not check before, such as
  `/usr/libexec/mcp-server-zypp/zypp-mcp-tool` labeled `bin_t`. The
  line names the fix (`restorecon`, on transactional systems through
  `transactional-update run` and a reboot).
- Approval mail for `group:` approvers also goes to users whose primary
  group it is. With SSSD or LDAP they are found only if the directory
  enumerates users (`enumerate = true`); otherwise name them as `user:`.

### Added

- The gateway reloads the server definitions while it runs: when a file
  in `servers.d` (either one) changes, and on `systemctl reload
  mcp-gateway.service`. Setup packages installed or updated with the
  gateway running take effect without a restart, and sessions stay open.
  A session's next call to a changed server starts an instance from the
  new definition; the old instance runs until no session uses it and no
  call on it is running. Instances of removed servers stop once their
  calls are answered. Clients are told that the lists changed. A
  definition that does not load changes nothing: the gateway serves the
  previous definitions, logs and audits the error
  (`mcp-config-reload`), and the doctor warns until a reload succeeds
  (`servers_error` in `GET /v1/status`). `systemctl reload` checks the
  definitions first and fails on a broken one.

### Changed

- The documentation starts with an index (`docs/README.md`, installed
  for the `gateway-docs` server): which chapter answers which question,
  and where each common error message is explained, so that agents,
  which can search file names but not text, read the right file first.
  Chapter 10 explains errors that come from the servers behind the
  gateway ("outside the allowed directories", "calling method was
  canceled by user"); the reference tables list the programs, files and
  SELinux types of all packages, and the shipped roles are complete.
- `mcp-gateway-admin doctor` checks the labels of every program the
  gateway's and the setups' SELinux modules give a type, where installed,
  not only the servers' commands: a helper a server starts, such as
  zypp's `zypp-mcp-tool` (`rpm_exec_t`), labeled `bin_t` runs in the
  wrong domain too.

### Fixed

- Agents asked about the gateway's configuration are pointed to the
  `gateway-admin` server (`show_config`, `check_config`, `doctor`) by
  its instructions, those of `gateway-docs` and those of the aggregated
  endpoint, instead of trying to read the files through the file or
  systemd server, which cannot read them.
- Approval mail reaches the users whose primary group an approver group
  is; NSS does not list them as members of the group. They are found by
  enumerating users (`getent passwd`), which SSSD and LDAP do only with
  `enumerate = true`.

## v0.8.0 — 2026-10-03

The cleanup 0.7 announced, and HTTP streams that end with their token.
What 0.7 deprecated is gone: the old administrator commands of
`mcp-gateway`, and the entry of a server domain on the gateway's program.
A streamed response or GET stream now ends when the token of the request
that opened it expires, as requests with it are refused; clients resume
with a fresh token. 0.8.0 also has the fixes of 0.7.1.

Upgrading from 0.7.x needs no changes to `gateway.yaml` or role data.
After the update, restart the gateway (`systemctl restart
mcp-gateway.service`); the package does not. Things to know:

- Update `mcp-gateway-selinux` in the same transaction as the gateway;
  on transactional systems, reboot before restarting the gateway (user
  guide, chapter 2, "Transactional systems").
- `mcp-gateway inspect`, `profile`, `review`, `doctor` and
  `admin-server` exit with status 2 and name the `mcp-gateway-admin`
  command to run (`admin-server` is `serve`); change scripts that still
  call them. A copy of `gateway-admin.yaml` in
  `/etc/mcp-gateway/servers.d` that starts `mcp-gateway admin-server`
  no longer starts the server: `mcp-gateway --check` warns about it;
  start `mcp-gateway-admin serve`, or remove the copy.
- HTTP clients holding a stream for longer than their token is valid see
  it end at the token's expiry (plus one minute of leeway), with a last
  comment `: token expired`. Clients that refresh their token and resume
  with `Last-Event-ID` lose nothing; the SDKs tested in CI do (user
  guide, chapter 5).
- `mcp-gateway-admin doctor` prints `OK`, `WARN`, `FAIL` and `SKIP` in
  capitals; scripts that read its text output should use `--json`,
  whose status values are unchanged.

### Changed

- `mcp-gateway-admin doctor` prints the statuses in capitals, colored on
  a terminal: `OK` and `SKIP` green, `WARN` orange, `FAIL` red
  (`NO_COLOR` turns the colors off). `--json` is unchanged.
- An HTTP stream (the session's `GET` stream, or a request's
  `text/event-stream` response) ends when the token of the request that
  opened it is no longer accepted, as requests with it are refused; until
  now it went on. The stream stays resumable: the client reconnects with
  a fresh token and `Last-Event-ID` and gets what it missed. Expiries are
  audited (`mcp-token-expired`) and counted
  (`mcp_gateway_token_expiries_total`).

### Removed

- What 0.7 deprecated (D10): `mcp-gateway inspect`, `profile`,
  `review`, `doctor` and `admin-server` are unknown commands (status 2)
  that name the `mcp-gateway-admin` command to run instead. A server
  definition starting `mcp-gateway admin-server` cannot start; the
  gateway says so at start, `mcp-gateway --check` and the doctor warn,
  naming `mcp-gateway-admin serve`. `mcpsrv_admin_t` is no longer
  entered on the gateway's program: no server domain is.

### Fixed

- The user guide (chapter 11) named `mcp-gateway-admin inspect` where it
  meant the old `mcp-gateway inspect`.

## v0.7.1 — 2026-10-03

Fixes from running 0.7.0 on transactional systems: the doctor counts
SELinux denials only since the current boot and explains roles naming
tools a server does not offer, suseconnect-mcp may keep its cache in
`/run`, and a metric that was never served is. Upgrading from 0.7.0
needs no configuration changes. Update `mcp-gateway-selinux` together
with the gateway (the suseconnect module changed), and restart the
gateway after the update (`systemctl restart mcp-gateway.service`); on
transactional systems, reboot first.

### Changed

- `mcp-gateway-admin doctor` (and the `gateway-admin` tools `doctor` and
  `selinux_denials`) count SELinux denials only since the current boot,
  within `--since`. Denials from before a reboot came from the policy and
  labels of then; on transactional systems, where a module installed
  with its packages takes effect at the next boot, they reported problems
  already gone. `--previous-boots` counts them too.

### Fixed

- `mcp-gateway-admin doctor` names the server's version and account
  when roles name tools a server does not offer, and the usual causes: a
  server not running as root hides the tools only root can use (zypp's
  `confirm_install` and `confirm_remove`, for the role `zypp-installer`),
  and another server version names its tools differently. The zypp setup
  recommends `mcp-server-zypp` 0.1.1 or later: its roles name the tools
  of those versions, and 0.1.0 had `install_package` and `remove_package`
  instead of `plan_*` and `confirm_*`.
- The SELinux module of the suseconnect setup (`mcp_suseconnect`) did
  not let suseconnect-mcp create `/run/suseconnect`, where connect-ng
  caches the ids of the system profiles it uploads: the directory has a
  type of its own now (`mcpsrv_suseconnect_runtime_t`). If SUSEConnect
  created it first, `restorecon -R /run/suseconnect` relabels it.
- The metric `mcp_gateway_limit_refusals_total` (0.4) was counted but
  never served on `/v1/metrics` or `metrics.listen`.

## v0.7.0 — 2026-10-03

A smaller gateway. The commands for administrators leave the gateway's
binary: `mcp-gateway-admin` has `doctor` and the server `gateway-admin`
(`serve`), and runs `inspect`, `profile` and `review` from the new
package `mcp-gateway-tools`, which brings what they need. The gateway
keeps running the gateway and its checks, and no server domain needs an
entry point on its binary any longer (from 0.8 on, when the old commands
go).

Upgrading from 0.6.x needs no configuration changes unless a definition
still names `mcp-fs-demo`. After the update, restart the gateway
(`systemctl restart mcp-gateway.service`); the package does not. Things
to know:

- Update `mcp-gateway-selinux` in the same transaction as the gateway:
  `mcp-gateway-admin` has the new program type `mcpsrv_admin_exec_t`.
  On transactional systems, reboot before using it; then
  `mcp-gateway-admin doctor` checks the labels (user guide, chapter 2,
  "Transactional systems").
- `inspect`, `profile` and `review` need `zypper install
  mcp-gateway-tools`; without it, they say so.
- `mcp-gateway inspect`, `profile`, `review`, `doctor` and
  `admin-server` still work, after a warning, until 0.8: change scripts
  to `mcp-gateway-admin COMMAND` (`admin-server` is `serve`).
- The program name `mcp-fs-demo` is gone: a definition naming it no
  longer starts. `mcp-gateway --check` warned about such definitions in
  0.6; name `mcp-server-fs` instead.

### Added

- `mcp-gateway-admin`, the program for administrators: `doctor`,
  `serve` (the server `gateway-admin`), and `inspect`, `profile` and
  `review`, which are in the new package `mcp-gateway-tools` with what
  they need (the SELinux policy development files). The gateway's binary
  and package keep only what runs the gateway.

### Changed

- The server `gateway-admin` runs `mcp-gateway-admin serve`, which has
  its own program type (`mcpsrv_admin_exec_t`); update
  `mcp-gateway-selinux` together with the gateway.

### Deprecated

- `mcp-gateway inspect`, `profile`, `review`, `doctor` and
  `admin-server` run `mcp-gateway-admin` (`admin-server` as `serve`)
  after a warning, and go away in 0.8. A server definition starting
  `mcp-gateway admin-server` (a copy of `gateway-admin.yaml` in
  `/etc/mcp-gateway/servers.d`) gets a warning from `mcp-gateway --check`,
  at start and from the doctor; start `mcp-gateway-admin serve` instead.

### Removed

- The program name `mcp-fs-demo`, a link to `mcp-server-fs` since 0.5
  and deprecated in 0.6. A definition still naming it no longer starts:
  name `mcp-server-fs` instead. The definition the package installs
  (`servers.d/fs-demo.yaml`, which keeps its name) already does.

## v0.6.1 — 2026-10-03

A documentation fix for transactional systems. Upgrading from 0.6.0
needs no changes. If you installed `mcp-gateway-exec-server` after
updating to 0.6 but before rebooting, its program may carry the wrong
SELinux label (`bin_t`): `mcp-gateway doctor` says so, and
`transactional-update run restorecon -v
/usr/libexec/mcp-servers/mcp-server-exec` and a reboot fix it.

### Documentation

- On transactional systems, an SELinux module installed or updated in a
  transaction takes effect at the next boot. A server program installed
  before that reboot keeps the label it would have without its module,
  also after the reboot. The user guide (chapter 2, "Transactional
  systems") now says to install a program in the same transaction as
  its module, or to reboot in between, and to run `mcp-gateway doctor`
  after the reboot. The installed copy of the guide is what the
  `gateway-docs` server serves to agents.

## v0.6.0 — 2026-10-03

Agents get a few commands instead of a shell. The new server `exec`
(package `mcp-gateway-exec-server`) offers each command an administrator
allows as a tool: a fixed program whose arguments are checked against
patterns and passed without a shell, run with a timeout and an output
limit, as the calling user without network, in its own SELinux domain,
under the gateway's policy, approvals and audit.

Upgrading from 0.5.x needs no configuration changes. After the update,
restart the gateway (`systemctl restart mcp-gateway.service`); the
package does not. Things to know:

- Update `mcp-gateway-selinux` together with the gateway: it has the new
  domain `mcpsrv_exec_t`.
- `mcp-gateway-exec-server` is a new package and runs nothing until you
  put commands into `/etc/mcp-gateway/exec.d` (examples in
  `/usr/share/mcp-gateway/exec/examples.yaml`; check them with
  `mcp-server-exec --check`) and bind a role for the server `exec`
  (the shipped `exec-operator` runs every command with approval). Roles
  that name every server, like the shipped `admin`, reach it as any
  other.
- A definition that still names the program `mcp-fs-demo` gets a
  deprecation warning: name `mcp-server-fs` instead, before 0.7 removes
  the link.

### Added

- `mcp-gateway-exec-server`: the server `exec` runs commands an
  administrator allows in `/etc/mcp-gateway/exec.d`, each one a tool. A
  command is a fixed program and argument vector; the caller's arguments
  fill placeholders after matching their patterns (and may not start
  with `-` unless allowed). Commands run without a shell, with a timeout
  that kills what they started and an output limit, as the calling user
  without network in the domain `mcpsrv_exec_t`. The shipped role
  `exec-operator` runs them with approval; examples are in
  `/usr/share/mcp-gateway/exec/examples.yaml`; `mcp-server-exec --check`
  checks the files (user guide, chapter 4, "Commands an administrator
  allows").

### Deprecated

- The program name `mcp-fs-demo` (a link to `mcp-server-fs` since 0.5)
  goes away in 0.7. A definition naming it gets a warning from
  `mcp-gateway --check`, at start and from `mcp-gateway doctor`; name
  `mcp-server-fs` instead. The definition the package installs already
  does.

## v0.5.0 — 2026-10-03

Agents can now help with the gateway itself. The gateway's documentation
is an MCP server (`gateway-docs`), readable without the network, and its
diagnostics are another (`gateway-admin`): the doctor's checks, the
configuration with secrets masked, what the policy decides for a user
and why, audit records and SELinux denials, all read-only. The demo
server has become a full file server, `mcp-server-fs`, which also knows
transactional systems. `mcp-gateway doctor` finds server programs with
the wrong SELinux label and privileged servers on a read-only `/usr`.

Upgrading from 0.4.x needs no configuration changes. After the update,
restart the gateway (`systemctl restart mcp-gateway.service`); the
package does not. Things to know:

- Update `mcp-gateway-selinux` together with the gateway: it has the new
  domains `mcpsrv_docs_t` and `mcpsrv_admin_t`.
- `mcp-gateway-fs-server` replaces `mcp-gateway-demo-server`; zypper
  does this on update. The server is still `fs`, defined in the same
  file; definitions naming the program `mcp-fs-demo` keep working until
  0.6.
- Two servers are new: `gateway-admin` (main package) and `gateway-docs`
  (`mcp-gateway-fs-server`). Roles that name every server reach them like
  any other: the shipped `admin` all of `gateway-admin`, `viewer` the
  reading tools of `gateway-docs` (none of `gateway-admin`'s tool names
  match its patterns). Role data in `/etc` is not replaced on update, so
  for everyone else bind the shipped roles `gateway-admin` and
  `gateway-docs-reader` (user guide, chapter 10, "Asking an agent"). An
  empty file of the same name in `/etc/mcp-gateway/servers.d` disables
  either.
- Roles that allow `read_*` and `list_*` on `fs` now also allow the file
  server's new reading tools (`read_text_file`, `list_directory`, ...).
- `examples/poc` is now `examples/dev`, the setup for running the gateway
  from a checkout.

### Added

- The server `gateway-admin` (`mcp-gateway admin-server`, in the main
  package): the gateway's diagnostics for an agent. `doctor` and
  `check_config`, and with approval `explain_decision` (what the policy
  decides for a user and why), `show_config` (secrets masked),
  `recent_audit` and `selinux_denials`. It changes nothing; it runs as
  root without capabilities in the domain `mcpsrv_admin_t`, and like every
  server cannot reach the gateway's sockets or OPA. The shipped role
  `gateway-admin` grants it (user guide, chapter 10, "Asking an agent").
- `mcp-gateway doctor` checks that each server's program carries the
  SELinux label the policy gives its path ("program *name*"). A program
  installed before its module keeps, e.g., `bin_t`, and cannot start in
  its domain, so its tools are missing; the check names the fix
  (`restorecon`, on a transactional system `transactional-update run
  restorecon` and a reboot).
- On a transactional system (read-only `/usr`), `mcp-gateway doctor`
  warns about privileged servers, which cannot change `/usr`. The user
  guide has a section on such systems (chapter 2).
- The gateway's documentation as an MCP server, `gateway-docs` (package
  `mcp-gateway-fs-server`): the user guide, the architecture and the
  changelog of the installed version, installed to
  `/usr/share/mcp-gateway/docs` (also where documentation is excluded),
  served read-only by `mcp-server-fs` as a throwaway user in the new
  domain `mcpsrv_docs_t`, so that agents can help with the gateway's
  configuration without the network. The shipped role
  `gateway-docs-reader` grants it; the shipped `viewer` and `developer`
  roles include it (role data in `/etc` is not replaced on update:
  bind `gateway-docs-reader`, chapter 10). `mcp-server-fs` has
  `--instructions` to say what its files are.

### Changed

- The demo server is now a full file server: `mcp-server-fs`, package
  `mcp-gateway-fs-server`, which replaces `mcp-gateway-demo-server` on
  update. It is still the server `fs` on the user's home directory, in
  the domain `mcpsrv_fs_t`, defined in
  `/usr/share/mcp-gateway/servers.d/fs-demo.yaml` (the same file name, so
  that copies in `/etc/mcp-gateway/servers.d` still replace it); the
  program `mcp-fs-demo` stays as a link to it until 0.6. It has the tools
  of the reference filesystem server (`read_text_file`, `read_media_file`,
  `read_multiple_files`, `list_directory`, `list_directory_with_sizes`,
  `directory_tree`, `search_files`, `get_file_info`,
  `list_allowed_directories`, `write_file`, `edit_file`,
  `create_directory`, `move_file`) and `delete_file`, `read_file` and
  `list_dir` as before; several `--root` directories, `--read-only`, and
  limits on what one call reads, writes and lists. Files are replaced
  atomically, long searches end when the client cancels them, and every
  operation stays inside the directories also through symbolic links.
  On transactional systems, directories on the read-only root file
  system are shown as read-only and changes there are refused with the
  reason, and searches and trees do not enter btrfs `.snapshots`.
- The shipped role data's `developer` role allows `search_files`,
  `directory_tree` and `get_file_info`, and asks for approval for
  `edit_file`, `create_directory` and `move_file` within the home, as for
  `write_file`. Role data in `/etc` is not replaced on update: to give
  existing roles these tools, add
  `{"server": "fs", "tool": "search_files"}` and the like (chapter 4).
  Roles allowing `read_*` and `list_*` now also allow
  `read_text_file`, `read_media_file`, `read_multiple_files`,
  `list_directory`, `list_directory_with_sizes` and
  `list_allowed_directories`.

### Fixed

- Two files defining the same server, typically a hand-made definition
  in `/etc/mcp-gateway/servers.d` next to the one a setup package
  installs under another file name, failed with "duplicate backend name"
  and one file name. The message now names both files and says to
  rename yours to the package's file name (a file there replaces a
  package's only under the same file name) or remove it.

## v0.4.3 — 2026-10-02

A setup for mcp-server-snapper, and an SELinux fix for definitions
linked into `/etc/mcp-gateway/servers.d`. Upgrading from 0.4.x needs no
changes; restart the gateway when convenient. If you copied the
privileged zypp definition there instead of linking it, you can link it
again (chapter 13).

### Added

- `mcp-gateway-profile-snapper` sets up
  [mcp-server-snapper](https://github.com/aschnell/mcp-server-snapper)
  (0.3.0): the definition, the account `mcp-snapper`, the roles
  `snapper-reader` (configs, settings, snapshots) and `snapper-operator`
  (also creates snapshots; deletes them, changes configs and rolls back
  with approval), and the SELinux module `mcp_snapper` in
  `mcp-gateway-selinux`. snapperd answers the account for the configs
  whose `ALLOW_USERS` name it; a privileged definition, to link into
  `/etc/mcp-gateway/servers.d`, also changes configs and rolls back.
- `mcp-gateway doctor` checks that snapperd allows a snapper server's
  account some config, and no longer warns about polkit for it.

### Fixed

- With SELinux enforcing, a definition linked into
  `/etc/mcp-gateway/servers.d`, as chapter 13 says to enable the
  privileged zypp server, kept the gateway from starting ("permission
  denied"): its domain could not read symlinks there. Masking a server
  with a link to `/dev/null` failed the same way. The SELinux module
  allows both.

## v0.4.2 — 2026-10-02

A fix for a gateway that was run by hand as root. Upgrading from 0.4.x
needs no changes; restart the gateway when convenient. If the service
fails at start, `mcp-gateway doctor` or the gateway's log names files to
give back to `mcp-gateway` (`chown -R mcp-gateway: /var/lib/mcp-gateway`).

### Fixed

- `mcp-gateway.service` failed at start, restarting until systemd gave
  up, after the gateway had been run by hand as root: the state files it
  wrote (`pending.json`) were root's, and the service, running as
  `mcp-gateway`, could not read them. The gateway now refuses to run as
  root when the `mcp-gateway` account exists (`--allow-root` overrides;
  `--check` is not affected), and names state files another user owns,
  with the `chown` that fixes it, instead of failing with a bare
  permission error. `mcp-gateway doctor` checks the ownership of
  `/var/lib/mcp-gateway`.

## v0.4.1 — 2026-10-02

A fix of the command line's help. Upgrading from 0.4.0 needs no changes;
restart the gateway when convenient.

### Fixed

- `mcp-gateway -h` listed only the gateway's options, not the commands
  `inspect`, `profile`, `review` and `doctor`. It now lists them with a
  line each, and `mcp-gateway help [COMMAND]` shows the overview or a
  command's options. An unknown command (a typo) is an error; it used to
  start the gateway.

## v0.4.0 — 2026-10-02

The first release with stable interfaces: from 0.4 on, configuration,
role data, policy input and the control API change compatibly, and
what goes away is deprecated for a minor release first. MCP servers for
system management (systemd, firewalld, zypp, SUSEConnect) come as
setup packages with their roles, accounts, polkit rules and SELinux
modules. New tools help with servers that are not packaged:
`mcp-gateway inspect` drafts a definition and roles, `profile` drafts an
SELinux domain from a test run, `review` reads a server's source, and
`doctor` checks an installation. The gateway runs under a systemd
watchdog, exports metrics, and was fuzzed, its threat model reviewed and
its behaviour with common MCP clients tested.

Upgrading from 0.3.x needs no configuration changes; the gateway reads
0.3 configuration and role data as they are (CI checks this). After the
update, restart the gateway (`systemctl restart mcp-gateway.service`);
the package does not. Things to know:

- If you built the SELinux modules `mcp_systemd`, `mcp_firewalld`,
  `mcp_zypp` or `mcp_suseconnect` from the user guide, the modules of
  the same names in `mcp-gateway-selinux` replace them; compare them if
  you added rules. The setup packages (`mcp-gateway-profile-*`) can
  replace your hand-made definitions, roles and polkit rules.
- New limits apply by default: 64 sessions and 32 instances per
  principal (`limits`, chapter 3). Idle HTTP sessions and idle
  instances make room before anything is refused.
- Agents no longer see servers' task and experimental capabilities, and
  calls that ask for a task run synchronously.
- Calls waiting for approval report progress to agents that asked for
  it (`approvals.progress_interval`).

### Added

- Setup packages for system management servers:
  `mcp-gateway-profile-systemd`, `-firewalld`, `-zypp` and
  `-suseconnect` install the server definition, the roles to bind users
  to (`systemd-reader`, `systemd-operator`, `firewalld-reader`,
  `zypp-reader`, `zypp-installer`, `suseconnect-reader`,
  `suseconnect-admin`), and where needed the account `mcp-sysmgmt` and a
  polkit rule. `mcp-gateway-profile-zypp` includes a privileged
  definition to link into `/etc/mcp-gateway/servers.d`. The SELinux
  modules `mcp_systemd`, `mcp_firewalld`, `mcp_zypp` and
  `mcp_suseconnect` come with `mcp-gateway-selinux`; they replace modules
  of the same names built from the user guide's examples.
  `mcp-gateway-profile-systemd` recommends `man`, without which
  systemd-mcp does not offer `get_man_page`.

- `mcp-gateway inspect` starts an MCP server (a registered one as for
  shared discovery, or a command), lists its tools, prompts and resource
  templates, classifies the tools as reading or changing from their
  annotations and names, drafts a reader and an operator role (and a
  server definition for a command), and checks role data against the
  tools the server has. The VM test checks the shipped roles of the
  setup packages against the real servers this way. The SELinux module
  lets backend instances use a socket from an administrator's shell for
  this.

- `mcp-gateway review` scans a server's source (Go, Python,
  JavaScript/TypeScript, C/C++, Rust) for the programs it runs, D-Bus
  names and polkit actions, paths, network access, root checks and
  environment variables, with file and line and the SELinux type on the
  system, and with a profiling run's `denials.json` marks what that run
  did not reach. The CI job that builds the setup servers reviews their
  sources.

- `mcp-gateway profile` runs a registered server with its SELinux domain
  permissive (a new domain from the template for a server without one),
  calls its reading tools with arguments from their schemas (others from
  a calls file, or all with `--call-all`) and drafts from the denials a
  policy module, file contexts and the definition, with hints on what
  allow rules cannot express (helpers needing a transition,
  capabilities, refused polkit authorizations). dontaudit rules are off
  during the run, so silently denied accesses are recorded too.
  `--verify` repeats the
  calls enforcing and fails on a denial. The VM test profiles
  firewalld-mcp as an unknown server and verifies the draft.

- The gateway is a `Type=notify` service with a watchdog: systemd sees
  it ready once its sockets are up, `systemctl status` shows sessions,
  server instances and pending approvals, and a gateway whose sessions,
  instances or approvals stay locked for a minute is restarted
  (`WatchdogSec=60s`), after writing every goroutine's stack to the
  journal.

- Fuzz tests for the JSON-RPC parser, the HTTP transport (no request
  without a valid token reaches a session, none reaches another
  principal's), the policy input and the parameters policy decides on
  (a server must read what policy saw); CI runs each for a minute.

- `mcp-gateway doctor` checks an installation for what had to be
  debugged by hand: the configuration and role data, the services and
  whether OPA decides, servers that do not start, roles naming tools a
  server does not offer, SELinux denials involving the gateway, OPA and
  the servers, server SELinux types the loaded policy does not know
  (servers whose module is missing cannot start), servers running as
  an account no polkit rule names, and members of `socket_group`
  without a role.

- Metrics in the Prometheus text format: decisions by action and
  effect, decisions that failed closed, OPA query latency and errors,
  server instance starts and failures, approvals decided and pending,
  sessions, instances, a pending restart. Root reads them on the control
  socket (`GET /v1/metrics`); `metrics.listen` also serves them over
  plain HTTP (`/metrics`, SELinux port type `mcp_metrics_port_t`).

- Format versions: `gateway.yaml`, server definitions and role data may
  name their format with `version: 1` (`"version": 1`); files without
  one are read as version 1, and other versions are refused with an
  error that names the version the gateway reads. Deprecated keys are
  logged as warnings at start and by `mcp-gateway --check`, and removed
  a minor release later. CI checks that the configuration of the
  previous minor release (0.3) is still read. The shipped files and the
  drafts of `mcp-gateway inspect` and `profile` carry `version: 1`.

- Policy documents and control API: every policy input (decisions, the
  filter, approver rules, "what changes?") has `"version": 1`, and a
  decision may name its version (`"version": 1`; another version
  denies). `GET /v1/status` also reports the gateway's `version`. The
  fields of the policy documents and of the control API's requests and
  responses are listed in contract files, and a test fails when one
  disappears.

- Roles shipped with server setups: files in
  `/usr/share/mcp-gateway/policy/mcp/profiles/<setup>/data.json`
  (`data.mcp.profiles`) add roles that bindings may name; a role of the
  same name in the role data replaces a shipped one. They are known to
  `--check-policy-data` (new option `--shipped-policy`), listed by
  `GET /v1/policy` and shown in Cockpit, and part of the policy
  fingerprint (installing a setup tells clients to list tools again).

- Client compatibility tests (roadmap step 15): CI runs the official
  TypeScript and Python MCP SDKs and mcp-go (the library Kit uses)
  against the gateway, over `mcp-connect` and HTTPS, on discovery, calls,
  approvals out of band and in the client's dialog, `list_changed` and
  cancellation (`test/clients`). The user guide (chapter 5) lists how
  they behave.

- The user guide (chapter 5) describes Claude Code and Kit with the
  gateway: configuration for local and remote use, sessions, approvals,
  timeouts and how each learns of policy changes, plus what to check
  for other agents. Kit replaces an idle MCP session after 5 minutes and
  cannot answer elicitations (its approvals go out of band); Claude Code
  shows the gateway's "waiting for approval" progress and lists tools
  again on `list_changed`.

- Calls waiting for approval report progress to agents that asked for
  it (a `progressToken`): at once and every `approvals.progress_interval`
  (new, default 15 s). Agents with a request timeout, such as those built
  on the TypeScript SDK (60 s by default), no longer give up on a call
  before the approval arrives (`approval_timeout`, 120 s), provided they
  let progress extend the timeout. The server's own progress afterwards
  continues from the gateway's.

- Limits on sessions and instances (decision D14, roadmap step 15):
  `limits.sessions_per_principal` (64) and
  `limits.instances_per_principal` (32), and optionally
  `limits.instances` for all principals together. At a limit, the
  principal's longest-idle HTTP session, or an idle instance no session
  uses, makes room; otherwise the new session's `initialize` or the
  request needing an instance fails. Refusals are audited (`mcp-limit`)
  and counted (`mcp_gateway_limit_refusals_total`).

### Changed

- A server's capabilities reach agents only for what the gateway
  implements (tools, prompts, resources, completions, logging). Tasks
  (MCP 2025-11-25) and experimental capabilities are no longer passed
  on: the gateway routes neither, and task results would bypass policy
  and obligations. A call that asks for a task (Kit does when a server
  offers them) runs synchronously.

- A `server/discover` probe, sent by clients of MCP 2026-07-28 (the
  Python SDK 2, mcp-go 1.1 and so Kit) before they fall back to
  initialize, is answered "method not found" and no longer recorded in
  the audit log as a denied request.

- The threat model in the architecture document was reviewed and now
  lists, for each threat, the mitigation and the risk that remains.
  Decisions on three open questions: rate-limit counters stay in memory
  and start afresh after a restart (D11); policy and grants are checked
  when a call starts, not while it runs (D12); paths are checked as
  strings, and servers confine themselves beneath their root (D13).
  The user guide describes all three (chapters 4, 6, 7 and 9).

- The rate limiter drops the counters of keys that have not been used
  for an hour, so its memory no longer grows with every principal,
  server and tool seen since the start.

### Fixed

- firewalld-mcp's `get_services_for_zone` and `get_service_info` read
  the permanent firewall configuration, which needs polkit's
  `org.fedoraproject.FirewallD1.config.info`: the polkit rule of
  `mcp-gateway-profile-firewalld` and the example in the user guide
  (chapter 13) granted only `FirewallD1.info`, so both tools were refused
  ("Not Authorized(polkit)"). Found by `mcp-gateway profile`.

- Updates of a subscribed resource (`notifications/resources/updated`)
  were passed on even after a policy change took away the agent's
  access to that resource, and for any URI the server named, even one
  the agent may not subscribe to. Each update is now decided again as
  it arrives and dropped if denied.

- The demo file server `mcp-fs-demo` followed symbolic links out of
  its root: a link inside the root to `/etc` let policy allow a path
  under the root while the server read outside it. It now opens every
  path beneath its root with `os.Root`.

## v0.3.5 — 2026-10-02

A fix for a gateway that was run by hand as root. Update the packages
and restart the gateway (`systemctl restart mcp-gateway.service`); the
configuration and the role data need no changes. If the service fails at
start, the gateway's log names files to give back to `mcp-gateway`
(`chown -R mcp-gateway: /var/lib/mcp-gateway`).

### Fixed

- `mcp-gateway.service` failed at start, restarting until systemd gave
  up, after the gateway had been run by hand as root: the state files it
  wrote (`pending.json`) were root's, and the service, running as
  `mcp-gateway`, could not read them. The gateway now refuses to run as
  root when the `mcp-gateway` account exists (`--allow-root` overrides;
  `--check` is not affected), and names state files another user owns,
  with the `chown` that fixes it, instead of failing with a bare
  permission error.

## v0.3.4 — 2026-10-02

Two SELinux fixes. Update the packages and restart the gateway
(`systemctl restart mcp-gateway.service`); the configuration and the
role data need no changes.

### Fixed

- A server definition naming a `selinux_type` that is not in the loaded
  policy (for example one of the user guide's examples installed without
  building its module) failed only when an instance started, with
  systemd's "Failed to change SELinux context ...: Operation not
  permitted", also in permissive mode. The gateway now warns at start of
  each such type and the servers naming it ("selinux_type is not in the
  loaded SELinux policy"). The SELinux module lets the gateway ask the
  kernel whether a context is valid.

- In permissive mode, the gateway's scan of the processes' MCS pairs
  (`supervisor.mcs_avoid`) logged a `process getattr` denial for every
  process on every scan. The SELinux module no longer audits them; in
  enforcing mode nothing changes.

## v0.3.3 — 2026-10-02

A security fix, and an SELinux fix. Update and restart the gateway
(`systemctl restart mcp-gateway.service`); the configuration and the
role data need no changes. A client that sends repeated keys, or keys
differing only in case, now gets `invalid params`; no MCP client does
that on purpose.

### Fixed

- Security: a client could make an MCP server act on other arguments
  than policy decided on. The gateway decided on parameters with exact
  keys and forwarded the arguments as sent, so `{"path": "/home/a",
  "Path": "/etc/shadow"}`, `{"Arguments": …}` or `{"Path": …}` alone
  was checked as one path (or none) and read as another by servers that
  decode case-insensitively, such as Go servers using structs, or that
  keep the first of repeated keys. Requests with repeated keys, keys
  differing only in case, or keys differing only in case from one the
  gateway reads or an argument the tool or prompt declares are now
  refused (`invalid params`). Found by fuzzing; the fuzz tests and a CI
  job running them come with the fix.

- SELinux: the gateway could not stop instances of servers that do not
  exit when their input closes (for example systemd-mcp, zypp,
  suseconnect-mcp): systemd checks stopping a transient unit on its
  file, which `mcpgw_t` could not stop. Such instances kept running
  after their idle timeout, a stop from the Cockpit page, or the
  gateway's own stop.

## v0.3.2 — 2026-10-02

A correction to the user guide; the programs, the policy and the SELinux
module are unchanged. Upgrading from 0.3.1 needs no changes and no
restart. If you set up firewalld-mcp from the user guide, add the action
below to your polkit rule.

### Fixed

- User guide, chapter 13: firewalld-mcp's `get_services_for_zone` and
  `get_service_info` read the permanent firewall configuration, which
  needs polkit's `org.fedoraproject.FirewallD1.config.info`; the example
  rule granted only `FirewallD1.info`, so both tools were refused ("Not
  Authorized(polkit)").

## v0.3.1 — 2026-10-01

The gateway starts confined on openSUSE Leap 16. Upgrading from 0.3.0
needs no configuration changes; restart the gateway after the update
(`systemctl restart mcp-gateway.service`), since the package no longer
does.

### Fixed

- SELinux: on policies that grant systemd the transition into a service
  domain only together with `init_systemd` (openSUSE Leap 16), the
  gateway, OPA and the server instances stayed in `init_t` and OPA failed
  to start; the module now allows the transition under
  `NoNewPrivileges=` itself.

## v0.3.0 — 2026-10-01

Agents can install and remove packages through the gateway: MCP servers
that change the system as a whole (mcp-server-zypp) run as privileged
servers, outside the sandbox but with every call decided by policy,
approved and audited. The supported distributions are now SLES 16 and
openSUSE Leap 16.

Upgrading from 0.2.x needs no configuration changes. From 0.3.0 on, the
package no longer restarts the gateway on updates; restart
`mcp-gateway.service` yourself after an update (the update from 0.2.x
still restarts it, through the old package's scripts). If you copied
the system management examples from the user guide, compare them with
chapter 13: the firewalld polkit rule is narrower and the systemd-mcp
role no longer allows every `get_*` tool.

### Added

- Privileged servers (`privileged: true`, `run_as: root`) for MCP
  servers that change the system as a whole, such as package
  installation with mcp-server-zypp: no sandbox, SELinux domain without
  an MCS pair and the installing worker in `rpm_t`
  (`mcp_gateway_backend_rpm`). Accepted only in
  `/etc/mcp-gateway/servers.d`. Calls are allowed without approval only
  by permissions naming server and tool exactly (`admin` asks), every
  decision goes to the kernel audit log, and the gateway never stops
  such an instance while a call runs, also on shutdown (it waits up to
  28 minutes; `TimeoutStopSec=30min`).
- `GET /v1/status` (control API) reports a pending restart; the Cockpit
  page shows it.

### Changed

- The package no longer restarts `mcp-gateway.service` on update (an
  update through a privileged server would wait for itself); restart it
  yourself. The gateway logs that it was updated.
- Supported distributions are SLES 16 and openSUSE Leap 16; Tumbleweed
  is the development platform. SLES 15 and Leap 15 (AppArmor) are out of
  scope.
- User guide, chapter 13, checked against the servers' upstream
  sources: systemd-mcp's `--allow-read`/`--allow-write` have no effect
  (dropped from the example), its account needs the `systemd-journal`
  group, and `get_file` is allowed freely only below the systemd
  configuration directories; the firewalld polkit rule grants only
  `FirewallD1.info` (firewalld-mcp only reads); new section on
  mcp-server-zypp.

## v0.2.8 — 2026-10-01

The gateway's records in the kernel audit log are no longer cut short.
Upgrading from 0.2.7 needs no configuration changes.

### Fixed

- Kernel audit records of the gateway lost their last character
  (`res=succes`, `res=faile`): the kernel replaces the last byte of a user
  record with a NUL, which the gateway did not send. Tools that filter
  on `res=` (`ausearch --success`, `aureport`) misread them.

## v0.2.7 — 2026-10-01

MCP servers' log output (stderr) reaches the journal again instead of
the gateway's connection to the server. Upgrading from 0.2.6 needs no
configuration changes.

### Fixed

- What MCP servers write to stderr went to the gateway's connection to
  the server instead of the journal: with stdout passed as a file
  descriptor, systemd duplicated it to stderr. The gateway skipped such
  lines ("invalid message from backend"), so calls worked, but the
  servers' logs were missing from the journal. Instances now get
  `StandardOutput=null` (stdout is still the gateway's socket).

## v0.2.6 — 2026-10-01

Permissions can offer approvals for a fixed time, for agents that open a
new MCP session for every prompt, where a "session" grant ends with the
prompt. Upgrading from 0.2.5 needs no configuration changes; existing
role data keeps offering "once" and "session".

### Added

- Permissions can offer approvals for a fixed time:
  `"approval_scopes": ["once", "1h", "8h"]` in the role data (durations
  up to 720h; "once" is always offered; default "once" and "session").
  Such a grant is not bound to the agent's session, so it also helps
  agents that open a new MCP session for every prompt (Kit), where a
  "session" grant ends with the prompt. Cockpit offers "For 1h" and so
  on; the JSON Schema and `mcp-gateway --check-policy-data` check the
  values.

## v0.2.5 — 2026-10-01

Stops the gateway from telling clients every 10 seconds that the policy
changed, logs what MCP servers write to stdout when it is not MCP, and
documents running suseconnect-mcp. Upgrading from 0.2.4 needs no
configuration changes.

### Fixed

- The gateway told clients every `policy.watch_interval` (10 seconds)
  that the policy had changed (`notifications/tools/list_changed` and
  friends, "policy changed; notifying sessions" in the log), although it
  had not: OPA, which `mcp-opa.service` runs with decision logging,
  returns a new decision id with every response, and the gateway's
  policy fingerprint included it. Clients re-listed their tools all the
  time.

### Changed

- A line an MCP server writes to stdout that is not MCP is logged with
  its first 200 bytes (`line` in "invalid message from backend"), which
  usually shows the cause: a usage message or a log line on stdout.

### Added

- User guide chapter 13: running suseconnect-mcp (root, network, its
  state directory and the writable credentials directory).

## v0.2.4 — 2026-10-01

Server definitions can make paths writable for their instances, for
servers that keep state outside their private /tmp (such as
suseconnect-mcp in /var/lib/suseconnect-mcp). Existing definitions
behave as before; upgrading from 0.2.3 needs no configuration changes.

### Added

- Server definitions can make paths writable for their instances, which
  `ProtectSystem=strict` otherwise keeps read-only:
  `sandbox.state_directory` (a directory below `/var/lib` that systemd
  creates for the instance, e.g. for a server that keeps state in
  `/var/lib/<name>`) and `sandbox.read_write_paths` (other existing
  paths). Paths of the gateway itself are refused.

## v0.2.3 — 2026-09-30

Builds for SLES 16.0, which failed with 0.2.2 in the build's file list
check. No functional changes; upgrading from 0.2.2 needs no
configuration changes.

### Fixed

- The package did not build for SLES 16.0: its build root has no package
  owning `/usr/share/polkit-1/rules.d`, and the file list check failed.
  The build now pulls in polkit, which owns it.

## v0.2.2 — 2026-09-30

SELinux fixes found running systemd, firewalld and snapper MCP servers
on SLES 16.1, and a user guide chapter on setting them up. Upgrading
from 0.2.1 needs no configuration changes; modules built for dedicated
backend domains can now use the gateway's template.

### Added

- User guide chapter 13: running system management MCP servers
  (systemd, firewalld, snapper) behind the gateway: a dedicated account,
  SELinux domains for D-Bus, polkit rules, and a role that reads freely
  and changes only with approval.

### Fixed

- SELinux: `mcp-gateway-selinux` installs `mcp_gateway.if`, so modules
  for dedicated backend domains can use `mcp_gateway_backend_template`
  as chapter 4 describes; before, building such a module failed.
- SELinux: backend domains may read their cgroup limits, which Go
  servers do at start (denials for `cgroup_t`).
- SELinux: the gateway's user lookups through nss-systemd no longer log
  denials where PID 1 runs as `kernel_t` (seen on SLES 16.1).

## v0.2.1 — 2026-09-30

Makes the SELinux package installable when it was built against a newer
release of the host's selinux-policy version. Upgrading from 0.2.0
needs no configuration changes.

### Fixed

- `mcp-gateway-selinux` could not be installed when it was built against
  a newer release of the host's selinux-policy version (seen on SLES
  16.1: "nothing provides 'selinux-policy >= VERSION-RELEASE'"). It now
  requires the selinux-policy version only, not also its release.

## v0.2.0 — 2026-09-29

The policy engine fits into an existing OPA estate (decision D8): the
gateway's policy lives entirely below `data.mcp`, so its bundles can
share an OPA with other teams' policies, and its decision logs can go to
the same collector. Role data edits are checked against a JSON Schema
and previewed ("what changes?") before they take effect, and the policy
is linted with Regal in CI. Includes the fixes of 0.1.1.

**Upgrading from 0.1:** custom policy that reads `data.rbac` or adds to
`system.log`, and drop-ins that replace `ExecStart=` of
`mcp-opa.service`, need changes (below). The role data file stays where
it is and needs none.

### Changed (incompatible)

- **Everything below `data.mcp`**, so the policy can share an OPA with
  other policies:
  - The role data is `data.mcp.rbac` (was `data.rbac`); the file stays at
    `/etc/mcp-gateway/policy/rbac/data.json`. `mcp-opa.service` loads
    `/etc/mcp-gateway/policy` with the prefix `mcp:`, so other data
    files there move below `data.mcp` as well.
  - The decision-log mask is `mcp.log.mask` (was `system.log.mask`,
    now `policy/mcp/log.rego`); the OPA units set
    `decision_logs.mask_decision` to `/mcp/log/mask`.
  - Bundles from `mcp-policy-bundle` declare the root `mcp` (was the
    whole data tree); Rego packages outside `mcp` fail the build.

  Custom policy that reads `data.rbac` or adds to `system.log` must be
  changed (`docs/user-guide/12-custom-policy.md`). A drop-in replacing
  `ExecStart=` of `mcp-opa.service` must add the prefix and the mask
  setting.

### Added

- **JSON Schema for the role data** (`rbac.schema.json`, draft-07,
  installed in `/usr/share/mcp-gateway/schema/`). `mcp-gateway --check`
  and the new `mcp-gateway --check-policy-data` report every problem with
  its location: unknown fields, wrong types and values, regular
  expressions that do not compile, and bindings or approver rules that
  name a role that does not exist. Cockpit runs the check before saving
  the role data, `mcp-policy-bundle` before signing. Roles and
  permissions may carry a `description`.
- **Shipping decision logs to a collector** through OPA's decision-log
  service: drop-in `decision-logs.conf` and `decision-logs.yaml.example`
  in `/usr/share/mcp-gateway/opa/` (chapter 9). All `mcp-opa.service`
  variants pass `$OPA_EXTRA_ARGS` to OPA, so the drop-in combines with
  every policy mode.
- **"What changes?" before saving role data.** `POST /v1/policy/whatif`
  on the control API evaluates the decision for every user and group the
  current or proposed bindings name, over every tool, prompt, resource
  template and client request the MCP servers offer, with the current
  and with the proposed role data (policy package `mcp.whatif`), and
  returns those that differ. Cockpit shows them and saves only after
  confirmation. Allowed to those the default approver rules name besides
  `self` (new rule `mcp.approvals.review_policy`) and to root.
- **Regal** (the Rego linter) in CI, pinned to v0.42.0, with the
  repository's configuration in `.regal/config.yaml`. The policy follows
  it: the rules the gateway and OPA query are annotated as entrypoints,
  `decision` has a `default`, and rules of the same name are kept
  together.

### Changed

- The gateway's policy fingerprint (which triggers `list_changed`
  notifications) covers only modules in packages below `mcp` and
  `data.mcp.rbac`, so other policies in a shared OPA do not affect it.

## v0.1.2 — 2026-09-30

Makes the SELinux package installable when it was built against a newer
release of the host's selinux-policy version. Upgrading from 0.1.1
needs no configuration changes.

### Fixed

- `mcp-gateway-selinux` could not be installed when it was built against
  a newer release of the host's selinux-policy version (seen on SLES
  16.1: "nothing provides 'selinux-policy >= VERSION-RELEASE'"). It now
  requires the selinux-policy version only, not also its release.

## v0.1.1 — 2026-09-29

Makes 0.1.0 work on openSUSE with SELinux enforcing, where the gateway
could not serve requests. Upgrading from 0.1.0 needs no configuration
changes; the packages create `/run/mcp-gateway` anew (tmpfiles.d) and
restart the services.

### Fixed

Found by the new VM test, which installs the packages on openSUSE
Tumbleweed with SELinux enforcing:

- The gateway failed to start: it could not give its client socket to
  the `mcp-users` group because it was not a member of that group
  (`SupplementaryGroups=mcp-users` in `mcp-gateway.service`).
- OPA failed to start with `--watch`: the SELinux policy lacked the
  `watch` permission on the policy directories.
- The gateway did not detect SELinux from inside its domain and started
  backends without their SELinux domain and MCS categories; it now
  checks the mount table.
- Clients could not connect after OPA restarted, and OPA could fail to
  start: both services declared `/run/mcp-gateway` as their
  `RuntimeDirectory=`, so systemd handed the directory, sockets included,
  to whichever started last. It is now created by tmpfiles.d
  (mode 0771, group `mcp-gateway`).
- On openSUSE, the gateway could not start any MCP server instance:
  systemd denied StartTransientUnit because the policy rule for it came
  from a reference-policy-only interface.
- The filesystem MCP server could not create files directly in the
  user's home directory (SELinux).
- SELinux denials from the gateway and OPA in normal operation: the MCS
  scan's walk over /proc (now silenced), the Go runtime reading sysctls
  and cgroup limits, and OPA's user lookup.
- The demo MCP server was labelled `bin_t` instead of `mcpsrv_fs_exec_t`:
  its file context entry lost to the base policy's more specific
  `/usr/libexec` entries.

### Added

- CI job `vm`: the packages on an openSUSE Tumbleweed VM (QEMU/KVM) with
  SELinux enforcing: labels, domains, per-user instances with distinct
  MCS pairs, policy decisions, polkit, credentials, kernel audit, and no
  SELinux denials (`test/vm`).

## v0.1.0 — 2026-09-28

First release. mcp-gateway makes stdio MCP servers on a Linux host
available to local and remote AI agents under central control: every
request is authorized by OPA, sensitive calls can require a human's
approval, each server runs confined by systemd and SELinux, and
everything is audited. Target distributions are openSUSE Tumbleweed,
Leap 16 and SLES 16, packaged with the Open Build Service.

### Transports and clients

- Local agents over a unix socket, identified by the kernel (peer
  credentials and SELinux label); `mcp-connect` shim for agents that can
  only spawn a command.
- Remote agents over MCP Streamable HTTP: OAuth 2.1 resource server
  (JWT/JWKS, RFC 9728 metadata, RFC 8707 audience), mapping to local
  accounts, allowed origins, mTLS with certificate-bound tokens
  (RFC 8705), resumable event streams.
- Per-server and aggregated endpoints with namespaced tools, prompts and
  resources.

### Policy

- OPA sidecar (unix socket), fail-closed: roles, permissions, bindings
  and approver rules as data; decisions `allow`, `deny` and `ask`;
  filtered listings; `list_changed` notifications on policy changes.
- Obligations: output redaction, size and rate limits, argument
  constraints, full audit, and pseudonymization with policy-controlled
  re-identification.
- Signed policy bundles (`mcp-policy-bundle`), bundle-server mode.
- Requests from MCP servers (sampling, elicitation, roots) decided by
  policy; elicitations asking for secrets refused unless allowed.

### Approvals

- Form, URL and out-of-band approval channels; scopes once, session or a
  duration; persistent grants; pending approvals survive disconnects and
  restarts.
- Control API on a unix socket; Cockpit page for approvals, grants,
  servers and instances, role bindings and audit records.
- Push notifications: desktop agent (`mcp-gateway-notify`) and e-mail.

### MCP server supervision

- Instances as transient systemd units per principal or per session, in
  a hardened sandbox, in their own SELinux domain with a unique MCS
  category pair; coordination with libvirt and container workloads.
- Idle stop, restart backoff, shared discovery instances with a cache,
  credentials through systemd, dynamic users for remote principals.

### Audit

- JSON audit records in the journal with keyed argument digests and
  decision ids correlated with OPA's decision log; kernel audit records
  (`TRUSTED_APP`) for denials, approvals, revocations, policy changes and
  MCS collisions.

### Packaging and documentation

- OBS packaging for openSUSE and SLES: `mcp-gateway`,
  `mcp-gateway-selinux`, `mcp-gateway-cockpit`, `mcp-gateway-desktop`,
  `mcp-gateway-demo-server`.
- User guide (`docs/user-guide/`) and architecture document
  (`docs/architecture.md`).

### Known limitations

- The confined systemd/SELinux path is covered by CI builds and the
  package smoke test, but not yet by tests on a real SELinux-enforcing
  host.
- SLES 15 and Leap 15 use AppArmor; no AppArmor profiles are provided.
- Policy bundles claim the whole OPA data tree (`"roots": [""]`), so they
  cannot share an OPA with other teams' bundles yet.
- Do not combine signed bundles with OPA's `--watch`: OPA does not verify
  signatures on watch reloads (the shipped drop-in leaves it out).
- Path arguments: `..` segments are rejected, symlinks inside an allowed
  tree are left to file permissions and SELinux.
- Pseudonymization is rule-based and covers only data flowing through the
  gateway from MCP servers.
