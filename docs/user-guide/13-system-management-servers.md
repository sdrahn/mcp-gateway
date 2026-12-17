# 13. System management servers (systemd, firewalld, zypp, suseconnect, snapper, podman, restarts, storage)

MCP servers that manage the host itself, such as `systemd-mcp`,
`firewalld-mcp` and `mcp-server-snapper`, differ from servers that work
on a user's files: they talk to system services over D-Bus, and those
services decide for themselves (through polkit or their own
configuration) what a caller may do. This chapter shows how to run them
behind the gateway so that:

- agents can read the system state freely,
- every change waits for a human's approval in Cockpit,
- the servers hold only the rights they need, and no one types an admin
  password into an agent.

The examples use the program names of the openSUSE/SLES packages
(`/usr/bin/systemd-mcp`, `/usr/bin/firewalld-mcp`,
`/usr/bin/mcp-server-snapper`); adjust the paths to your installation.
Upstream projects: [systemd-mcp](https://github.com/openSUSE/systemd-mcp)
(notes below are for version 0.3.5; 0.3.4 differs in checking reads),
[firewalld-mcp](https://github.com/janvhs/firewalld-mcp) (0.1.0),
[mcp-server-zypp](https://github.com/openSUSE/mcp-server-zypp) (0.1.2),
[mcp-server-snapper](https://github.com/aschnell/mcp-server-snapper)
(0.3.0), and `suseconnect-mcp`, package
`mcp-server-suseconnect`, part of
[connect-ng](https://github.com/SUSE/connect-ng). The podman setup is
the odd one out: [podman-mcp-server](https://github.com/manusa/podman-mcp-server)
(0.0.15) manages each user's own rootless containers, as that user
("podman-mcp-server" below).

## Setup packages

For systemd-mcp, firewalld-mcp, mcp-server-zypp, suseconnect-mcp,
mcp-server-snapper and podman-mcp-server, a package sets everything in
this chapter up:

| Package | Server | Roles to bind |
|---|---|---|
| `mcp-gateway-profile-systemd` | `systemd` | `systemd-reader` (units, logs, man pages, unit files); `systemd-operator` (also changes and other files, with approval) |
| `mcp-gateway-profile-firewalld` | `firewalld` | `firewalld-reader` |
| `mcp-gateway-profile-zypp` | `zypp` | `zypp-reader` (search, dependencies, updates, plans); `zypp-installer` (also install and remove, with approval; privileged server) |
| `mcp-gateway-profile-suseconnect` | `suseconnect` | `suseconnect-reader`; `suseconnect-admin` (also registration changes, with approval) |
| `mcp-gateway-profile-snapper` | `snapper` | `snapper-reader` (configs, settings, snapshots); `snapper-operator` (also creates snapshots; deletes them, changes configs and rolls back with approval) |
| `mcp-gateway-profile-podman` | `podman` | `podman-reader` (your containers, images, networks and volumes, container logs); `podman-operator` (also runs, stops and removes containers, pulls, builds, pushes and removes images, with approval) |

Each installs the server definition (in
`/usr/share/mcp-gateway/servers.d`), its roles (chapter 6, "Roles of
server setups"), and where needed an account (`mcp-sysmgmt`, for snapper
`mcp-snapper`) and a polkit rule. The SELinux domains come with `mcp-gateway-selinux`. The server
itself is only recommended, since it may come from elsewhere.

```bash
zypper install mcp-gateway-profile-systemd mcp-server-systemd   # the package of the program systemd-mcp
systemctl reload mcp-gateway.service         # or wait 10 s: reads the new definition
```

Then bind users or groups to the roles, in Cockpit or in the role data:

```yaml
bindings:
  groups:
    sysops: [systemd-operator, firewalld-reader, zypp-reader, gateway-docs-reader]
```

`gateway-docs-reader` lets the agent read the gateway's own
documentation, offline (chapter 10, "Asking an agent"), to find out why
a server or a tool does not show up.

- Approvals for these servers follow your approver rules
  (`"approvers"`); a setup does not set any.
- To change a shipped role, define a role of the same name in the role
  data; it replaces the shipped one.
- To change a definition, put a file of the same name in
  `/etc/mcp-gateway/servers.d`; an empty file there disables the server.
  The file name counts, not the `name:` in it: a file of another name
  defining the same server (a hand-made one from before the setup) keeps
  the gateway from starting ("server … is defined twice"); rename it to
  the package's file name or remove it.
- With signed policy bundles, rebuild the bundle after installing a
  setup (`mcp-policy-bundle`): the roles are part of the policy.
- To let mcp-server-zypp install and remove packages, make it a
  privileged server (chapter 4) by linking the shipped definition into
  the administrator's directory, where privileged servers are accepted:

  ```bash
  ln -s /usr/share/mcp-gateway/profiles/zypp-privileged.yaml /etc/mcp-gateway/servers.d/zypp.yaml
  systemctl reload mcp-gateway.service
  ```

  Users then need `zypp-installer`; every installation and removal waits
  for an approval. Not on a transactional system, whose `/usr` is
  read-only (chapter 2): there, install with `transactional-update`.
- mcp-server-snapper talks to snapperd, which answers an account only for
  the configs whose `ALLOW_USERS` name it ("snapper: the snapper
  configuration" below). Until you add `mcp-snapper` there, the server
  can list the configs and nothing else; `mcp-gateway-admin doctor` says so.
  Changing configs needs root: link
  `/usr/share/mcp-gateway/profiles/snapper-root.yaml` (root, in the
  sandbox) as `/etc/mcp-gateway/servers.d/snapper.yaml`. Rolling back
  needs root without the sandbox: link `snapper-privileged.yaml` there
  instead, as for zypp.

The rest of this chapter explains what the packages set up, and how to
do the same by hand for other servers.

## Three layers of authorization

A call from an agent to, say, `change_unit_state` passes three checks:

| Layer | Decides | Configured in |
|---|---|---|
| **gateway policy** | whether *this principal* may call *this tool* now: allow, deny, or ask for approval | role data (chapter 6) |
| **the MCP server's own authorization** (some servers) | whether the server acts at all | the server's command-line options |
| **the system service** (systemd, firewalld, snapperd) | whether the *account the instance runs as* may do this | polkit rules, service configuration |

An instance is a background service without a login session, so nothing
can answer a polkit password prompt: a call the service would
authenticate interactively fails with "Interactive authentication
required" or similar. The gateway does not collect passwords (MCP
forbids asking for them through the agent's client, and the gateway
would become a store of admin passwords). Instead, the gateway's
approval takes the place of the password prompt, and a polkit rule
grants the server's account the rights it needs, without a password.

## The account the servers run as

By default an instance runs as the requesting user (`run_as:
principal`). A polkit rule for that user then also applies outside the
gateway, for example to `systemctl` in the user's shell. To keep the
rights inside the gateway, run the servers as a dedicated system account
and write the polkit rules for that account:

```bash
# a system account without login (or: useradd --system)
cat >/etc/sysusers.d/mcp-sysmgmt.conf <<'EOF'
u mcp-sysmgmt - "mcp-gateway system management servers" / /usr/sbin/nologin
EOF
systemd-sysusers
```

For the system journal (`list_log`), add the account to the journal's
group; otherwise `systemd-mcp` falls back to its gatekeeper service,
which asks polkit for an admin password, and then shows only the
account's own (empty) journal:

```bash
echo 'm mcp-sysmgmt systemd-journal' >>/etc/sysusers.d/mcp-sysmgmt.conf
systemd-sysusers
```

With `run_as: mcp-sysmgmt`, every principal's instance runs as that
account; what each principal may do is then decided by the gateway's
policy alone, which is the point: the gateway's roles and approvals are
the only way to these rights.

## Server definitions

```yaml
# /etc/mcp-gateway/servers.d/systemd.yaml
name: systemd
command: ["/usr/bin/systemd-mcp"]
run_as: mcp-sysmgmt
confinement:
  selinux: mcpsrv_systemd_t
landlock:
  read: ["/var/log", "/run/log/journal", "/run/systemd", "/var/cache/man"]
tool_notes:
  list_log: >-
    from and to are RFC 3339 times with a time zone, e.g.
    2026-10-07T11:00:00+02:00 or 2026-10-07T09:00:00Z. Relative times
    (-1h) and other formats (2026-10-07 11:00:00) are refused: compute
    the time first.
```

```yaml
# /etc/mcp-gateway/servers.d/firewalld.yaml
name: firewalld
command: ["/usr/bin/firewalld-mcp"]
run_as: mcp-sysmgmt
confinement:
  selinux: mcpsrv_firewalld_t
landlock: {}
```

```yaml
# /etc/mcp-gateway/servers.d/snapper.yaml
name: snapper
command: ["/usr/bin/mcp-server-snapper"]
run_as: mcp-snapper
confinement:
  selinux: mcpsrv_snapper_t
```

Notes:

- On stdin/stdout, `systemd-mcp` 0.3.5 allows all reads and checks every
  change with polkit itself (`org.freedesktop.systemd1.manage-units` for
  its own process, without a login session to ask in). The polkit rule
  below answers that check as well as systemd's own. Calls that end with
  "calling method was canceled by user" mean the rule does not apply
  (wrong account, or the rule file is missing). Version 0.3.4 also
  checks every read (`list_loaded_units`, `list_log`, `get_file`, …)
  with polkit, as `com.suse.gatekeeper.readlog`, which its package
  defines as `auth_admin`: without a rule allowing that action for the
  account, every read fails with the same message. The rule below, and
  the setup package's from mcp-gateway 0.12.1 on, allow it; the doctor
  warns when no rule does and the server reports a version before 0.3.5
  (or, not having started it, cannot tell), and notes that a rule's
  `readlog` is no longer needed when it reports 0.3.5 or later. The
  action comes with the package's action file,
  `/usr/share/polkit-1/actions/com.suse.gatekeeper.policy`; without it
  polkit does not know the action, every read fails with "Action
  com.suse.gatekeeper.readlog is not registered", and no rule can help:
  update systemd-mcp to 0.3.5 or later, or install the file (the doctor
  warns for a server that reports 0.3.4 then). The `--allow-read` and
  `--allow-write` options have no effect in version 0.3.5; do not use
  `--noauth`, which is meant for its HTTP mode.
- `tool_notes` (chapter 4) tell agents what a tool's schema does not:
  `systemd-mcp`'s `list_log` takes `from` and `to` as Go times, which
  accept RFC 3339 only, and refuses "-1h" or "2026-10-07 11:00:00" with
  "json: cannot unmarshal … of type time.Time". The setup package's
  definition has this note. A definition of the same name in
  `/etc/mcp-gateway/servers.d` replaces the package's whole definition:
  copy its `tool_notes` into yours.
- `firewalld-mcp` (0.1.0) only reads: `get_default_zone`,
  `get_active_zones`, `get_services_for_zone`, `get_service_info` and
  `is_default_zone`. It needs polkit's `…FirewallD1.info` (runtime
  state) and, for `get_services_for_zone` and `get_service_info`,
  `…FirewallD1.config.info` (reading the permanent configuration), and
  nothing more (rule below).
- `get_file` reads any file or directory the account can read, within
  the definition's Landlock trees, and `get_file`, `get_man_page` and
  `list_log` run `getfacl`, `man` and `rpm`; the SELinux domain needs
  rules for those (see below), and so does the AppArmor profile
  `mcp-server-systemd` on SLES 15, which runs them in itself, `rpm`
  reading its database only (#602).
- The setup packages' definitions restrict their instances with
  Landlock (chapter 4, "Landlock"), a second wall behind the domain:
  `systemd` reads the system's configuration and programs (`/etc`,
  `/usr`, `/proc`, `/sys`), the logs and the journal (`/var/log`,
  `/run/log/journal`), `/run/systemd` and `/var/cache/man`;
  `firewalld` the configuration and programs only; `zypp` also the
  repositories' caches and zypp's state (`/var/cache/zypp`,
  `/var/lib/zypp`, `/var/log/zypp`; the rpm database is below `/usr`).
  `podman` reads the user's home, for `image_build`, and the user's
  runtime directory, for registry credentials. None of them
  writes beyond its private temporary directories. snapper
  lists the root directory itself, which Landlock allows only with
  everything below, and the privileged zypp and suseconnect install
  packages: those definitions have no ruleset. To read more with
  `get_file`, copy the definition to `/etc/mcp-gateway/servers.d` and
  widen its `landlock`. A tool failing with "permission denied" and no
  SELinux denial points at these rules (`mcp-gateway-admin doctor`).
- None of these servers needs `network: true`: the system bus is a unix
  socket, and so is the user's Podman service.
- The servers speak MCP on stdin/stdout. A server that also writes log
  lines to stdout breaks the protocol (the gateway logs "invalid message
  from backend … parse error" with the start of the line); use its
  option to log to stderr or a file.
- The gateway picks up new and changed definitions by itself;
  `mcp-gateway --check && systemctl reload mcp-gateway.service` checks
  them and applies them at once (chapter 4).

### mcp-server-snapper

[mcp-server-snapper](https://github.com/aschnell/mcp-server-snapper)
(notes for version 0.3.0) has seven tools. Six are calls to snapperd
over the system bus: `list_configs`, `get_config`, `list_snapshots`,
`create_snapshot` (single, or a pre/post pair around a change),
`delete_snapshots` and `set_config`. The seventh, `rollback`, runs
`snapper rollback`.

- snapperd checks the caller's uid. `list_configs` works for anyone;
  the snapshot tools need root, or an account in the config's
  `ALLOW_USERS` (or a group in `ALLOW_GROUPS`); `set_config` needs root.
  The setup runs the server as an account of its own, `mcp-snapper`, so
  that naming it in `ALLOW_USERS` grants nothing to the other servers.
- For `set_config`, run the server as root in the sandbox
  (`snapper-root.yaml`: no capabilities, no account to name in
  `ALLOW_USERS`, every config open to it).
- `rollback` creates its snapshots through snapperd but sets the
  default btrfs subvolume itself, which needs root and a writable root
  file system: no sandbox allows it. In `snapper-root.yaml` it fails
  after taking its snapshots (its tool note says so). For it, run the
  server privileged (`snapper-privileged.yaml`: root, no sandbox, still
  in `mcpsrv_snapper_t`). A rollback takes effect at the
  next boot. On a transactional system, roll back with
  `transactional-update rollback` instead (chapter 2).
- `create_snapshot` only adds a snapshot, which the config's cleanup
  removes again; `snapper-operator` allows it without approval, so that
  an agent can take a pre snapshot before a change and the post
  snapshot after it. Deleting snapshots, changing configs (which can
  turn the cleanup or the snapshots themselves off) and rolling back
  wait for an approval, a rollback always for one of its own (scope
  `once`).
- Leave `SYNC_ACL` off in configs that name `mcp-snapper`: with it,
  snapper gives the allowed users read access to the snapshots' files.
- Its input schemas mark every argument as required, also those a call
  does not use (`pre_number` of a single snapshot, the `number` of
  `rollback`, which may be null); a client that leaves one out gets a
  validation error from the server, not from the gateway.

### podman-mcp-server

[podman-mcp-server](https://github.com/manusa/podman-mcp-server) (notes
for version 0.0.15) lists, inspects, runs, stops and removes containers,
reads their logs, pulls, builds, pushes and removes images, and lists
networks and volumes. Unlike the servers above it manages no system
service: the setup runs each user's instance **as that user**
(`run_as: principal`), against the user's own rootless Podman, so an
agent can do nothing with containers its user could not do in a shell,
and sees no one else's.

- Each user who uses it needs their Podman service, which the user's
  systemd starts on demand, and an account that keeps the user's
  systemd running when they are logged out:

  ```bash
  systemctl --user enable --now podman.socket   # as the user
  loginctl enable-linger alice                  # as root, once per user
  ```

  Rootless Podman also needs subordinate ids for the user (`/etc/subuid`
  and `/etc/subgid`, which `useradd` usually fills in; `usermod
  --add-subuids 100000-165535 --add-subgids 100000-165535 alice`
  otherwise).
- The server talks to the socket only (`--podman-impl=api`, in the
  definition): its own fallback runs the `podman` program, which cannot
  work rootless in the instance's sandbox, and the server stops at its
  start without the user's socket ("podman implementation \"api\" not
  available"). So the definition requires it (`requires:
  ["/run/user/${UID}/podman/podman.sock"]`, chapter 4): to a principal
  without it, such as an agent's account that never logs in or a user
  who has not enabled `podman.socket`, the server is not offered. Its
  tools are left out of the lists, a call is refused with "server podman
  needs /run/user/UID/podman/podman.sock, which does not exist", and no
  instance is started, so no unit fails. The gateway sees the users'
  runtime directories but not into them: for a user whose `/run/user/UID`
  exists (logged in, or lingering) without the socket, the instance still
  starts and stops as before.
- What it lists is the same for everyone, but it starts only where the
  user's socket is, so its tools are listed from each user's own
  instance (`discovery: instance`), and `mcp-gateway-admin doctor` does
  not start it. Remote principals without a local account have no
  Podman and cannot use it.
- Podman itself, outside the instance, pulls, runs and builds: the
  instance needs no network (`network: false`). `image_build` sends the
  directory of the Containerfile to Podman, so the instance reads the
  user's home (Landlock: `${HOME}`, read only); a Containerfile
  elsewhere is refused with "permission denied".
- Registry credentials are the user's, as in their shell. The instance
  gets the user's runtime directory (`XDG_RUNTIME_DIR=/run/user/UID`,
  and `CONTAINER_HOST` naming the user's socket), and pulls and pushes
  use what `podman login` wrote there
  (`/run/user/UID/containers/auth.json`), else
  `~/.config/containers/auth.json` or Docker's `~/.docker/config.json`.
  The runtime directory is emptied when the user's systemd stops, at a
  reboot even with lingering; to keep credentials, log in with
  `podman login --authfile ~/.config/containers/auth.json REGISTRY`.
  The instance reads the files only (Landlock and its SELinux domain); a
  `podman login` while an instance runs is used from its next call on.
- `container_run` pulls the image if needed, removes the container when
  it stops, and without `ports` publishes every port the image exposes
  on a random host port. Rootless Podman cannot use host ports below
  1024 unless `net.ipv4.ip_unprivileged_port_start` allows it. The
  definition's `tool_notes` tell agents so.
- `podman-operator` makes every change wait for an approval, also
  `container_stop` and `image_pull`: an agent that runs, stops or
  removes containers acts on the user's services, and `image_push`
  publishes with the user's registry credentials. With the default
  approver rules the user approves their own calls (chapter 6).
- `image_build` (0.0.15) writes Podman's build output to its stdout, the
  MCP channel: the gateway skips those lines and logs each as "invalid
  message from backend … parse error" (`STEP 1/2: FROM …`, `COMMIT …`);
  the build and its answer are not affected.
- A system-wide (rootful) Podman is not set up: its socket,
  `/run/podman/podman.sock`, is as good as root on the host.

### suseconnect-mcp

`suseconnect-mcp` registers the system with SCC (or an RMT server) and
shows its registration. It refuses to run without root, talks to SCC,
counts the calls of each tool in `/var/lib/suseconnect-mcp`, caches the
ids of the system profiles it uploads in `/run/suseconnect`, and writes
the system credentials, even for the status, because SCC may hand out a
new system token with any request:

```yaml
# /etc/mcp-gateway/servers.d/suseconnect.yaml
name: suseconnect
command: ["/usr/bin/suseconnect-mcp"]
run_as: root
network: true
confinement:
  selinux: mcpsrv_suseconnect_t
sandbox:
  state_directory: suseconnect-mcp                # /var/lib/suseconnect-mcp
  read_write_paths: ["/etc/zypp/credentials.d"]   # SCCcredentials
```

- Running as root does not lift the sandbox: no capabilities, and
  everything but the paths above stays read-only. `RegistrationStatus`
  and `ListExtensions` work with this definition; the tools that change
  the registration (`RegisterSystem`, `ActivateProduct`,
  `DeactivateProduct`, `DeregisterSystem`) also set up repositories and
  services and are likely to need more paths (`/etc/zypp/repos.d`,
  `/etc/zypp/services.d`, `/var/cache/zypp`); open them only if agents
  are to change registrations, behind approval.
- `RegisterSystem` and `ActivateProduct` take the **registration code**
  as an argument: the agent supplies it, so its model sees it. Prefer
  registering by hand and leaving those tools to no one, or to approval
  by someone else (approver rules without `self`).
- The credentials file is labelled `system_conf_t`; the server's domain
  needs read and write access to it (find the rules with a permissive
  round, below). Keep that access to this one domain.
- In a role, allow the two reading tools and require approval for the
  rest:

  ```json
  {"server": "suseconnect", "tool": "RegistrationStatus"},
  {"server": "suseconnect", "tool": "ListExtensions"},
  {"server": "suseconnect", "tool": "*", "require_approval": true, "approval_channel": "oob"}
  ```

### mcp-server-zypp

[mcp-server-zypp](https://github.com/openSUSE/mcp-server-zypp) (notes
for version 0.1.2; the shipped roles need 0.1.1 or later, as 0.1.0
named its tools `install_package` and `remove_package`) searches packages, resolves dependencies and plans
installations with libzypp. `/usr/bin/mcp-server-zypp` speaks MCP and
starts a new worker, `/usr/libexec/mcp-server-zypp/zypp-mcp-tool`, for
every call. Six tools only read and plan (`search_packages`,
`find_providers`, `find_dependents`, `check_updates`, `plan_install`,
`plan_remove`) and work as any account:

```yaml
# /etc/mcp-gateway/servers.d/zypp.yaml
name: zypp
command: ["/usr/bin/mcp-server-zypp"]
run_as: mcp-sysmgmt
confinement:
  selinux: mcpsrv_zypp_t
landlock:
  read: ["/var/cache/zypp", "/var/lib/zypp", "/var/log/zypp", "/run/zypp.pid"]
```

- `confirm_install` and `confirm_remove` change the system and refuse to
  run unless the worker is root. An RPM transaction writes all over the
  file system, changes owners and runs package scripts, which no sandbox
  allows: for them, run the server as a **privileged server** (chapter
  4, with its SELinux module) instead of the definition above. Calls to
  it then need an approval unless a permission names the tool exactly,
  and the gateway does not stop it while a transaction runs. As any
  other account, the server does not offer the two tools at all, so
  `mcp-gateway-admin doctor` reports the role `zypp-installer` as naming
  tools the unprivileged server lacks; that is expected.
- The worker asks the user, by elicitation, whether to trust a new GPG
  key of a repository. The gateway passes such a request to the agent's
  client only with a `client` permission for `elicitation/create`
  (chapter 6), and only a client that supports elicitation can show it.
- Licenses are accepted with the `accepted_licenses` argument of
  `confirm_install`, which the agent fills in; the approval of that call
  is where a human sees them.
- In a role, allow the six reading tools by name (`search_packages`,
  `find_*`, `check_updates`, `plan_*`) and require approval for the rest.
- **A change cut off halfway.** The gateway never stops `confirm_install`
  or `confirm_remove` because the agent's token expired or its
  connection broke (chapter 4, "Servers that change the system"), but a
  crash, a reboot or a restart of the gateway after 28 minutes can, and
  an RPM transaction installs package after package: cut off, it leaves
  some installed and others not. On a system with a btrfs root, install
  `snapper-zypp-plugin` (usually installed with snapper on openSUSE):
  it takes a pre and a post snapshot around every zypp transaction,
  also those of mcp-server-zypp, so that a half-done change can be
  undone (`snapper undochange PRE..POST`, or a rollback, also through
  mcp-server-snapper). Check with `rpm -q snapper-zypp-plugin`, and with
  `snapper list` after an installation (a pre and post pair whose
  description names zypp). On a transactional system (chapter
  2) packages are changed only with `transactional-update`, into a new
  snapshot that becomes active at the next boot: all or nothing, but
  not through this server.
- Agents installing packages should ask for a task (chapter 5, "Long
  calls: tasks"): the installation then outlasts their token, and they
  fetch its result afterwards.

### Root jobs as units: refreshing the repositories

Some jobs need root and more than any sandbox gives: `zypper refresh`
writes its lock (`/run/zypp.pid`), the repositories' metadata
(`/var/cache/zypp`, `/var/lib/zypp`) and downloads them. As a command of
a command server (chapter 4, "Commands an administrator allows") it
fails with "Can't open /run/zypp.pid", and making it work there would
open `/run`, zypp's trees and the network to every command of that
server. Run such a job as a systemd unit instead, and let agents start
it through the `systemd` server: it runs as an ordinary root service,
and the gateway's policy and approval decide when.

```ini
# /etc/systemd/system/zypper-refresh.service
[Unit]
Description=Refresh the zypper repositories
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/zypper --non-interactive refresh
```

```bash
systemctl daemon-reload
systemctl start zypper-refresh.service      # once by hand: does it work?
journalctl -u zypper-refresh.service -n 20
```

An agent starts it with `change_unit_state` (`name`
`zypper-refresh.service`, `action` `start`) and reads the result with
`list_log` for the unit. With `systemd-operator` the start waits for an
approval, as every change does. To let a role start this one unit
without one, name the tool with both arguments: any other unit or
action falls through to the approval permission.

```yaml
roles:
  sysops:
    permissions:
      - server: systemd
        tool: change_unit_state
        args: {name: '^zypper-refresh\.service$', action: '^start$'}
      # ... systemd-operator's permissions, or the role above
```

`check_updates` of `mcp-server-zypp` reads the metadata on the system:
start the refresh first, or refresh on a schedule (a
`zypper-refresh.timer` with `OnCalendar=daily`). A `Type=oneshot` unit
counts as active only while it runs: `list_loaded_units` shows it
`inactive` once done, and its journal and `Result` say how it went.
The same pattern suits other root jobs a sandbox cannot hold (a backup,
a certificate renewal): one unit per job, one permission per unit.

## SELinux domains

`mcp-gateway-selinux` ships the modules `mcp_systemd`, `mcp_firewalld`,
`mcp_zypp`, `mcp_suseconnect`, `mcp_snapper` and `mcp_podman` (sources in the
gateway's `selinux/` directory); for those servers you need no module of
your own, and a module of yours with one of these names would be
replaced. What follows
shows how they are built, for other servers.
`mcp-gateway-admin profile` drafts such a module from a run of the server
(chapter 4, "Profiling a server").

The default domain for servers, `mcpsrv_generic_t`, may not use the
system bus, so these servers exit at start ("backend instance exited").
Give each its own domain with the gateway's template
(`mcp-gateway-selinux` installs the interface file; building needs
`selinux-policy-devel`):

```
# mcp_systemd.te
policy_module(mcp_systemd, 1.0)

mcp_gateway_backend_template(systemd)

dbus_system_bus_client(mcpsrv_systemd_t)
init_dbus_chat(mcpsrv_systemd_t)
optional_policy(`
	policykit_dbus_chat(mcpsrv_systemd_t)
')
```

```
# mcp_systemd.fc (the package installs the program under both names)
/usr/bin/systemd-mcp         --  gen_context(system_u:object_r:mcpsrv_systemd_exec_t,s0)
/usr/bin/mcp-server-systemd  --  gen_context(system_u:object_r:mcpsrv_systemd_exec_t,s0)
```

For firewalld (or snapper), the same with their names, and instead of
`init_dbus_chat` the service's interface:

```
optional_policy(`
	firewalld_dbus_chat(mcpsrv_firewalld_t)
')
```

```
# snapper: not every policy has an interface for snapperd, so plainly:
optional_policy(`
	gen_require(`
		type snapperd_t;
		class dbus send_msg;
	')
	allow mcpsrv_snapper_t snapperd_t:dbus send_msg;
	allow snapperd_t mcpsrv_snapper_t:dbus send_msg;
')
```

Build, install and label:

```bash
make -f /usr/share/selinux/devel/Makefile mcp_systemd.pp mcp_firewalld.pp mcp_snapper.pp
semodule -i mcp_systemd.pp mcp_firewalld.pp mcp_snapper.pp
restorecon -v /usr/bin/systemd-mcp /usr/bin/firewalld-mcp /usr/bin/mcp-server-snapper
```

Install the modules **before** naming the domains in the definitions: an
unknown `confinement.selinux` makes every start fail with
`status=229/SELINUX_CONTEXT`.

The tools may need more than the start does (reading the journal, for
example). Find the rest by running the domains permissive while using
the tools, then turn the denials into rules:

```bash
semanage permissive -a mcpsrv_systemd_t
# use the server's tools from an agent, then:
ausearch -m AVC,USER_AVC -ts recent | grep mcpsrv_systemd_t | audit2allow
semanage permissive -d mcpsrv_systemd_t
```

Many D-Bus denials are hidden by `dontaudit` rules; `semodule -DB` shows
them, `semodule -B` hides them again. D-Bus denials are logged by the
bus as `USER_AVC`, not `AVC`.

## Service permissions

### systemd and firewalld: polkit

```js
// /etc/polkit-1/rules.d/60-mcp-sysmgmt.rules
// The gateway's system management servers (run_as: mcp-sysmgmt) may manage
// units and read the firewall configuration. Which calls run is decided by
// the gateway, which requires approval for every change.
polkit.addRule(function(action, subject) {
    if (subject.user != "mcp-sysmgmt")
        return polkit.Result.NOT_HANDLED;
    if (action.id == "org.freedesktop.systemd1.manage-units" ||
        action.id == "org.freedesktop.systemd1.manage-unit-files" ||
        action.id == "org.freedesktop.systemd1.reload-daemon" ||
        action.id == "com.suse.gatekeeper.readlog")    // reads, systemd-mcp 0.3.4
        return polkit.Result.YES;
    if (action.id == "org.fedoraproject.FirewallD1.info" ||
        action.id == "org.fedoraproject.FirewallD1.config.info")
        return polkit.Result.YES;
    return polkit.Result.NOT_HANDLED;
});
```

polkit reads new rules immediately. Keep the rule as narrow as your use
allows: `action.lookup("unit")` holds the unit name for systemd's
actions, so a rule can name the units the servers may touch;
`pkaction | grep -E 'systemd1|FirewallD1'` lists the actions.

firewalld allows queries (`…FirewallD1.info`, `…FirewallD1.config.info`)
without a password only in an active login session, so even reading
needs the rule for a background account. A firewalld MCP server that
also changes the firewall needs the actions it uses as well
(`…FirewallD1.config`, `…FirewallD1.all`);
grant them only together with an approval permission for its changing
tools.

### snapper: the snapper configuration

snapperd does not use polkit; it lets non-root callers use a snapper
configuration whose `ALLOW_USERS` names them or whose `ALLOW_GROUPS`
names one of their groups. `set-config` replaces the value, so keep the
users already there:

```bash
snapper -c root get-config | grep ALLOW_          # who is allowed now
snapper -c root set-config "ALLOW_USERS=mcp-snapper"   # plus those, space-separated
mcp-gateway-admin doctor --server snapper --no-start    # "snapperd allows mcp-snapper the configs root"
```

Allowed callers can list, create and delete snapshots of that
configuration; changing it and rollbacks need root (the privileged
definition).

## Roles and approvals

A role that lets its holders read freely and makes every change wait for
approval (chapter 6 explains how permissions combine: one matching
permission **without** `require_approval` allows the call, so a role like
the shipped `admin`, which allows everything, never asks):

```yaml
roles:
  sysops:
    description: 'systemd, firewalld, snapper: read freely, change only with approval; the gateway documentation'
    permissions:
      - {server: gateway-docs, tool: '*'}
      - {server: gateway-docs, resource: '*'}
      - {server: systemd, tool: 'list_*'}
      - {server: systemd, tool: get_man_page}
      - {server: systemd, tool: check_restart_reload}
      - {server: systemd, tool: get_file, args: {path: '^/(etc|usr/lib)/systemd/'}}
      - {server: systemd, tool: '*', require_approval: true, approval_channel: oob}
      - {server: firewalld, tool: 'get_*'}
      - {server: firewalld, tool: is_default_zone}
      - {server: firewalld, tool: '*', require_approval: true, approval_channel: oob}
      - {server: snapper, tool: 'list_*'}
      - {server: snapper, tool: '*', require_approval: true, approval_channel: oob}
bindings:
  users:
    alice: [sysops]
approvers:
  default: [self, 'role:admin']
  systemd: ['role:admin']
  firewalld: ['role:admin']
  snapper: ['role:admin']
```

- The two `gateway-docs` permissions give the role the gateway's
  documentation (chapter 10, "Asking an agent"); the server has only
  reading tools, so they need no approval.
- Check the read patterns against the servers' actual tool names (a
  `tools/list` through `mcp-connect --server systemd`): a changing tool
  whose name starts with `list_` or `get_` would run without approval.
  Name `get_file` on its own, with the paths it may read freely: other
  paths fall through to the approval permission.
- `oob` puts the request into the Cockpit inbox (and desktop and mail
  notifications) whatever the agent's client supports; the agent waits,
  up to `approval_timeout` (chapter 3). Raise it if approvers need longer
  than the default two minutes.
- Without `self` in the server's approver rule, users cannot approve
  their own changes: someone holding `admin` must.
- Agents that open new MCP sessions often (Kit: one per run, and a new
  one after 5 minutes without calls; chapter 5) lose "session" grants
  early. Offer a short duration instead,
  e.g. `"approval_scopes": ["once", "1h"]` on the approval permissions
  (chapter 7).
- Do not also bind these users to `admin`: its permissions allow every
  call and nothing would ask.

## Pending restarts after an update

An update replaces programs and libraries on disk, but a service that
was already running keeps the old ones until it restarts, and some
updates (glibc, systemd, a kernel) want a reboot. `zypper ps -s` lists
the former, and zypper and transactional-update leave the flag
`/run/reboot-needed` for the latter. The package
`mcp-gateway-restarts-server` offers both to agents, read-only, as the
server `restarts` with one tool, `pending_restarts`:

| What it returns | From |
|---|---|
| the services (`services`: unit, process ids, packages) and processes (`processes`: pid, command, user, unit, deleted files, packages) that still use files an update replaced or removed, below `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/opt` or `/etc` | each process's memory map (`/proc/<pid>/maps`, files marked deleted), its control group and the rpm database (`rpm -qf`: the package that owns a file at that path now) |
| whether an update waits for a reboot (`reboot_needed`, `reboot_needed_since`) | `/run/reboot-needed` |
| the running kernel, the installed ones and whether a newer one is installed (`running_kernel`, `installed_kernels`, `newer_kernel_installed`) | `uname -r`; the kernel packages in the rpm database (their images, `/usr/lib/modules/<release>/vmlinuz`: the sandbox hides that directory itself) |

The tool takes no arguments, changes nothing (`readOnlyHint`) and
answers as text and in `structuredContent`; `processes whose memory
maps could not be read` (`unreadable`) says when the list may be
incomplete. A deleted temporary file, shared memory or a user's own
file is no update's doing and is not listed. Restarting a service or
rebooting is for other tools (the systemd server, with approval) or the
administrator.

Reading other users' memory maps needs `CAP_SYS_PTRACE`, which an agent's
own commands (the server `exec`, chapter 4) never get. The server holds
that capability and nothing else: a throwaway account, the sandbox of an
ordinary server without network, its own domain `mcpsrv_restarts_t`
(which may read every process's state in `/proc` but not its memory, run
`rpm -q` and see whether a file in `/run` exists). Unlike the gateway's
other servers it does not restrict itself with Landlock: Landlock
refuses a restricted process access to the memory maps of every process
outside its own ruleset, which is all this server reads. Since a definition that names a capability is accepted only
in `/etc/mcp-gateway/servers.d`, the package ships it as a profile; link
it to offer the server:

```bash
zypper install mcp-gateway-restarts-server
ln -s /usr/share/mcp-gateway/profiles/restarts.yaml /etc/mcp-gateway/servers.d/restarts.yaml
```

```yaml
# /usr/share/mcp-gateway/profiles/restarts.yaml
name: restarts
command: ["/usr/libexec/mcp-servers/mcp-server-restarts"]
confinement:
  selinux: mcpsrv_restarts_t
run_as: dynamic
network: false
sandbox:
  protect_home: "yes"
  capabilities: [CAP_SYS_PTRACE]
```

The gateway treats a server with a capability as a privileged one
(chapter 4, "Servers with a capability"): every decision goes to the
kernel audit log, and only a permission naming server and tool exactly
allows a call without approval. That is what the shipped role
`restarts-reader` does; bind it, or name the tool so in a role of your
own:

```json
{"server": "restarts", "tool": "pending_restarts"}
```

A permission with a wildcard (`"tool": "*"`, `"server": "*"`) lets the
call through only with an approval. `mcp-server-restarts --once`, as
root, prints what the tool would return.

## Storage health

Whether a disk is wearing out, and whether btrfs has seen errors on it:
the package `mcp-gateway-storage-server` offers this to agents,
read-only, as the server `storage`. Every call reads the devices itself,
once (smartd need not run, and its state is not used); nothing resets a
counter, starts a scrub or a self-test, or writes to a disk.

| Tool | Arguments | What it returns |
|---|---|---|
| `storage_devices` | none | the disks (`/sys/class/block`, no partitions, `ram` or `zram`): name, transport (`nvme`, `sata`, `usb`, `scsi`, `virtio`, `dm`, `md`, `loop`), model, serial, firmware, size, rotational, and whether `device_health` can read a health log (`health`, else `health_note`) |
| `device_health` | `device`: a name `storage_devices` lists, `nvme<N>n<M>` or `sd<x>` (no path, no partition) | a verdict (`ok`, `warning`, `failing`) with its reasons and the thresholds used; for an NVMe namespace the controller's SMART / Health log (critical warnings, temperature, spare, percentage used, media errors, unsafe shutdowns, power-on hours); for a SATA disk the drive's own SMART status (`smart_status_passed`) and its attribute table with thresholds |
| `btrfs_device_stats` | none | for each mounted btrfs, each device's error counters (write, read, flush, corruption, generation), from `/sys/fs/btrfs/<fsid>/devinfo/<devid>/error_stats` or the kernel's `GET_DEV_STATS` (never with its reset flag), with a verdict: corruption or generation errors fail, I/O errors warn |
| `btrfs_scrub_status` | none | for each mounted btrfs, whether a scrub runs and the last one btrfs-progs recorded (`/var/lib/btrfs/scrub.status.<fsid>`): start, duration, finished or canceled, bytes, errors found and corrected; uncorrectable errors fail, other errors, a canceled scrub or none recorded warn |

The verdicts:

- **NVMe**: failing when the controller reports the spare below its
  threshold, reliability degraded or the media read-only; warning on
  its other critical warnings, any media and data integrity error, or
  from 90% of the rated endurance used.
- **SATA**: failing when the drive's SMART status says a threshold is
  exceeded, or a pre-failure attribute is at its threshold; warning
  when another attribute is, or when sectors were reallocated (5), are
  pending (197) or uncorrectable (198), or errors were reported (187).

Disks behind USB bridges, SAS disks and virtual disks have no health
log the server reads (`health_note` says why); `smartctl -x` as root
covers more of them. Starting a scrub (`btrfs scrub start`) or a
self-test is for the administrator, or a tool of your own with approval.

Reading a health log needs rights an agent's own commands never get:
`CAP_SYS_ADMIN` (NVMe Get Log Page, the btrfs ioctls), `CAP_SYS_RAWIO`
(ATA pass-through) and `CAP_DAC_READ_SEARCH` (to open a disk, mode 0660
root:disk, for reading: unlike the group `disk` it grants no write), and
read access to the disks, which the sandbox of a server hides
(`PrivateDevices=`). The definition names them, with
`sandbox.read_devices` (chapter 4, "Servers with a capability"): the
instance sees SCSI/SATA disks and NVMe namespaces, and the kernel's
device control refuses it any write to them. It runs as a throwaway
account without network in its own domain `mcpsrv_storage_t`, which may
read sysfs, the disks (`fixed_disk_device_t`) and `/var/lib/btrfs`, and
send ioctls to the directories file systems are mounted on. Like
`restarts`, it does not restrict itself with Landlock, which allows
ioctls on a device only together with writing to it.

```bash
zypper install mcp-gateway-storage-server
ln -s /usr/share/mcp-gateway/profiles/storage.yaml /etc/mcp-gateway/servers.d/storage.yaml
```

```yaml
# /usr/share/mcp-gateway/profiles/storage.yaml
name: storage
command: ["/usr/libexec/mcp-servers/mcp-server-storage"]
confinement:
  selinux: mcpsrv_storage_t
run_as: dynamic
network: false
sandbox:
  protect_home: "yes"
  capabilities: [CAP_SYS_ADMIN, CAP_SYS_RAWIO, CAP_DAC_READ_SEARCH]
  read_devices: [block-sd, block-blkext]
```

As for `restarts`, only a permission naming server and tool exactly
allows a call without approval; the shipped role `storage-reader` names
the four tools. A wildcard lets a call through only with an approval.
`mcp-server-storage --once devices` (or `health=nvme0n1`,
`btrfs-stats`, `btrfs-scrub`), as root, prints what a tool would return.

## Checking and troubleshooting

`mcp-gateway-admin inspect --server systemd --roles
/usr/share/mcp-gateway/policy/mcp/profiles/systemd/data.yaml` (as root)
starts the server as the gateway does and reports roles that name tools
it does not have, for example after a server update (chapter 4,
"Inspecting a server").

```bash
# Can the gateway list each server's tools? (lists servers it could not)
curl -s --unix-socket /run/mcp-gateway/control.sock -X POST \
  --data-binary @/run/mcp-opa/rbac/data.json http://gw/v1/policy/whatif | jq .unchecked
# The gateway's decision for each call:
journalctl -u mcp-gateway.service -o cat | grep '"audit":true' | jq -c '{server,name,effect,reason}'
# What the servers said:
journalctl -u 'mcp-systemd-*' -u 'mcp-firewalld-*' -u 'mcp-snapper-*' -b
```

| Symptom | Cause | Fix |
|---|---|---|
| `unchecked`: "backend instance exited", the server's journal shows only systemd's start and exit messages | the server may not reach the system bus (and cannot even log why) | dedicated SELinux domain, as above; `semodule -DB` shows the hidden denials |
| podman: the server is unavailable, its journal shows "podman implementation \"api\" not available" | the user's Podman socket is not there (`/run/user/UID/podman/podman.sock`), though the user's runtime directory is | as the user, `systemctl --user enable --now podman.socket`; `loginctl enable-linger` the user |
| podman: not listed; a call answers "server podman needs /run/user/UID/podman/podman.sock, which does not exist" | the user has no runtime directory (never logged in, no lingering), as an agent's account: the server is not offered to it (`requires`) | for a user who should have it, as above; for an agent, nothing to do |
| podman: pulls fail with "failed to stat file /run/containers/UID/auth.json: permission denied" | before 1.1.1 the instance had no `XDG_RUNTIME_DIR`, and Podman's library looked for credentials in `/run/containers`, which rootful Podman makes root's | update; or, on 1.1.0, a copy of the definition in `/etc/mcp-gateway/servers.d/podman.yaml` with `env:` `XDG_RUNTIME_DIR: /run/user/UID` (the user's uid) |
| `status=229/SELINUX_CONTEXT` | the definition names a domain whose module is not installed | install the module, or remove `confinement.selinux` |
| "invalid message from backend … parse error" | the server writes non-MCP output to stdout | its option for logging to stderr or a file |
| a change runs without approval (audit: `effect: allow`) | a role of the principal allows the tool without approval (often `admin`) | check the principal's roles; only reads may match a permission without `require_approval` |
| audit: `ask`, but nothing appears in Cockpit | the approval could not be delivered | `journalctl -u mcp-gateway.service \| grep -iE 'approval\|elicit'`; the control socket must be enabled |
| "calling method was canceled by user" | `systemd-mcp`'s own authorization: its polkit check found no rule for the account in `run_as` (for reads with 0.3.4: none allowing `com.suse.gatekeeper.readlog`; the doctor says so), or the file `get_file` names is not readable for the server (the gateway's own configuration never is) | the polkit rule above, for that account; for the gateway's configuration, the server `gateway-admin` (chapter 10, "Asking an agent"). The `--allow-*` options have no effect in 0.3.5; do not use `--noauth` |
| "Action com.suse.gatekeeper.readlog is not registered" | `systemd-mcp` 0.3.4 checks reads with this polkit action, and polkit does not know it: the action file `/usr/share/polkit-1/actions/com.suse.gatekeeper.policy` is missing, unreadable for polkitd (its SELinux label), or not read yet | systemd-mcp 0.3.5 or later; or install the file, `restorecon -v` it and `systemctl restart polkit.service` |
| "Interactive authentication required", `NOT_AUTHORIZED` after approval | the service's polkit check for the instance's account | the polkit rule above, for the account in `run_as` |
| snapper calls fail with "D-Bus call failed: org.freedesktop.DBus.Error.Failed" | the account is not in the snapper configuration's `ALLOW_USERS`/`ALLOW_GROUPS` (`mcp-gateway-admin doctor` names it), or the tool needs root (`set_config`, `rollback`) | `snapper -c <config> set-config ALLOW_USERS=…`; for root, the privileged definition |
| role data edits do not take effect | the file in force is another one (`data.yaml` before `data.json`), the role data does not parse, or it was not rendered (`mcp-policy-render.service` not running) | `mcp-gateway-admin doctor` (role data, role data for OPA); `journalctl -u mcp-policy-render.service`; `systemctl restart mcp-policy-render.service`; compare `curl -s --unix-socket /run/mcp-gateway/opa.sock http://opa/v1/data/mcp/rbac/bindings` with the file |
