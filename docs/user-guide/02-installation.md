# 2. Installation

The packages, the first start, SELinux, and installing from source. The
configuration itself is chapter 3.

## Requirements

- **SLES 16 or openSUSE Leap 16**; openSUSE Tumbleweed is built too, as
  the development platform. **SLES 15 SP7** confines with AppArmor
  instead of SELinux, with fewer packages ("SLES 15 SP7 and AppArmor"
  below).
- **OPA** (`/usr/bin/opa`), the Open Policy Agent binary.
- **SELinux** in enforcing mode is recommended (the gateway also runs
  without it, with less isolation).
- **Landlock** in the kernel's list of security modules, as the kernels
  of SLES 16, Leap 16 and Tumbleweed have it (`cat
  /sys/kernel/security/lsm` names `landlock`): the shipped servers'
  definitions restrict their instances with it. Without it, instances
  start without that restriction and `mcp-gateway-admin doctor` warns
  (chapter 4, "Landlock").
- For the web console: **Cockpit** (`cockpit`, `cockpit-bridge`).
- For remote agents: an OAuth 2.1 / OpenID Connect identity provider and
  a TLS certificate for the gateway.

## Installing the packages (openSUSE / SLES)

The packages are built in the Open Build Service (`packaging/suse`). Add
the repository of the OBS project that builds them and install:

```bash
zypper addrepo https://download.opensuse.org/repositories/<project>/<distribution>/ mcp-gateway
zypper refresh
zypper install mcp-gateway            # daemon, mcp-connect, policy, units
zypper install mcp-gateway-cockpit    # optional: web console page
zypper install mcp-gateway-desktop    # optional: desktop notifications
zypper install mcp-gateway-fs-server  # optional: file server "fs", docs server "gateway-docs"
zypper install mcp-gateway-exec-server  # optional: command server "exec" (chapter 4)
zypper install mcp-gateway-restarts-server  # optional: server "restarts", pending restarts after an update (chapter 13)
zypper install mcp-gateway-storage-server   # optional: server "storage", disk health and btrfs errors, read only (chapter 13)
zypper install mcp-gateway-tools      # optional: inspect, profile, review for adding servers (chapter 4)
zypper install mcp-gateway-profile-systemd mcp-server-systemd  # optional: setup of a system management server and the server itself (chapter 13)
```

`mcp-gateway-selinux` is pulled in automatically where the targeted
SELinux policy is installed. The packages create:

| Account / group | Purpose |
|---|---|
| user `mcp-gateway` | runs the gateway |
| user `mcp-opa` | runs OPA |
| group `mcp-gateway` | shared by both (runtime directory) |
| group `mcp-users` | local users allowed to connect to the gateway |

### SLES 15 SP7 and AppArmor

SLES 15 uses AppArmor, not SELinux. Its packages differ:

- `mcp-gateway-apparmor` instead of `mcp-gateway-selinux`, pulled in
  where AppArmor is installed: the profiles of the gateway
  (`mcp-gateway`), OPA (`mcp-opa`), the role data's renderer
  (`mcp-policy-render`) and the servers (`mcp-server-*`) in
  `/etc/apparmor.d`. Its installation loads them; restart
  `mcp-policy-render.service` and `mcp-gateway.service` afterwards, which
  enter their profiles when they start. Additions go to
  `/etc/apparmor.d/local/<profile>`, which the profiles include and
  updates keep (`local/mcp-server-exec` holds the child profiles of the
  shipped commands, chapter 4).
- Of the server setups only `mcp-gateway-profile-systemd`; no
  `mcp-gateway-cockpit` (SLES 15 has no Cockpit) and no
  `mcp-gateway-tests`.
- `opa` is not in the SLES 15 repositories: install it from the OBS
  project that builds mcp-gateway, or build it (packaging/suse/README.md).
- **Landlock must be turned on.** The SP7 kernel has it built in, but a
  default installation boots with `security=apparmor`, which leaves it
  out: `cat /sys/kernel/security/lsm` shows
  `lockdown,capability,apparmor,bpf`. On a host with AppArmor, Landlock
  keeps the instances of a server apart, and a definition with
  `landlock` does not start without it (chapter 4), among them the
  shipped `exec` and `systemd`. Replace `security=apparmor` with an
  `lsm=` list that adds `landlock`, and reboot:

  ```bash
  sed -i 's/security=apparmor/lsm=lockdown,capability,landlock,apparmor,bpf/' /etc/default/grub
  grub2-mkconfig -o /boot/grub2/grub.cfg
  reboot
  cat /sys/kernel/security/lsm     # lockdown,capability,landlock,apparmor,bpf
  ```

  AppArmor stays as it was. The SP7 kernel then offers Landlock ABI 6
  (files, TCP ports, scoping). `mcp-gateway-admin doctor` names the
  line for the host's own list when Landlock is missing from it.
- The SP7 kernel's AppArmor does not mediate Unix sockets, nor D-Bus
  (no `network/af_unix` or `dbus` feature in
  `/sys/kernel/security/apparmor/features`, and dbus-daemon 1.12): a
  server's profile keeps it from opening the gateway's sockets as files,
  but not from connecting to them, and an instance running as a member
  of `mcp-users` may by the sockets' group. The gateway refuses such
  clients itself: one whose process runs in a server's profile (or
  OPA's) is closed at once and logged (`local client refused`, #601).
  What the systemd server may do over D-Bus is decided by polkit alone
  (chapter 13), not by its profile's `dbus` rules.
- systemd 254 does not name the unit to polkit when the gateway starts
  an instance, so `50-mcp-gateway-sle15.rules` lets the gateway's account
  make the requests of `org.freedesktop.systemd1.manage-units` that name
  none: starting transient units, and systemd's `ClearJobs`,
  `ResetFailed` and `EnqueueMarkedJobs`. Requests for an existing unit
  name it, and the gateway still may not stop or restart `mcp-opa.service`
  or any other unit but its instances.

The gateway uses the profiles only when they are loaded: it runs in its
own profile `mcp-gateway` then (`cat /proc/$(pidof mcp-gateway)/attr/apparmor/current`
says `mcp-gateway (enforce)`; the list of loaded profiles,
`/sys/kernel/security/apparmor/profiles`, is root's only). Otherwise its
instances run in systemd's sandbox only, and it warns at start;
privileged servers do not start then, unless
`supervisor.allow_unconfined_privileged: true` (chapter 3) runs them as
root in the sandbox only. A server
reaching for the gateway's configuration, state or sockets is denied and
logged (`apparmor="DENIED"` in the kernel log).

### Transactional systems

On openSUSE MicroOS, SLE Micro, Leap Micro and other systems with
transactional updates, `/usr` is read-only: packages are installed into
a new snapshot that becomes active at the next boot.

```bash
transactional-update pkg install mcp-gateway mcp-gateway-profile-systemd mcp-server-systemd
reboot
```

- An SELinux module installed or updated in a transaction (with
  `mcp-gateway-selinux` or a setup package) takes effect at the next
  boot; until then the running system has the previous policy, and
  `seinfo -t <type>` reports a new type as missing. A program installed
  in that time keeps the label it would have without its module (for
  example `bin_t`): its file is labeled as it is written, and the running
  kernel refuses a type it does not know yet. Such a program cannot
  start in its domain, also after the reboot. So install a server
  program in the same transaction as the update of its module, or reboot
  in between. This includes updates: after updating to a release with a
  new server domain (0.6: `mcpsrv_exec_t`), reboot before installing the
  new server's package.
- After a reboot into a new snapshot, run `mcp-gateway-admin doctor`. It
  reports a server whose SELinux type is not in the running policy
  ("*type* is not in the loaded policy: servers … cannot start") and a
  program with the wrong label ("program *name*: … is labeled bin_t, the
  policy says …"), with the fix: `transactional-update run restorecon -v
  <program>` and a reboot (`restorecon` alone reports "Read only
  filesystem").
- `/etc` and `/var` stay writable: definitions, role data and the
  gateway's state are changed as on other systems.
- A privileged server cannot change `/usr`: the privileged zypp server
  cannot install or remove packages (zypper refuses on a read-only
  root); install with `transactional-update` instead. Searching and
  planning work. `mcp-gateway-admin doctor` notes it ("read-only /usr").
- The file server (`mcp-gateway-fs-server`) works on home directories as
  on other systems; directories on the read-only root file system it
  shows as read-only and refuses to change, saying why (chapter 4).
- Snapshots and the default subvolume belong to transactional-update
  (`transactional-update rollback`); do not use the snapper server's
  `rollback` there.

## First start

```bash
# Who may use the gateway: members of mcp-users.
usermod -aG mcp-users alice

# Start the gateway (it pulls in mcp-opa.service).
systemctl enable --now mcp-gateway.service

# Check.
systemctl status mcp-gateway.service mcp-opa.service
journalctl -u mcp-gateway.service -b
mcp-gateway --check          # validates the configuration, the MCP server definitions and the role data
mcp-gateway-admin doctor     # the self-check (chapter 10)
```

`mcp-gateway --check` prints the configuration file in use and the
number of registered MCP servers, or the first error it finds; the unit
runs it before every start.

Out of the box the gateway:

- listens on `/run/mcp-gateway/mcp.sock` (mode 0660, group `mcp-users`
  as shipped in `gateway.yaml`) and serves the control API on
  `/run/mcp-gateway/control.sock`;
- knows the MCP servers defined in `/usr/share/mcp-gateway/servers.d`
  (installed by packages) and `/etc/mcp-gateway/servers.d` (yours);
- decides with the shipped policy and the shipped default role data,
  `/usr/share/mcp-gateway/rbac/data.yaml` (roles `viewer`, `developer`,
  `admin`; group `dev` → developer, group `wheel` → admin), until you
  write your own to `/etc/mcp-gateway/policy/rbac/data.yaml` (chapter 6);
- does not listen on the network (remote access is off until configured,
  chapter 5).

Users must log in again after being added to `mcp-users`.

### Try it with the file server

```bash
zypper install mcp-gateway-fs-server
systemctl reload mcp-gateway.service            # or wait 10 s
getent group dev || groupadd dev                # the shipped role data binds this group to "developer"
usermod -aG dev alice                           # "developer" role in the shipped role data
```

As alice (after logging in again), start an MCP client with
`mcp-connect --server fs`, or talk to it directly:

```bash
printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"shell"}}}' \
 '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
 | mcp-connect --server fs
```

The developer role may read, list and search files in the home directory,
must get approval to write, edit, create directories and move (on the
approval page), and may not delete.

## SELinux

With `mcp-gateway-selinux` installed:

```bash
semodule -l | grep mcp_gateway           # module loaded
ps -eZ | grep -E 'mcpgw_t|mcpopa_t'      # gateway and OPA in their domains
```

Booleans (all off by default):

| Boolean | Turn on when |
|---|---|
| `mcpopa_can_network` | OPA fetches policy bundles from a bundle server (chapter 6) |
| `mcpgw_can_send_mail` | the gateway sends approval mail (chapter 7) |
| `mcpsrv_http_connect_any` | a server defined with `url` listens on a port that is not an HTTP port (chapter 4) |

```bash
setsebool -P mcpgw_can_send_mail on
```

For remote access, label the HTTPS port, and open it in the firewall:

```bash
# -m where the policy already labels the port (8443 is often http_port_t)
semanage port -a -t mcp_port_t -p tcp 8443 2>/dev/null || semanage port -m -t mcp_port_t -p tcp 8443
firewall-cmd --permanent --add-port=8443/tcp && firewall-cmd --reload
```

## Other packages

- **Cockpit page** (`mcp-gateway-cockpit`): enable Cockpit
  (`systemctl enable --now cockpit.socket`) and open
  `https://<host>:9090`, section "MCP Gateway". Chapter 8.
- **Desktop notifications** (`mcp-gateway-desktop`): starts with every
  graphical session (XDG autostart) and does nothing for users outside
  `mcp-users`. Chapter 7.

## Installing from source

```bash
git clone https://github.com/sdrahn/mcp-gateway.git && cd mcp-gateway
make build                       # bin/: mcp-gateway, mcp-gateway-admin, mcp-gateway-tools, mcp-connect,
                                 #       mcp-gateway-notify, mcp-server-fs, mcp-server-exec, mcp-server-restarts,
                                 #       mcp-server-storage
sudo make install install-selinux install-cockpit install-desktop install-demo \
     PREFIX=/usr SYSCONFDIR=/etc DISTCONFDIR=/usr/etc
sudo systemd-sysusers /usr/lib/sysusers.d/mcp-gateway.conf
sudo semodule -i /usr/share/selinux/packages/targeted/mcp_gateway.pp.bz2
sudo restorecon -RF /etc/mcp-gateway /usr/etc/mcp-gateway /usr/bin/mcp-gateway
sudo systemctl daemon-reload
sudo systemctl enable --now mcp-gateway.service
```

Build requirements: Go ≥ 1.25, `opa` (tests), `golangci-lint` (lint),
and the SELinux reference policy development files for the module
(`selinux-policy-devel` on openSUSE). `make check` runs formatting, vet,
unit and end-to-end tests and the policy tests.

The Makefile's directory variables (`PREFIX`, `BINDIR`, `SBINDIR`,
`LIBEXECDIR`, `DATADIR`, `SYSCONFDIR`, `DISTCONFDIR`, `UNITDIR`,
`SYSUSERSDIR`, `POLKITDIR`, `COCKPITDIR`, `SELINUXDIR`, `DESTDIR`) adapt the
layout to other distributions.

The gateway starts MCP server instances as transient systemd units over
D-Bus. The package's polkit rule
(`/usr/share/polkit-1/rules.d/50-mcp-gateway.rules`) lets the
`mcp-gateway` user start and stop units named as its instances,
`mcp-<server>-<id>.service` (`<id>`: 16 hex digits), and nothing else,
not its own `mcp-gateway.service` or `mcp-opa.service`. Its polkit action
(`/usr/share/polkit-1/actions/io.github.sdrahn.mcp-gateway.policy`)
asks users for their password when they approve their own requests on
the command line or in Cockpit (chapter 7).

## Development mode

For trying the gateway without root, systemd units or SELinux:

```bash
examples/dev/run-dev.sh            # OPA + gateway in exec mode, file server on $HOME
```

`supervisor.mode: exec` starts MCP servers as plain child processes of the
gateway, **without systemd's sandbox and SELinux**; only the definitions'
`landlock`, and the gateway's own servers' restriction of themselves,
still apply. Use it for development only.

## Uninstalling

```bash
systemctl disable --now mcp-gateway.service mcp-opa.service
zypper remove mcp-gateway mcp-gateway-selinux mcp-gateway-cockpit mcp-gateway-desktop mcp-gateway-fs-server
```

Before that, remove what you built on the gateway's SELinux types: the
gateway's module cannot be removed while they use them, and stays
loaded otherwise.

- Your own modules for MCP servers (`semodule -l | grep mcp_`, for
  example one made with `mcp-gateway profile`, chapter 4):
  `semodule -r mcp_git`.
- Ports you gave `mcp_port_t`, `mcp_metrics_port_t` or `mcp_opa_status_port_t`
  (`semanage port -l | grep mcp_`): `semanage port -d -p tcp 8443`.

`/etc/mcp-gateway` (your configuration) and `/var/lib/mcp-gateway`
(grants, pending approvals, audit key) are left in place; remove them by
hand if they are no longer needed. Your role data
(`/etc/mcp-gateway/policy/rbac/data.yaml`) stays as it is,
and is in force again after installing again.

**Updating from 1.4 or earlier**: those packages installed the default
role data as `/etc/mcp-gateway/policy/rbac/data.json`. An unchanged copy
is removed on update (the update says so), and the shipped default in
`/usr/share/mcp-gateway/rbac/data.yaml` is in force from then on, with
its future changes. A changed copy stays and is yours, but JSON is no
longer read since 1.7: until it is converted the gateway denies every
request (the update names the file, chapter 6). Convert it to YAML, with
room for comments, best before updating to 1.7:

```bash
mcp-gateway-admin policy convert      # writes data.yaml next to data.json; data.yaml is in force
mcp-gateway --check-policy-data       # checks data.yaml
rm /etc/mcp-gateway/policy/rbac/data.json   # once you no longer need it (ignored meanwhile)
```

Saving in Cockpit's role editor does the same: it writes `data.yaml`
and leaves `data.json` in place, ignored.
