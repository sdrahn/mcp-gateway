# 4. MCP servers

The gateway runs MCP servers that speak MCP over **stdio** (`command`),
and connects to servers that speak **Streamable HTTP**, on the host or
elsewhere (`url`; "Servers that speak HTTP" below). Each server is
registered by a small YAML file; the gateway starts instances of it on
demand, one per principal (or per session), confined by systemd and
SELinux, and stops them when idle (for a `url` server, the instance is
the connector that relays to it).

## Registering a server

Create one file per server in `/etc/mcp-gateway/servers.d/` (packages
install theirs to `/usr/share/mcp-gateway/servers.d/`, and their programs
to `/usr/libexec/mcp-servers/`), and check it. A server that is not part
of a package (your own, or from a third party) is registered only by such
a file in `/etc/mcp-gateway/servers.d/`; installing its program does not
register it. The example below uses a program `mcp-git` that does not
exist: replace the path with that of the server you installed. The file
server `fs` of the package `mcp-gateway-fs-server` is registered already.
The running gateway picks it up when the file is written (chapter 3,
"Changing the configuration while the gateway runs"):

```yaml
# /etc/mcp-gateway/servers.d/git.yaml
name: git
command: ["/usr/libexec/mcp-servers/mcp-git"]
```

```bash
mcp-gateway --check
systemctl reload mcp-gateway.service    # optional: at once, and fails on a broken definition
```

### Changing definitions while the gateway runs

The gateway reloads the server definitions when a file in either
`servers.d` is added, changed or removed, and on `systemctl reload
mcp-gateway.service`; sessions stay open:

- a new server appears in the sessions' lists (clients are sent
  `notifications/tools/list_changed`);
- a changed server: each session's next call to it starts an instance
  from the new definition. The old instance keeps running until no
  session uses it any more and no call on it is running, so calls in
  progress finish and sessions move over one by one;
- a removed server's instances stop once their running calls are
  answered, and calls to it fail as for an unknown server.

A reload loads and validates all definitions before it changes anything.
If a file does not parse or validate, two files name the same server, or
no definitions are left, nothing changes: the gateway serves the
definitions it had, logs the error, audits it (`mcp-config-reload`,
chapter 9), and `mcp-gateway-admin doctor` warns about it until a reload
succeeds. `systemctl reload` runs `mcp-gateway --check` first and fails
then, so you see the problem at once. The gateway's own configuration
(`gateway.yaml`) is reloaded the same way; some of its keys take effect
at the next start only (chapter 3, "Changing the configuration while the
gateway runs").

A server is only usable by principals whose roles have permissions for it
(chapter 6). A server nobody has permissions for is invisible.

`mcp-gateway-admin doctor --server git` (as root) then checks that the
server starts, that roles do not name tools it lacks, and whether SELinux
denied it something (chapter 10, "Self-check").

### Inspecting a server

`mcp-gateway-admin inspect` starts a server, lists its tools, prompts and
resource templates, classifies each tool as reading or changing, and
drafts roles for it. Use it before writing roles, and to check roles
after a server update. It comes, with `profile` and `review` below, in
the package `mcp-gateway-tools` (`zypper install mcp-gateway-tools`):

```bash
# A registered server, started as the gateway starts it for discovery
# (through systemd, in its sandbox and SELinux domain; as root):
mcp-gateway-admin inspect --server git

# Check role data against the tools the server really has:
mcp-gateway-admin inspect --server git --roles /run/mcp-opa/rbac/data.json   # the role data in force

# A server not registered yet, as a child process of yours (without
# systemd and SELinux, under Landlock; refused as root). Writes the
# drafts git.yaml and roles.json to ./git-drafts:
mcp-gateway-admin inspect --name git --out ./git-drafts -- /usr/libexec/mcp-servers/mcp-git
```

A server started by command (or a registered one with `--exec`) runs
under Landlock (see [Landlock](#landlock)): it reads the system, writes
a directory of its own that is its home and `TMPDIR` (removed
afterwards), may read and execute its program and the existing
absolute paths on its command line, and has no TCP. `--home` gives it
your home instead, `--network` TCP, `--allow DIR` another tree to read
and execute (a server's package beside its script, for example). A
server that fails with "permission denied" may need one of them; a
definition's own `landlock` applies as well. Landlock is a second wall,
not systemd's sandbox or an SELinux domain: start servers you do not
trust with `--server`, as root, through systemd.

The report shows for each tool its class and why: the MCP annotations
the server gives (`readOnlyHint`, `destructiveHint`) and the first word
of its name (`get`, `list`, … read; `set`, `delete`, `install`, …
change). Arguments that look like paths are listed as candidates for an
`args` constraint (chapter 6).

The drafted roles are `<server>-reader`, with the tools the server marks
read-only by exact name, and `<server>-operator`, which adds every other
tool after an out-of-band approval. Tools that only their name marks as
reading need approval in the draft: annotations and names come from the
server and prove nothing. Review the report, move tools you have checked
into the reader role (or use `--read-by-name`), and copy the roles into
your role data or a setup package.

The report also lists tool arguments whose schema leaves agents
guessing, as candidates for `tool_notes` ("What agents see about their
limits", below):

- **times without a format**: string arguments that look like times or
  dates (names such as `since`, `start_time`, `createdAt`, or a
  description with "time" or "date") whose description does not say how
  to write them. A Go `time.Time` argument has the schema
  `{"type": "string"}` and accepts RFC 3339 only; systemd-mcp's
  `list_log` (`from`, `to`) is one;
- **no description**: string arguments without description, enum,
  pattern or format, for which agents have only the name.

Each comes with a draft note to complete, after finding out what the
server takes (its documentation or source); the draft definition of
`--out` has them as comments. A tool the definition already has a note
for is marked "has a note"; notes for tools the server does not offer
are listed. Only the schemas are read: no tool is called to try values.

The role check reports a permission that names a tool or prompt the
server does not have as an error (exit status 1), a pattern that matches
none as a warning, and tools no permission names as information. A
server that changes its tools in an update shows up this way before
users miss them.

What a server lists can depend on how it runs: mcp-server-zypp offers
its installing tools only as root (the privileged definition), and
systemd-mcp offers `get_man_page` only where `man` is installed.
`inspect` reports what the definition it starts offers on this system;
check roles meant for another definition with that definition (for
example through `--config` with a configuration whose `servers_dir`
holds it).

What `inspect` does not find out is what the server needs from the
system: SELinux rules, polkit actions, an account, the network. That is
what `mcp-gateway-admin profile` is for.

### Profiling a server

`mcp-gateway-admin profile` runs a registered server with its SELinux domain
permissive (only that domain), calls its tools and drafts a policy
module from the denials of the run:

```bash
# Register the server first (with run_as, if it should run as an account):
cat >/etc/mcp-gateway/servers.d/git.yaml <<'END'
name: git
command: ["/usr/libexec/mcp-servers/mcp-git"]
END

# As root, with selinux-policy-devel installed:
mcp-gateway-admin profile --server git --out ./git-profile
```

A server that still runs in the default domain `mcpsrv_generic_t` gets a
new domain, `mcpsrv_git_t`, from the gateway's template; for one with a
domain of its own, the draft adds to it (`mcp_git_local`). While it
runs, a temporary module `mcpprof_git` makes the domain permissive (and
labels the program), and the policy's dontaudit rules are off
(`semodule -DB`): a denial they keep silent is allowed without a trace in
a permissive domain, and the server would fail on it once enforcing
(firewalld-mcp needs to search `/run/dbus`, which the policy denies
silently). At the end the module is removed and the rules are back on;
both switches rebuild the policy and take a while. `--keep-dontaudit`
skips the switch. The rules are off for the whole system, so the audit
log has denials of other programs from that time too (the gateway's
own scan of `/proc` for MCS categories, for one); they are not
problems.

It calls the tools that read (see "Inspecting a server" above) with
arguments made up from their schemas: enough to run the code that talks
to the system, not to succeed. Real arguments, and calls of other tools,
come from a file:

```json
{"get_file": {"path": "/etc/hosts"}, "log": [{"count": 5}, {"count": 0}]}
```

```bash
mcp-gateway-admin profile --server git --out ./git-profile --calls calls.json
```

`--call-all` calls every tool with made-up arguments: only on a system
that may be changed, such as a test VM.

The drafts directory then holds:

| File | Content |
|---|---|
| `mcp_git.te`, `mcp_git.fc` | the module: the template and one allow rule per kind of access seen, with paths and programs as comments; already compiled to `mcp_git.pp` |
| `git.yaml` | the definition with `confinement.selinux: mcpsrv_git_t` (and `network: true` if the server connected to the network), and a `landlock` of the trees it used (below) |
| `report.txt` | the calls and their answers, the denials, and hints |
| `calls.json` | the calls and their answers, for scripts |

Landlock refuses without an audit record, so the run drafts the
definition's `landlock` from what the server's processes have open: it
samples their files (with the mode they were opened in), working
directories and mapped programs and libraries every 50 ms, adds the
paths of the run's SELinux denials, and keeps the trees beyond the base
(chapter "Landlock" above): a file stands for its directory, `/` for
nothing, nested trees fold into the outer one. `report.txt` lists them
under "Landlock". The run goes without the definition's own `landlock`
so that the server reaches what it needs; the draft replaces it. A
file opened and closed between two samples is missed: `--verify` with
the drafted definition installed runs under its `landlock`, and a tool
failing with "permission denied" there (no SELinux denial) names a tree
to add.

The hints say what allow rules cannot: a helper the server runs that
belongs in its own domain (zypper: `rpm_t`, see
`mcp_gateway_backend_rpm`), capabilities it used (perhaps it should run
as another account), authorizations a service refused (a polkit rule for
the account), and SELINUX_ERR records.

Review the module before loading it: it allows what one run did, which
can be more than the server needs (a path it only looked at), and lacks
what the run did not reach. Replace rules by interfaces of the reference
policy where one fits (`sesearch`, `audit2allow -R`). Then:

```bash
cd git-profile
make -f /usr/share/selinux/devel/Makefile mcp_git.pp && semodule -i mcp_git.pp
restorecon -F /usr/libexec/mcp-servers/mcp-git
cp git.yaml /etc/mcp-gateway/servers.d/    # after comparing it with yours
mcp-gateway --check && systemctl reload mcp-gateway.service

# The same calls, enforcing; fails if there is a denial:
mcp-gateway-admin profile --server git --verify
```

#### Profiling on SLES 15 (AppArmor)

On a host with AppArmor, the same command drafts an AppArmor profile.
It does not change the profile in force, in which other instances may
be running. Instead, the server runs in a temporary profile
`mcp-server-prof-NAME` in complain mode, which logs what it would refuse
(`apparmor="ALLOWED"`) and refuses nothing:

- **A server without a profile of its own** (it ran in
  `mcp-server-generic` or `mcp-server-http`): the temporary profile is
  the shipped abstractions every server profile includes. The draft is
  a whole profile, `mcp-server-NAME`, and the drafted definition names
  it in `confinement.apparmor`.
- **A server with one** (`mcp-server-fs`, your own): the temporary
  profile is a copy of it. The draft, `local-mcp-server-NAME`, is what
  the run did beyond it, for `/etc/apparmor.d/local/mcp-server-NAME`.
- **exec:** each command it ran without a child profile gets one in the
  draft, stacked as "Commands on SLES 15" below describes: what the
  command did, for the server's profile and for the child, `/usr/bin/id
  Pix -> &mcp-server-exec//id,` and `profile id { … }`. The child
  profiles it has enforce during the run, as before; what they refused
  is in the report's hints.

```bash
# As root, with apparmor-parser and mcp-gateway-apparmor installed:
mcp-gateway-admin profile --server git --out git-profile
cd git-profile
install -m 0644 mcp-server-git /etc/apparmor.d/ && apparmor_parser -r /etc/apparmor.d/mcp-server-git
cp git.yaml /etc/mcp-gateway/servers.d/    # after comparing it with yours
mcp-gateway --check && systemctl reload mcp-gateway.service
mcp-gateway-admin profile --server git --verify   # enforcing; fails on a denial
```

Each drafted rule is one access the run made: a file with the
permissions it was used with (`/proc/<pid>` as `@{PROC}/@{pid}`;
`owner` where the server's account owns the file), a capability, a
socket family, a signal, a D-Bus method. The drafted definition turns
`network` on when a rule allows `inet`. Records the draft has no rule
for (a mount, say) are listed in the report as "not drafted". As with
SELinux, the draft covers what the run reached and nothing more, and
the definition's `landlock` comes from what the instance had open.

### Reviewing a server's source

A profiling run sees only the code its calls reach. `mcp-gateway-admin review`
reads the server's source for what it does to the system, to find the
rest:

```bash
# The source of the server (for Go: --main, the server's main package,
# so that other programs and tools in the repository are left out).
# --profile: the drafts directory of a profiling run, for its denials.
mcp-gateway-admin review --source ./mcp-git --main ./cmd/mcp-git --profile ./git-profile
```

It lists, each with file and line:

| Kind | What it finds | What it may need |
|---|---|---|
| Programs it runs | `exec.Command`, `subprocess`, `spawn`, `popen`, `Command::new`, paths in `bin`/`libexec` | execute rights, or a transition (zypper, rpm: `rpm_t`) |
| D-Bus | names, interfaces and polkit actions (`org.freedesktop.…`) | talking to the service; a polkit rule for actions |
| Paths | absolute paths in the code | access to their type; writable paths in the sandbox |
| Network | HTTP clients, sockets, URLs | `network: true`, connect rules |
| Root checks | `geteuid()` and the like | the right `run_as`: some servers hide tools from non-root users |
| Environment | variables it reads | `env` in the definition |

On the system it runs on, programs are looked up on root's PATH and each
program and path shows its SELinux type. With `--profile`, every finding
with a type says whether the profiling run recorded a denial for that
type; one without ("not reached, or allowed already") is a code path to
give a call for (`--calls`), or to look at in the code. For systemd-mcp
the review lists `rpm`, `man` and `getfacl`, the polkit actions it
checks itself and `/run/log/journal`, which a profiling run reaches only
with calls of the right tools.

The scan is textual: it shows what the code mentions, not what each
tool does, and misses what the code puts together at run time. Tests,
vendored code and comments are left out. `--json` prints the findings
for scripts.

### Overriding and disabling package definitions

A file in `/etc/mcp-gateway/servers.d/` replaces the package file **of
the same file name**; an empty file, or a symlink to `/dev/null`,
disables it:

```bash
# change the file server
cp /usr/share/mcp-gateway/servers.d/fs-demo.yaml /etc/mcp-gateway/servers.d/
$EDITOR /etc/mcp-gateway/servers.d/fs-demo.yaml

# disable it
ln -s /dev/null /etc/mcp-gateway/servers.d/fs-demo.yaml
```

Server names must be unique across all files.

## Definition reference

| Key | Default | Meaning |
|---|---|---|
| `version` | `1` | the version of the definition format (see chapter 3, [Format version](03-configuration.md#format-version)) |
| `name` | — (required) | the server's name: lower case letters, digits and `-`, starting with a letter, at most 32 characters. It appears in endpoint paths (`--server git`, `/mcp/git`), in tool name prefixes (`git__commit`) and in policy (`"server": "git"`). |
| `command` | — (required, or `url`) | the command line; the first element must be an absolute path. `${HOME}`, `${USER}` and `${UID}` are replaced by the principal's home directory, name and numeric user id; other `${…}` are left as they are. A principal without a local account (a remote user, chapter 5) has no uid: `${UID}` is empty for it. It has no home either: a server whose `command`, `env` or `landlock` trees name `${HOME}` is not offered to it (left out of its lists, calls refused with "server … works in the user's home directory; a principal without a local account has none") |
| `url` | none | instead of `command`: the endpoint of a server that speaks Streamable HTTP, `https://…` (`http://` only to the local host, and in container mode to a cluster's Service, `name.namespace.svc` or `….svc.cluster.local`: chapter 16). On a host with AppArmor, port 80 or 443 unless `servers.http_ports` in `gateway.yaml` adds another (chapter 3). The connector follows redirects within this URL's origin (scheme, host and port) only. See [Servers that speak HTTP](#servers-that-speak-http) |
| `ca_file` | none | with an `https://` `url`: CA certificates (PEM, an absolute path) the server's certificate may chain to besides the system's, for a server whose certificate a private CA signed |
| `image`, `resources`, `node_selector`, `tolerations` | none | with `command`, for the Kubernetes launcher (2.0, chapter 16): the image an instance's pod runs, its `requests` and `limits` (`cpu`, `memory`, `ephemeral-storage`), the labels of the nodes it may run on, and the taints it tolerates (`key`, `operator`, `value`, `effect`, `toleration_seconds`). Refused on a host, and until the launcher is in place (roadmap step 47) |
| `headers` | none | with `url`: headers sent with each request (map); `${CREDENTIAL:name}` in a value is the secret `name` from `credentials` |
| `proxy` | none | with an `https://` `url`: an HTTP proxy to tunnel through, `http://host:port` (or `https://`). On a host with AppArmor, its port is 80, 443, a proxy port (3128, 8080, …) or one of `servers.http_ports` (chapter 3). See [Through a proxy](#through-a-proxy) |
| `proxy_headers` | none | with `proxy`: headers sent to the proxy (map), typically `Proxy-Authorization`; `${CREDENTIAL:name}` as in `headers` |
| `sign_in` | none | with `url`: each user signs in to the server with their own account there (`scopes`, `client_id`, `client_secret`). See [Signing in for each user](#signing-in-for-each-user) |
| `env` | none | extra environment variables (map); `${HOME}`, `${USER}` and `${UID}` are replaced as in `command`; a variable naming `${UID}` is left out for a principal without a local account (`XDG_RUNTIME_DIR: /run/user/${UID}`); names starting with `MCP_GATEWAY_` are the gateway's and refused ("Whom an instance serves") |
| `confinement.selinux` | `mcpsrv_generic_t` (`mcpsrv_http_t` with `url`) | the SELinux domain instances run in; must be `mcpsrv_<name>_t` (see [SELinux domains](#selinux-domains-for-servers)) |
| `confinement.apparmor` | `mcp-server-generic` (`mcp-server-http` with `url`) | the AppArmor profile instances run in; must be `mcp-server-<name>`, a server's profile, never the gateway's, OPA's or `unconfined`. Used on a host with AppArmor whose gateway's profiles are loaded (`apparmor/` in the sources: `mcp-server-generic`, `-http`, `-oauth`, `-fs`, `-exec`, `-restarts`, `-storage`, `-systemd`); a server whose profile is not loaded does not start, and the gateway's log names it. Without the gateway's profiles, instances run in systemd's sandbox only, as before |
| `selinux_type` | — | deprecated since 2.2, removed in the next minor release: the same as `confinement.selinux`, which a definition may not set beside it |
| `isolation` | `principal` | `principal`: one instance per principal, shared by that principal's sessions. `session`: a new instance per session; agents of MCP 2026-07-28 have no session and share one instance per principal, as with `principal`, unless `contexts` gives them their own. |
| `contexts` | `false` | with `isolation: session`: agents of MCP 2026-07-28 may open contexts, each with an instance of its own. See [Contexts](#contexts-for-agents-without-sessions) |
| `network` | `false` | allow network access. Without it, the instance has a private network namespace and only unix sockets. |
| `network_view` | `none` | without `network`: what the instance sees of the host's network. `none`: a private network namespace. `host`: the host's interfaces, addresses, routes and sockets, read through netlink, but no IP traffic (unix and netlink sockets only, `IPAddressDeny=any`); for servers that report on the network, such as `ip address` or `ss`. Refused with `network: true`, `url` or `privileged`. See [Seeing the host's network](#seeing-the-hosts-network) |
| `requires` | none | paths that must exist for a principal (`${USER}` and `${UID}` are its own), outside home directories, such as the user's Podman socket `/run/user/${UID}/podman/podman.sock`; up to 8. Where one does not, the server is not offered to that principal. See [Servers some principals cannot use](#servers-some-principals-cannot-use) |
| `run_as` | `principal` (`dynamic` with `url`) | whom the instance runs as: `principal` (the local user; remote users without a local account get a throwaway dynamic user), `dynamic` (always a throwaway dynamic user), or the name of a system account |
| `discovery` | `shared` (`instance` with `sign_in`) | where tool and prompt lists come from: `shared` (one gateway-owned instance per server, cached; listing starts no per-user instances), `instance` (each principal's own instance, for servers whose tools depend on the user) |
| `credentials` | none | secrets handed to the server by systemd, see [Secrets](#secrets) |
| `approval_preview` | none | by tool name, the server's tool that previews it: called with the call's arguments before an approval is asked for, an error result refuses the call without asking anyone, another is shown with the approval as the server's account (chapter 7, "The server's account of a call: previews"). The preview must change nothing; the doctor warns about one the server does not mark read-only |
| `server_approval_previews` | `false` | let the server name its tools' previews itself, in their `_meta` (`io.github.sdrahn.mcp-gateway/approvalPreview`), for the tools `approval_preview` does not name |
| `tool_notes` | none | notes on tools, by tool name (up to 500 characters each), added to the tools' descriptions after "Administrator's note:": what the server's own description does not say, such as an argument's format. The doctor warns about a note for a tool the server does not offer |
| `landlock` | none | restrict each instance with the Landlock LSM, a second wall behind the domain and the sandbox: `read`, `write`, `exec` (lists of trees; `${HOME}`, `${USER}` and `${UID}` are the principal's; a tree naming `${UID}` is left out for a principal without a local account), `tcp_connect`, `tcp_bind` (ports; an empty list allows none, unset leaves TCP to the sandbox), `required` (refuse to start where the kernel cannot apply all of it). On a host with AppArmor, where Landlock keeps the instances of a server apart, an instance does not start on a kernel without Landlock, `required` or not; a kernel that applies part of the rules is enough there. See "Landlock" below |
| `sandbox.protect_home` | `read-only` | access to home directories: `yes` (none), `read-only`, `read-write` |
| `sandbox.read_write_paths` | none | existing absolute paths the instance may write despite `ProtectSystem=strict` (systemd `ReadWritePaths=`); paths of the gateway itself, and directories containing them, are refused |
| `sandbox.state_directory` | none | a directory below `/var/lib` (a relative name, e.g. `my-server`) that systemd creates for the instance, owned by its user, mode 0700, writable and kept across instances (systemd `StateDirectory=`) |
| `sandbox.capabilities` | none | Linux capabilities the instance keeps, e.g. `[CAP_SYS_ADMIN]` (names as in capabilities(7)), for a server that needs one right but not the rights of a root service; the rest of the sandbox stays. Accepted only in `/etc/mcp-gateway/servers.d`. See [Servers with a capability](#servers-with-a-capability). |
| `sandbox.read_devices` | none | Device classes the instance may read, e.g. `[block-sd, block-blkext]` (names as in `/proc/devices`, prefixed `block-` or `char-`): instead of a private `/dev` (`PrivateDevices=`) it sees the host's, and the kernel's device control allows reading those classes only (`DevicePolicy=closed`, `DeviceAllow=<class> r`). Accepted only in `/etc/mcp-gateway/servers.d`; not with `privileged` or `url`. See [Servers with a capability](#servers-with-a-capability). |
| `privileged` | `false` | run without the sandbox, with the rights of a root service, for servers that change the system as a whole (package installation); needs `run_as: root` and is accepted only in `/etc/mcp-gateway/servers.d`. See [Privileged servers](#privileged-servers). |

Example with everything:

```yaml
name: fs
command: ["/usr/libexec/mcp-servers/mcp-server-fs", "--root", "${HOME}"]
env:
  LOG_LEVEL: info
confinement:
  selinux: mcpsrv_fs_t
isolation: principal
network: false
run_as: principal
discovery: shared
sandbox:
  protect_home: read-write
credentials: [fs-license]
```

### What agents see about their limits

In `tools/list`, the gateway adds a line to a tool's description when
the user's roles limit it (the shipped policy's `data.mcp.filter.hints`,
from the same role data the decisions use): the argument constraints,
in words where they are a plain prefix or value, and whether calls need
an approval and where. With the server's `tool_notes`, the
administrator's note follows:

```
Reads a file.

[mcp-gateway] According to your roles, calls need path starting with /home/alice/. Each call needs a human approval, out of band, by an approver outside this session; the call waits for it.
```

The agent can then pick a call its roles allow instead of finding out by
trying. Only role data is described, not custom policy rules, and only
the user's own; every call is still decided. On the aggregated endpoint,
the gateway's tool `gateway_capabilities` gathers these descriptions for
all servers, with each server's instructions (chapter 5).

A denied call says why: "no matching permission: the arguments are
outside what your roles allow (path: ^/home/alice/)" (chapter 10,
"Calls fail").

### Landlock

With `landlock` in its definition, an instance starts through
`/usr/libexec/mcp-gateway/mcp-landlock`, which restricts itself with the
kernel's Landlock LSM and then executes the server. The restriction is
for good: neither the server nor anything it starts can lift it, root
included, and it follows the real file hierarchy, so a symbolic link
leads nowhere else. It stacks with the SELinux domain and the unit's
sandbox: an access needs all of them.

```yaml
landlock:
  write: ["${HOME}"]              # the user's home: read and change
  read: ["/srv/shared"]           # read only
  exec: ["/opt/tool"]             # read and execute
  tcp_connect: [443]              # only this TCP port (empty list: none)
  required: false                 # true: refuse to start without Landlock
```

Every ruleset also allows a base: the system's programs and libraries
(`/usr`, read and execute), its configuration and state as the sandbox
shows them (`/etc`, `/proc`, `/sys`, read), `/dev/null` and the random
devices, the instance's private `/tmp` and `/var/tmp`, and its
credentials. Anything else, such as another user's home or `/var`, is
out of reach unless the rules name it. A tree that does not exist, or
that the instance may not open anyway (SELinux, permissions, such as a
link its domain may not follow), is left out (the journal line says so); a tree that expands to `/` (the
home of the shared discovery instance, which runs for no one) is read,
never written. Signals and abstract unix sockets reach only the
instance's own processes (Landlock ABI 6). Connecting to the system bus
and other named sockets is not restricted by Landlock; that stays with
SELinux and polkit.

The shipped definitions use it: `fs` writes the user's home and nothing
else of `/home`, even where another user's files are world-readable;
`gateway-docs` reads the documentation; `exec` reads `/var` and `/run`
(the system's state) besides the base; the setup packages' `systemd`,
`firewalld` and `zypp` read what their tools need (chapter 13). The rules are fixed for the life
of an instance: a changed definition takes effect with new instances,
as any other change does.

The instance's journal starts with what the kernel applied
(`mcp-landlock: Landlock ABI 6, scoped`). On a kernel without Landlock,
or where `landlock` is not in the LSM list
(`cat /sys/kernel/security/lsm`), the instance runs without the
restriction and the doctor warns; with `required: true` it does not
start. Landlock denials are not in the audit log of the 6.12 kernels:
a denied access is an `EACCES` ("permission denied") the server reports,
with no SELinux denial next to it. Widen the rules, or check them with
`mcp-landlock -version` (the kernel's ABI). The doctor names Landlock
as the likely cause for a server that does not start and runs
restricted while SELinux denied it nothing (`landlock` *name*, chapter
10); Cockpit adds the same hint under an instance's log that says
"permission denied", and shows "Landlock" among a server's facts.

The gateway's own programs restrict themselves at startup as well,
without configuration and whatever starts them (the gateway, the
supervisor's `exec` mode, `inspect`, or a shell): `mcp-server-fs` to its
`--root` directories (read only with `--read-only`), `mcp-server-exec`
to the trees its commands name (see
[Commands an administrator allows](#commands-an-administrator-allows)),
`mcp-http-connector` and `mcp-oauth-helper` to their credentials, the
CA certificates and the resolver configuration, and to the TCP ports of
the server or proxy they reach. The restriction stacks with the
definition's `landlock`: both apply. The journal says what was applied
(`mcp-server-fs: serving /home/alice; Landlock ABI 6, scoped`; the
connector: `msg=restricted landlock="Landlock ABI 6, scoped"`).

## What an instance gets

Each instance runs as a transient systemd service named
`mcp-<server>-<id>.service` with:

- **stdio** connected to the gateway (a private socket pair); **stderr**
  goes to the journal of the unit;
- the **environment** `PATH=/usr/local/bin:/usr/bin`, `LANG=C.UTF-8`,
  `HOME` and `USER` of the principal (if it has a local account), the
  definition's `env`, and `MCP_GATEWAY_PRINCIPAL`, whom the instance
  serves ("Whom an instance serves" below);
- the **working directory** of the principal's home (local principals);
- a **sandbox**: `NoNewPrivileges`, `ProtectSystem=strict` (the whole
  file system read-only except `/dev`, `/proc`, `/sys` and the home as
  configured, the `state_directory` and the `read_write_paths`),
  `ProtectHome` as configured, private `/tmp` and `/dev`, no
  capabilities (but those of `sandbox.capabilities`), the
  `@system-service` system call set only, protected
  kernel tunables, modules, logs, clock, hostname and control groups,
  `UMask=0077`; without `network: true` a private network namespace and
  only `AF_UNIX` sockets (with `network_view: host`, the host's network
  namespace, `AF_UNIX` and `AF_NETLINK` sockets and `IPAddressDeny=any`,
  below);
- **limits**: 512 MiB memory, 64 tasks, 8 hours runtime;
- with SELinux: the definition's domain and a unique **MCS category
  pair**, so instances running as the same account (for example dynamic
  users of different remote principals) cannot touch each other;
- with `landlock`: the instance's trees and ports, enforced by the kernel
  ("Landlock" above).

### Whom an instance serves

Every instance gets `MCP_GATEWAY_PRINCIPAL`, set by the gateway: the
principal the instance serves, as compact JSON with its keys in this
order. A server running under a fixed account (`run_as: <account>` or
`dynamic`) can tell from it whom it acts for; it is the same for every
`run_as`.

| Field | Value |
|---|---|
| `kind` | `local` (a client on the Unix socket), `remote` (a client with a token, over HTTPS) or `none` |
| `sub` | the local user name; for a remote principal the token's subject, or the local account it is mapped to (`http.local_user_claim`), as policy sees it |
| `iss` | the token's issuer (`http.issuer`); remote principals only |
| `uid` | the local uid: local principals, and remote ones mapped to a local account |

```text
MCP_GATEWAY_PRINCIPAL={"kind":"local","sub":"alice","uid":1001}
MCP_GATEWAY_PRINCIPAL={"kind":"remote","sub":"agent-x","iss":"https://idp.example.com/realms/agents"}
MCP_GATEWAY_PRINCIPAL={"kind":"remote","sub":"bob","iss":"https://idp.example.com/realms/agents","uid":1002}
MCP_GATEWAY_PRINCIPAL={"kind":"none"}
```

- **An instance that runs for no one** gets `{"kind":"none"}`: the
  shared discovery instance (`discovery: shared`) and a server started
  by `mcp-gateway-admin inspect` or the doctor. A server tells it apart
  from a principal, and both from a gateway before 1.17.1, which sets no
  such variable.
- **Always one principal.** Every isolation mode gives an instance to
  one principal: `isolation: principal` keys it by transport and
  subject (a remote subject is unique: there is one `http.issuer`),
  `isolation: session` by the client's session, and a context
  ("Contexts for agents without sessions") belongs to the principal
  that opened it. The value is that principal's for the instance's
  life.
- **The gateway's alone.** The prefix `MCP_GATEWAY_` is reserved: a
  definition whose `env` names such a variable is refused, and the
  gateway sets its own after the definition's.
- **Information, not a right.** It grants nothing: policy decides every
  call as before, and the variable is no credential to pass on. Nothing
  else of the principal is in it: no token, other claims, groups,
  scopes or roles.

A server that believes it should check `kind` and, for a remote
principal, `iss` before `sub`: a local account `agent-x` and a token
whose subject is `agent-x` are different principals.

### Seeing the host's network

A server without `network` runs in a network namespace of its own, with
only a loopback interface: a server that reports on the host's network
(its interfaces and addresses, routes, listening sockets) would report
on that empty namespace. `network_view: host` keeps such a server in the
host's network namespace, to look at, not to use:

```yaml
name: netinfo
command: ["/usr/libexec/mcp-servers/mcp-server-netinfo"]
confinement:
  selinux: mcpsrv_netinfo_t
network: false
network_view: host
```

- no `PrivateNetwork`: `ip -brief address`, `ip route show` and
  `ss -tulnH` in the instance see the host's interfaces, routes and
  sockets;
- `RestrictAddressFamilies=AF_UNIX AF_NETLINK`: netlink to read them, no
  IP socket (`socket(AF_INET, …)` fails with "Address family not
  supported"), and so no traffic, nor packet sockets to sniff with;
- `IPAddressDeny=any`: no packet to or from any address even through an
  IP socket the instance did not open itself;
- the rest of the sandbox as without `network`. A netlink socket reads
  the network's state; changing it (adding an address, a route) needs
  `CAP_NET_ADMIN`, which the instance does not have.

The server's SELinux domain must allow its netlink sockets
(`netlink_route_socket`, and `netlink_tcpdiag_socket` for `ss`), as its
own policy module does; `mcpsrv_generic_t` does not. `network_view:
host` is refused with `network: true` (which sees the host's network
already), with `url` and with `privileged`, and an unknown value is
refused too, by `mcp-gateway --check` and by a reload. The doctor names
each server that sees the host's network ("network view *name*"), and
`GET /v1/servers` and Cockpit show it (`network_view`).

### Servers some principals cannot use

Some servers can only work for a principal who has something of their
own: a server that works in the home needs a home (a remote principal
without a local account has none), and the podman server needs the
user's Podman socket, which an agent's account that never logs in does
not have. Started for such a principal, the instance would fail, a
failed unit in `systemctl --failed` on every listing. The gateway does
not start one:

- A definition whose command, environment or Landlock trees name
  `${HOME}` is not offered to a principal without a home.
- A definition with `requires` is not offered to a principal for whom
  one of its paths does not exist:

  ```yaml
  requires: ["/run/user/${UID}/podman/podman.sock"]
  ```

Not offered means: the server's tools, prompts and resources are left
out of the principal's lists; a call, or a session at the server's own
endpoint, is refused with the reason ("server podman needs
/run/user/1001/podman/podman.sock, which does not exist"); no instance
is started, and nothing is counted as a failure. The gateway looks at
each listing, so a path that appears later (the user enables
`podman.socket`) is seen at once. A path naming `${UID}` does not exist
for a principal without a local account.

The gateway looks as its own account: it sees no home directory (a path
there is refused in the definition) and `/run/user` read-only, where
each user's directory is the user's alone (0700). So it sees whether a
user's runtime directory exists, which is what tells an account that
never logs in, but not what is inside it: a path below a directory it
cannot enter counts as present, and the instance tells. `mcp-gateway-admin
doctor` names each server with `requires`.

### Writable paths and state

`ProtectSystem=strict` keeps everything but the private `/tmp` read-only,
which also holds for servers running as root. A server that keeps state
in a fixed place gets it with `sandbox.state_directory`:

```yaml
name: suseconnect
command: ["/usr/bin/suseconnect-mcp"]
run_as: root
network: true
sandbox:
  state_directory: suseconnect-mcp     # /var/lib/suseconnect-mcp
```

systemd creates the directory before the instance starts, owned by the
instance's user, and makes it writable; it needs no
`read_write_paths` entry. All instances of the server share it, so it
suits servers with a fixed `run_as`; with `run_as: principal`, systemd
hands it to each user in turn.

`sandbox.read_write_paths` makes other existing paths writable (an
instance whose path does not exist fails to start). Each one widens what
an agent can change through the server: keep the list short and
specific.

Neither option changes SELinux: in enforcing mode the server's domain
also needs write access to these paths, for example a type of its own
for its state directory:

```
# mcp_suseconnect.te (excerpt)
type mcpsrv_suseconnect_var_lib_t;
files_type(mcpsrv_suseconnect_var_lib_t)
manage_dirs_pattern(mcpsrv_suseconnect_t, mcpsrv_suseconnect_var_lib_t, mcpsrv_suseconnect_var_lib_t)
manage_files_pattern(mcpsrv_suseconnect_t, mcpsrv_suseconnect_var_lib_t, mcpsrv_suseconnect_var_lib_t)
files_search_var_lib(mcpsrv_suseconnect_t)
```

```
# mcp_suseconnect.fc (excerpt)
/var/lib/suseconnect-mcp(/.*)?  gen_context(system_u:object_r:mcpsrv_suseconnect_var_lib_t,s0)
```

In development mode (`supervisor.mode: exec`) there is no sandbox, and
both options have no effect.

### Contexts for agents without sessions

Agents of MCP 2026-07-28 have no session, so `isolation: session` gives
them one instance per user, shared by all their conversations. For a
server that keeps state per conversation, such as a browser, set
`contexts: true`:

```yaml
name: browser
command: ["/usr/libexec/mcp-servers/mcp-server-browser"]
isolation: session
contexts: true
```

Such agents then see two more tools of the server,
`gateway_new_context` and `gateway_end_context` (`browser__…` on the
aggregated endpoint), and an optional argument `gateway_context` on each
of its tools:

- `gateway_new_context` returns an id (`{"context": "ctx_…"}`). A call
  with `"gateway_context": "ctx_…"` runs in that context's own instance,
  started on its first call; a call without it runs in the user's shared
  instance, as before. The server never sees the argument.
- `gateway_end_context` ends a context and stops its instance. A context
  also ends after `supervisor.idle_timeout` (15 minutes) without a call,
  and when the gateway restarts.
- A context is its user's: another user's call naming it fails, as does
  a call of another server.
- `limits.contexts_per_principal` (8) bounds a user's open contexts; a
  context's instance counts toward `limits.instances_per_principal` but
  is not stopped to make room for another.
- Policy: the two tools follow the server's tools (chapter 12,
  `resource.context`): whoever may call some tool of the server may open
  and end contexts; where every tool needs an approval, opening one does
  too. Calls in a context are decided like any other call.
- `mcp-gateway-admin instances` and Cockpit list a context's instance
  with isolation `context` and its id. Legacy sessions are offered no
  contexts: each has its own instance already.

### Lifecycle

- An instance starts with the first call that needs it and is shared by
  the principal's sessions (`isolation: principal`) or belongs to one
  session (`isolation: session`).
- It stops `supervisor.idle_timeout` (15 minutes) after its last session
  ended, or at session end with `isolation: session`; a context's instance
  when its context ends (above).
- If it crashes or fails to start, the next start of the same instance
  waits: 1 s, then doubling up to 2 minutes; meanwhile calls fail at once
  with `backend unavailable; retry in …`. A minute of stable running
  resets the wait.
- Administrators (and each principal for their own instances) can list
  and stop instances in Cockpit (chapter 8) or through the control API.

### Discovery instances

With `discovery: shared`, tool, prompt and resource template lists come
from one instance per server that the gateway runs for its own principal
`mcp-discovery`: no local account (a dynamic user, home `/`), only list
requests. The lists are cached until the server reports a change or the
instance stops. Connecting and listing therefore start no per-user
instances; calls and `resources/list` (which lists user data, such as a
user's files) run on the principal's own instance, and `resources/list`
only of servers that offer resources, as the discovery instance tells.

On the aggregated endpoint the gateway asks the servers at the same
time, as many at once as the host has CPUs: when their instances must
start first (after the gateway started, or after `supervisor.idle_timeout`
without use), listing takes as long as the slowest server takes to
start, not as long as all of them together. On a small host (a Raspberry
Pi) that keeps the first listing within the agent's request timeout;
`supervisor.warm_up` starts the discovery instances with the gateway,
before any agent asks (chapter 14, "Tuning").

Use `discovery: instance` for servers whose tool list depends on the user
(for example on files in the home directory or the user's configuration).

### Protocol versions

MCP 2026-07-28 dropped the `initialize` handshake: such ("modern")
servers answer `server/discover` instead, and every request carries the
protocol version in its `_meta`. When the gateway starts the first
instance of a definition, it sends `server/discover`; a modern server is
then used without the handshake, any other answer means an earlier
("legacy") server, which is initialized with MCP 2025-11-25 as before.
The result is kept for the definition (a changed definition is probed
again). A legacy server that exits on the probe, as some do on a request
before `initialize`, is started again and initialized, and is not probed
again. Agents see no difference: a legacy agent uses a modern server as
any other, and `logging/setLevel` and `resources/subscribe` work with
both (the gateway turns them into the per-request log level and the
server's subscription stream).

Servers that speak HTTP (`url`) are probed the same way. To a modern
one the connector sends what the 2026-07-28 transport asks for: no
session, the headers `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`,
and `Mcp-Param-…` for the tool parameters the server marks with
`x-mcp-header`; a tool whose marks are invalid is left out of its
list, with a warning in the instance's log ("tool left out: invalid
x-mcp-header"). Cancelling a call closes its stream. A server that is
unavailable when probed (an HTTP error without an MCP answer) is probed
again at its next start.

A modern server asks the client for input (a form, a sampling request,
its roots) with a result instead of a request of its own. The gateway
asks the agent over its session, as it relays a legacy server's
requests: each decided by the `client` permissions of the policy and
labelled with the server's name, sampling messages pseudonymized as
policy says. It then calls the server again with the answers, and the
agent sees one call. An elicitation policy or the user refuses reaches
the server as declined; a refused sampling or roots request ends the
call with the policy's error. One call takes at most 8 such rounds
("… asked the client for input more than 8 times in one call"). A
modern server is told only of the capabilities the agent declared and
the policy lets it use, on calls, reads and prompts.

Tested in CI with servers built with the official SDKs, over stdio and
HTTP: Go (`github.com/modelcontextprotocol/go-sdk` 1.8), Python (`mcp`
2.3) and TypeScript (`@modelcontextprotocol/server` 2.3). Two things a
server's author may need to know: the Go SDK serves 2026-07-28 over
HTTP only without sessions (`StreamableHTTPOptions{Stateless: true}`),
and the TypeScript SDK only through `serveStdio` and
`createMcpHandler` (a `StdioServerTransport` connected by hand speaks
the earlier revisions). Such a server still works, as a legacy one.

`mcp-gateway-admin inspect` and the doctor probe the same way.

## Servers that change the system

A call to a server that installs packages, updates a system or changes
its configuration may take longer than the agent's connection or token
lasts. The gateway never stops such a call because of that: when a
token expires, the agent gets an error saying the call goes on, and
the call runs to its end (chapter 5; decision D20 of the architecture).
Only the agent's own cancellation stops it (`notifications/cancelled`,
or a closed stateless request), the instance's end (the gateway
stopping or restarting: it waits up to 28 minutes for privileged
calls, but not for others), or a failure. What the gateway cannot do is
make a change complete or not happen at all; that is the server's to
guarantee. For authors of such servers:

- **Changes that complete or do not happen.** Do the work as one
  transaction where the system offers it, or take a snapshot to return
  to before it (snapper's pre and post snapshots around the change, as
  `snapper-zypp-plugin` does for zypp), so that a change cut off by a
  crash, a reboot or a stop of the gateway leaves the system as it was,
  or recoverably so. Say in the result what was done.
- **Safe to call again.** An agent whose token expired, or whose
  connection broke, does not know whether the call took effect and may
  call again. Make a repeated call harmless where you can (installing
  an installed package does nothing), and set `idempotentHint: true`
  then.
- **Annotations.** Mark tools that change the system with
  `destructiveHint: true` (and `readOnlyHint: false`). Agents show them
  differently, and policy may ask for approval on them; annotations are
  untrusted hints, so the gateway uses them only to be stricter.
- **Never rely on the connection.** Keep no state that dies with the
  connection or the session, and do not undo work because a request's
  connection closed: finish the step at hand, or stop at a safe point
  when `notifications/cancelled` arrives. Agents that expect long calls
  should ask the gateway for a task (chapter 5, "Long calls: tasks"); the
  server needs nothing for that.
- **Progress.** Send `notifications/progress` during long calls when the
  client asked for it (`_meta.progressToken`): agents show it, and it
  keeps proxies from closing the connection.

## Privileged servers

A server that installs packages (mcp-server-zypp) writes anywhere below
`/`, changes owners, sets file capabilities and labels and runs package
scripts; no sandbox allows that. Mark such a server `privileged`:

```yaml
# /etc/mcp-gateway/servers.d/zypp.yaml
name: zypp
command: ["/usr/bin/mcp-server-zypp"]
run_as: root
network: true
confinement:
  selinux: mcpsrv_zypp_t
privileged: true
```

- Only the administrator's directory may define one: a privileged
  definition in `/usr/share/mcp-gateway/servers.d` stops the gateway
  from starting, so installing a package never creates one (a symlink in
  `/etc` to a shipped file is the administrator's choice).
- The instance runs as a root system service: all capabilities, a
  writable system, no system call filter, no `NoNewPrivileges`; private
  `/tmp`, `UMask=0022`, 4 GiB memory and 4096 tasks; without
  `network: true` still no network. With SELinux it runs in its domain
  **without an MCS pair**, so the files it installs stay readable for
  everyone. The process that installs (the zypp worker, `rpm`) runs in
  `rpm_t`, as with zypper (`mcp_gateway_backend_rpm`, below).
- Calls are allowed without approval only by permissions naming server
  and tool without wildcards (chapter 6); every decision on the server
  goes to the kernel audit log.
- The gateway does not stop the instance while a call is running: not
  after the idle timeout, not from Cockpit, and on `systemctl stop` or
  restart it refuses new calls and waits up to 28 minutes for running
  ones ("waiting for privileged calls").
- `mcp-gateway --check` and the start log warn about every privileged
  server; Cockpit marks them.

SELinux module for mcp-server-zypp (its worker labelled like zypper):

```
# mcp_zypp.te
policy_module(mcp_zypp, 1.0)

mcp_gateway_backend_template(zypp)
mcp_gateway_backend_rpm(zypp)
```

```
# mcp_zypp.fc
/usr/bin/mcp-server-zypp                     --  gen_context(system_u:object_r:mcpsrv_zypp_exec_t,s0)
/usr/libexec/mcp-server-zypp/zypp-mcp-tool   --  gen_context(system_u:object_r:rpm_exec_t,s0)
```

## Servers with a capability

Some servers need one right a sandboxed process lacks, and nothing
else. mcp-server-tukit talks to tukitd, which answers only callers with
`CAP_SYS_ADMIN`; tukitd then makes the changes in a new snapshot, so
the server itself writes nothing. Such a server keeps the sandbox and
names the capability:

```yaml
# /etc/mcp-gateway/servers.d/tukit.yaml
name: tukit
command: ["/usr/bin/mcp-server-tukit"]
run_as: root
confinement:
  selinux: mcpsrv_tukit_t
sandbox:
  protect_home: "yes"
  capabilities: [CAP_SYS_ADMIN]
```

- Only the administrator's directory may define one, as for privileged
  servers: a definition with `sandbox.capabilities` in
  `/usr/share/mcp-gateway/servers.d` stops the gateway from starting (a
  symlink in `/etc` to a shipped file is the administrator's choice).
  With `privileged` it is an error (a privileged server has every
  capability), and so is it with `url`.
- The instance gets the whole sandbox of an ordinary one (above) with
  the named capabilities in its bounding set and, when it does not run
  as root, its ambient set (systemd `CapabilityBoundingSet=` and
  `AmbientCapabilities=`); `NoNewPrivileges` stays on.
- **SELinux decides what the capability allows.** The kernel checks a
  capability in the process's domain too: a domain without `allow
  mcpsrv_<name>_t self:capability sys_admin;` holds `CAP_SYS_ADMIN` in
  its capability sets, which is what tukitd checks (it reads them from
  `/proc`), but cannot use it in the kernel. Grant the domain a
  capability only for what the server does with it itself.
- With `run_as: root`, the instance runs as root without the other
  capabilities: on a read-only file system (`ProtectSystem=strict`),
  without home directories and with private `/tmp` and `/dev`, root
  without `CAP_DAC_OVERRIDE` can write next to nothing. That suits a
  service like tukitd whose D-Bus policy lets in root only.
- **Treated as a privileged server** by the policy (`resource.privileged`
  is `true`: only permissions naming server and tool without wildcards
  allow a call without approval), by the audit (every decision goes to
  the kernel audit log) and by the gateway (the instance is not stopped
  while a call runs). `mcp-gateway --check` and the start log warn about
  the server with its capabilities; the servers list
  (`"capabilities"`) and Cockpit show them.
- **Reading devices** (`sandbox.read_devices`): a server that reads
  disks, such as the server `storage` (chapter 13, "Storage health"),
  names the device classes. The instance then sees the host's `/dev`
  instead of a private one, but the kernel's device control lets it
  open only those classes, and only for reading: any write, `mknod` or
  other device is refused (systemd `DevicePolicy=closed` with
  `DeviceAllow=<class> r`). Its domain still needs the SELinux rights to
  read the device type. The rules above apply as for a capability: the
  administrator's directory only, treated as a privileged server, not
  with `privileged` (which sees every device) or `url`; the servers list
  shows `"read_devices"`.

## Servers that speak HTTP

A server that runs elsewhere, or on this host as a web service, and
speaks MCP over Streamable HTTP, is defined with `url` instead of
`command`. Its calls go through the same policy, approvals,
obligations, audit records and limits as those of other servers.

```yaml
# /etc/mcp-gateway/servers.d/tickets.yaml
name: tickets
url: https://mcp.tickets.example.com/mcp
credentials: [tickets-token]
headers:
  Authorization: "Bearer ${CREDENTIAL:tickets-token}"
```

```bash
install -m 0600 /dev/stdin /etc/mcp-gateway/credentials/tickets-token <<<'…'
mcp-gateway --check
```

- Each instance (one per principal, as for other servers) is
  `mcp-http-connector`, started by systemd as a dynamic user in the
  domain `mcpsrv_http_t`. It relays between the gateway and the server:
  its requests, the server's answers, notifications and requests
  (elicitation, sampling) on the request's event stream or the `GET`
  stream, resuming a broken stream (`Last-Event-ID`); it ends the
  server's session (`DELETE`) when the instance stops. The gateway
  itself makes no outbound connection.
- The gateway resolves the server's name when it starts an instance and
  hands the addresses to it; the instance may reach those addresses
  only (systemd `IPAddressAllow=`) and HTTP ports only (SELinux; for
  other ports `setsebool -P mcpsrv_http_connect_any on`). No proxy is
  taken from the environment (`https_proxy`); name one with `proxy`
  ([Through a proxy](#through-a-proxy)). A name that resolves to other
  addresses later is resolved anew for the next instance.
- Secrets reach only the connector: `${CREDENTIAL:name}` in a header is
  replaced by the instance from `$CREDENTIALS_DIRECTORY` ([Secrets](#secrets)),
  not by the gateway, and is not on its command line. One secret serves
  all principals; for each user's own account, see
  [Signing in for each user](#signing-in-for-each-user).
- If the server ends the session (HTTP 404), the instance ends, and the
  next call starts a new one. A call whose answer cannot be had (an
  HTTP error, a broken stream that cannot be resumed) fails with the
  reason, `MCP server over HTTP: …`.
- `mcp-gateway-admin inspect --server tickets` and the doctor start such
  a server as any other.

### Through a proxy

Where the server can be reached only through an HTTP proxy, name it:

```yaml
# /etc/mcp-gateway/servers.d/tickets.yaml
name: tickets
url: https://mcp.tickets.example.com/mcp
proxy: http://proxy.example.com:3128
credentials: [tickets-token, proxy-auth]
headers:
  Authorization: "Bearer ${CREDENTIAL:tickets-token}"
proxy_headers:
  Proxy-Authorization: "Basic ${CREDENTIAL:proxy-auth}"
```

```bash
# Basic authentication: base64 of user:password
printf %s 'mcpuser:…' | base64 | install -m 0600 /dev/stdin /etc/mcp-gateway/credentials/proxy-auth
```

- The connector opens a tunnel through the proxy (`CONNECT`) and speaks
  TLS to the server through it, verifying the server's certificate as
  without a proxy: the proxy sees the server's name and port, not the
  requests or the server's headers. `proxy_headers` go to the proxy
  only, with the `CONNECT`.
- The gateway resolves the proxy's name, not the server's (the proxy
  does that), and the instance may reach the proxy's addresses only.
  SELinux lets it connect to HTTP ports and the usual proxy ports
  (`squid_port_t`: 3128; `http_cache_port_t`: 8080); for another port,
  label it (`semanage port -a -t http_cache_port_t -p tcp 3129`) or turn
  on `mcpsrv_http_connect_any`.
- Only `https://` servers go through a proxy; credentials do not belong
  in the proxy's URL (`http://user:password@…` is refused), but in
  `proxy_headers`. With an `https://` proxy the connection to the proxy
  is TLS too, verified against the system's certificates.

### Signing in for each user

A server that acts for each user with their own account there (a ticket
system, a code host) authorizes them with OAuth, as the MCP
authorization specification describes. With `sign_in`, each user signs
in to it once, at its own authorization server; the gateway keeps their
tokens and the agent never sees one:

```yaml
# /etc/mcp-gateway/servers.d/tickets.yaml
name: tickets
url: https://mcp.tickets.example.com/mcp
sign_in:
  scopes: [tickets.read, tickets.write]    # default: those the server lists
```

The sign-in helper reaches the hosts the server's metadata names (its
authorization server, registration and token endpoints) only at public
addresses: a server cannot send it into the gateway's network. An
authorization server on the local network (a company's identity
provider at a private address) is listed, with its host name as in the
metadata:

```yaml
sign_in:
  private_hosts: [idp.corp.example]
```

Otherwise the sign-in fails with `idp.corp.example for tickets-sign-in
is 10.1.2.3, an address of the local network, which a server's metadata
may not send the sign-in helper to; list the host in
sign_in.private_hosts …`. The server's own host (`url`) is always
allowed. Through a `proxy`, the proxy resolves names, and only addresses
written into the metadata's URLs are checked.

The authorization server sends users back to the gateway, to
`<origin of http.audience>/oauth/callback`: `sign_in` needs the HTTP
listener (chapter 3, "Remote access (HTTPS)"), reachable from the users'
browsers. Without it, `mcp-gateway --check` refuses the definition:
`server tickets: sign_in needs the HTTP listener (http.listen and
http.audience) …`.

What users see:

- Until a user has signed in, the server offers them one tool,
  `sign_in` (`tickets__sign_in` on the aggregated endpoint). Calling it,
  or any tool of the server, starts the sign-in: a client that handles
  URL elicitations (MCP 2025-11-25) offers to open the sign-in page,
  the call waits up to `sign_in.timeout` (10 min), then the server's
  tools are listed (`tools/list_changed`) and the call goes on. Other
  clients get, at once, a tool error with a short link: `sign in to
  tickets with your account there to use its tools: open
  https://gw.example.com/oauth/start/… (valid until 14:10 UTC), then
  use the tool again`. The agent shows it, the user opens it (any
  browser; the link also shows on the Cockpit page), and the next call
  works. Asking again before signing in gives the same link.
- The user signs in at the server's authorization server and consents
  there; the page they land on afterwards names the server and the user
  it signed in for and says to return to the agent. The gateway checks
  first that the answer comes from the authorization server it sent the
  user to (the `iss` parameter, RFC 9207, as MCP 2026-07-28 asks); one
  naming another issuer fails without its code being used (`the
  authorization response names the issuer "…", not "…", the one signed
  in with`), as does one without `iss` from a server that announces it
  (`… has no iss, which … announces`).
- Tokens are renewed when they expire: when the server refuses the
  access token, the running instance gets a renewed one from the gateway
  and the call goes on, in the same session with the server. If the
  authorization server refuses the renewal, the user is asked to sign in
  again.
- Users sign out on the Cockpit page (Servers) or through the control
  API (`DELETE /v1/sign-ins/tickets`); administrators see and revoke
  everyone's sign-ins there. Signing out revokes the tokens at the
  authorization server if it offers revocation, and stops the user's
  instances of the server. Where it does not (or does not answer), the
  tokens are only deleted and stay valid at the authorization server
  until they expire; Cockpit says so, and the API counts the revoked
  ones (`"revoked"`).
- Removing the definition, its `sign_in`, or changing its `url` (tokens
  are bound to it) signs everyone out of the server the same way: the
  tokens are deleted and revoked with the previous definition, also when
  the change was made while the gateway was not running (except for a
  definition that is gone by then: its tokens are only deleted). Other
  changes, such as `scopes`, keep the sign-ins.

How the gateway is a client of the authorization server:

| `sign_in` key | Default | Meaning |
|---|---|---|
| `scopes` | the server's `scopes_supported` | the scopes to ask for |
| `client_id` | none | the client registered with the authorization server for the redirect URI above. Without it, the gateway uses a client ID metadata document (`<origin>/oauth/client.json`) where the authorization server supports them, else registers itself dynamically (RFC 7591) once per server, as a `web` application (`native` when the gateway's URL is on the local host). With neither, the first sign-in fails: `the authorization server … neither supports client ID metadata documents nor registration; register the gateway there (redirect URI …) and set sign_in.client_id`. |
| `client_secret` | none | a credential name (in `credentials`) holding the client's secret, for a confidential client; needs `client_id` |

```yaml
name: tickets
url: https://mcp.tickets.example.com/mcp
credentials: [tickets-oauth]
sign_in:
  client_id: mcp-gateway-prod
  client_secret: tickets-oauth
```

- The gateway finds the authorization server from the server's
  protected resource metadata (RFC 9728) and reads its metadata
  (RFC 8414); one without PKCE `S256` is refused. Every request names the
  server as the resource (RFC 8707), so tokens are for that server only.
- The gateway makes none of these requests itself: each runs
  `mcp-oauth-helper` in a short-lived unit in the domain
  `mcpsrv_oauth_t`, which may reach only the host of that step (or the
  definition's `proxy`). Its unit names are
  `mcp-<server>-sign-in-<id>.service`.
- Tokens are kept per user and server in `/var/lib/mcp-gateway/tokens`
  (`mcpgw_token_t`), encrypted with a key there that only the gateway
  reads. An instance gets its user's access token from systemd as the
  credential `sign-in` (`Authorization: Bearer …`), never on a command
  line; refresh tokens never leave the gateway and the helper.
- Policy decides the tool `sign_in` like the server's tools: a role that
  allows any tool of the server allows it (chapter 6). Who may see and
  end a user's sign-in is `data.mcp.approvals.manage_sign_in`, with the
  approver rules (by default the user and the admin role).
- A server's own tool named `sign_in` is reachable only once the user
  has signed in.
- Sign-ins, refreshes and sign-outs are audited (`mcp-sign-in`,
  `mcp-sign-in-refresh`, `mcp-sign-out`), never tokens.

## Secrets

MCP servers often need an API token. The gateway never handles such
secrets itself: systemd reads them and hands them to the instance.

```yaml
credentials:
  - github-token                       # reads /etc/mcp-gateway/credentials/github-token
  - db-password:/etc/db/mcp-password    # reads the given path
```

```bash
install -m 0600 /dev/stdin /etc/mcp-gateway/credentials/github-token <<<'ghp_…'
```

The server finds each secret as the file `$CREDENTIALS_DIRECTORY/<name>`
(systemd's `LoadCredential=`). Names consist of letters, digits, `_`,
`.` and `-`; paths must be absolute. `/etc/mcp-gateway/credentials` is
mode 0700 and labelled `mcpgw_cred_t`, which neither the gateway nor any
MCP server may read. Every instance of the server gets the same secret;
servers that need per-user secrets must obtain them otherwise. An
instance sees only its own unit's credentials under `/run/credentials`,
and not the transient unit files of other instances.

Many servers expect the token in an environment variable. Wrap them:

```bash
#!/bin/sh
# /usr/libexec/mcp-servers/mcp-github-wrapper
GITHUB_TOKEN=$(cat "$CREDENTIALS_DIRECTORY/github-token")
export GITHUB_TOKEN
exec /usr/libexec/mcp-servers/mcp-github "$@"
```

Label such a wrapper like the server itself (it becomes the entry point
of the domain, see [SELinux domains](#selinux-domains-for-servers)).

## Examples

### A file server on the user's home

The package `mcp-gateway-fs-server` installs `mcp-server-fs` and
registers it as the server `fs` on the connecting user's home directory
(`/usr/share/mcp-gateway/servers.d/fs-demo.yaml`; the file keeps the name
of the demo server's definition, so that a copy of it in
`/etc/mcp-gateway/servers.d` still replaces it):

```yaml
name: fs
command: ["/usr/libexec/mcp-servers/mcp-server-fs", "--root", "${HOME}"]
confinement:
  selinux: mcpsrv_fs_t          # may read and write user home content
sandbox:
  protect_home: read-write
```

Its tools have the names and arguments of the MCP project's reference
filesystem server, which agents know, and three additions (`search_text`,
`outline_file`, line ranges in `read_text_file`) that let an agent read
only what it needs:

| Tool | Does |
|---|---|
| `read_text_file` | a text file, whole, its first (`head`) or last (`tail`) lines, or `limit` lines from line `offset` (ending with `[lines 120-160 of 3021]`) |
| `read_media_file` | an image, audio or other binary file, base64 with its MIME type |
| `read_multiple_files` | several text files; one that fails does not fail the others |
| `list_directory`, `list_directory_with_sizes` | a directory's entries (`[DIR]`, `[FILE]`, `[LINK]`), with sizes |
| `directory_tree` | the tree below a directory as JSON, without following links |
| `search_files` | paths matching a glob: `*.go` at any depth, `src/**/*.go` relative to the start; `excludePatterns` |
| `search_text` | lines of text files below a path, or in one file, containing `query` (case-insensitive unless `caseSensitive`; a regular expression with `regexp: true`, RE2 syntax), with file, line number and `context` lines (2); at most `maxResults` (50) matching lines and `--max-read` bytes; skips binary files and files larger than `--max-read`, follows no links; `excludePatterns` |
| `outline_file` | the Markdown headings of a file (`#` to `######`, not those in fenced code) with their line numbers and the lines and bytes of each section, to the next heading of the same or a higher level; `maxLevel` (6) leaves out deeper ones. An agent reads one section with `read_text_file` (`offset`: its line, `limit`: its lines) |
| `get_file_info` | type, size, permissions, times, MIME type |
| `list_allowed_directories` | the directories the server works in |
| `write_file` | creates or replaces a file, at once (temporary file renamed over it) |
| `edit_file` | replaces text that occurs exactly once (`oldText` → `newText`); returns a diff, `dryRun` only shows it |
| `create_directory` | a directory and its parents |
| `move_file` | moves or renames within one directory tree; never replaces |
| `delete_file` | a file or an empty directory |
| `read_file`, `list_dir` | older names, kept for roles that name them |

The last five change files; all tools carry MCP annotations (read-only,
destructive), which `mcp-gateway-admin inspect` uses for its draft roles.

The server's instructions tell the agent where the files are (the roots;
nothing outside them can be reached), which tool to use for what (search
with `search_text`, `search_files` or `outline_file` before reading whole
files, then read the lines with `read_text_file`), and the limits of one
call (`--max-read`, `--max-write`, `--max-entries`), which the tool
descriptions repeat; `--instructions` text goes before them. On the
aggregated endpoint, `gateway_capabilities` (chapter 5) passes them on
from the user's own instance, since the shared discovery instance runs
with the home `/`.

What of the home it reaches is the SELinux domain's: `mcpsrv_fs_t` reads
and writes files labeled as user home content (`user_home_t`: your
documents, projects, and dotfiles directly in the home such as
`~/.bashrc`). Directories with types of their own are out of reach, and
the server answers "…: permission denied":

| Directory | Type | Reached |
|---|---|---|
| `~/.config`, `~/.cache`, `~/.local/share` | `config_home_t`, `cache_home_t`, `data_home_t` | with the boolean `mcpsrv_fs_manage_xdg` (off) |
| `~/.ssh` | `ssh_home_t` | never |
| `~/.gnupg` | `gpg_secret_t` | never |
| browser and mail profiles (`~/.mozilla`, …) | their own (`mozilla_home_t`, …) | never |

An agent that should change application settings below `~/.config` (or
caches, or `~/.local/share`) needs the boolean, for every user of the
server:

```bash
setsebool -P mcpsrv_fs_manage_xdg on
```

Keys, keyrings and browser profiles stay out of reach either way. A
listing of the home names these directories all the same; as the server
may not look at them, they are marked `[?]` (`list_directory`),
"unknown" in `directory_tree`. `ls -Z` shows a file's type; a file created in such a
directory takes the directory's type, and one created directly in the
home is `user_home_t`.
Dotfiles in the home such as `~/.bashrc` and `~/.profile` are run at the
user's next login: the shipped roles let agents change files only after
an approval.
Options, for a copy of the definition in `/etc/mcp-gateway/servers.d`:

| Option | Default | Meaning |
|---|---|---|
| `--root DIR` | current directory | a directory the tools work in; repeatable; relative paths are relative to the first |
| `--read-only` | off | offer only the reading tools |
| `--instructions TEXT` | | what the files are, for the client's model (the `gateway-docs` server uses it; chapter 10, "Asking an agent") |
| `--max-read BYTES` | 10 MiB | what one call reads (summed over `read_multiple_files`); larger files are read with `head`/`tail` or `offset`/`limit`, and not searched |
| `--max-write BYTES` | 10 MiB | what one call writes |
| `--max-entries N` | 10000 | entries a listing, tree or search returns |

On a transactional system (chapter 2), home directories are writable as
anywhere else. A `--root` on the read-only root file system (`/usr`,
`/`) is shown as read-only by `list_allowed_directories` and in the
server's instructions; changes there are refused with "read-only file
system (on a transactional system, … change only through
transactional-update …)", also where a path below a writable root reaches
a read-only mount. `search_files`, `search_text` and `directory_tree` do not enter
btrfs `.snapshots` directories (a copy of the tree per snapper snapshot)
unless the path given is inside one.

Policy decides what the principal may do within the home (for example:
read freely, write only with approval, never delete; chapter 6). The
shipped `developer` role allows the reading tools and asks for approval
for `write_file`, `edit_file`, `create_directory` and `move_file` within
the home; `delete_*` is denied. `move_file` names two paths, so its
permission constrains both (`"args": {"source": …, "destination": …}`).

Policy checks paths as strings and does not follow symbolic links
(chapter 9). If you write or choose a file server, make sure it opens
every path beneath its root, so that a link inside the home cannot
lead to files policy did not allow: in Go with `os.OpenRoot` and the
methods of `os.Root`, in C with `openat2(2)` and `RESOLVE_BENEATH`,
in Python by opening relative to a directory descriptor and refusing
links (`O_NOFOLLOW`) or by checking `os.path.realpath` of the opened
file. `mcp-server-fs` shows the Go way.

### Commands an administrator allows

Agents such as Kit bring their own shell, which runs as the user without
any of the gateway's confinement; you may have turned it off. When an
agent should still run a few commands, `mcp-gateway-exec-server` offers
them as tools of the server `exec`, under the gateway's policy, approvals
and audit, in the domain `mcpsrv_exec_t`, without network, as the calling
user (`run_as: principal`):

```bash
zypper install mcp-gateway-exec-server
cp /usr/share/mcp-gateway/exec/examples.yaml /etc/mcp-gateway/exec.d/
/usr/libexec/mcp-servers/mcp-server-exec --check      # lists the commands, warns
```

Each command in `/etc/mcp-gateway/exec.d/*.yaml` is one tool:

```yaml
version: 1
commands:
  disk_usage:
    description: Space on the mounted file systems
    argv: [/usr/bin/df, -h]
    read_only: true
  unit_log:
    description: The last lines of a unit's journal
    argv: [/usr/bin/journalctl, --no-pager, -u, "{unit}", -n, "{lines}"]
    args:
      unit:  {pattern: "[A-Za-z0-9@._-]+\\.service", description: the unit}
      lines: {pattern: "[0-9]{1,4}", default: "50"}
    timeout: 30s
```

| Key | Default | Meaning |
|---|---|---|
| `argv` | — (required) | the program (an absolute path) and its arguments; `{name}` is replaced by the caller's argument `name`, also inside an element (`--unit={unit}`) |
| `args.NAME.pattern` | — (required) | a regular expression the whole value must match |
| `args.NAME.default` | none (required argument) | the value when the caller gives none |
| `args.NAME.allow_dash` | `false` | let a value start with `-`; otherwise refused, so that it cannot become an option of the program |
| `description` | | what the tool does, for the agent |
| `timeout` | `60s` | then the program and everything it started are killed (at most `1h`) |
| `max_output` | 1 MiB | bytes of stdout and stderr kept (at most 16 MiB); the rest is cut |
| `read_only` | `false` | the MCP annotation (`readOnlyHint`), a hint for clients and never a permission in the policy; the paths the command names are only read (Landlock, below) |
| `env` | none | variables beyond `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LANG=C.UTF-8`; nothing else is passed on |
| `dir` | `/` | the working directory |

What the agent sees of a command: its `description`, then a line the
server adds from the definition ("Runs: /usr/bin/journalctl --no-pager
-u {unit} -n {lines}. Ends after 30 s; output (stdout and stderr
together) up to 1 MiB."), the arguments with their patterns and
descriptions, a title from the name (`unit_log`: "Unit log") and the
structure of the result (`argv`, `exit_code`, `stdout`, `stderr`,
`seconds`, `truncated`, `timed_out`). The server's instructions list the
commands with the first line of each description, and say that there are
no others; the shipped definition's `--instructions` adds how they run
(as the user, without network, in `mcpsrv_exec_t`, so reading beyond
`/etc`, `/usr` and the system's state may be refused). A definition of
your own with other settings should say so in its own `--instructions`.

There is no shell: `argv` is passed to the program as it is, one element
one argument, so `;`, `$(…)`, quotes or globs in a value are just
characters. Patterns are what keep values in bounds; make them as narrow
as the command needs, and let no value name a file the command should
not read. stdin is empty. A file that does not validate keeps the server
from starting (its error is in the journal, `journalctl -u 'mcp-exec-*'`,
and `mcp-gateway-admin doctor` reports the server), so that no command goes
missing unnoticed. The server reads the files when an instance starts:
after a change, stop the running instances (Cockpit, Servers tab) or
wait until they end when idle.

Who may run which command is policy. The shipped role `exec-operator`
runs every command with approval; a role of your own can allow some
freely and others with approval (tool names are the command names):

```json
"roles": {"ops": {"permissions": [
  {"server": "exec", "tool": "disk_usage"},
  {"server": "exec", "tool": "unit_log"},
  {"server": "exec", "tool": "*", "require_approval": true, "approval_channel": "oob"}
]}}
```

Roles for every server reach commands too: the shipped `viewer` allows
`list_*`, `read_*` and `get_*` on all servers, so avoid such names
(`--check` warns). Add `"audit": "full"` to a permission to record the
arguments in the audit log instead of their digest (chapter 6).

The server and its commands also keep to the trees the command files
name (Landlock, [above](#landlock)): the system read (`/etc`, `/usr`,
`/proc`, `/sys`, `/var`, `/run`), each command's program executed, and
the paths a command names written, or only read when it is
`read_only`: its `dir` and the absolute paths in its `argv`, a whole
element (`/etc/os-release`), the value of an option
(`--directory=/var/log/journal`), or the directory before a placeholder
(`/var/log/app` for `/var/log/app/{name}.log`). A value the caller
gives (`{path}`) names no tree: `cat {path}` reads the system, not a
home. A command that needs other trees gets them from its file's
`landlock` (trees only; TCP ports belong in the server's definition),
which applies to the commands of that file:

```yaml
version: 1
landlock:
  write: [/srv/spool]     # read and change
  read: [/srv/shared]
  exec: [/opt/tool]       # programs and libraries the commands run
commands:
  ...
```

The definition's `landlock` still applies on top: the shipped one reads
`/var` and `/run` and writes nothing beyond the base, so a command that
writes, say, `/var/lib/app` needs both the file's `landlock` and a
copy of the definition that writes it. The journal line at start says
what the kernel applied (`mcp-server-exec: 2 commands from
/etc/mcp-gateway/exec.d; Landlock ABI 6, scoped`).

#### What a command sees of the host

`mcp-server-exec --check` ends with the host's trees the commands see,
for the command files as they are:

```
host paths the commands see (Landlock):
  read:  /etc /proc /run /sys /var
  run:   /bin /lib /lib64 /sbin /usr
  write: /dev/full /dev/null /dev/random /dev/shm /dev/urandom /dev/zero /tmp /var/tmp
  the unit keeps the host's file system read-only (ProtectSystem=strict), /tmp and /dev private;
  /run is the host's, read-only and current (e.g. /run/reboot-needed); SELinux (mcpsrv_exec_t) or AppArmor (the command's profile) may refuse more
```

- The host's file system, read-only: what a command writes outside its
  private `/tmp` fails ("Read-only file system"); home directories as
  the definition's `sandbox.protect_home` says (`read-only`).
- `/run` is the host's own, read-only, and current: a file created
  there after the instance started is seen at the next call. The
  domain lets a command see whether a file in `/run` exists (`stat`,
  `test -e`), not read it: the flag `/run/reboot-needed`, which zypper
  and transactional-update leave after an update that needs a reboot
  (glibc, systemd, a kernel), is seen; the shipped example
  `reboot_needed` shows it ("No such file or directory" when no update
  waits for one).
- Other users' processes: `/proc` shows them, but not their memory maps
  or open files, which need privileges the user lacks. Which services
  still run old programs after an update (`zypper ps -s`) is not for an
  exec command.

Commands run with the calling user's rights and the domain's: they read
`/etc`, `/usr`, system state, mounts and the rpm database, and change
nothing beyond what the user may. For a command that needs more (another
user's journal, files in homes), run it in a test with
`mcp-gateway-admin profile --server exec` and load the module it
drafts, or define a second command server with a domain of its own
(copy `exec.yaml` under another name, with its own `confinement.selinux` and
`--commands` directory). A command that needs root and writes the
system (`zypper refresh`: its lock in `/run`, zypp's caches, the
network) belongs in a systemd unit that agents start through the
`systemd` server (chapter 13, "Root jobs as units"). Do not
allow a shell or an interpreter with arguments from the caller
(`/bin/sh -c "{cmd}"`): that is a shell again, only without the
confinement this is for.

#### Commands on SLES 15

On a host with AppArmor (SLES 15 SP7), the server runs in the profile
`mcp-server-exec`, and each command in a child profile of its own,
defined beside the command in `/etc/apparmor.d/local/mcp-server-exec`.
There is no shared fallback: a command without a child profile is not
executed (AppArmor denies the exec, and the server reports a refused
command); the other commands work. The file shipped with
`mcp-gateway-apparmor` has the child profiles of the examples in
`examples.yaml`. For commands you add, let the gateway write theirs:

```bash
mcp-gateway-admin exec apparmor                  # prints the rules it would write
mcp-gateway-admin exec apparmor --write          # writes and reloads them
mcp-gateway-admin exec apparmor --learn --write  # runs each read-only command once to learn what it reads
```

It writes the rules between generated lines in
`/etc/apparmor.d/local/mcp-server-exec`, anew on each run, from the
command files: the program, its fixed path arguments, the program `env`
runs. A shell script (`/usr/bin/sh -c "…"`) reads and runs what its
`argv` does not show: `--learn` runs it once in complain mode as
`nobody` (`--user`; `--arg NAME=VALUE` for placeholders) and adds what it
did. Review the rules it wrote: they are what the command reached in
that run. Chapter 11 has the details.

By hand, a command needs its program, the rule that runs it in a child
profile, and the profile, then a reload:

```text
  /usr/bin/journalctl mr,
  /var/log/journal/** r,
  /run/log/journal/** r,
  /usr/bin/journalctl Pix -> &mcp-server-exec//unit-log,
  profile unit-log flags=(attach_disconnected) {
    include <abstractions/base>
    include <abstractions/nameservice>
    /usr/bin/journalctl mr,
    /var/log/journal/** r,
    /run/log/journal/** r,
  }
```

The form matters. The server runs with `no_new_privs`
(`NoNewPrivileges=`, which Landlock requires anyway), under which
AppArmor lets a command change profile only to one that keeps the
server's: the command is *stacked* on `mcp-server-exec` and runs
confined by both, so it may do only what both allow. Hence the rules
outside the child profile, which give `mcp-server-exec` the program
(`mr`) and what the command reads beyond `/etc` and the server's own
`/proc` files. `Pix -> &mcp-server-exec//unit-log` names the child in
full: no profile attaches to the program, so AppArmor keeps
`mcp-server-exec` (the `i`) and stacks the child on it. A plain
`Cx -> unit-log` is refused (`fork/exec …: operation not permitted`,
`info="no new privs"` in the audit log), and `Cx -> &unit-log` is not
found (`permission denied`, `info="profile transition not found"`).
`attach_disconnected` and `abstractions/nameservice` let a command look
up accounts: nscd hands it descriptors of files in its own mount
namespace, which without the flag are refused as disconnected paths
(`operation="file_receive"`, `info="Failed name lookup - disconnected
path"`). `exec apparmor` and `profile` write children so (#606).

```bash
apparmor_parser -r /etc/apparmor.d/mcp-server-exec
mcp-gateway-admin doctor --server exec     # "exec profiles exec": commands without one
```

`mcp-gateway-admin doctor` names each command whose program has no rule
(chapter 10), and the denials of a child profile appear under its
server's, `AppArmor mcp-server-exec` (`mcp-server-exec//unit-log` in
the details).

### A server with network access and an API token

For a server that speaks HTTP, see [Servers that speak HTTP](#servers-that-speak-http);
for one that runs as a local program:

```yaml
name: github
command: ["/usr/libexec/mcp-servers/mcp-github-wrapper"]
confinement:
  selinux: mcpsrv_github_t      # needs a module allowing HTTPS, see below
network: true
run_as: dynamic                    # no need for the user's account
sandbox:
  protect_home: yes
credentials: [github-token]
```

### A server installed with npm or pip

Install the server on the host (not with `npx -y` or `uvx` at run time,
which needs network access, a writable home and downloads code on every
start), then reference its absolute path:

```bash
npm install -g @example/mcp-server-postgres        # /usr/local/bin/mcp-server-postgres
```

```yaml
name: postgres
command: ["/usr/local/bin/mcp-server-postgres", "postgresql://localhost/app"]
network: true
run_as: dynamic
```

Interpreted servers run through their interpreter (`node`, `python3`);
see the SELinux note below.

### A server per session

```yaml
name: scratch
command: ["/usr/libexec/mcp-servers/mcp-scratchpad"]
isolation: session                  # fresh state for every agent session
run_as: dynamic
```

## SELinux domains for servers

Without `confinement.selinux`, instances run in `mcpsrv_generic_t`, the most
restricted domain: it may use its stdio, load libraries, read `/etc`
and the localization files, and log to syslog. That is enough for simple
servers, not for ones that read the home directory or use the network.

A dedicated domain comes from a small policy module using the gateway's
template:

```
# mcp_git.te
policy_module(mcp_git, 1.0)

mcp_gateway_backend_template(git)

# What the server needs, e.g.:
mcp_gateway_backend_home_rw(mcpsrv_git_t)       # read and write user home content
corenet_tcp_connect_http_port(mcpsrv_git_t)      # HTTPS to a forge
sysnet_dns_name_resolve(mcpsrv_git_t)
files_read_usr_files(mcpsrv_git_t)               # e.g. scripts below /usr
```

```
# mcp_git.fc
/usr/libexec/mcp-servers/mcp-git   --   gen_context(system_u:object_r:mcpsrv_git_exec_t,s0)
```

```bash
make -f /usr/share/selinux/devel/Makefile mcp_git.pp   # needs selinux-policy-devel
semodule -i mcp_git.pp
restorecon -v /usr/libexec/mcp-servers/mcp-git
```

Then set `confinement.selinux: mcpsrv_git_t` in the definition.

Notes:

- The type must be in the loaded policy before a definition names it.
  Without its module, systemd cannot start instances, in permissive
  mode too ("Failed to change SELinux context to
  system_u:system_r:mcpsrv_git_t:s0"). The gateway warns at start of
  every `confinement.selinux` the policy does not know ("confinement.selinux is not in
  the loaded SELinux policy"), and `mcp-gateway-admin doctor` fails the check
  `SELinux type`; `semodule -l` lists the loaded modules.

- `mcp-gateway-selinux` installs the template's interface file
  (`/usr/share/selinux/devel/include/services/mcp_gateway.if`), so
  building a module needs only `selinux-policy-devel`.
- Servers that talk to system services over D-Bus (systemd, firewalld,
  snapper) need `dbus_system_bus_client(mcpsrv_<name>_t)` and the
  service's chat interface, e.g. `init_dbus_chat` or
  `firewalld_dbus_chat`; what the service then allows the instance's
  user is up to its polkit rules.
- The template defines `mcpsrv_<name>_t` and `mcpsrv_<name>_exec_t`.
  If the server's program keeps a generic label (for example an
  interpreter such as `/usr/bin/node`, labelled `bin_t`), also add
  `corecmd_bin_entry_type(mcpsrv_<name>_t)`, and allow reading the
  scripts (`files_read_usr_files`).
- To find missing rules, profile the server (`mcp-gateway-admin
  profile`, "Profiling a server" above), or by hand: run the domain
  permissive for a while (`semanage permissive -a mcpsrv_git_t`), use
  the server, then read `ausearch -m AVC -ts recent | audit2allow`.
  Remove the permissive setting afterwards.
- The gateway's isolation rules still apply to every server domain: no
  access to the gateway's and OPA's sockets, no writes to the gateway's
  configuration or state, no reading of the credentials directory.

## Packaging a server for the gateway (openSUSE / OBS)

An MCP server package makes itself available by installing its definition
to `/usr/share/mcp-gateway/servers.d/<name>.yaml` and, for a dedicated
domain, a policy module. The gateway's source repository
(<https://github.com/sdrahn/mcp-gateway>) explains how in
`packaging/suse/README.md`, section "Packaging an MCP server for the
gateway"; `packaging/fs-server/` is the file server's package.
