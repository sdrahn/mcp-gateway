# 11. Reference

Lookup tables: the commands and their options, the control API, audit
record fields, files and directories, SELinux types, booleans and
interfaces, and limits and timings. The chapters before explain them.

## Commands

### mcp-gateway

```
mcp-gateway [--config FILE] [--check] [--debug] [--allow-root] [--version]
mcp-gateway --check-policy-data [--policy-data FILE]
mcp-gateway help
```

It runs the gateway (as `mcp-gateway.service` does); `mcp-gateway -h`
or `help` lists the options. The commands for administrators are
`mcp-gateway-admin`'s (below); `mcp-gateway inspect`, `profile`,
`review`, `doctor` and `admin-server` were removed in 0.8 and name the
`mcp-gateway-admin` command to run instead (`admin-server` is `serve`).
Any argument is an error (status 2).

| Flag | Meaning |
|---|---|
| `--config FILE` | configuration file, read alone (default: `/etc/mcp-gateway/gateway.yaml`, else `/usr/etc/mcp-gateway/gateway.yaml`, else built-in defaults, with the drop-ins of `/etc/mcp-gateway/gateway.d` over it) |
| `--check` | validate the configuration, all MCP server definitions and the role data (if the file exists), print a summary, exit (status 1 on errors) |
| `--check-policy-data` | validate only the role data against its schema, print each problem, exit (status 1 on problems) |
| `--policy-data FILE` | role data for the two checks (default: `/etc/mcp-gateway/policy/rbac/data.json`, the file in force: `data.yaml` in its directory, else the shipped default; a `data.json` without a `data.yaml` fails, as it is no longer read since 1.7; `-`: standard input, YAML or JSON; empty: none) |
| `--default-policy-data FILE` | the shipped default role data, in force while the directory of `--policy-data` has none (default: `/usr/share/mcp-gateway/rbac/data.yaml`; empty: none) |
| `--shipped-policy DIR` | shipped policy with the roles of the server setups, which bindings may name; its setup role files are checked too (default: `/usr/share/mcp-gateway/policy`; empty: none) |
| `--debug` | log debug messages |
| `--allow-root` | run the gateway as root although the `mcp-gateway` account exists; without it the gateway refuses, since the state files it would create as root are unreadable for the service (`--check` runs as root without it) |
| `--version` | print the version |

### mcp-gateway-admin

```
mcp-gateway-admin doctor|clients|tasks|approvals|grants|config|exec|setup|inspect|profile|review|serve [options]
mcp-gateway-admin help [COMMAND]
mcp-gateway-admin --version
```

The commands for administrators: `doctor`, `clients`, `tasks`,
`approvals`, `grants`, `config`, `exec`, `setup` and `serve` come with the package `mcp-gateway`; `inspect`, `profile`
and `review`, which help to add MCP servers, with `mcp-gateway-tools`
(`zypper install mcp-gateway-tools`, which brings the SELinux policy
development files `profile` needs). `mcp-gateway-admin COMMAND -h` or
`help COMMAND` shows a command's options. An unknown command is an error
(status 2).

### mcp-gateway-admin inspect

```
mcp-gateway-admin inspect [options] --server NAME
mcp-gateway-admin inspect [options] --name NAME -- COMMAND [ARG...]
```

Starts an MCP server, reports its tools, prompts and resource templates
with a classification of the tools, drafts roles, suggests tool notes
for arguments the schema leaves unclear (times without a format,
arguments without a description) and checks the definition's notes,
and checks role data against the server (chapter 4, "Inspecting a server"). Exit status 1 if
the server cannot be inspected or a role check finds errors, 2 on usage
errors.

| Flag | Meaning |
|---|---|
| `--server NAME` | a server of the registry, started as for shared discovery (through the configured supervisor; with systemd as root) |
| `--name NAME -- COMMAND…` | a server started by command, as a child process of the caller, without systemd and SELinux, under Landlock (refused as root) |
| `--config FILE` | gateway configuration, for the registry and the supervisor |
| `--exec` | start a `--server` definition as a child process, without systemd and SELinux, under Landlock (refused as root) |
| `--home` | with a command or `--exec`: the server reads and writes your home (otherwise it gets a directory of its own, removed afterwards) |
| `--network` | with a command or `--exec`: the server may use TCP (otherwise none) |
| `--allow DIR` | with a command or `--exec`: a tree the server may read and execute, such as its package; repeatable |
| `--roles FILE` | role data or a setup's roles to check against the server; repeatable |
| `--out DIR` | write the drafts there: `roles.json`, and `NAME.yaml` for a command, with the suggested tool notes as comments (existing files are kept) |
| `--read-by-name` | also put tools that read by their name alone into the reader role |
| `--json` | print the result (server answers, classification, draft roles, findings, `note_hints`, `unknown_notes`) as JSON |
| `--timeout D` | how long to wait for the server (default 60s) |

### mcp-gateway-admin profile

```
mcp-gateway-admin profile [options] --server NAME --out DIR
mcp-gateway-admin profile [options] --server NAME --verify
```

Runs a registered server with its SELinux domain permissive, calls its
tools and drafts a policy module and definition from the denials, the
definition's `landlock` from what the instance had open (chapter 4,
"Profiling a server"; the run goes without the definition's own
`landlock`, `--verify` runs under it). Needs root, the systemd supervisor,
SELinux and selinux-policy-devel. On a host with AppArmor, it drafts an
AppArmor profile instead, from a run in a temporary profile in complain
mode: a new server's whole profile, or additions for
`/etc/apparmor.d/local/` to an existing one, with child profiles for
exec's commands (chapter 4, "Profiling on SLES 15"). That needs root,
apparmor_parser and `mcp-gateway-apparmor`, and the drafts directory
holds `apparmor.json` (the records) instead of `denials.json`, which
`review --profile` reads: it takes SELinux runs only. Exit
status 1 if the run fails (or, with `--verify`, on a denial), 2 on usage
errors.

| Flag | Meaning |
|---|---|
| `--server NAME` | the server of the registry to profile |
| `--out DIR` | directory for the drafts, the report, the calls and the denials (`denials.json`, for `review`) |
| `--calls FILE` | JSON object mapping tool names to arguments, or to a list of them |
| `--call-all` | call every tool, also those that change things (throwaway systems only) |
| `--keep-dontaudit` | leave the policy's dontaudit rules on while profiling (faster; misses the denials they hide) |
| `--verify` | run the calls with SELinux enforcing, load and draft nothing, fail on a denial |
| `--config FILE` | gateway configuration, for the registry and the supervisor |
| `--timeout D` | how long the run may take (default 5m) |

### mcp-gateway-admin review

```
mcp-gateway-admin review [options] --source DIR
```

Scans a server's source for programs it runs, D-Bus names and polkit
actions, paths, network access, root checks and environment variables,
with file, line and SELinux type (chapter 4, "Reviewing a server's
source"). Needs no root. Exit status 1 on errors, 2 on usage errors.

| Flag | Meaning |
|---|---|
| `--source DIR` | the server's source tree |
| `--main PKG` | Go: the server's main package relative to the module root; only the packages it imports are scanned |
| `--profile DIR` | drafts directory of a profiling run, whose `denials.json` marks what the run reached |
| `--json` | print the findings as JSON |

### mcp-gateway-admin doctor

```
mcp-gateway-admin doctor [options]
```

Checks the installation (chapter 10, "Self-check"). Run it as root;
without root, the checks that need it are skipped. Exit status 1 if a
check failed, 3 with `--strict` if one warned (and none failed), 2 on
usage errors, 0 otherwise.

| Flag | Meaning |
|---|---|
| `--config FILE` | gateway configuration (as for `mcp-gateway`) |
| `--policy-data FILE` | role data (default: `/etc/mcp-gateway/policy/rbac/data.json`, the file in force: `data.yaml` before `data.json` in its directory, else the shipped default) |
| `--default-policy-data FILE` | the shipped default role data (default: `/usr/share/mcp-gateway/rbac/data.yaml`) |
| `--rendered-policy DIR` | the role data as OPA loads it, compared with the file in force (default: `/run/mcp-opa/rbac`) |
| `--shipped-policy DIR` | shipped policy with the roles of the server setups (default: `/usr/share/mcp-gateway/policy`; empty: none) |
| `--server NAME` | check only this server: whether it starts and what its roles name, the SELinux denials of its domain, its type and program label (with its helpers), or on an AppArmor host its profile, its exec commands' child profiles and the denials in its profile, polkit and snapper for it; the configuration and the role data only when they fail, and none of the gateway's own checks (services, state files, policy, TLS, firewall, principals) |
| `--no-start` | do not start the servers |
| `--since DURATION` | how far back to look for SELinux or AppArmor denials (default `24h`), within the current boot |
| `--previous-boots` | with `--since`, also count denials from before the current boot |
| `--timeout DURATION` | how long to wait for each server (default `30s`) |
| `--json` | print the results as JSON (below) |
| `--strict` | exit 3 if a check warned and none failed |
| `--gateway URL` | a gateway on another host, `https://host:port`: have it run its own checks (container mode) and show them, as signed in with `approvals login --gateway` |

A gateway in container mode (`deployment: container`) runs its own
checks (chapter 16, "Operating"): with `--gateway URL`, and when the
configuration read is one of container mode (`kubectl exec … --
mcp-gateway-admin doctor`), the doctor has the gateway run them
(`POST /v1/doctor`) and shows its results, with the same output, JSON
and exit status; the host's checks and their flags do not apply.

With `--json`, the output is an array of results: `check` (the label of
the text output), `id`, `subject` (absent for checks about nothing in
particular), `status` (`ok`, `warn`, `fail`, `skip`), `summary` and
`details` (lines; absent when there are none). `id` and `subject` stay
the same across releases; the texts may change.

| `id` | `subject` | Text label |
|---|---|---|
| `configuration` | | configuration |
| `role-data` | | role data |
| `role-data-rendering` | | role data for OPA |
| `approver-keys` | | approver keys |
| `json-policy-data` | | policy data in JSON |
| `unit` | `mcp-gateway.service`, `mcp-opa.service` | the unit |
| `state-files` | | state files |
| `tls` | | TLS |
| `firewall` | | firewall |
| `gateway-status` | | gateway status |
| `policy` | | policy |
| `policy-listing` | | policy listing |
| `servers` | | servers |
| `server` | server name | server *name* |
| `roles` | server name | roles *name* |
| `tool-notes` | server name | tool notes *name* |
| `approvers` | server name | approvers *name* |
| `secrets` | server name | secrets *name* |
| `selinux-denials` | SELinux type (absent when there are none) | SELinux *type*, SELinux |
| `selinux-transitions` | | SELinux transitions |
| `selinux-types` | | SELinux types |
| `selinux-type` | SELinux type | SELinux type *type* |
| `apparmor-profiles` | | AppArmor profiles |
| `apparmor-profile` | AppArmor profile | AppArmor profile *name* |
| `apparmor-denials` | AppArmor profile (absent when there are none) | AppArmor *profile*, AppArmor |
| `exec-profiles` | server name | exec profiles *name* |
| `program` | program path or name | program *path* |
| `program-labels` | | program labels |
| `read-only-usr` | | read-only /usr |
| `snapper` | server name | snapper *name* |
| `polkit` | account | polkit *account* |
| `principals` | | principals |
| `approval-reach` | | approval reach |
| `own-approvals` | | own approvals |
| `identity-provider` | | identity provider |
| `approval-page` | | approval page |
| `webhook` | webhook name | webhook *name* |
| `webhooks` | | webhooks (the gateway-admin server, without network, skips them) |
| `approver-group` | group name | approver group *group* |
| `network-view` | server name | network view *name* (a server with `network_view: host`) |
| `requires` | server name | requires *name* (a server with `requires`) |

### mcp-gateway-admin clients

```
mcp-gateway-admin clients [options]
mcp-gateway-admin clients end ID [options]
```

Lists the clients using the gateway that you may manage
(`GET /v1/sessions`), or ends one after a question
(`DELETE /v1/sessions/{id}`); chapter 10, "Clients and tasks". ID is
the id the list shows, or a prefix of it that names one client. Options
may come before or after the words.

| Flag | Meaning |
|---|---|
| `--yes` | `end`: end without asking |
| `--json` | print the list as the control API's JSON |
| `--socket PATH` | the control socket (default: `approvals.control_socket` of the configuration in force, `/run/mcp-gateway/control.sock`) |

Exit status 0; 1 when the client is not yours to end, there is none with
that id (the two read alike: "no such client"), the prefix names several
or the question was answered no; 2 on usage errors; 3 when the gateway
does not answer (not running, the control API off, or no access to the
socket).

### mcp-gateway-admin tasks

```
mcp-gateway-admin tasks [options]
mcp-gateway-admin tasks cancel ID [options]
```

Lists the agents' tasks you may manage (`GET /v1/tasks`), or cancels a
running one (`POST /v1/tasks/{id}/cancel`); chapter 10, "Clients and
tasks". ID as for `clients`. Flags `--json` and `--socket` as for
`clients`.

Exit status 0; 1 when the task is not yours to cancel or there is none
with that id ("no such task"), the prefix names several, or it has
ended ("the task has ended"); 2 on usage errors; 3 when the gateway does
not answer.

### mcp-gateway-admin servers

```
mcp-gateway-admin servers [options]
```

Lists the servers the gateway serves (`GET /v1/servers`): where each
comes from (`server file`, or `Service <namespace>/<name>` for one
discovered with `server_discovery`, chapter 16), how its instances are
isolated, and how many of the instances you may manage run. A server
removed from the configuration whose instances still run is listed as
removed. Flags `--json`, `--socket` and `--gateway` as for `instances`.

Exit status 0; 2 on usage errors; 3 when the gateway does not answer.

### mcp-gateway-admin exec apparmor

```
mcp-gateway-admin exec apparmor [--server NAME] [--write] [--learn [--user USER] [--arg NAME=VALUE]...]
```

On a host with AppArmor (SLES 15), writes the rules exec's commands
need in `/etc/apparmor.d/local/<profile>` (`mcp-server-exec`; chapter
4, "Commands on SLES 15"). For each program of the exec servers'
command files without a working rule in the profile, it writes the
program and what the command reads for the server's profile, the rule
that stacks it on the server's profile (`Pix ->
&mcp-server-exec//<child>`) and a child profile with the same, between
`# BEGIN/END generated by mcp-gateway-admin exec apparmor` lines. Each
run writes that block anew; rules outside it stay, and a program they
cover is left to them: each command it runs is named with the profile
it runs in, which to widen if the command is refused (and a rule there
in a form that fails under `no_new_privs`, with why). Placeholders are
exec's, `{name}` in lower case: a shell's `${VAR}` in a script is
none.

| Flag | Meaning |
|---|---|
| `--server NAME` | only this exec server (default: every server that runs `mcp-server-exec`) |
| `--write` | write the block, compile and reload the profile (`apparmor_parser -r`); the file is restored if it does not compile. Without it the block is printed. Root |
| `--learn` | run each read-only command the block is for once, as `--user`, in a temporary profile of `abstractions/base` in complain mode, and add what its audit records show it did (what a shell script reads and runs, which its `argv` does not show). Commands that are not `read_only` are not run. Root |
| `--user USER` | with `--learn`: the account the commands run as (default `nobody`) |
| `--arg NAME=VALUE` | with `--learn`: a value for a placeholder `{NAME}` of a command's `argv` (repeatable); a command with a placeholder without one is not run |
| `--timeout DURATION` | with `--learn`: how long each command may run (default `30s`) |
| `--config FILE` | the gateway configuration |

From the command files alone it knows the program, its fixed path
arguments (`/etc/os-release`: read), its working directory (`dir`,
which a program may open, as `rpm` does: read) and the program `env`
runs. `--learn` runs a command in its `dir` too. A
program run by a command that has a rule of its own in the server's
profile (a shell script's `cat`, with the shipped rule) is confined by
its own child profile too; the block says so.

Exit status 0; 1 when a profile cannot be read or written or does not
compile; 2 on usage errors.

### mcp-gateway-admin instances

```
mcp-gateway-admin instances [options]
mcp-gateway-admin instances stop ID [options]
```

Lists the instances of the servers you may manage (`GET /v1/servers`,
`manage_instance`), with the replica that runs each when there are
several, or stops one (`DELETE /v1/instances/{id}`); chapter 10, "Clients
and tasks". IDs are shown whole; any prefix that names one will do.
`--yes` stops without asking. Flags `--json` and `--socket` as for
`clients`.

Exit status 0; 1 when the instance is not yours to stop or there is none
with that id ("no such instance"), the prefix names several, a call to
it runs (a privileged server's) or the question was answered no; 2 on
usage errors; 3 when the gateway does not answer.

`clients`, `tasks`, `servers` and `instances` take `--gateway URL`: a gateway's
console API (signed in with `approvals login --gateway URL`) instead of
the control socket, as in a cluster.

### mcp-gateway-admin approvals

```
mcp-gateway-admin approvals [options]
mcp-gateway-admin approvals show ID [options]
mcp-gateway-admin approvals approve ID [options]
mcp-gateway-admin approvals deny ID [options]
mcp-gateway-admin approvals watch [options]
mcp-gateway-admin approvals login --gateway URL
mcp-gateway-admin approvals logout --gateway URL
```

Lists the pending approvals you may decide on (`GET /v1/approvals`),
shows one with its arguments, approves one after a question or denies one
(`POST /v1/approvals/{id}`, `"via": "cli"`), or follows them as they come
and go (`GET /v1/events`, until interrupted); chapter 7, "Deciding from
the command line". ID as for `clients`. The approver rules decide as for
Cockpit: an approval that is not yours reads as unknown. With `--gateway
URL`, on the gateway at URL as signed in there with `approvals login`
(chapter 7, "Deciding from another host"): its approval API,
`/approvals/api/v1/…` on the HTTPS listener, the same requests and
answers with an ID token of `approvals.page.device_client_id` as the
bearer token; decisions are audited with `via=remote-cli`.

| Flag | Meaning |
|---|---|
| `--scope S` | `approve`: the scope, one the approval offers (`once`, `session`, a duration such as `1h`); default `once` if offered, else the only one offered |
| `--yes` | `approve`: approve without asking |
| `--json` | print the list, the approval (`show`) or the events (`watch`) as the control API's JSON |
| `--socket PATH` | as for `clients` |
| `--gateway URL` | a gateway on another host, `https://host:port` (the origin of its `http.audience`; any URL there will do) |

Exit status 0; 1 when the approval is not yours to decide or there is
none with that id ("no such approval"), the prefix names several, the
scope is not offered, or the question was answered no; with `--gateway`
also when not signed in there or the sign-in is not accepted; 2 on usage
errors; 3 when the gateway does not answer (for `watch`: stops
answering).

### mcp-gateway-admin grants

```
mcp-gateway-admin grants [options]
mcp-gateway-admin grants revoke ID [options]
```

Lists the grants you may see and revoke (`GET /v1/grants`), or revokes
one after a question (`DELETE /v1/grants/{id}?via=cli`); chapter 7,
"Scopes and grants". Flags `--yes`, `--json` and `--socket` as for
`clients`. Exit status as for `clients` ("no such grant").

### mcp-gateway-admin reviews

```
mcp-gateway-admin reviews [--all] [options]
mcp-gateway-admin reviews show ID [options]
mcp-gateway-admin reviews ok ID [options]
mcp-gateway-admin reviews incident ID --reason TEXT [options]
```

Lists the calls marked for review that you may review (`GET
/v1/reviews`; without `--all`, those without a verdict), shows one, or
records a verdict (`POST /v1/reviews/{id}`, `via: cli`); chapter 7,
"Reviews". `ok` on your own call that only `self` lets you review asks
for your password in the terminal. Flags `--json`, `--socket` and
`--gateway` as for `approvals`. Exit status as for `grants` ("no such
review"); 2 for an incident without `--reason`.

### mcp-gateway-admin config

```
mcp-gateway-admin config get KEY [options]
mcp-gateway-admin config set KEY VALUE [options]
mcp-gateway-admin config unset KEY [options]
mcp-gateway-admin config show [options]
```

The settings in force and their sources; `set` and `unset` change the
drop-in `/etc/mcp-gateway/gateway.d/50-mcp-gateway-admin.yaml` and wait
for the gateway's reload (`config_reloads` of `GET /v1/status`); chapter
3, "Settings from the command line". Options may come before or after
the words; after `--`, all are words.

| Flag | Meaning |
|---|---|
| `--json` | `get`, `show`: print a list of `{"key", "value", "from", "restart_needed"}` |
| `--socket PATH` | the control socket, as for `clients` |

Exit status 0; 1 for an unknown key or a section, a value the check
refuses, a key a later drop-in sets, or a reload that failed; 2 on usage
errors; 3 when the gateway does not answer (after `set` and `unset`, the
file is written all the same).

### mcp-gateway-admin setup http

```
mcp-gateway-admin setup http [options]
```

Sets up the HTTP listener for remote agents and checks it end to end
(chapter 5, "Remote agents"). From `--url` and `--issuer` it sets the
keys of the `http` block it asks about that change the block in force
(`gateway.yaml` with its drop-ins), in the drop-in
`/etc/mcp-gateway/gateway.d/50-mcp-gateway-admin.yaml` that `config set`
writes (with `--write`; without, it shows what it would change, and
where each key is set now). As `config set`, it checks the whole
configuration the drop-in makes, changes nothing if a later drop-in sets
one of the keys too, and waits for the gateway to reload it;
`http.listen` takes effect at the next start. `config unset http.KEY`
takes a key out again. Options left out keep what the block has, so
`setup http --token FILE` alone checks a running setup. Run it as root. Exit status 1
if a check failed, 2 on usage errors, 0 otherwise.

| Flag | Meaning |
|---|---|
| `--socket PATH` | the gateway's control socket, to wait for its reload (default: `approvals.control_socket`) |
| `--url URL` | the gateway's public MCP URL, as clients use it (`http.audience`); `http.listen` takes its port (443 if none) |
| `--issuer URL` | the identity provider's issuer (`http.issuer`) |
| `--cert FILE`, `--key FILE` | certificate (PEM, with the chain) and private key (`http.cert_file`, `http.key_file`) |
| `--groups-claim NAME` | token claim with the groups (`http.groups_claim`, default `groups`) |
| `--local-user-claim NAME` | token claim naming a local account (`http.local_user_claim`) |
| `--scopes LIST` | comma-separated scopes every token must carry (`http.scopes`; `""` for none) |
| `--client-id ID` | the gateway's client for its approval page at the identity provider (`approvals.page.client_id`; chapter 7, "The gateway's approval page"); takes effect at the next start |
| `--client-secret-file FILE` | file with that client's secret, for a confidential client (`approvals.page.client_secret_file`) |
| `--device-client-id ID` | the public client the command line on other hosts signs in as, with the device flow (`approvals.page.device_client_id`) |
| `--token FILE` | an access token to check as the gateway takes it (`-`: standard input); it is never printed |
| `--policy-data FILE` | role data, for the ceiling of the token's scopes (default: `/etc/mcp-gateway/policy/rbac/data.json`; empty: none; unreadable: left out) |
| `--write` | write the keys of the `http` block to the drop-in |
| `--timeout DURATION` | how long to wait for the identity provider and the listener (default `10s`) |
| `--json` | print the results as JSON, as the doctor does |

The checks, with their `id`s:

| `id` | What |
|---|---|
| `http-block` | what `--write` wrote, or would write |
| `identity-provider` | `<issuer>/.well-known/openid-configuration` answers (with the system's CA certificates, as the gateway fetches it), names the issuer exactly as configured, and its key set has signing keys; the clocks agree within a minute; notes PKCE (`S256`) and dynamic client registration |
| `approval-page` | with `--client-id` (or `approvals.page.client_id`): the identity provider takes the page's sign-in request for the client and its redirect URI, as `doctor` checks it |
| `tls` | the certificate and key, as `doctor` checks them |
| `selinux-port` | the listener's port is labeled `mcp_port_t`, and the identity provider's port `http_port_t` or `http_cache_port_t` (the gateway's SELinux domain reaches no other) |
| `firewall` | firewalld lets the port in, as `doctor` checks it |
| `token` | with `--token`: accepted, and as which principal with which groups and scopes, and the ceiling those scopes set in the role data (chapter 6, "Token scopes"); or refused, and why (issuer, audience, expiry, scope), from the token's claims |
| `listener` | `https://<host of --url>/.well-known/oauth-protected-resource/mcp` answers with this issuer and audience, with the certificate verified as clients verify it; with `--token`, an `initialize` is accepted |

### mcp-gateway-admin serve

```
mcp-gateway-admin serve [options]
```

The MCP server `gateway-admin` on stdin/stdout, which the gateway starts
(chapter 10, "Asking an agent"); not for running by hand.

| Flag | Meaning |
|---|---|
| `--config FILE` | gateway configuration (as for `mcp-gateway`) |
| `--policy-data FILE` | role data (default: `/etc/mcp-gateway/policy/rbac/data.json`, the file in force: `data.yaml` before `data.json` in its directory, else the shipped default) |
| `--default-policy-data FILE` | the shipped default role data (default: `/usr/share/mcp-gateway/rbac/data.yaml`) |
| `--rendered-policy DIR` | the role data as OPA loads it, which `explain_decision` evaluates (default: `/run/mcp-opa/rbac`) |
| `--shipped-policy DIR` | shipped policy (default: `/usr/share/mcp-gateway/policy`) |
| `--etc-policy DIR` | the administrator's policy directory, loaded below `data.mcp` (default: `/etc/mcp-gateway/policy`) |
| `--opa PATH` | the opa program for `explain_decision` (default: `/usr/bin/opa`) |

### mcp-connect

```
mcp-connect [--server NAME|all] [--socket PATH] [--version]
```

stdio ↔ unix socket bridge for local agents; `--server` defaults to
`all` (aggregated endpoint), `--socket` to `/run/mcp-gateway/mcp.sock`.
Chapter 5.

### mcp-landlock

```
/usr/libexec/mcp-gateway/mcp-landlock [-rules JSON] [--] PROGRAM [ARG...]
/usr/libexec/mcp-gateway/mcp-landlock -version
```

Restricts itself with the kernel's Landlock to `-rules` (the
definition's `landlock` as JSON, `${HOME}`, `${USER}` and `${UID}` expanded) and
a fixed base, then executes the program, which keeps the restriction.
The gateway puts it in front of the command of every instance whose
definition has `landlock`; it is not meant to be run by hand, except to
try a ruleset. It logs what the kernel applied on stderr (the
instance's journal): `mcp-landlock: Landlock ABI 6, scoped`, with the
trees left out (missing, or not open to the instance). `-version` prints
its version and the kernel's Landlock ABI. Exit status 127 if the
program cannot be found or executed, 1 if the kernel refuses the rules
(with `required`, when it cannot apply them in full), 2 on usage errors
and invalid `-rules`. Chapter 4,
"Landlock".

### mcp-gateway-notify

```
mcp-gateway-notify [--socket PATH] [--url TEMPLATE] [--debug] [--version]
```

Desktop notifications for pending approvals; `--socket` defaults to
`/run/mcp-gateway/control.sock`, `--url` to
`https://localhost:9090/mcp-gateway#/approvals/{id}`. Chapter 7.

### mcp-gateway-admin policy

```
mcp-gateway-admin policy convert [FILE] [--to yaml|json] [-o OUT] [--force]
mcp-gateway-admin policy show [--policy-data FILE]
mcp-gateway-admin policy write [--yaml] [--dry-run] [--policy-data FILE] < DATA
```

`show` prints the role data in force as JSON: `{"file", "origin"
("yaml", "json" or "default"), "ignored", "data", "yaml", "mode",
"target", "dropins", "merged", "sources"}`. Where the shipped default is
in force, `"mode"` is `"dropin"`: `"data"` and `"yaml"` are those of the
drop-in `"target"` (`rbac.d/50-mcp-gateway-admin.yaml`, chapter 6), the
file `write` writes; otherwise `"file"`, and the target is the file in
force. `"merged"` is the role data with the drop-ins merged in (present
when there are drop-ins or the mode is `"dropin"`), and `"sources"` says
for each role, approver key and binding (`bindings.users|groups.NAME.ROLE`)
`{"file", "layer", "removable"}`: the file it comes from, its layer
(`own`: the target, `base`: the shipped default, `dropin`: another
drop-in) and whether a removal in the target takes it away. `"yaml"` is the file's text (or the data converted, for a `data.json`
without `data.yaml`, which is no longer read: shown for saving as
`data.yaml`), and
`"error"` and the text instead of `"data"` when the file does not parse.
`write` reads role data on standard input (JSON; with `--yaml`, YAML)
and checks it against the schema; JSON is merged into `data.yaml` next
to `--policy-data`, keeping the comments and order of what it does not
change, YAML is written as it is. In mode `"dropin"` it writes the drop-in
(and creates `rbac.d`), and the schema checks what the files make together
(`"merged"`, which the what-if comparison of chapter 6 takes, not `"data"`).
It prints `{"file", "mode", "written", "problems", "data", "merged",
"yaml", "ignored"}`; `--dry-run` only checks. Exit
status 1 if the data does not parse or the schema refuses it (nothing is
written). Cockpit's role editor uses both (chapter 8).

`convert`:

Writes data in JSON as YAML, the same data with the keys in their order,
next to it with `.yaml` for `.json` (or `-o OUT`; `-`: standard output):
role data (default FILE: `/etc/mcp-gateway/policy/rbac/data.json`), or a
data file of custom Rego below `/etc/mcp-gateway/policy` (chapter 12).
JSON there is no longer read since 1.7, and the gateway denies every
request while some is left over (chapter 6). Role data's `data.yaml` is
then in force, and `data.json` stays as it is, ignored, until you remove
it; other data is removed once the YAML is written. `--to json` converts
YAML back to JSON, without its comments, for an earlier release (default
FILE: `data.yaml` of the role data), and likewise removes custom data's
YAML (which this release then no longer reads, and says so). An existing file is
replaced only with `--force`. Exit status 0; 1 if the file is missing,
in the format already, does not parse, or the file to write exists; 2 on
usage errors.

### mcp-policy-render

```
/usr/libexec/mcp-gateway/mcp-policy-render [-source DIR] [-out DIR] [-default FILE] [-shipped DIR] [-check | -watch]
```

Writes the role data in force below `/etc/mcp-gateway/policy/rbac` (in
each directory `data.yaml`; for the top, the shipped default
`/usr/share/mcp-gateway/rbac/data.yaml` while it has none) as JSON, in
files named `data.yaml`, to `/run/mcp-opa/rbac`, which OPA loads as
`data.mcp.rbac`. A `data.json` without a `data.yaml` is no longer read
(since 1.7): it is reported with the command that converts it, nothing
is rendered for its directory (for the top, not the default either), and
the exit status is 3.
`mcp-policy-render.service` runs it as root with `-watch`: it renders,
is ready (OPA starts after it), and renders again on every change below
`rbac/` and of the default (inotify, and a check every minute). Role
data that does not parse is not rendered (exit status 1; with `-watch`,
reported and waited out), and the last rendering stays in force. `-check` only reports whether the rendering is current
(exit status 1 if not). Messages go to the journal
(`journalctl -u mcp-policy-render.service`).

### mcp-policy-bundle

```
mcp-policy-bundle [-k KEY] [-o OUTPUT] [-r REVISION] [-n] [-a ALG] [-V DIR] [-L DIR] [-D FILE]
mcp-policy-bundle -G [-k KEY] [-o OUTPUT]
```

Builds and signs a policy bundle, or (`-G`) creates a signing key pair.
Chapter 6 lists the options. The environment variable `OPA` selects the
`opa` binary. Before building, the role data is checked with
`mcp-gateway --check-policy-data` if `mcp-gateway` (or the program in
`MCP_GATEWAY`) is found; with problems, no bundle is built, nor while a
file in JSON is left over below `-L` (no longer read since 1.7; each is
named with the command that converts it). The role data
goes into the bundle as `mcp-policy-render` renders it (the program in
`MCP_POLICY_RENDER`, default `/usr/libexec/mcp-gateway/mcp-policy-render`),
as in directory mode; without it, each directory's `data.yaml` as it
is. `-D FILE` is the default role data, in the bundle while `-L`'s
`rbac/` has none (default: `/usr/share/mcp-gateway/rbac/data.yaml`).

## Control API

HTTP/1.1 with JSON on the unix socket `/run/mcp-gateway/control.sock`
(group `mcp-users`). The caller is identified by kernel peer
credentials; what it sees and may do is decided by the approver rules
(chapter 6). `root` may do everything.

```bash
curl -s --unix-socket /run/mcp-gateway/control.sock http://localhost/v1/whoami
```

| Method and path | Body / result |
|---|---|
| `GET /v1/whoami` | the caller: `{"name", "uid", "groups"}` |
| `GET /v1/status` | `{"version", "restart_pending", "servers_error", "config_error", "restart_needed", "config_reloads"}`: the running gateway's version; `true` when its program was updated and the gateway not yet restarted; why the last reload of the server definitions, or of `gateway.yaml`, failed (absent when it did not); the keys of `gateway.yaml` changed since the start that take effect at the next start (absent when none); how often `gateway.yaml` and its drop-ins were reloaded since the start, failed reloads too (from 1.3); with several replicas, `"replica"` (the one that answers) and `"replicas"` (the live ones, sorted) |
| `GET /v1/approvals` | pending approvals the caller may decide on (list of approvals, below) |
| `GET /v1/approvals/{id}` | one approval; `404` if unknown or not the caller's to decide |
| `POST /v1/approvals/{id}` | `{"decision": "approve"\|"deny", "scope": "once"\|"session"\|<duration>, "via": "cockpit"\|"cli"}`; returns the grant (`200`) or nothing (`204`, denied); `400 scope not offered`; `403` with `"code": "password_required"` when approving the caller's own request, which only the approver rule `self` allows, without their password (polkit; chapter 7). `via` (optional) names the way the decision came, for the audit; anything else is recorded as `api` |
| `GET /v1/grants` | grants the caller may manage (list of grants, below) |
| `DELETE /v1/grants/{id}` | revoke; `204`. `?via=cockpit\|cli` as for decisions |
| `GET /v1/servers` | registered servers `{"name", "selinux_type", "isolation", "network", "network_view", "requires", "run_as", "privileged", "capabilities", "sign_in", "landlock", "instances"}` with the instances the caller may manage `{"id", "server", "unit", "sub", "iss", "uid", "transport", "session_id", "context", "isolation", "started", "sessions", "privileged", "busy", "definition"}` (`context`, with isolation `context`, for the instance of an agent's context, chapter 4); an instance's `privileged` is also set for a server with `capabilities` (such an instance is not stopped during a call); `definition` is `current`, `previous` (started from a definition changed since) or `removed`; a server removed from the configuration whose instances still run is listed with `"removed": true`; a server discovered from a cluster's Service (`server_discovery`, chapter 16) has `"discovered": {"namespace", "service"}` |
| `DELETE /v1/instances/{id}` | stop an instance; `204`; `409` for a privileged instance with a call running |
| `GET /v1/tasks` | the agents' tasks the caller may manage (`data.mcp.approvals.manage_task`), newest first: `{"id", "server", "tool", "sub", "iss", "uid", "transport", "status", "status_message", "created", "updated", "ended", "delivered"}`; `status` is `working`, `input_required`, `completed`, `failed` or `cancelled`; `delivered` tells that the agent fetched the result |
| `POST /v1/tasks/{id}/cancel` | cancel a running task: its call is cancelled at the server, as by its agent; `204`; `409` if it has ended; `404` if unknown or not the caller's to manage |
| `GET /v1/sessions` | the clients the caller may manage (`data.mcp.approvals.manage_session`), newest first: `{"id", "kind", "sub", "iss", "uid", "transport", "endpoint", "servers", "client": {"name", "version"}, "requested", "protocol", "capped", "started", "last_active", "instances", "streams", "requests"}`. `kind` is `session` (MCP up to 2025-11-25: `requested` is the version the client asked for at `initialize`, `protocol` the one it got, `capped` the `agents.max_version` that lowered it, `instances` the ids of the instances it uses) or `agent` (2026-07-28, which has no session: one entry per principal, endpoint and client, listed for an hour after its last request, at most `limits.sessions_per_principal` per principal; `streams` and `requests` are its open `subscriptions/listen` streams and requests in flight). `endpoint` is a server or `all`; the client's name and version are its own claim |
| `GET /v1/sessions/history` | `?since=…&until=…` (RFC 3339, e.g. `2026-11-06T08:00:00Z`; default the last 24 hours): the clients connected at some time in that frame that the caller may manage, connected ones too, newest first: the fields of `GET /v1/sessions` (an agent's `id` is its client id with a suffix, one per visit) and `ended` (absent while connected), `end` (`disconnected`, `ended`, `not seen`, `gateway stopped`), `ended_by`, `calls` (tool calls forwarded); kept 30 days; `400` for a bad time |
| `DELETE /v1/sessions/{id}` | end a client: a session as if its client had gone (its calls are cancelled at their servers, a privileged server's instance runs until its call ends; its streams close; its session grants and instances go; an HTTP client gets `404` for the session id and starts a new session), an agent of 2026-07-28 by ending its open streams and requests in flight, which get the error "mcp-gateway: ended by an administrator"; `204`; `404` if unknown or not the caller's to manage. It keeps nobody out: the client may connect again |
| `GET /v1/sign-ins` | `{"sign_ins": [{"server", "resource", "principal": {"sub", "iss", "uid", "transport"}, "since", "expiry", "scope", "refreshable"}], "pending": [{"server", "url", "expires"}]}`: the sign-ins to servers with `sign_in` the caller may see and end (`data.mcp.approvals.manage_sign_in`), never tokens; and the caller's own sign-ins waiting for them to open `url` (chapter 4, "Signing in for each user") |
| `DELETE /v1/sign-ins/{server}` | sign the caller out of the server, or with `?principal=<sub>` (and `transport`, `iss`) another principal the approver rules allow; deletes the tokens, revokes them at the authorization server if it offers that, stops the principal's instances; `200 {"signed_out": n, "revoked": m}` (`m` of them revoked at the authorization server, the others' tokens only deleted); `404` if there is none |
| `GET /v1/policy` | `{"mode": "directories"\|"bundle", "bundles": {name: revision}, "shipped_roles": {role: {"setup", "description", "permissions"}}}`; `502` if OPA is unavailable |
| `POST /v1/policy/whatif` | body: proposed role data (as `data.json`); returns `{"changes": [{"principal", "server", "kind", "name", "before", "after"}], "principals", "resources", "unchecked": {server: reason}}`: the decisions that would change, for the users (`user:<name>`) and groups (`group:<name>`) either role data binds; `403` unless `data.mcp.approvals.review_policy` allows the caller |
| `GET /v1/metrics` | metrics in the Prometheus text format (chapter 10); `403` unless the caller is root |
| `GET /v1/doctor` | container mode: the doctor's checks the gateway runs itself (chapter 16, "Operating"), as last run (at the start, after a reload, on request): `{"checked", "trigger": "start"\|"reload"\|"request", "replica", "results"}` (`replica`: with several replicas, the one that ran the checks), `results` as `mcp-gateway-admin doctor --json`'s; with several replicas also `"replicas"`, the other replicas' reports (each with `"unreachable"` instead of results if it did not answer); `403` unless the caller is root or `data.mcp.approvals.review_policy` allows them; `404` on a host (run `mcp-gateway-admin doctor`) |
| `POST /v1/doctor` | run those checks now and answer as `GET` (up to a minute) |
| `POST /v1/notices` | post a notice (chapter 7, "Notices"): `{"principal", "servers", "severity": "info"\|"warning", "title", "text"}`; returns the notice (`201`): `{"id", "principal": {"sub", "uid"}, "servers", "severity", "title", "text", "posted_by", "created", "expires"}`; `400` with what is wrong; `403` unless the caller is root or `data.mcp.approvals.post_notice` allows them |
| `GET /v1/notices` | the unexpired notices the caller may read and has not dismissed, oldest first |
| `POST /v1/notices/{id}/dismiss` | hide a notice for the caller; `204`; `404` if unknown or not the caller's to read |
| `GET /v1/reviews` | the review items the caller may review (chapter 7, "Reviews"), oldest first: `{"id", "principal", "action", "server", "name", "args", "decision_id", "approval_id", "grant", "outcome", "error", "ran", "duration_ms", "created", "expires", "verdict": {"verdict", "reason", "by", "at", "via"}}`; `args` only with the obligation `audit: "full"` |
| `GET /v1/reviews/{id}` | one item; `404` if unknown or not the caller's to review |
| `POST /v1/reviews/{id}` | `{"verdict": "ok"\|"incident", "reason", "via": "cockpit"\|"cli"}`; returns the item with the verdict (`200`), which replaces an earlier one; `400` for an incident without a reason; `403` with `"code": "password_required"` for `ok` on the caller's own call that only `self` lets them review, without their password |
| `GET /v1/events` | server-sent events (`event: approval`) for the approvals the caller may decide on, the notices they may read and the review items they may review: first all of them, then changes; `data` is `{"type": "pending"\|"resolved"\|"notice"\|"notice-closed"\|"review"\|"review-closed", "id", "new", "pending", "notice", "review", "url", "reason", "decision"}`; `resolved` has `"reason": "policy"` and `"decision": "allow"\|"deny"` when a policy change decided the call instead of a person, and comes also for an approval the caller may no longer decide on; `notice-closed` when a notice expired or the caller dismissed it; `review` for a new item and for a new verdict, `review-closed` when it expired |

With several replicas (chapter 16, "Several replicas") the instances of
`GET /v1/servers`, `GET /v1/tasks` and `GET /v1/sessions` are those of
every live replica, each with `"replica"`, the one that runs it; the id
of another replica's is `<replica>~<id>` (and so are the instances a
session of another replica uses), and `DELETE /v1/instances/{id}`,
`POST /v1/tasks/{id}/cancel` and `DELETE /v1/sessions/{id}` with such an
id are carried out by that replica. Who sees and does what is decided on
the replica that answers, as for its own. A replica that does not
answer within a few seconds is left out (and logged).

Errors are `{"error": "…"}` with a matching status, and `"code"` for
those a client handles: `"password_required"` (403) refuses approving
your own request without your password (chapter 7); the client asks for
it, e.g. by running `mcp-gateway-admin approvals approve` in a terminal.

The API is versioned by its path. Within `/v1`, new releases only add
endpoints and fields; clients must ignore fields they do not know. A
field is never renamed or dropped within `/v1`: that would be `/v2`,
with `/v1` kept for one more minor release.

### On the HTTPS listener: the console's API

The same routes are served on the HTTPS listener below
`/console/api/v1/` (`/console/api/v1/servers` is `/v1/servers`), with
the approval page enabled (`approvals.page`), to callers signed in
there instead of by peer credentials (2.0; chapter 7, "The console's
API"):

- with the approval page's session cookie, as a browser signed in on
  the page: requests other than `GET` and `HEAD` carry the session's
  CSRF token in the header `X-CSRF-Token` and come from the page's
  origin (`Origin`, `Sec-Fetch-Site`); `403` otherwise;
- or with the ID token of a sign-in of the command line
  (`approvals.page.device_client_id`, `approvals login --gateway`) as
  the bearer token; then no cookie counts, and an agent's token or
  another client's is refused (`401`).

The approver rules decide as on the socket: a caller signed in matches
`remote-user:<sub>` and `remote-group:<group>`, or the rules of its local
account if its sign-in maps to one (`http.local_user_claim`); it is never
root (`GET /v1/metrics` is `403`) and is asked for no password
(`password_required` does not apply). A request's `via` is ignored:
decisions are audited with `via=console`, with a bearer token
`via=remote-cli`. Every request that changes something adds an audit
record `mcp-console-action`. Not signed in: `401`.

| Method and path | Body / result |
|---|---|
| `GET /console/api/v1/session` | the caller: `{"name", "groups", "issuer", "csrf", "expires"}`; `csrf` (the token for `X-CSRF-Token`) only for a cookie's session |
| `… /console/api/v1/<route>` | the control API's `/v1/<route>`, above |

**Approval** fields: `id`, `channel`, `principal` (as policy sees it:
`sub`, `iss`, `uid`, `groups`, `home`, `transport`, `security_label`,
`selinux`, `client`, `session_id`, `cert`), `action`, `server`, `name`, `args`,
`prompt`, `scopes`, `created`, `expires`, `waiting`, `over_rate` (the
rate of the obligation `approval_over_rate` whose being reached asked for
it, chapter 6), and `proposal` if
the call came with one: the client's account of it, `{"summary",
"impact", "steps", "context", "warnings", "client_supplied": true}`
(chapter 7, "The agent's account of a call"), and `preview` if the
server's preview answered: the server's account of it, `{"tool", "text",
"cut"}` (`cut` when the answer was longer than 1000 bytes; chapter 7,
"The server's account of a call: previews"). Review items have
`proposal` too.

**Grant** fields: `id`, `sub`, `iss`, `uid`, `server`, `tool`, `scope`
(`once`, `session`, `duration`), `session_id`, `expires`, `approved_by`,
`channel`, `approval_id` (the approval it was made for; none for an
answer to a form).

## Audit records

Decision records (journal of `mcp-gateway.service`, `"audit": true`):

| Field | Meaning |
|---|---|
| `session` | MCP session id |
| `sub` | principal |
| `action` | `tools.call`, `prompts.get`, `resources.read`, `resources.subscribe`, `resources.unsubscribe`, `completion.complete`, `sampling.create`, `elicitation.create`, `roots.list` |
| `server` | MCP server |
| `name` | tool, prompt, resource URI or method |
| `effect` | `allow` or `deny` |
| `reason` | why (for denials, and `approved`) |
| `grant` | the grant that allowed the call: one made by an approval, or a stored grant when policy allowed the call `approved` |
| `instance` | the instance involved |
| `decision_id` | correlates with OPA's decision log |
| `args_hmac` | HMAC-SHA256 of the arguments (key: `/var/lib/mcp-gateway/audit.key`) |
| `args` | the arguments, instead of `args_hmac`, with the obligation `audit: "full"` |
| `reidentified` | number of pseudonyms replaced by original values in the arguments (obligation `reidentify`); `args`/`args_hmac` then describe the arguments as forwarded |
| `preview_of` | for the call of a preview (`approval_preview`), the tool whose approval it was made for (chapter 7, "The server's account of a call: previews") |
| `over_rate` | the rate (obligation `approval_over_rate`) the call reached, which asked for an approval |
| `proposal_digest` | SHA-256 of the client's proposal for the call, if it sent one (chapter 7, "The agent's account of a call") |
| `proposal` | the proposal itself, only with the obligation `audit: "full"` |
| `idempotency_key` | the client's idempotency key for the call, if it gave one (chapter 5, "Calls sent again: idempotency keys") |

With several replicas (chapter 16, "Several replicas") every audit
record, decision or event, also carries `replica`, the replica that
wrote it (its pod's name).

Event records carry `event` (the operation below), `ok` and fields of
the event. The event `mcp-pseudonymize` is recorded in the journal only
(not in the kernel audit log): `session`, `sub`, `server`, `name`
(tool, prompt or `sampling/createMessage`), `decision_id` and `values`,
the classes and counts replaced (`"EMAIL:2 PERSON:1"`). So is
`mcp-task`, an agent's task created, its result delivered, cancelled, or
expired with its result not fetched (chapter 5, "Long calls: tasks"):
`event` (`created`, `delivered`, `cancelled`, `expired`), `task`,
`principal`, `transport`, `session` (at creation), `server`, `tool`,
`reason`. So is `mcp-context`, an agent's context of a server with
`contexts` opened or ended (chapter 4): `op` (`open`, `end`), `context`,
`principal`, `transport`, `server`. So is `mcp-proposal-dropped`, a
call's proposal the gateway did not keep because it was malformed or too
large (the call went on without it): `session`, `sub`, `server`,
`name`, `reason`. So is `mcp-repeat`, a call sent again with an
idempotency key (chapter 5): `session`, `sub`, `server`, `name`,
`idempotency_key`, `decision_id` (the first call's) and `outcome`:
`answered` (with the first call's outcome), `waiting` (for the first
call, which runs; `answered` follows) or `refused` (the key was used for
another call). A repeat has no decision record and no `mcp-result` of
its own: one run is one decision and one result.

The outcome of each tool call the gateway forwarded, `mcp-result`, is
recorded in the journal only too, when the server's answer comes back or
the call ends without one, whatever the client then does with it (also
for a task's call, and for a client that never reads the answer). Calls
that policy denied were not forwarded and have none:

| Field | Meaning |
|---|---|
| `session`, `sub`, `server`, `name` | as in the decision record |
| `decision_id` | the decision that let the call through |
| `approval_id` | the approval, if the call was approved |
| `grant` | the grant that allowed the call, as in the decision record |
| `outcome` | `ok`; `tool_error` (the result had `isError: true`); `error` (a JSON-RPC error from the server, or the server could not be reached or went away); `cancelled` (by the client, or the session ended); `timeout` |
| `error` | with `tool_error` and `error`: the result's first text or the error's message, on one line, at most 200 bytes; only with the obligation `audit: "full"` (the digest mode records no text of the call) |
| `duration_ms` | from forwarding the call to its end |
| `progress_token` | the client's `_meta.progressToken` for the call, if it sent one. Client-supplied: for correlating with the client's own records only |
| `idempotency_key` | the client's idempotency key for the call, if it gave one |

```json
{"audit": true, "event": "mcp-result", "session": "4f1c…", "sub": "alice",
 "server": "zypp", "name": "patch", "decision_id": "8c2b…", "approval_id": "a-…",
 "grant": "g-…", "outcome": "tool_error", "duration_ms": 8123,
 "progress_token": "e-1/call_3"}
```

Kernel audit (`TRUSTED_APP`) operations:

| `op=` | When | Fields |
|---|---|---|
| `mcp-gateway-start` | the gateway started | |
| `mcp-decision` | a request was denied (`res=failed`), or any decision on a privileged server | `session`, `principal`, `action`, `server`, `target`, `reason`, `decision_id`; for privileged servers also `privileged=yes` and `grant` |
| `mcp-review` | a verdict on a review item (`res=success` ok, `failed` incident) | `id`, `decision_id`, `sub`, `server`, `name`, `verdict`, `reason`, `by`; `issuer` for one signed in on the approval page; `via` as for `mcp-approval` |
| `mcp-notice` | a notice was posted (chapter 7, "Notices") | `id`, `by`, `principal`, `servers`, `severity`, `title`, `notify` (the notify rules' recipients, `user:`/`group:` names) |
| `mcp-approval` | an approval was decided (`res=success` approved, `failed` denied) | `id`, `principal`, `server`, `target`, `by`, `scope`, `channel`; `proposal_digest`, the digest of the client's proposal the approver was shown, if any; `over_rate`, the rate reached, for an approval asked over a rate; `via`: `page` on the gateway's approval page, `remote-cli` from `mcp-gateway-admin --gateway`, `webhook` on a webhook's callback, `cockpit`, `cli` or `api` when decided through the control API and the caller named it; when a policy change decided the call instead of a person (chapter 7, "When the policy changes"): `decided_by=policy` without `by` and `scope`, with the policy's `reason` and `revision` (the policy bundles' revisions, if any) |
| `mcp-approver-sign-in` | an approver signed in on the gateway's approval page (`res=success`), or a sign-in failed after the identity provider answered (`res=failed`); or signed in on another host (`approvals login --gateway`) | `principal`, `issuer`, `via` (`page`, `remote-cli`), `reason` |
| `mcp-console-action` | a request of the console's API that changes something (not `GET`), decided by the control API (`res=success`, or `res=failed` with a status of `400` and up) | `by`, `issuer`, `via` (`console`, `remote-cli`), `method`, `route` (`/v1/…`), `status` |
| `mcp-webhook-callback` | a webhook's receiver called back with a decision, validly signed (`res=success` taken; `failed` refused: replayed, an approver the rules do not allow, a scope not offered, …; unsigned or stale callbacks are not audited) | `webhook`, `approver` (as the callback names them), `id`, `reason` |
| `mcp-grant-revoke` | a grant was revoked | `id`, `by`, `principal`, `server`, `target`; `via` as for `mcp-approval` |
| `mcp-policy-change` | OPA loaded a different policy | `revision` |
| `mcp-config-reload` | the server definitions, or `gateway.yaml` (`file=gateway.yaml`), were reloaded with changes (`res=success`), or could not be (`res=failed`; what was in force stays) | `trigger` (`file change`, `SIGHUP`, `Service change`: a discovered Service), `file`, `added`, `changed`, `removed`, `restart_needed`, `error` |
| `mcp-server-discovered` | a server discovered from a cluster's Service (`server_discovery`, chapter 16) came into force, changed or went, on each replica that serves it | `change` (`added`, `changed`, `removed`), `server`, `namespace`, `service`, `url` |
| `mcp-mcs-collision` | an instance's MCS pair was taken by another workload | `instance`, `pair`, `foreign_pid`, `foreign_context` |
| `mcp-limit` | a session or instance was refused at a limit (`res=failed`) | `principal`, `transport`, `session`, `limit`, `max` |
| `mcp-result-withheld` | policy withheld a call's result on delivery (`res=failed`; chapter 12, "Deciding again on delivery") | `principal`, `transport`, `session`, `action`, `server`, `target`, `reason`, `decision_id`, `call_decision_id` |
| `mcp-session-ended` | a client was ended in the control API (`res=success`) | `principal`, `transport`, `session`, `kind` (`session`, `agent`), `endpoint`, `client`, `by` |
| `mcp-token-expired` | an HTTP stream ended because the token that opened it expired | `principal`, `transport`, `session` |
| `mcp-sign-in` | a principal's sign-in to a server with `sign_in` started, completed (`res=success`) or failed (`res=failed`) | `server`, `principal`, `step` (`started`, `completed`, `failed`), `reason` |
| `mcp-sign-in-refresh` | a principal's token was refreshed (`res=success`), or could not be (`res=failed`; `tokens=deleted` when the authorization server refused it and the principal must sign in again) | `server`, `principal`, `reason`, `tokens` |
| `mcp-sign-out` | a principal was signed out of a server | `server`, `principal`, `by` (`mcp-gateway` when the server's definition was removed, lost `sign_in` or changed its `url`), `reason` (then), `revoked` (`yes`, `no`) |

## Files and directories

| Path | Contents |
|---|---|
| `/usr/bin/mcp-gateway`, `mcp-gateway-admin`, `mcp-connect`, `mcp-gateway-notify` | programs |
| `/usr/libexec/mcp-gateway/mcp-gateway-tools` | `inspect`, `profile` and `review` (package `mcp-gateway-tools`) |
| `/usr/sbin/mcp-policy-bundle` | bundle tool |
| `/usr/etc/mcp-gateway/gateway.yaml` | default configuration |
| `/etc/mcp-gateway/gateway.yaml` | your configuration |
| `/etc/mcp-gateway/gateway.d/` | your drop-ins, read over the configuration (chapter 3) |
| `/usr/share/mcp-gateway/servers.d/` | package server definitions |
| `/usr/share/mcp-gateway/profiles/` | definitions to link into `/etc/mcp-gateway/servers.d` by hand: `zypp-privileged.yaml`, `snapper-root.yaml`, `snapper-privileged.yaml` (chapter 13) |
| `/etc/mcp-gateway/servers.d/` | your server definitions |
| `/usr/share/mcp-gateway/policy/` | policy logic; `mcp/profiles/<setup>/data.yaml`: roles of setup packages |
| `/usr/share/mcp-gateway/rbac/data.yaml` | default role data, in force while `/etc/mcp-gateway/policy/rbac` has none; `previous-defaults.sha256`: the defaults earlier packages installed in `/etc` (an unchanged copy is removed on update) |
| `/etc/mcp-gateway/policy/rbac/data.yaml` | your role data; below it, `<name>/data.yaml` as `data.mcp.rbac.<name>` (a `data.json` is no longer read since 1.7) |
| `/run/mcp-opa/rbac/` | the role data as OPA loads it, written by `mcp-policy-render` (root, `mcpopa_rbac_t`) |
| `/usr/libexec/mcp-gateway/mcp-policy-render` | renders the role data for OPA |
| `/usr/share/mcp-gateway/schema/rbac.schema.json` | JSON Schema (draft-07) of the role data |
| `/etc/mcp-gateway/credentials/` | MCP server secrets (0700, `mcpgw_cred_t`) |
| `/etc/mcp-gateway/exec.d/` | commands of the server `exec`; examples in `/usr/share/mcp-gateway/exec/` |
| `/etc/mcp-gateway/bundle/` | `policy.tar.gz`, `verify.pem`, `signing.pem` |
| `/usr/share/mcp-gateway/opa/` | OPA drop-ins: `signed-bundle.conf`, `bundle-server.conf`, `decision-logs.conf`; examples `opa-config.yaml.example`, `decision-logs.yaml.example` |
| `/usr/share/mcp-gateway/mcs/` | libvirt drop-ins: `virtqemud.conf`, `libvirtd.conf` |
| `/var/lib/mcp-gateway/` | `grants.json`, `pending.json`, `notices.json`, `reviews.json`, `clients.json` (the clients' history), `audit.key`, `principals.json` |
| `/var/lib/mcp-gateway/tokens/` | principals' tokens for servers with `sign_in` (`tokens.json`, encrypted) and their key (`tokens.key`); 0700, `mcpgw_token_t` |
| `/run/mcp-gateway/mcp.sock` | MCP socket |
| `/run/mcp-gateway/control.sock` | control API |
| `/run/mcp-gateway/opa.sock` | OPA (gateway only) |
| `/run/mcp-gateway/credentials/` | an instance's access token (`sign_in`) until systemd has read it (0700, `mcpgw_cred_run_t`) |
| `/usr/libexec/mcp-gateway/mcp-http-connector`, `mcp-oauth-helper` | the instances of servers defined with `url`; the requests of sign-ins |
| `/usr/libexec/mcp-gateway/mcp-landlock` | starts the instances of definitions with `landlock`: restricts itself with Landlock, then executes the server; `-version` shows the kernel's Landlock ABI |
| `/usr/lib/systemd/system/mcp-gateway.service`, `mcp-opa.service`, `mcp-policy-render.service` | units |
| `/usr/lib/sysusers.d/mcp-gateway.conf` | accounts |
| `/usr/share/polkit-1/rules.d/50-mcp-gateway.rules` | lets the gateway manage its instances, `mcp-<server>-<id>.service` |
| `/usr/share/polkit-1/actions/io.github.sdrahn.mcp-gateway.policy` | the action users authenticate for (`auth_self`) to approve their own requests over the control socket |
| `/usr/share/cockpit/mcp-gateway/` | Cockpit page |
| `/etc/xdg/autostart/mcp-gateway-notify.desktop` | desktop agent autostart |
| `/usr/libexec/mcp-servers/` | conventional place for MCP server programs; `mcp-server-fs`, `mcp-server-exec`, `mcp-server-restarts`, `mcp-server-storage` |
| `/usr/share/mcp-gateway/docs/` | this documentation (server `gateway-docs`) |

## SELinux

| Type | For |
|---|---|
| `mcpgw_t`, `mcpgw_exec_t` | gateway |
| `mcpopa_t`, `mcpopa_exec_t` | OPA |
| `mcpsrv_generic_t`, `mcpsrv_fs_t`, `mcpsrv_docs_t`, `mcpsrv_exec_t`, `mcpsrv_restarts_t`, `mcpsrv_storage_t`, `mcpsrv_<name>_t` | MCP server instances (chapter 9, "SELinux") |
| `mcpsrv_http_t`, `mcpsrv_http_exec_t` | `mcp-http-connector`, the instances of servers defined with `url` |
| `mcpsrv_oauth_t`, `mcpsrv_oauth_exec_t` | `mcp-oauth-helper`, the requests of principals' sign-ins to servers with `sign_in` |
| `mcp_landlock_exec_t` | `mcp-landlock`, an entry point of every server domain |
| `mcpsrv_admin_t`, `mcpsrv_admin_exec_t` | `mcp-gateway-admin` and the server `gateway-admin` |
| `mcpsrv_systemd_t`, `mcpsrv_firewalld_t`, `mcpsrv_zypp_t`, `mcpsrv_suseconnect_t`, `mcpsrv_snapper_t` | the system management servers (chapter 13) |
| `mcpsrv_podman_t` | podman-mcp-server, each user's instance against the user's rootless Podman (chapter 13) |
| `mcpgw_etc_t` | `/etc/mcp-gateway`, `/usr/etc/mcp-gateway` |
| `mcpgw_cred_t` | `/etc/mcp-gateway/credentials` |
| `mcpgw_signing_key_t` | `/etc/mcp-gateway/bundle/signing.pem` |
| `mcpgw_var_lib_t` | `/var/lib/mcp-gateway` |
| `mcpgw_token_t` | `/var/lib/mcp-gateway/tokens` (the gateway only) |
| `mcpgw_cred_run_t` | `/run/mcp-gateway/credentials` (the gateway writes, systemd reads) |
| `mcpgw_runtime_t`, `mcpgw_sock_t`, `mcpgw_ctl_sock_t`, `mcpopa_sock_t` | `/run/mcp-gateway` and its sockets |
| `mcp_port_t` | the HTTPS port (`semanage port -a -t mcp_port_t -p tcp 8443`, or `-m` where the policy already labels it) |
| `mcp_metrics_port_t` | the metrics port (`semanage port -a -t mcp_metrics_port_t -p tcp 9464`) |
| `mcp_opa_status_port_t` | the port of OPA's status reports (`policy.status_listen`; `semanage port -a -t mcp_opa_status_port_t -p tcp 9465`); OPA connects to it with `mcpopa_can_network` |

| Boolean | Default | Allows |
|---|---|---|
| `mcpopa_can_network` | off | OPA to fetch bundles over HTTPS |
| `mcpgw_can_send_mail` | off | the gateway to connect to SMTP ports |
| `mcpsrv_http_connect_any` | off | servers defined with `url`, and their sign-in helper, to connect to any port of their server, not only HTTP and proxy ports |
| `mcpsrv_fs_manage_xdg` | off | the file server to read and change `~/.config`, `~/.cache` and `~/.local/share` (`config_home_t`, `cache_home_t`, `data_home_t`; `xdg_*_t` in the reference policy) |

| Interface | For |
|---|---|
| `mcp_gateway_backend_template(name)` | defines `mcpsrv_<name>_t` and `mcpsrv_<name>_exec_t` |
| `mcp_gateway_backend_home_rw(domain)` | a server domain reading and writing user home content |
| `mcp_gateway_backend_rpm(name)` | the server's helpers run in `rpm_t`, as with zypper (chapter 4, "Privileged servers") |
| `mcp_gateway_client(domain)` | a user domain connecting to the MCP socket |
| `mcp_gateway_control_client(domain)` | a user domain using the control API |

## Limits and timings

| What | Value | Configurable |
|---|---|---|
| approval wait | 120 s | `approval_timeout` |
| policy decision | 250 ms | `policy.timeout` |
| policy change detection | when written (local policy); 10 s for policy from a bundle server | `policy.watch_interval` |
| configuration change detection | when written; 10 s where a directory cannot be watched | `policy.watch_interval` |
| instance idle stop | 15 min | `supervisor.idle_timeout` |
| instance start (until `initialize` answers) | 30 s | `supervisor.start_timeout` |
| HTTP session idle | 30 min | `http.session_idle_timeout` |
| instance memory / tasks / runtime | 512 MiB / 64 / 8 h | no |
| restart backoff | 1 s doubling to 2 min | no |
| MCS collision check | 2 s | no |
| "once" grant | 1 min (15 min if decided with no call waiting) | no |
| "session" grant | session end, at most 8 h | no |
| notice | 7 days; at most 1000 | no |
| review item | 7 days; at most 5000 | no |
| clients' history | 30 days; at most 10,000 entries | no |
| duration grant | at most 30 days | `approval_scopes` (role data) |
| SSE replay buffer | 256 events per stream, 5 min | no |
| sign-in, from the link to the callback | 10 min | `sign_in.timeout` |
| sign-in token refresh | when an instance starts and the access token expires within 5 min; the instance ends 1 min before it expires | no |
