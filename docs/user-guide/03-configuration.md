# 3. Configuration

Which files the gateway reads, how to change a setting (a drop-in in
`gateway.d`, or `mcp-gateway-admin config set`), and every key of
`gateway.yaml`. MCP server definitions are chapter 4, the role data
chapter 6.

## Files

The gateway separates what packages install (below `/usr`) from what you
change (below `/etc`):

| Path | Contents | Owner |
|---|---|---|
| `/usr/etc/mcp-gateway/gateway.yaml` | default configuration | package |
| `/etc/mcp-gateway/gateway.yaml` | your configuration; used **instead of** the default if it exists | you |
| `/etc/mcp-gateway/gateway.d/*.yaml` | drop-ins: settings read over the configuration in force, key by key | you |
| `/usr/share/mcp-gateway/servers.d/*.yaml` | MCP server definitions installed by packages | packages |
| `/etc/mcp-gateway/servers.d/*.yaml` | your MCP server definitions; a file overrides the package file of the same name, an empty file or a symlink to `/dev/null` disables it | you |
| `/usr/share/mcp-gateway/policy/` | policy logic (Rego), and the roles of setup packages (`mcp/profiles/<setup>/data.yaml`) | packages |
| `/usr/share/mcp-gateway/rbac/data.yaml` | default role data; in force while `/etc/mcp-gateway/policy/rbac` has none | package |
| `/etc/mcp-gateway/policy/rbac/data.yaml` | roles, bindings, approver rules; replaces the default as a whole (`data.json` works too; where both exist, `data.yaml` is in force) | you |
| `/etc/mcp-gateway/credentials/` | secrets for MCP servers (root only) | you |
| `/etc/mcp-gateway/exec.d/*.yaml` | the commands of the command server `exec` (chapter 4) | you |
| `/etc/mcp-gateway/bundle/` | signed policy bundle and keys (optional) | you |
| `/var/lib/mcp-gateway/` | grants, pending approvals, audit key | gateway |
| `/run/mcp-gateway/` | sockets | gateway, OPA |
| `/usr/share/mcp-gateway/docs/` | this documentation, for the server `gateway-docs` | package |

On distributions without `/usr/etc`, the default configuration is
`/etc/mcp-gateway/gateway.yaml` itself (marked as a configuration file).

### Drop-ins

To change a few settings, put them in a drop-in; the default stays in
force for everything else, and package updates of it still reach you:

```bash
cat >/etc/mcp-gateway/gateway.d/50-limits.yaml <<'END'
limits:
  tasks_per_principal: 64
END
mcp-gateway --check
```

The drop-ins, the files `*.yaml` in `/etc/mcp-gateway/gateway.d` (not
hidden ones), are read in the order of their names over
`/etc/mcp-gateway/gateway.yaml` if it exists, else over the default,
else over the built-in defaults. A section (`limits`, `approvals`, …)
merges key by key, so `50-limits.yaml` above changes one limit and keeps
the others; any other value replaces the one below, a list
(`agents.no_request_timeout`) and a map of names (`agents.max_version`)
too. A later file wins over an earlier one. A drop-in has the keys of
`gateway.yaml`; `version` may be left out. The gateway reads drop-ins
only where it looks for its configuration itself: `--config FILE` reads
that file alone.

### Settings from the command line

`mcp-gateway-admin config` shows the settings in force and where each
comes from, and changes one in a drop-in of its own,
`/etc/mcp-gateway/gateway.d/50-mcp-gateway-admin.yaml` (`mcp-gateway-admin
setup http`, chapter 5, writes the `http` keys to the same file):

```bash
mcp-gateway-admin config get limits.tasks_per_principal
# limits.tasks_per_principal: 32  # /usr/etc/mcp-gateway/gateway.yaml, line 152
mcp-gateway-admin config set limits.tasks_per_principal 64
# set limits.tasks_per_principal: 64 (/etc/mcp-gateway/gateway.d/50-mcp-gateway-admin.yaml)
# limits.tasks_per_principal is in force
mcp-gateway-admin config unset limits.tasks_per_principal
mcp-gateway-admin config show      # every key, its value and its source
```

- `get KEY` prints the value in force and its source: a file and line,
  or `default`; `show` does so for every key. A key that changed since
  the gateway started and takes effect at the next start is marked so.
  `--json` prints a list of `{"key", "value", "from", "restart_needed"}`
  (`from` is `{"file", "line"}`, or `null` for a default).
- `set KEY VALUE` checks the whole configuration the change makes, as
  `mcp-gateway --check` would, and writes nothing if the check fails or a
  later drop-in sets the key too (it would win; the message names it).
  It writes the file under a hidden name and renames it into place, waits
  for the gateway to reload it, and says whether the setting is in force
  or takes effect at the next start (`systemctl restart
  mcp-gateway.service`). VALUE is YAML: `64`, `15m`, `[kit, other]`,
  `{kit: "2025-11-25"}`; a value that starts with `-` comes after `--`
  (`config set KEY -- -1`). A key is named as the file has it; a section
  (`limits`) is not a key, its keys are.
- `unset KEY` removes the key from that file, so that the value below it
  is in force again; the file goes when its last key does. It does not
  change other files: a key `gateway.yaml` or another drop-in sets is
  changed there.
- Writing needs root, as editing the files does. The gateway itself never
  writes its configuration: the files stay the only record of it, and
  the command's file is a drop-in like any other, which you may edit by
  hand too. The `gateway-admin` server (chapter 10) has no such tool:
  agents read the configuration, they do not change it.
- Exit status 0; 1 for an unknown key, a value the check refuses, a key
  a later drop-in sets, or a reload that failed; 2 on usage errors; 3
  when the gateway does not answer (after `set` and `unset` the file is
  written all the same, and the gateway reads it when it runs).

### A copy of the default

To change the configuration as a whole, copy the default and edit the
copy:

```bash
cp /usr/etc/mcp-gateway/gateway.yaml /etc/mcp-gateway/gateway.yaml
$EDITOR /etc/mcp-gateway/gateway.yaml
mcp-gateway --check && systemctl reload mcp-gateway.service
```

The copy replaces the default as a whole; settings you leave out take
their built-in defaults (listed below), not the values of the default
file.

### Changing the configuration while the gateway runs

The gateway reloads `gateway.yaml` and its drop-ins when they change (a
drop-in added or removed too) and on `systemctl
reload mcp-gateway.service`, together with the MCP server definitions
(chapter 4, "Changing definitions while the gateway runs"). Sessions
stay open. A change is noticed when the file is written (inotify, also
for a file replaced by renaming another onto it), and several writes in
a row are reloaded once. Where a directory cannot be watched (another
file system, SELinux, inotify's limit; the journal says "changes in a
directory are noticed by polling only"), changes there are noticed
within `policy.watch_interval` (10 s).

| Keys | After a change |
|---|---|
| `approval_timeout`, `approvals.url_template`, `approvals.progress_interval`, `approvals.retry_wait`, `approvals.no_wait` | apply to approvals asked from then on (`retry_wait`: to the next retry) |
| `notifications.email` (all keys) | apply to the next mail; the password file is read again |
| `limits` | apply to the next session, instance, request or task |
| `tasks.retention`, `tasks.max_result_bytes` | apply to tasks that end from then on |
| `idempotency.window` | applies to calls with a key that end from then on |
| `pseudonymize.vault_idle` | applies to the next request |
| `agents.max_version`, `agents.no_request_timeout` | apply to the next request or session (`no_request_timeout`: to the next round) |
| `supervisor.idle_timeout` | applies to instances that become idle from then on |
| `supervisor.start_timeout` | applies to instances that start from then on |
| `policy.timeout`, `policy.watch_interval` | apply to the next decision and check |
| `http.cert_file`, `http.key_file` | the certificate and key are read again; new connections get them. Renewing the files is a change too, so a renewed certificate needs no restart |
| `http.list_ttl` | applies to the next list |
| all others (sockets, `socket_group`, `http.listen` and the identity provider, `metrics`, `audit`, `state_dir`, the other `supervisor` keys, `policy.opa_socket`, the servers directories) | take effect at the next start (`systemctl restart mcp-gateway.service`, which ends all sessions). Until then the gateway logs them, `GET /v1/status` lists them (`restart_needed`) and `mcp-gateway-admin doctor` warns |

A reload reads and validates the whole configuration, `gateway.yaml`
with its drop-ins, before it changes anything. If a file does not parse
or validate, or the certificate or the password file cannot be read,
nothing changes: the gateway keeps the configuration in force, logs the
error, which names the file, audits it (`mcp-config-reload` with
`file=gateway.yaml`, or `file=gateway.d/NAME` for a drop-in), reports it
(`config_error` in `GET
/v1/status`, the doctor) and retries when the file changes again.
`systemctl reload` runs `mcp-gateway --check` first and fails on such a
file.

## Reference

All keys, with their defaults. Durations are written like `250ms`, `10s`,
`15m`, `8h`.

### Format version

```yaml
version: 1
```

| Key | Default | Meaning |
|---|---|---|
| `version` | `1` | the version of the file's format. The gateway refuses a version it does not read (a file written for a newer gateway) instead of misreading it. |

Within a version, new gateway releases only add keys. A key that is going
away keeps working for one minor release: the gateway logs "… is
deprecated since …" at start and with `mcp-gateway --check`, with what
to write instead, and the release notes list it under "Deprecated".
Server definitions and role data have a `version` of their own and
follow the same rules.

### Deployment

```yaml
deployment: host
```

| Key | Default | Meaning |
|---|---|---|
| `deployment` | `host` | `host`: the gateway runs on a host, starts instances as systemd units confined with SELinux, and serves local agents on the Unix socket. `container`: it runs in a container or a Kubernetes pod (see below). Read at start only. |

In container mode (`deployment: container`, 2.0) every principal is
remote: agents and people reach the gateway over HTTPS (`http.listen`
is required), with a token of an identity provider. MCP servers that
speak HTTP (`url`) are served; their connectors run as child processes
of the gateway, as the gateway's account. What a host gives and a
container does not is refused with the reason, at start, with
`mcp-gateway --check` and on a reload, rather than ignored:

- **servers that speak stdio** (definitions with `command`, privileged
  ones too): a child process would share the gateway's container, its
  account and its secrets, which isolates nothing. They are served in
  pods of their own once the Kubernetes launcher is there (roadmap step
  47);
- in a server definition: `run_as` (other than the default),
  `confinement`, `sandbox.*`, `network_view`, `landlock` and
  `requires`;
- in `gateway.yaml`: `socket` and `socket_group` (no Unix socket and no
  local agents), `supervisor.mode: systemd`, `audit.kernel: "on"` and
  `http.local_user_claim` and `http.issuers[].local_user_claim` (no
  local accounts).

The defaults change with it: no Unix socket, `supervisor.mode: exec`
and `audit.kernel: "off"`. The audit records go to the standard error,
as on a host, where the container runtime collects them. The control
socket stays, inside the container; approvers use the approval page,
`mcp-gateway-admin approvals --gateway`, webhooks or mail.

### Shared store

```yaml
replication:
  store: kubernetes
  namespace: mcp-gateway
```

For several replicas of a cluster gateway (roadmap step 49, D24), what
people reach other than the principal it belongs
to is kept in the Kubernetes API instead of `state_dir`: as Secrets in
the gateway's namespace, one per record, written with their version
and watched: the grants of scope `duration` and the
stored `once` grants, the pending approvals, the notices to approvers,
the review items, and the principals' sign-in tokens with the clients
registered for them, and the clients seen (`grants.json`,
`pending.json`, `notices.json`, `reviews.json`, `tokens/` and
`clients.json` on a host; of the clients the latest 2000). The tokens
stay encrypted as in `tokens/`; their key and the key of the audit's
argument digests are records too, made at the first start, so that
every replica uses the same. At that first start the files in
`state_dir` are copied into the store, once. A `once` grant is taken by
one call only, whichever replica serves it. While the gateway cannot
follow the store (the API server out of reach), its grants count as
absent: calls ask for approval again rather than run on a grant that
may have been revoked. Each replica holds a Lease of its own in the
namespace (its ServiceAccount must get, list, create, update and delete
Leases there too); with the Kubernetes launcher, the replicas delete
the instance pods of a replica whose Lease ran out, instead of every
pod at the start.

With `replication.listen`, a principal's requests (`/mcp`) are served by
the replica that holds the principal's Lease: the first a request
reaches takes it, it keeps it while the principal has instances,
sessions or tasks there, or made a request within
`supervisor.idle_timeout`, and another takes it over when its replica is
gone. A replica that receives a request of a principal another owns
forwards it there as it came, the client's certificate and address in
headers the peer listener alone trusts; the owner validates the token
itself. A request forwarded to a replica that no longer owns the
principal is refused (421), and the forwarding replica asks for the
owner again and sends it there (four tries in all, only while nothing
ran). A sign-in's
callback goes to the replica that started it. Every replica lists the
pending approvals, notices, review items and clients seen of all, and
an approval decided on any replica wakes the call where it waits (the
first decision counts); those of a replica that is gone are taken over
by another within half a minute. Chapter 16, "The state in the Kubernetes API",
sets it up with the chart or the manifests.

| Key | Default | Meaning |
|---|---|---|
| `replication.store` | empty | `kubernetes`: the shared store; empty: the files in `state_dir`. Container mode only. Read at start only |
| `replication.namespace` | none | the gateway's own namespace, required with the store; its ServiceAccount must get, list, watch, create, update and delete Secrets there |
| `replication.api_server`, `replication.token_file`, `replication.ca_file` | as `supervisor.kubernetes` | reach the Kubernetes API as the gateway's ServiceAccount |
| `replication.replica` | `$POD_NAME` | this replica's name: it holds a Lease of that name in the namespace, renewed every few seconds, and the instance pods it starts carry it; the manifests and the chart set `POD_NAME` from the pod's name |
| `replication.address` | `$POD_IP` | where the other replicas reach this one (in its Lease); with `replication.listen`, its port is added |
| `replication.listen` | none | the peer listener (`":8444"`): with it, each principal is served by one replica, its owner, and the others forward its requests there, streams included; unset, no forwarding (one replica) |
| `replication.peer_cert_file`, `replication.peer_key_file`, `replication.peer_ca_file` | none | the replicas' certificate and key, which they present on the peer listener and as its clients, and the CA that issued it: required with `replication.listen` (a Secret mounted in each pod) |
| `replication.peer_server_name` | `mcp-gateway-peer` | the name in the replicas' certificate; the peer listener also accepts only a client certificate for that name |
| `replication.drain_timeout` | `30s` | with `replication.listen`: how long a replica told to stop (`SIGTERM`) drains. It takes no new principals (the others do), gives up those without an open session or a running task at once (an instance alone keeps none), and serves the others until they are done or this time is up, 5 s at least; `/readyz` fails meanwhile. Keep it below the pod's `terminationGracePeriodSeconds`, which is 30 s unless set: give the gateway's pods 45 s or more, or a shorter drain |

### Servers discovered in the cluster

```yaml
server_discovery:
  namespaces:
    - namespace: team-a        # servers named team-a-<name>
    - namespace: mcp-servers
      prefix: tools-           # servers named tools-<name>
  selector: mcp-gateway.io/server=true   # the default
```

In container mode, the Services of these namespaces, and of no other,
that carry the selector's labels become servers that speak HTTP, at the
Service's cluster address, beside the server files: a team adds a
server by labelling its Service, without a change to the gateway's
configuration. The Service's annotations set the server's name, its port
and its path, and nothing else (chapter 16, "Servers discovered in the
cluster"). A server file of the same name wins, and an empty one masks
the name. Discovery grants no access: in the shipped policy, a
permission whose `server` is a glob matches a discovered server only
with `discovered: true` (chapter 6).

| Key | Default | Meaning |
|---|---|---|
| `server_discovery.namespaces` | none | the namespaces whose Services are discovered; none: no discovery. Container mode only. Read at start only |
| `server_discovery.namespaces[].namespace` | none | a namespace's name; the gateway's ServiceAccount must get, list and watch Services there (a Role in that namespace) |
| `server_discovery.namespaces[].prefix` | `<namespace>-` | starts the names of the namespace's servers, so that a Service cannot take a name the role data already grants (a team cannot call its Service `git`); `""` sets no prefix, and only with one namespace. No namespace's prefix may start another's (`team-` and `team-a-` cannot go together), so that one namespace's Service cannot take a name of another's |
| `server_discovery.selector` | `mcp-gateway.io/server=true` | the labels a Service carries to be discovered: equalities (`a=b`), inequalities (`a!=b`) and existences (`a`, `!a`), comma-separated |
| `server_discovery.api_server`, `server_discovery.token_file`, `server_discovery.ca_file` | as `supervisor.kubernetes` | reach the Kubernetes API as the gateway's ServiceAccount |

### Local socket

```yaml
socket: /run/mcp-gateway/mcp.sock
socket_group: mcp-users     # default: empty (the gateway's own group)
```

| Key | Default | Meaning |
|---|---|---|
| `socket` | `/run/mcp-gateway/mcp.sock` | unix socket for local agents (mode 0660); none in container mode |
| `socket_group` | empty | group owning the socket and the control socket; its members may connect. The shipped file sets `mcp-users`. |

The gateway must be a member of `socket_group` to give it the sockets;
`mcp-gateway.service` adds it to `mcp-users` only. For another group,
for example a group of a directory (LDAP, Active Directory) served by
SSSD, add it to the unit as well, or the gateway does not start
("operation not permitted"):

```bash
mkdir -p /etc/systemd/system/mcp-gateway.service.d
printf '[Service]\nSupplementaryGroups=mcp-dir\n' >/etc/systemd/system/mcp-gateway.service.d/socket-group.conf
systemctl daemon-reload && systemctl restart mcp-gateway.service
```

### MCP server definitions and state

| Key | Default | Meaning |
|---|---|---|
| `vendor_servers_dir` | `/usr/share/mcp-gateway/servers.d` | definitions installed by packages |
| `servers_dir` | `/etc/mcp-gateway/servers.d` | your definitions (override and mask vendor files by name) |
| `state_dir` | `/var/lib/mcp-gateway` | `grants.json`, `pending.json`, `audit.key`, `principals.json` |

### Policy engine

```yaml
policy:
  opa_socket: /run/mcp-gateway/opa.sock
  timeout: 250ms
  watch_interval: 10s
  status_listen: ""
```

| Key | Default | Meaning |
|---|---|---|
| `policy.opa_socket` | `/run/mcp-gateway/opa.sock` | OPA's socket (`mcp-opa.service`) |
| `policy.timeout` | `250ms` | a decision not received in time is a denial |
| `policy.watch_interval` | `10s` (minimum `1s`) | how often the gateway checks whether OPA loaded changed policy (local policy files are also watched, and checked right after a change); agents are then told to list tools, prompts and resources again, and pending approvals are decided again (chapter 7, "When the policy changes"). Also how often it checks configuration files in directories it cannot watch |
| `policy.status_listen` | none | a loopback `host:port` (`127.0.0.1:9465`) where OPA's status plugin reports each bundle it activates from a bundle server: the gateway checks the policy at once (chapter 6, "From a bundle server"). Its port needs the label `mcp_opa_status_port_t`; takes effect at the next start |

### Approvals

```yaml
approval_timeout: 120s
approvals:
  control_socket: /run/mcp-gateway/control.sock
  url_template: ""
  progress_interval: 15s
  retry_wait: 25s
  no_wait: [kit]
  page:
    client_id: ""
    client_secret_file: ""
    scopes: []
    device_client_id: ""
    session_ttl: 1h
  webhooks: []
  # - name: chat
  #   url: https://chatops.example.com/mcp-gateway
  #   secret_file: /etc/mcp-gateway/webhook-chat.secret
  #   include_args: false
  #   servers: []
  #   local_accounts: false
```

| Key | Default | Meaning |
|---|---|---|
| `approval_timeout` | `120s` | how long a call waits for a human decision before it is denied |
| `approvals.control_socket` | `/run/mcp-gateway/control.sock` | control API for the Cockpit page, the desktop agent and scripts; `"-"` disables it, and with it the `url` and `oob` channels |
| `approvals.url_template` | empty | the approval page sent to agents in URL-mode approvals, with `{id}` for the approval id, e.g. `https://gw.example.com:9090/mcp-gateway#/approvals/{id}`; empty: the gateway's own page when `approvals.page` is set up (`<origin of http.audience>/approvals/{id}`), else no `url` channel (policy falls back to `oob`) |
| `approvals.progress_interval` | `15s` | how often a call waiting for approval reports progress (`notifications/progress`) to an agent that asked for progress; at least `1s` (chapter 7) |
| `approvals.retry_wait` | `25s` | how long a retry of an agent of MCP 2026-07-28 waits for an approval or a sign-in before it is answered to retry again; keep it below the agents' request timeouts; at least `1s` (chapter 7) |
| `approvals.page.client_id` | empty | the gateway's own approval page on its HTTPS listener (chapter 7, "The gateway's approval page"): the client registered at the identity provider people sign in with (`http.issuer`, else the first of `http.issuers`), with `<origin of http.audience>/approvals/callback` as redirect URI. Empty: no page. Needs `http.listen`, `http.issuer` or `http.issuers`, `http.audience` and the control socket; takes effect at the next start |
| `approvals.page.client_secret_file` | empty | file with that client's secret, for a confidential client (sent with HTTP basic authentication); empty: a public client (PKCE only). Read at start; readable by the group `mcp-gateway` and nobody else (the gateway warns, the doctor fails otherwise) |
| `approvals.page.scopes` | `[]` | scopes asked for at sign-in besides `openid` |
| `approvals.page.device_client_id` | empty | the public client with the device authorization grant that `mcp-gateway-admin approvals login --gateway` signs in as, on other hosts (chapter 7, "Deciding from another host"); its ID tokens are the sign-in to the approval API at `/approvals/api/`. Empty: no API. Needs `client_id`; takes effect at the next start |
| `approvals.page.session_ttl` | `1h` | how long a sign-in on the page lasts (1m to 168h), with the groups its ID token had |
| `approvals.webhooks` | `[]` | receivers each new pending approval is posted to, signed, and that may decide on a signed callback to `<origin of http.audience>/approvals/webhook/<name>` (chapter 7, "Webhooks"). Takes effect at the next start |
| `approvals.webhooks[].name` | | the webhook's name, in its callback URL and the audit: lower-case letters, digits, `-` and `_`; unique |
| `approvals.webhooks[].url` | | where approvals are posted: `https://`, or `http://` to localhost; the receiver itself (redirects are not followed) |
| `approvals.webhooks[].secret_file` | | file with the secret shared with the receiver (at least 32 characters, e.g. `openssl rand -hex 32`), which signs posts and callbacks; read at start, readable by the group `mcp-gateway` and nobody else (the gateway warns, the doctor fails otherwise) |
| `approvals.webhooks[].include_args` | `false` | send the call's arguments in the posts (they leave the host) |
| `approvals.webhooks[].servers` | `[]` | post only these servers' approvals, and take callbacks only for them; empty: all |
| `approvals.webhooks[].local_accounts` | `false` | callbacks may name local accounts (`user:<name>`), which the approver rules treat as that account (never root); off: only `remote-user:<name>` |
| `approvals.no_wait` | `[kit]` | clients, by name (case-insensitive; `"*"` for all), whose calls do not wait for an `oob` approval: they are answered at once with a tool error naming the approval and how to decide it, and the agent's next attempt finds the decision (chapter 7, "Agents told at once"). For agents that show nothing while a call waits. Setting the key replaces the default; `[]` names none |
| `approvals.self_needs_password` | `true` | approving your own request over the control socket (command line, Cockpit), where only the approver rule `self` lets you, asks for your password (polkit): the socket cannot tell you from your agent, which runs as you (chapter 7). `false` approves without it; the doctor warns (`own approvals`). Takes effect at the next start |

Who may decide on approvals is policy (chapter 6), not configuration.

### Push notifications

```yaml
notifications:
  email:
    smtp: localhost:25
    from: mcp-gateway@gw.example.com
    to: "{user}"
    starttls: auto             # default: always for a server on another host
    username: ""
    password_file: ""
    include_args: false
```

Mail is sent only when `smtp` is set. Desktop notifications need no
configuration. Chapter 7 explains who receives what.

| Key | Default | Meaning |
|---|---|---|
| `notifications.email.smtp` | empty (off) | mail server, `host:port` |
| `notifications.email.from` | — (required with `smtp`) | sender address |
| `notifications.email.to` | `{user}` | address for an approver's account name: `{user}` for local delivery by the mail server, or e.g. `{user}@example.com` |
| `notifications.email.starttls` | `always`; `auto` for a server on the local host | `auto` (if offered), `always` (refuse to send without), `never`. Approval mail names calls and arguments: with `auto`, anyone on the way to another host can strip STARTTLS and read it, so the doctor warns about it (`approval reach`) |
| `notifications.email.username`, `password_file` | empty | PLAIN authentication; both or neither. The password is read from the file at start. The password is only sent over TLS or to localhost. |
| `notifications.email.include_args` | `false` | include the call's arguments in the mail |

### Metrics

```yaml
metrics:
  listen: 127.0.0.1:9464     # default: empty (off)
```

Root can always read the metrics on the control socket
(`GET /v1/metrics`, chapter 10). `metrics.listen` also serves them over
plain HTTP at `/metrics`, for Prometheus. The listener has no
authentication: whoever reaches the address reads the counts (calls per
action and outcome, instance starts and failures per server, pending
approvals; no names or arguments). Prefer a loopback address and let
Prometheus scrape locally or through a proxy. SELinux: label the port
with `semanage port -a -t mcp_metrics_port_t -p tcp 9464`.

| Key | Default | Meaning |
|---|---|---|
| `metrics.listen` | empty (off) | `host:port` to serve `GET /metrics` on, e.g. `127.0.0.1:9464`; must differ from `http.listen` |

The listener also answers a container platform's probes: `GET /healthz`
(200 `ok` while the gateway serves) and `GET /readyz` (200 `ready` while
the policy engine answers, else 503 with the reason). A reload that was
refused does not make the gateway unready: it serves what it ran. The
manifests and the chart of chapter 16 listen on `:9464` in the pod.

### Audit

```yaml
audit:
  kernel: auto
```

| Key | Default | Meaning |
|---|---|---|
| `audit.kernel` | `auto` | send security-relevant events to the kernel audit subsystem: `auto` (if possible), `on` (refuse to start otherwise), `off` |

### MCP server instances

```yaml
supervisor:
  mode: systemd
  selinux: auto
  idle_timeout: 15m
  start_timeout: 30s
  warm_up: false
  mcs_range: c768.c1023
  mcs_avoid: auto
  allow_unconfined_privileged: false
```

| Key | Default | Meaning |
|---|---|---|
| `supervisor.mode` | `systemd` (`exec` in container mode) | `systemd`: each instance is a confined transient unit. `exec`: plain child processes without systemd's sandbox and SELinux, under their definitions' `landlock` only (development only on a host; in container mode the connectors of servers that speak HTTP). `kubernetes` (container mode only): instances of stdio servers run in pods of their own, those of servers that speak HTTP as child processes (below, and chapter 16). |
| `supervisor.selinux` | `auto` | set each instance's SELinux domain and MCS pair: `auto` (when SELinux is enabled), `on`, `off` |
| `supervisor.idle_timeout` | `15m` | stop an instance this long after its last session ended |
| `supervisor.start_timeout` | `30s` | how long a new instance may take to answer MCP's `initialize` (at least `1s`); a slower start fails with "*name* did not answer initialize within 30s (supervisor.start_timeout)". Raise it on small hosts (a Raspberry Pi), where interpreted servers (Python, Node) start slowly |
| `supervisor.warm_up` | `false` | start every server's shared discovery instance when the gateway starts (and those of servers a reload adds or changes) and fill their lists in the background, so that the first listing does not wait for them; for small hosts, with a longer `idle_timeout` (chapter 14, "Tuning") |
| `supervisor.mcs_range` | `c768.c1023` | the MCS categories instances get their pairs from (at least 8 categories within `c0.c1023`); see chapter 9 on coordinating with libvirt |
| `supervisor.mcs_avoid` | `auto` | skip category pairs held by running containers and virtual machines, and replace an instance whose pair one of them takes later; `off` |
| `supervisor.allow_unconfined_privileged` | `false` | on a host with AppArmor whose gateway profiles are not loaded (`mcp-gateway-apparmor` not installed, chapter 2), privileged servers do not start, as no profile would confine them: their start fails naming this key. `true` runs them as root in systemd's sandbox only. Hosts with SELinux, also with SELinux turned off, are not affected |

With `supervisor.mode: kubernetes`:

```yaml
supervisor:
  mode: kubernetes
  kubernetes:
    namespace: mcp-instances
    bridge_image: registry.example.com/mcp-gateway:2.3.0
    gateway_namespace: mcp-gateway
    gateway_labels: {app.kubernetes.io/name: mcp-gateway}
    image_pull_policy: IfNotPresent
    start_timeout: 2m
    selinux: "off"
    allow_selinux_type: false
```

| Key | Default | Meaning |
|---|---|---|
| `supervisor.kubernetes.namespace` | — (required) | where instances' pods run: a namespace of their own, in which the gateway's ServiceAccount may create, get and delete pods, Secrets and NetworkPolicies (chapter 16) |
| `supervisor.kubernetes.bridge_image` | — (required) | the gateway's own image: an init container copies `mcp-stdio-bridge` from it into each pod |
| `supervisor.kubernetes.gateway_namespace`, `gateway_labels` | — (required) | the namespace and labels of the gateway's pods: an instance's NetworkPolicy lets only them reach it |
| `supervisor.kubernetes.image_pull_policy` | `IfNotPresent` | of the instances' containers: `IfNotPresent`, `Always`, `Never` |
| `supervisor.kubernetes.start_timeout` | `2m` | how long a pod may take to run (scheduling, the image pull), between `10s` and `1h`; an image that does not pull fails at once |
| `supervisor.kubernetes.selinux` | `off` | `on`: each instance gets an MCS level of its own from `supervisor.mcs_range`, for nodes that run SELinux |
| `supervisor.kubernetes.allow_selinux_type` | `false` | pass a definition's `confinement.selinux` to its pod; the nodes' policy must have the type |
| `supervisor.kubernetes.api_server`, `token_file`, `ca_file` | `https://kubernetes.default.svc`, `/var/run/secrets/mcp-gateway/token/token`, `/etc/mcp-gateway/cluster-ca/ca.crt` | how the gateway reaches the Kubernetes API, as its ServiceAccount |

### Limits

```yaml
limits:
  sessions_per_principal: 64
  instances_per_principal: 32
  instances: 0
  requests_per_principal: 64
  streams_per_principal: 16
  tasks_per_principal: 32
  contexts_per_principal: 8
```

| Key | Default | Meaning |
|---|---|---|
| `limits.sessions_per_principal` | `64` | open sessions of one principal (local and HTTP together). At the limit, the principal's longest-idle HTTP session (no request in flight, no stream attached) is ended to make room; otherwise the new session's `initialize` fails ("session limit reached (64)") |
| `limits.instances_per_principal` | `32` | running instances of one principal. At the limit, its longest-idle instance that no session uses is stopped; otherwise the request that needs a new instance fails ("instance limit reached (32)") |
| `limits.instances` | `0` (none) | running instances of all principals together, handled the same way ("gateway instance limit reached"); size it to the host's memory |
| `limits.requests_per_principal` | `64` | requests of agents of MCP 2026-07-28, which have no session, one principal has in flight (subscription streams aside); more are refused ("request limit reached (64)") |
| `limits.streams_per_principal` | `16` | subscription streams (`subscriptions/listen`) of agents of MCP 2026-07-28 one principal has open; more are refused ("subscription stream limit reached (16)") |
| `limits.tasks_per_principal` | `32` | tasks (below) one principal has, running or done and kept; a call asking for another is refused ("task limit reached (32)") until one is dropped |
| `limits.contexts_per_principal` | `8` | contexts (chapter 4, servers with `contexts`) one principal has open; `gateway_new_context` is refused ("context limit reached (8)") until one is ended or expires |

A principal is a local user, or a remote token's issuer and subject.
Discovery instances do not count. Clients that never end their HTTP
sessions (Kit, chapter 5) leave them open until
`http.session_idle_timeout`; the session limit ends the idle ones
first, so such clients keep working. Refusals are audited (`mcp-limit`)
and counted (`mcp_gateway_limit_refusals_total`).

### Pseudonyms

```yaml
pseudonymize:
  vault_idle: 1h
```

| Key | Default | Meaning |
|---|---|---|
| `pseudonymize.vault_idle` | `1h` | agents of MCP 2026-07-28 have no session: their pseudonyms (obligation `pseudonymize`, chapter 6) belong to the user and endpoint and are dropped this long after the user's last request there; at least `1m`. Legacy sessions keep theirs until they end |

### Tasks

```yaml
tasks:
  retention: 1h
  max_result_bytes: 4194304
```

An agent that asks for a task (chapter 5, "Long calls: tasks") gets its
id at once; the call runs whatever happens to the agent's connection
and token, and the gateway keeps its result for the user.

| Key | Default | Meaning |
|---|---|---|
| `tasks.retention` | `1h` | keep a task, and its result, this long after its call ended (fetched or not); at least `1m`. Tasks do not survive a restart of the gateway |
| `tasks.max_result_bytes` | `4194304` (4 MiB) | a larger result fails the task ("the result exceeds tasks.max_result_bytes"); at least `1024` |

### Calls sent again

```yaml
idempotency:
  window: 10m
```

A client may name a `tools/call` with an idempotency key (chapter 5,
"Calls sent again: idempotency keys"): sent again with the key, the
call is answered from the first instead of running twice.

| Key | Default | Meaning |
|---|---|---|
| `idempotency.window` | `10m` | keep the outcome of a call with a key this long after it ended; between `1m` and `24h`. Outcomes are kept in memory, not across a restart; results larger than `tasks.max_result_bytes` are not kept |

### Protocol versions per client

```yaml
agents:
  max_version:
    kit: "2025-11-25"
  no_request_timeout: [kit]
```

| Key | Default | Meaning |
|---|---|---|
| `agents.max_version` | `{kit: "2025-11-25"}` | the newest MCP version the gateway speaks with a client, by the name the client gives (`clientInfo.name`, case-insensitive): one of `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`. A client capped below 2026-07-28 is answered as by a gateway without it and uses the `initialize` handshake (chapter 5). Setting the key replaces the default; `{}` caps no client. The name is the client's own claim: it chooses the protocol, never what is allowed |
| `agents.no_request_timeout` | `[kit]` | clients, by name (case-insensitive), that have no request timeout of their own: on MCP 2026-07-28 a round of an approval or a sign-in waits for them until it is decided (up to `approval_timeout`, `sign_in.timeout`) instead of `approvals.retry_wait`. Setting the key replaces the default; `[]` names none. Like `max_version`, it chooses how long a round waits, never what is allowed |

Kit is capped because mcp-go 1.1 gives up on a call after three
answers in a row that ask for nothing, so on 2026-07-28 an approval
that takes longer than about 75 s ends for it; with the handshake the
call waits up to `approval_timeout` (chapter 5). With the cap removed,
`no_request_timeout` keeps Kit's approvals that long on 2026-07-28 too:
a round waits until the decision, so Kit never sees three rounds that
ask for nothing.

### Remote access (HTTPS)

Off unless `http.listen` is set. Chapter 5 walks through a setup.

```yaml
http:
  listen: ":8443"
  cert_file: /etc/mcp-gateway/tls/cert.pem
  key_file: /etc/mcp-gateway/tls/key.pem
  issuer: https://idp.example.com/realms/mcp
  audience: https://gw.example.com:8443/mcp
  jwks_url: ""
  groups_claim: groups
  local_user_claim: preferred_username
  scopes: [mcp]
  allowed_origins: []
  session_idle_timeout: 30m
  max_connections: 1024
  client_ca_file: ""
  client_auth: none
  require_bound_tokens: false
```

| Key | Default | Meaning |
|---|---|---|
| `http.listen` | empty (off) | address to listen on, e.g. `:8443` |
| `http.cert_file`, `http.key_file` | — (required) | TLS certificate and key (PEM) |
| `http.issuer` | — (required unless `http.issuers`) | the identity provider's issuer URL; tokens must carry it as `iss`. People sign in with it (the approval page, `--gateway`). |
| `http.audience` | — (required) | the gateway's public MCP URL; tokens must carry it as `aud` (RFC 8707). Its path is the aggregated endpoint (`/mcp`), `<path>/<server>` the per-server endpoints. |
| `http.jwks_url` | discovered | the issuer's key set; default from `<issuer>/.well-known/openid-configuration` |
| `http.groups_claim` | `groups` | token claim holding the user's groups |
| `http.local_user_claim` | empty | token claim naming a local account (e.g. `preferred_username`); if the account exists, the remote user **is** that local user (uid, home, groups). Otherwise MCP servers run as a throwaway dynamic user. A token naming root or a system account (outside `UID_MIN`–`UID_MAX` of `/etc/login.defs`) is refused. |
| `http.scopes` | `[]` | scopes every token must carry |
| `http.allowed_origins` | `[]` | `Origin` values accepted from browser clients; requests with another `Origin` are refused, requests without are accepted |
| `http.session_idle_timeout` | `30m` | close MCP sessions without traffic |
| `http.max_connections` | `1024` | open connections at most; more wait to be accepted. Request headers must arrive within 10 s and bodies within 30 s, and idle connections close after 2 min, so that clients without a token cannot tie up the listener; response streams (SSE) last as long as their token |
| `http.list_ttl` | `1m` | how long agents of MCP 2026-07-28 may use a list before asking again (`ttlMs`, on every transport); for a while after a policy or definition change, lists say 0 |
| `http.client_ca_file` | empty | CAs client certificates must chain to (mTLS) |
| `http.client_auth` | `none` (`optional` with a CA file) | `none`, `optional` (verify a certificate if presented), `required` |
| `http.require_bound_tokens` | `false` | accept only tokens bound to the client certificate (RFC 8705) |
| `http.issuers` | `[]` | further identity providers whose tokens are accepted (below) |

**Several identity providers.** In a cluster, agents present the
cluster's ServiceAccount tokens while people sign in with the
organization's provider. `http.issuers` adds issuers to `http.issuer`;
without `http.issuer`, the first of them is the one people sign in with
(the approval page, `mcp-gateway-admin --gateway`). That one must be the
people's identity provider, never a cluster's: anyone who may create a
pod can have a ServiceAccount token for any audience, and would sign in
as a person. `mcp-gateway --check` and the doctor warn about a first
issuer without scopes or with a `token_file`, as a cluster's is:

```yaml
http:
  issuer: https://idp.example.com/realms/mcp
  audience: https://mcp-gateway.example.com/mcp
  scopes: [mcp]
  issuers:
    - issuer: https://kubernetes.default.svc.cluster.local
      audience: mcp-gateway     # what the pod's projected token asks for
      scopes: []                # ServiceAccount tokens carry no scope
      subject_prefix: "k8s:"
```

| Key | Default | Meaning |
|---|---|---|
| `issuer` | — (required) | the issuer URL its tokens carry as `iss`; each issuer once |
| `audience` | `http.audience` | the `aud` its tokens must carry; any string |
| `jwks_url` | discovered | its key set |
| `ca_file` | none | CA certificates (PEM) its discovery document and key set are trusted with besides the system's: a cluster's API server (chapter 16), or an identity provider whose certificate a private CA signed. For the first issuer without `http.issuer`, the one people sign in with, the approval page, the console and the doctor reach it with that CA too (`http.issuer` has no `ca_file`: list such a provider first in `http.issuers` instead) |
| `token_file` | none | a bearer token sent when fetching its discovery document and key set, read anew each time: the gateway pod's own ServiceAccount token, which a cluster's API server asks for. Sent to the issuer's own origin (scheme, host, port) only; with an `https://` issuer only |
| `groups_claim` | `http.groups_claim` | the claim with the groups |
| `scopes` | `http.scopes` | scopes its tokens must carry; `[]` for none |
| `local_user_claim` | empty (not inherited) | as `http.local_user_claim`, for this issuer's tokens |
| `subject_prefix` | empty | goes before its tokens' subjects and groups (`k8s:`, `partner:`, up to 32 characters and a colon) |

A token is checked with the keys of the issuer its `iss` names, and an
issuer not listed is refused. Role data binds subjects and groups
whatever their issuer, so give an issuer whose names could be another's
a `subject_prefix`, and bind `k8s:system:serviceaccount:agents:custos`.
Instances, grants and sign-ins are kept apart by issuer in any case.

### Signing in to servers

```yaml
sign_in:
  timeout: 10m
```

Servers defined with `sign_in` (chapter 4, "Signing in for each user")
send users to their authorization server and back to
`<origin of http.audience>/oauth/callback`, so they need the HTTP
listener above, reachable from the users' browsers.

| Key | Default | Meaning |
|---|---|---|
| `sign_in.timeout` | `10m` | how long a sign-in may take, from the link to the callback; the call that started it waits as long |

### Ports of servers that speak HTTP

```yaml
servers:
  http_ports: []
```

Where SELinux confines the connector of a server defined with `url`
and the sign-in helper, its policy decides which ports they reach:
HTTP ports, and proxy ports for a `proxy` (any port with the boolean
`mcpsrv_http_connect_any`). On a host with AppArmor, whose profiles name
no ports, the gateway checks them itself (`mcp-gateway --check`, at the
start and at every reload): a `url` on a port other than 80 or 443, or a
`proxy` on a port other than those or a proxy port (3128, 3401, 4827,
8080, 8118, 8123, 10001 to 10010), is refused, and so is a sign-in step
to such a port.

| Key | Default | Meaning |
|---|---|---|
| `servers.http_ports` | `[]` | more ports servers defined with `url`, the hosts of their sign-ins and their proxies may use on a host with AppArmor, e.g. `[8443]`; ignored, with a warning, on a host with SELinux, where its policy decides; takes effect at the next start |

Only `gateway.yaml` allows ports: a server's definition cannot. A
package that ships a definition for a server on another port says which
port to add.

## Validating

```bash
mcp-gateway --check                              # /etc, else /usr/etc, else built-in defaults
mcp-gateway --check --config /tmp/gateway.yaml   # a specific file
```

`--check` loads the configuration, all MCP server definitions and the
role data, and reports the first problem with file and key, e.g.
`/etc/mcp-gateway/servers.d/git.yaml: confinement.selinux: "git_t" must match ^mcpsrv_[a-z0-9_]+_t$`.
