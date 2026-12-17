# mcp-gateway — Architecture

Status: maintained with the code; decisions D1–D14 accepted (section 9).
Scope: design of a policy-enforcing proxy that exposes MCP servers to
local and remote MCP clients: local servers that speak stdio, and
servers that speak Streamable HTTP, on the host or elsewhere (section
5.7.2). From 2.0 also in a container, in front of a Kubernetes
cluster's MCP servers (section 5.12, D23).

This document explains why the gateway is built the way it is. How to
install, configure and run it is the [user guide](user-guide/README.md);
[README.md](README.md) maps questions and error messages to its chapters.

| Section | Contents |
|---|---|
| 1–3 | problem statement, goals and non-goals, terminology |
| 4 | architecture overview: the parts and how a request flows through them |
| 5 | components: transports, identity, router, enforcement, OPA, approval broker, instance supervisor, SELinux module, audit, Cockpit; the gateway in containers and Kubernetes (5.12) |
| 6 | policy model: packages, input and decision documents, role data, policy lifecycle |
| 7 | key flows: a call needing approval, remote session setup, discovery |
| 8 | threat model (summary) |
| 9 | decisions D1–D26, each with its rationale |
| 10 | repository layout |
| 11 | roadmap: the steps by release, with what each delivered |
| 12 | open items |

---

## 1. Problem statement

A Linux host has several MCP servers installed that speak MCP **only over
stdio**; others run as web services, on the host or elsewhere, and speak
Streamable HTTP (since 0.11 the gateway relays to those too, section
5.7.2). Clients (AI agents such as Kit, Claude Code, IDE integrations)
should be able to use them:

- **locally** — processes on the same host, running as various Unix users;
- **remotely** — agents on other hosts, over the network.

Access must be governed. The gateway shall

1. provide **access control / RBAC**,
2. provide means for **permission elicitation** (asking a human to approve an
   action),
3. integrate **OPA** as the policy engine,
4. use **SELinux** for OS-level confinement.

## 2. Goals and non-goals

### Goals

- Single, auditable entry point to all MCP servers on the host.
- MCP-aware enforcement: decisions on method, server, tool/resource/prompt
  *and arguments*, not just on "may connect".
- Least privilege at discovery time: principals only *see* the tools they
  may use.
- Human-in-the-loop approval for sensitive operations, with approvals that
  cannot be forged by the agent being governed.
- Defence in depth: a compromised MCP server, or a bug in the policy, must
  still be contained by the kernel (SELinux, cgroups, namespaces, DAC).
- No modification of the existing MCP servers.
- Operable with standard Linux tooling: systemd, journald, auditd, RPM
  (packages built with OBS). Supported distributions: SLES 16 and
  openSUSE Leap 16, SLES 15 SP7 with AppArmor (D26); openSUSE Tumbleweed
  is the development platform.

### Non-goals (for now)

- Being an identity provider. The gateway consumes identities from the
  kernel (local) or an external OIDC IdP (remote).
- Content-level safety filtering of tool output (prompt-injection
  detection etc.). The design leaves a hook for it (obligations, §6.4).
- High availability / multi-host clustering. One gateway per host; in
  Kubernetes (2.0, §5.12) one replica per deployment by default;
  several replicas, each principal served by one, since step 49 (after
  2.0, D24). Not across clusters.
- Leap 15 and SLES 15 before SP7. SLES 15 SP7 confines with AppArmor
  profiles and Landlock instead of SELinux (D26), with fewer packages
  (user guide, chapter 2).

## 3. Terminology

| Term | Meaning |
|---|---|
| **Backend** | An MCP server, spoken to over stdio: a program on the host, or, for a server that speaks Streamable HTTP, the connector that relays to it (section 5.7.2). |
| **Instance** | A running process of a backend, bound to one principal/session. |
| **Client** | An MCP client connecting to the gateway. |
| **Principal** | The authenticated identity on whose behalf a client acts. |
| **PEP** | Policy Enforcement Point — code in the gateway that applies decisions. |
| **PDP** | Policy Decision Point — OPA. |
| **Grant** | A recorded human approval, with scope and expiry. |
| **Obligation** | An extra condition attached to an `allow` (redaction, limits…). |

## 4. Architecture overview

```
             LOCAL CLIENTS                          REMOTE CLIENTS
   (Kit, Claude Code, IDEs as user X)        (agents on other hosts)
        │ stdio shim   │ unix socket                │ HTTPS (MCP Streamable HTTP)
        │ (mcp-connect)│ SO_PEERCRED + SO_PEERSEC   │ OAuth 2.1 bearer / mTLS
        ▼              ▼                            ▼
┌──────────────────────────────────────────────────────────────────────┐
│  mcp-gateway  (SELinux domain: mcpgw_t)                              │
│                                                                      │
│  ┌────────────┐   ┌──────────────────┐   ┌─────────────────────────┐ │
│  │ Transport  │──▶│ AuthN / Identity │──▶│ MCP Protocol Router     │ │
│  │ adapters   │   │ → Principal      │   │ - JSON-RPC parsing      │ │
│  └────────────┘   └──────────────────┘   │ - namespacing srv__tool │ │
│                                          │ - list filtering        │ │
│                                          │ - session management    │ │
│                                          └──────────┬──────────────┘ │
│   ┌─────────────────────┐   input / decision        │                │
│   │ PEP                 │◀──────────────────────────┘                │
│   │ allow / deny / ask /│──────┐                                     │
│   │ allow+obligations   │      │ unix socket (or embedded library)  │
│   └────────┬────────────┘      ▼                                     │
│            │ ask       ┌───────────────┐  bundles  ┌───────────────┐ │
│            ▼           │ OPA (PDP)     │◀──────────│ Policy repo / │ │
│   ┌─────────────────┐  │ mcpopa_t      │           │ Cockpit admin │ │
│   │ Approval broker │  └──────┬────────┘           └───────────────┘ │
│   │ (elicitation)   │         │ decision logs                        │
│   └────────┬────────┘         ▼                                      │
│            │           ┌──────────────────────────┐                  │
│            │           │ Audit (journald/auditd)  │                  │
│            │           └──────────────────────────┘                  │
│   ┌────────▼───────────────────────────────────────────────────┐     │
│   │ Instance supervisor: spawns/reaps backends via systemd     │     │
│   └────────┬──────────────────┬──────────────────┬─────────────┘     │
└────────────┼──────────────────┼──────────────────┼───────────────────┘
             │ stdio pipes      │                  │
     ┌───────▼──────┐   ┌───────▼──────┐   ┌───────▼──────┐
     │ mcp-fs       │   │ mcp-git      │   │ mcp-db       │
     │ mcpsrv_fs_t  │   │ mcpsrv_git_t │   │ mcpsrv_db_t  │
     │ :s0:c12,c40  │   │ :s0:c12,c40  │   │ :s0:c7,c99   │  ← MCS pair per session
     └──────────────┘   └──────────────┘   └──────────────┘
```

**Central design decision:** the gateway is a *protocol-aware* MCP proxy,
not a byte-level stdio↔socket bridge. It terminates the client's MCP
session, inspects every JSON-RPC message, and opens its own MCP sessions to
backend instances. RBAC, OPA decisions and elicitation all require
knowledge of method, target and arguments; a transparent pipe cannot offer
that.

**Separation of concerns between OPA and SELinux:**

| Layer | Question answered | Enforced by |
|---|---|---|
| OPA | *Should* principal P be allowed to call tool T with args A now? | Gateway (PEP) |
| SELinux | *Can* this process touch this file / socket / port at all? | Kernel |

OPA governs MCP semantics; SELinux bounds what any backend process can do
regardless of what OPA said, and protects the gateway and OPA from their
own backends.

## 5. Components

### 5.1 Transport adapters

| Adapter | Used by | Authentication |
|---|---|---|
| **Unix socket** `/run/mcp-gateway/mcp.sock` | local clients | kernel: `SO_PEERCRED` (uid/gid/pid), `SO_PEERSEC` (SELinux label) |
| **stdio shim** `mcp-connect` | local clients that can only spawn a command | as unix socket (the shim connects to it) |
| **Streamable HTTP** `https://host:8443/mcp` | remote clients | OAuth 2.1 bearer token (JWT from external IdP); optional mTLS |

- The unix socket is `0660` with a dedicated group (`mcp-users`); the
  socket file is labelled `mcpgw_sock_t` so SELinux decides which client
  domains may `connectto` it.
- `mcp-connect` is deliberately dumb: it copies bytes between its stdio and
  the socket. Usage in a client config:
  ```json
  { "command": "mcp-connect", "args": ["--server", "git"] }
  ```
  To select a backend it first sends a JSON-RPC notification on the
  socket, then the client's MCP traffic:
  ```json
  {"jsonrpc":"2.0","method":"mcp-gateway/hello","params":{"version":1,"server":"git"}}
  ```
  A connection whose first message is an MCP message instead (as with
  `--server all`, the default) wants the aggregated endpoint.
- HTTP follows the MCP authorization specification: the gateway is an
  OAuth **resource server**, publishes Protected Resource Metadata
  (RFC 9728) pointing at the configured authorization server, validates
  audience (RFC 8707 resource indicator = gateway URL), issuer, expiry and
  signature. The gateway never issues tokens itself.
  - Keys come from the issuer's JWKS (found by OIDC discovery, or
    configured), cached for an hour and refreshed on an unknown key id at
    most every 30 s. The gateway's domain fetches them on HTTP ports
    (`http_port_t`) and proxy ports (`http_cache_port_t`: 8080, where
    Keycloak listens by default). Only asymmetric algorithms are accepted (no `none`,
    no HMAC key confusion); RSA keys below 2048 bits are ignored.
    Required scopes are configurable.
  - Every request carries the token and is validated; the metadata lives
    at `/.well-known/oauth-protected-resource<path>` and every `401`
    points to it.
- **mTLS (optional):** with `http.client_ca_file`, the TLS layer verifies
  client certificates against those CAs; `http.client_auth` is
  `optional` (the default then: a certificate is verified if presented)
  or `required` (no handshake without one). A client certificate does not
  replace the token; it adds:
  - **certificate-bound tokens (RFC 8705):** a token with a
    `cnf.x5t#S256` confirmation is accepted only over a connection with
    that certificate, so a stolen token is useless without the client's
    key. `http.require_bound_tokens` refuses unbound tokens; the metadata
    announces `tls_client_certificate_bound_access_tokens`.
  - **policy input:** the certificate's subject, SANs and thumbprint are
    `input.principal.cert`; permissions with `"require_client_cert":
    true` apply only to clients that presented one (§6.4).
  - a session is bound to the certificate as well as to the subject.

  TLS must terminate at the gateway for this; a reverse proxy in front
  would hide the client certificate.
- Streamable HTTP details: the resource URL's path (e.g. `/mcp`) is the
  aggregated endpoint, `<path>/<server>` the per-server ones. `POST`
  carries one client message (no batches); requests are answered as JSON
  or, if the client accepts it, as an SSE stream that also carries the
  server's requests and notifications for that request (e.g. an approval
  elicitation) and ends with the response. `GET` opens the session's
  stream for everything else; messages with no open stream are queued
  (bounded). `DELETE` ends the session.
  **Resumability:** every SSE event carries an id `<stream>-<seq>`, and
  each stream keeps its last 256 events, also while no connection is
  attached; a stream starts with a priming event (id, no data). A request
  stream whose connection broke keeps receiving its messages up to the
  response, and can be resumed for 5 minutes after it. The client resumes
  a stream with `GET` and `Last-Event-ID`: the events after that id are
  replayed, then the stream goes on (a request stream ends with its
  response); events of other streams are never replayed. A replayed
  answer to a call passes the delivery check again, for the principal
  resuming (D20, roadmap step 33). A resumption
  replaces a connection the server still considers attached. Unknown or
  expired ids get `400`. A connection ends when the token of the request
  that opened it is no longer accepted (its `exp`, plus the leeway), as
  new requests with it are refused; the stream stays resumable with a
  fresh token (audited as `mcp-token-expired`). A plain JSON response
  cannot be resumed: at the expiry it is an error saying the call goes on
  and its answer is withheld (D20), as for a stateless request (§5.11.1);
  the request id stays in use until the call ends. `initialize` creates the
  session and returns `Mcp-Session-Id`; a session is bound to its
  principal (issuer + subject, and client certificate if any), and
  requests from anyone else get `404`.
  Sessions without traffic are closed after `http.session_idle_timeout`.
  Browser `Origin`s must be allow-listed (DNS rebinding).
- Transports hand the router a message connection
  (`jsonrpc.MessageConn`) plus the authenticated principal.

### 5.2 Identity → Principal

All identity evidence is normalised into one `Principal`, which is exactly
what policy sees as `input.principal`:

```json
{
  "sub": "alice",
  "uid": 1001,
  "groups": ["dev", "mcp-users"],
  "home": "/home/alice",
  "roles": ["developer"],
  "transport": "unix",
  "security_label": { "module": "selinux", "label": "staff_u:staff_r:staff_t:s0-s0:c0.c1023" },
  "selinux": "staff_u:staff_r:staff_t:s0-s0:c0.c1023",
  "client": { "name": "kit", "version": "0.9.1" },
  "session_id": "3f0c…",
  "cert": { "subject": "CN=agent-1", "x5t#S256": "q3Zp…", "dns": ["agent-1.example.com"] }
}
```

(`cert` only for remote clients that presented a verified client
certificate; `uid`, `home` and `selinux` only for local principals and
mapped remote ones; `security_label` only for local principals whose
socket carries a label, with the module it is of (D26): `selinux` is
that label on a host with SELinux, and absent on one with AppArmor.)

- **Local:** `uid` → user name and groups via NSS (works with SSSD/IPA).
- **Remote:** `sub`, `iss` and `groups` (claim name configurable) from the
  token. With `http.local_user_claim` set (e.g. `preferred_username`) and
  a local account of that name, the principal becomes that account: its
  name as `sub`, its uid, home and groups (§9, D1). Otherwise backends run
  as a dynamic user, isolated by the instance's MCS pair.
- **Roles** are derived by policy data (`data.mcp.rbac.bindings`) from groups,
  users or claims — role assignment is itself policy, not code.
- **Scopes** (§6.7, D17; roadmap step 23): a remote principal's `scopes` are the
  token's `scope` (or `scp`) claim. They never add a role; role data may
  map them to a ceiling on what the agent holding the token may do.
- `client` comes from the MCP `initialize` request (`clientInfo`); it is
  **self-asserted** and must only be used for convenience rules, never as a
  security boundary.

### 5.3 MCP protocol router

Responsibilities:

1. **Session handling.** Terminates the MCP `initialize` handshake with the
   client itself. The per-server endpoint mirrors the backend's
   capabilities and server info; the aggregated endpoint advertises the
   gateway's own. The gateway holds its *own* MCP session with every
   backend instance (it sends `initialize` as client `mcp-gateway`), opened
   lazily on first use, so an instance can serve several client sessions
   of the same principal (§5.7): request ids and progress tokens are
   remapped per instance, notifications are fanned out to the attached
   sessions, and a request the backend sends to "its client" goes to a
   session that has a request in flight on that instance (otherwise it is
   refused).
2. **Namespacing / aggregation.** Two endpoint styles (§9, D2):
   - *aggregated*: one virtual server; tools are exposed as
     `<server>__<tool>`, prompts as `<server>__<prompt>`, resource URIs and
     URI templates as `mcp+<server>:<original URI>` (e.g.
     `mcp+fs:file:///home/alice/a.txt`), also inside `resources/read`
     results and `notifications/resources/updated`; log messages get the
     server name as logger prefix;
   - *per-server*: one endpoint per backend, names unchanged.
   Lists from all backends are fetched in full (following cursors) and
   returned as one page. On the aggregated endpoint a backend that fails
   is left out of the list instead of failing it.
3. **Discovery filtering.** `tools/list`, `resources/list`,
   `resources/templates/list`, `prompts/list` responses are filtered per
   principal using a batch policy query (§6.3).
4. **Enforcement on invocation.** Every request in the table below goes
   through the PEP before being forwarded.
5. **Reverse-direction requests.** Requests that a *backend* sends to the
   client (`sampling/createMessage`, `elicitation/create`, `roots/list`) are
   also policy-checked and labelled with the originating backend.
6. **Change propagation.** Emits `notifications/tools/list_changed` (and
   the resources/prompts equivalents) to every session when OPA loads a
   changed policy or RBAC data. The gateway checks a fingerprint (a hash
   of OPA's `/v1/policies` and `/v1/data/rbac`) every
   `policy.watch_interval` (default 10 s), and 0.3, 1 and 3 s after a file
   in the local policy trees changed (inotify; OPA reloads with `--watch`
   a moment after the write), and advertises `listChanged` for all three
   lists.
   Grants do not change visibility (discovery shows items that need
   approval), so they trigger no notification. Backends' own
   `list_changed` notifications are passed through.
7. **Cancellation / progress.** Maps request IDs between client and backend
   sessions; forwards `notifications/cancelled` and progress tokens.

Enforced methods:

| Direction | Method | `input.action` |
|---|---|---|
| client → backend | `tools/call` | `tools.call` |
| client → backend | `resources/read`, `resources/subscribe`, `resources/unsubscribe` | `resources.read`, `resources.subscribe`, `resources.unsubscribe` |
| client → backend | `prompts/get` | `prompts.get` |
| client → backend | `completion/complete` | `completion.complete` |
| client → backend | `*/list` | batch filter (`data.mcp.filter.visible`) |
| backend → client | `sampling/createMessage` | `sampling.create` |
| backend → client | `elicitation/create` | `elicitation.create` |
| backend → client | `roots/list` | `roots.list` |

Unknown methods are **denied by default**.

### 5.4 Policy Enforcement Point (PEP)

- Builds the OPA input document (§6.2), queries OPA, and applies the
  decision:
  - `allow` → re-identify pseudonyms in the arguments the obligations name
    (and decide again on the real values), check the argument constraints
    and rate limits, forward, then apply redaction, pseudonymization and
    the output size limit to the result (§6.3);
  - `deny` → JSON-RPC error `-32001` ("Forbidden") with a policy-provided,
    non-sensitive `reason`; for `tools/call`, respond with a tool result
    `isError: true` so agents can reason about it;
  - `ask` → hand to the approval broker; re-query OPA after the outcome.
- **Fail closed:** OPA unreachable, timeout (default 250 ms), or malformed
  decision ⇒ `deny`.
- Decision cache keyed by the full input hash, TTL ≤ a few seconds, flushed
  on bundle activation or grant change. Only for list filtering; calls are
  always evaluated live.

### 5.5 OPA (Policy Decision Point)

- **Deployment:** sidecar `opa run --server` listening on a unix socket
  (`/run/mcp-gateway/opa.sock`), in its own SELinux domain `mcpopa_t`. The
  distribution's `/usr/bin/opa` is used; `mcp-opa.service` enters the
  domain with `SELinuxContext=` rather than relabelling a shared binary.
  Rationale: hot bundle reload, standard OPA tooling, process isolation,
  language neutrality. Embedding OPA as a Go library remains an option if
  latency requires it; the PEP talks to OPA through an interface so both
  are drop-in.
- **Policy distribution**, three modes, chosen by the `mcp-opa.service`
  unit (drop-ins in `/usr/share/mcp-gateway/opa/`):
  - **directories** (default): policy logic from the package in
    `/usr/share/mcp-gateway/policy/`, roles and bindings from the
    administrator in `/etc/mcp-gateway/policy/` (D4), reloaded on change
    (`--watch`). Unsigned; protected by file permissions and SELinux
    (`mcpgw_etc_t`).
  - **signed bundle file** (`signed-bundle.conf`): `mcp-policy-bundle -k
    <key>` builds a bundle from the same two sources, signs it (RS256),
    writes `/etc/mcp-gateway/bundle/policy.tar.gz` and restarts OPA,
    which verifies it against `/etc/mcp-gateway/bundle/verify.pem` and
    refuses to start with an unsigned or tampered bundle (the gateway
    then denies everything). The signing key is safest off the host,
    e.g. in CI, which builds bundles from the policy repository. For
    signing on the host (and from Cockpit, §5.10), `mcp-policy-bundle -G`
    creates the key pair: `/etc/mcp-gateway/bundle/signing.pem` (root,
    0600, `mcpgw_signing_key_t`, which the gateway, OPA and backends may
    never read) and `verify.pem` next to the bundle. Signing then protects
    against changes by anyone who can write the bundle or role data but
    is not root; root can always sign.
  - **bundle server** (`bundle-server.conf`, `opa-config.yaml.example`):
    OPA polls a bundle server and verifies every download (`signing`
    in its configuration); a bundle that does not verify is rejected and
    the active revision stays. Needs `setsebool -P mcpopa_can_network
    on`.

  Signed bundles are not combined with `--watch`: OPA (checked with 1.21)
  does not verify signatures when `--watch` reloads a bundle file, and a
  tampered bundle would be activated. Bundle files are read once at start
  instead, so a new revision needs a restart of `mcp-opa.service` (the
  gateway, which only `Wants=` OPA, keeps its sessions and denies
  requests for that second). The gateway logs the active revisions at
  start and records them in `mcp-policy-change` audit events.
- **Decision logs:** enabled, masked (`mcp.log.mask`) to strip argument
  values flagged as sensitive, written to the journal and, with the
  `decision-logs.conf` drop-in, shipped to a collector through OPA's
  decision-log service (§5.9). The drop-in sets `OPA_EXTRA_ARGS`, which
  every `mcp-opa.service` variant passes to OPA, so it combines with any
  policy distribution mode.
- **Status API:** gateway polls OPA health; unhealthy ⇒ fail closed.

### 5.6 Approval broker (permission elicitation)

Two distinct flows with different trust properties.

#### 5.6.1 Gateway-initiated approvals (policy said `ask`)

The broker suspends the request and obtains a human decision via one of
these channels (configured per policy decision, `ask.channel`):

| Channel | Mechanism | Trust | Use for |
|---|---|---|---|
| `form` | MCP `elicitation/create` (form mode) sent to the client | **Low** — the client is the agent's host; a misconfigured or compromised client can auto-accept | low-risk confirmations, "are you sure?" |
| `url` | MCP URL-mode elicitation: client is asked to open an approval URL served by the gateway (Cockpit page); the human authenticates *there* | **High** — approval happens outside the agent's control, bound to a separately authenticated human | sensitive tools (default) |
| `oob` | Out-of-band: Cockpit "Approvals" inbox, desktop notification, push | **High** | unattended / remote agents, clients without elicitation support |

Behaviour:

- If the client did not advertise the required elicitation capability in
  `initialize`, the broker falls back to `oob`, or denies if the policy
  forbids fallback.
- Pending approvals have a timeout (default 120 s); timeout ⇒ `deny`.
- An approval produces a **grant**:
  ```json
  {
    "id": "g-8d1e…",
    "sub": "alice",
    "server": "fs",
    "tool": "write_file",
    "args_match": { "path": "/home/alice/project/**" },
    "scope": "session",            // once | session | duration
    "session_id": "3f0c…",
    "expires": "2026-09-28T10:00:00Z",
    "approved_by": "alice",
    "channel": "url"
  }
  ```
- Grants are kept by the broker and passed to OPA as `input.grants` (only
  those matching the principal, server and tool; session grants only in
  their session), and are revocable from Cockpit. `duration` grants
  (scopes like `"24h"`, at most 30 days) are persisted to
  `/var/lib/mcp-gateway/grants.json` (atomic writes, mode 0600, label
  `mcpgw_var_lib_t`) and apply across sessions and restarts; session
  grants live in memory.
- `scope: once` grants are valid only for the one re-evaluation after the
  approval and are not stored, except for approvals decided while no call
  was waiting (below).

**Pending approvals outlive their call.** `url` and `oob` approvals are
persisted to `/var/lib/mcp-gateway/pending.json` (atomic writes, mode
0600; it holds the arguments shown to approvers). If the waiting call goes
away before the decision (the client disconnects, the gateway shuts down
or restarts), the approval stays pending until it expires, marked as
having no waiting call (`"waiting": false` in the control API, a note on
the Cockpit page), and without the `session` scope, whose session is gone.
Then:

- deciding it stores the grant for the agent's next attempt: a duration
  grant as usual, a `once` grant as a stored one-time grant (valid for
  15 min) that the next matching call takes and uses up (it is put back if
  policy does not allow that call);
- an attempt with the same principal, target and arguments before the
  decision takes the approval over (same id, so an approval page already
  open stays valid; the policy's scopes apply again), instead of creating
  a second one;
- a timeout or a decline removes it, as for a waiting call.

`form` approvals are not persisted: they live in the client's dialog.

**A policy change decides pending approvals again** (#600). When the
policy fingerprint changes (the check that also sends
`notifications/tools/list_changed`), the broker has each `url` and `oob`
approval asked for in this run decided again, as its call would be if it
arrived now (`AskSpec.Recheck`, set by the router: the principal's
grants, without taking a stored `once` grant, and an
`approval_over_rate` rate checked without counting the call). A decision
other than `ask` ends the approval: no grant is made, the waiting call
goes on with that decision (a held call of 2025-06-18 at once, a round
of 2026-07-28 next time), `resolved` carries `"reason": "policy"` and
the decision, and the audit records `mcp-approval` with
`decided_by=policy`, the reason and the bundles' revision. An `ask`
keeps the approval (id, waiting call) with the policy's prompt and
scopes (the session scope only where it was offered), announced again
(`Event.Rechecked`): mail goes to the recipients the notify rules name
now and were not mailed before; the event streams, filtered by the
approver rules, show it to new approvers and report it `resolved` to
those who may no longer decide. Approvals restored from an earlier run
have no call to decide and stay for the next attempt; each replica
decides its own. A later round of 2026-07-28 that the policy decides
without an approval also ends the approval it parked, as the
`approval_over_rate` case did before.

**How the `url` and `oob` channels work.** Both create a *pending
approval* with an unguessable id, visible through the control API
(§5.10). With `url`, the client receives a URL-mode `elicitation/create`
(MCP 2025-11-25: `mode: "url"`, `url`, `elicitationId`) pointing at the
approval page (`approvals.url_template`, e.g. the Cockpit page with
`#/approvals/{id}`); the client's answer only says whether the user agreed
to open it, and declining denies the call. The decision is made on the
page, and the gateway then sends `notifications/elicitation/complete`.
With `oob`, the client only gets a `notifications/message` that an
approval is pending; the request shows up in the inbox. Either way the
call waits until a decision or `approval_timeout`.

**Who may decide** is policy (`data.mcp.approvals`, rules in
`data.mcp.rbac.approvers`, §6.4); the gateway identifies the approver by the
control socket's peer credentials. The shipped rules allow the principal
themself, matched by local uid (the approval page runs as the logged-in
Cockpit user, so a local principal approves their own requests), and the
admin role. A remote principal without a local account has no uid, so
only role, group or user rules can approve its requests. The same rules
decide who sees and revokes a grant (grants record the principal's uid).
Root may always decide. If OPA fails, nobody else may. The page shows
the exact call: server, tool, arguments, principal, client, and the scopes
the policy offered; nothing else can be chosen.

**Previews: the server's account, and refusals before anyone is asked**
(#511, #512). The agent's proposal is the one part of a request a
compromised agent controls; the server can say what a call will do
without trusting the agent, and often knows from the arguments alone
that it would fail. A definition's `approval_preview` names, for a tool,
another tool of the same server that changes nothing (the administrator
vouches for it; `server_approval_previews` lets the server name it in the
tool's `_meta`, `io.github.sdrahn.mcp-gateway/approvalPreview`). Before
a call's approval is asked for, the gateway calls the preview with the
call's arguments, as a call of the principal's: policy must allow it
outright (a preview is never asked for), its obligations apply to its
result, and it is audited, marked `preview_of`. An error result refuses
the call with its text and asks no one; any other is shown with the
approval as the server's account (`proposal.Preview`, plain text of at
most 1000 bytes), before the agent's. Policy never sees the account, as
it never sees the proposal. A preview that cannot be made (not allowed,
failing, no answer in 10 s) leaves the approval as it would be without
one: a preview can spare a person an approval, never let a call skip
one.

#### 5.6.2 Backend-initiated elicitation

A backend may itself send `elicitation/create` to ask the user something.
The gateway:

1. checks `elicitation.create` policy for that backend (may it elicit at
   all, which modes);
2. prefixes the message with the backend's identity (the user must always
   know *who* asks) and never lets backend-originated requests use the
   gateway's own approval UI styling or URL namespace;
3. passes the request's mode, URL (URL mode), field names and a
   `sensitive` flag to policy as `input.args`. The flag is set when a
   field's name, title, description or format looks like a secret
   (password, token, secret, API or private key, credential, PIN, OTP,
   card number, …). A sensitive request is only covered by a permission
   with `"allow_sensitive": true`;
4. relays to the client and returns the answer to the backend.

#### 5.6.3 Push channels for out-of-band approvals

Approvers learn about pending approvals without watching the inbox:

- **Desktop:** `mcp-gateway-notify` (package `mcp-gateway-desktop`,
  started with graphical sessions by XDG autostart) follows `GET
  /v1/events` on the control socket as the logged-in user: the pending
  approvals that user may decide on (the approver policy filters the
  stream), then changes. It shows one notification per approval over
  `org.freedesktop.Notifications`, updates it when the call stops waiting
  and closes it when the approval is decided or times out. Its action
  opens the approval page (`approvals.url_template`, else the Cockpit
  page). Notifications deliberately offer no Approve button: any program
  in the user's session, the agent included, can talk to the session bus,
  while the approval page needs the human's own login. The agent is
  single-instance per session, accepts `ActionInvoked` only from the
  notification server, escapes markup, opens http(s) URLs only,
  reconnects after gateway restarts and exits for users without access to
  the control socket.
- **E-mail** (`notifications.email`): for each new approval, the gateway
  asks `data.mcp.approvals.notify` whom to tell: the approvers the
  server's rules name, as local users and groups (`self` is the
  principal's account, `role:<r>` the users and groups bound to it).
  Groups are expanded through NSS (`getent group`, and `getent passwd`
  for the users whose primary group it is, enumerating and by name for
  the local users the gateway has seen, `principals.json` in
  `state_dir`; in SSSD's directories also through SSSD's InfoPipe,
  roadmap step 42), users become addresses by the `to` template
  (`{user}` for local delivery, `{user}@example.com` otherwise), and one
  mail goes to all of them (`To: undisclosed-recipients:;`). The mail
  names the call and links the approval page; arguments are left out
  unless `include_args` is set, since mail may leave the host. SMTP with
  STARTTLS when offered (`starttls: auto|always|never`), optional
  PLAIN authentication (password from a file, e.g. a systemd
  credential). SELinux: `setsebool -P mcpgw_can_send_mail on`.

### 5.7 Instance supervisor

- **Instance model:** stdio backends are single-client and may keep state,
  so there is **one instance per (principal, backend)** by default, or one
  per *session* for backends marked `isolation: session`. Instances are
  never shared across principals. The key of a shared instance is
  (transport, subject, backend). After its last session ends an instance
  stays up for `supervisor.idle_timeout` (default 15 min) and is reused if
  the principal comes back; `isolation: session` instances stop with their
  session.
- **Spawning** via systemd transient units over D-Bus
  (`StartTransientUnit`), unit name `mcp-<backend>-<instanceid>.service`,
  with properties from the backend definition:
  ```ini
  User=alice                 # or DynamicUser=yes (§9, D1)
  SELinuxContext=system_u:system_r:mcpsrv_fs_t:s0:c12,c40
  NoNewPrivileges=yes
  ProtectSystem=strict
  ProtectHome=read-only      # relaxed per backend
  PrivateTmp=yes
  PrivateDevices=yes
  PrivateNetwork=yes         # unless backend needs network (or network_view: host)
  RestrictAddressFamilies=AF_UNIX  # network_view: host adds AF_NETLINK and IPAddressDeny=any
  ProtectKernelTunables=yes, ProtectKernelModules=yes, ProtectKernelLogs=yes
  ProtectControlGroups=yes, ProtectClock=yes, ProtectHostname=yes
  LockPersonality=yes, RestrictRealtime=yes, RestrictSUIDSGID=yes
  CapabilityBoundingSet=     # none (sandbox.capabilities: those)
  AmbientCapabilities=       # none (sandbox.capabilities: those)
  SystemCallArchitectures=native
  SystemCallFilter=@system-service
  UMask=0077
  MemoryMax=512M
  TasksMax=64
  RuntimeMaxSec=8h
  LoadCredential=github-token:/etc/mcp-gateway/credentials/github-token
  ```
  `MemoryDenyWriteExecute=` is deliberately not set: it breaks JIT
  runtimes such as Node.js, which many MCP servers use. For a
  definition with `landlock`, the unit's command is
  `mcp-landlock -rules <JSON> -- <command>`: the launcher restricts
  itself with Landlock to the definition's trees and ports (`${HOME}`
  and `${USER}` expanded for the principal) and executes the server
  (D19).
  stdio is wired by passing one end of a gateway-owned socketpair to
  systemd through the transient-unit properties
  `StandardInputFileDescriptor` / `StandardOutputFileDescriptor`
  (stderr goes to the journal).
- **Lifecycle:** start on first use; idle timeout (default 15 min); stop on
  session end for `isolation: session`; crash ⇒ error to client, restart on
  next call. After an instance failed to start or exited on its own, the
  next start of the same instance (same principal or session and backend)
  waits 1 s, doubling with each further failure up to 2 min; calls in
  the meantime fail at once with "backend unavailable; retry in …". An
  instance that ran for a minute before failing starts the count afresh,
  and stops by the gateway (idle, session end) are not failures.
- **Whom an instance serves:** the gateway sets `MCP_GATEWAY_PRINCIPAL`
  in every instance's environment: `kind` (`local`, `remote`, or `none`
  for one that runs for no one, such as the shared discovery instance),
  `sub`, `iss` (remote) and `uid` (with a local account), as compact
  JSON. It informs a backend under a fixed account whom it acts for and
  grants nothing; definitions may not set variables with the prefix
  `MCP_GATEWAY_`.
- **Credentials:** the gateway **never forwards client tokens** to
  backends (token passthrough is prohibited by the MCP authorization
  specification). Backend secrets come from systemd credentials.
- **Backend registry:** one YAML file per backend. Packages install
  theirs to `/usr/share/mcp-gateway/servers.d/`; files in
  `/etc/mcp-gateway/servers.d/` override those of the same name, and an
  empty file (or a symlink to `/dev/null`) disables one, like systemd
  units. Example:
  ```yaml
  name: fs
  command: ["/usr/libexec/mcp-servers/mcp-fs", "--root", "${HOME}"]
  confinement:                  # per security module (D26)
    selinux: mcpsrv_fs_t
    apparmor: mcp-server-fs
  isolation: principal          # principal | session
  network: false
  run_as: principal             # principal | dynamic | <user>
  env: { LOG_LEVEL: info }
  credentials: []
  sandbox:
    protect_home: read-write
  ```

#### 5.7.1 Privileged backends

Some servers change the system as a whole: mcp-server-zypp installs
packages, and an RPM transaction writes anywhere below `/`, changes
owners, sets file capabilities and SELinux labels and runs package
scripts. No sandbox setting short of "none" allows that. A backend
marked **privileged** runs with the rights of a root service, and its
protection moves from the kernel sandbox to the gateway: policy,
approval and audit decide every call (decision D9).

```yaml
# /etc/mcp-gateway/servers.d/zypp.yaml
name: zypp
command: ["/usr/bin/mcp-server-zypp"]
run_as: root
network: true                 # downloads
confinement:
  selinux: mcpsrv_zypp_t
privileged: true
```

- **Where it may be defined.** Only in `/etc/mcp-gateway/servers.d`
  (the administrator's directory); a privileged definition in
  `/usr/share/mcp-gateway/servers.d` is refused, so installing a package
  never creates one. `run_as` must be `root`; `isolation`,
  `credentials` and `env` apply as usual.
- **Unit properties.** Those of a root system service: full capability
  bounding set, no `NoNewPrivileges` (SELinux domain transitions to
  `rpm_t` need it off, and package scripts run setuid helpers), no
  `ProtectSystem`/`ProtectHome`, `PrivateDevices`, `RestrictSUIDSGID`,
  system call filter or address family restriction; `PrivateTmp`,
  `UMask=0022`, and larger `MemoryMax`/`TasksMax`. The SELinux context is
  `system_u:system_r:<confinement.selinux>:s0` **without an MCS pair**: files the
  backend creates would otherwise carry the instance's categories, and
  services running at `s0` could not read them.
- **SELinux.** The server process stays in its own domain
  (`mcp_gateway_backend_template`); the interface
  `mcp_gateway_backend_rpm(<name>)` lets it run its worker in `rpm_t`
  (the worker labelled `rpm_exec_t`, as zypper is), with the pipes and
  signals between the two. The kernel confines the MCP-speaking part;
  the part that installs runs where zypper runs.
- **Policy.** The policy input carries `resource.privileged: true`. For
  such servers the shipped policy allows a call without approval only
  through a permission naming server and target without wildcards, so
  roles like `admin` (`"tool": "*"`) ask for approval there; a
  permission may still deny. Every decision on a privileged server, not
  only denials, goes to the kernel audit subsystem (when it is
  available), with the grant that allowed it.
- **Never stopped during a call.** The pool does not stop a privileged
  instance while a call is running: the idle timer starts only when no
  session is attached and no call is in flight, including calls whose
  session went away (the gateway keeps reading their responses). On
  shutdown the gateway refuses new calls to privileged servers and waits
  for running ones before stopping the instances (`TimeoutStopSec` of
  `mcp-gateway.service` raised to 30 min; logged as "waiting for
  privileged calls"). A gateway crash still closes the stdio socket, so
  the server itself must finish a transaction it has started when its
  input ends (mcp-server-zypp: to be raised upstream).
- **The gateway's own update.** A package update through a privileged
  server that restarts `mcp-gateway.service` from its scriptlets would
  wait for itself. The package therefore does not restart the gateway on
  update (`%service_del_postun_without_restart`); the Cockpit page and
  the log say that a restart is pending.
- **Visible.** `mcp-gateway --check`, the servers list and the Cockpit
  page mark privileged servers; the control API refuses to stop a busy
  privileged instance (`409`).

**Backends with capabilities.** A server may need one right a sandbox
removes and nothing more: mcp-server-tukit calls tukitd, which answers
only callers holding `CAP_SYS_ADMIN` and does the work itself. Its
definition keeps the sandbox and names the capabilities
(`sandbox.capabilities: [CAP_SYS_ADMIN]`), which the instance keeps in
its bounding and ambient sets; nothing else of the sandbox changes. The
kernel checks a capability against the SELinux domain as well, so a
domain not granted `capability sys_admin` holds the capability (what a
peer reads from `/proc`) without being able to use it. Such a backend
is defined, like a privileged one, only in `/etc/mcp-gateway/servers.d`,
and counts as privileged for the policy (`resource.privileged`), the
kernel audit and the pool (`config.Backend.Elevated`); `GET /v1/servers`
lists its `capabilities`.

#### 5.7.2 Servers that speak HTTP

A definition with `url` (an `https://` endpoint, `http://` only to the
local host) instead of `command` stands for an MCP server that speaks
Streamable HTTP (decision D15). It is a backend like the others: the
same policy, approvals, obligations, audit, limits and instance pool.
Its `command` is the connector, `mcp-http-connector -url … -header …`,
which relays between the gateway's stdio and the server: each message
from the gateway is a `POST`; an answer comes as JSON or on an event
stream, which also carries the server's notifications and requests
about it; what the server sends outside a request comes on the `GET`
stream; a stream that breaks is resumed with `Last-Event-ID`; the
session ends with `DELETE` when the instance stops, and a session the
server ended (404) ends the instance. `initialize` is posted before
anything else, since its answer brings the session id.

A modern server (MCP 2026-07-28, §5.11) has none of this: no session,
no `GET` stream, no resumption. The connector tells a modern request by
the protocol version in its `_meta` and posts it with the headers that
version requires, computed from the body: `MCP-Protocol-Version`,
`Mcp-Method`, `Mcp-Name` (the tool or prompt name, the resource URI)
and `Mcp-Param-*` for the parameters a tool's schema marks with
`x-mcp-header`, values outside plain ASCII in the Base64 sentinel form.
It learns the schemas from the `tools/list` answers it relays, or lists
the tools itself before calling one it does not know, and after a
`HeaderMismatch` lists them again and retries once; tools whose
annotations are invalid are left out of `tools/list`, as the
specification asks. A modern server's HTTP error carries a JSON-RPC
error, which the connector relays as the answer (the gateway's probe
tells the versions from it); otherwise an HTTP error is answered as
before. The gateway's `notifications/cancelled` for a modern request
closes its stream, which is the cancellation over HTTP.

When the supervisor starts such an instance, it resolves the URL's host
(in the gateway, which may resolve names) and passes the addresses
(`-resolve host:port:address`); the unit gets `IPAddressDeny=any` and
`IPAddressAllow=` those addresses, and its domain `mcpsrv_http_t` may
connect to HTTP ports only (`mcpsrv_http_connect_any` for any port),
cannot resolve names and reads only the CA certificates besides what
every server domain may. Defaults for such a definition: `network:
true`, `confinement.selinux: mcpsrv_http_t` (`confinement.apparmor:
mcp-server-http`), `run_as: dynamic`. Headers may
name credentials (`${CREDENTIAL:name}`), which the connector reads from
`$CREDENTIALS_DIRECTORY`: they appear neither in the gateway nor on a
command line.

With `proxy` (an `https://` server only), the connector tunnels through
an HTTP proxy (`CONNECT`, with `proxy_headers`, whose credentials it
reads the same way); TLS still ends at the server, whose certificate it
verifies. The gateway then resolves the proxy's name instead of the
server's, and `IPAddressAllow=` holds the proxy's addresses; the domain
may also connect to proxy ports (`squid_port_t`, `http_cache_port_t`).
No proxy is taken from the environment.

#### 5.7.3 Signing in to servers for each principal

*Roadmap step 21 (0.12), decision D16.*

A server defined with `url` may need each principal to sign in to it
with their own account there (OAuth 2.1 with PKCE, as the MCP
authorization specification describes), instead of one secret for all
(`headers`). The definition says so with `sign_in`:

```yaml
name: tickets
url: https://mcp.tickets.example.com/mcp
sign_in:
  scopes: [tickets.read, tickets.write]  # default: what the server's metadata lists
  client_id: mcp-gateway                 # optional, see "Client identity"
  client_secret: tickets-oauth           # optional credential name (confidential client)
```

`sign_in` excludes an `Authorization` header in `headers` and needs the
HTTP listener (`http.listen`, `http.audience`), whose origin receives
the callback: the redirect URI is `<origin of http.audience>/oauth/callback`,
which must be reachable from the principals' browsers. `mcp-gateway
--check` refuses a definition with `sign_in` without it.

**Who talks to the authorization server.** As for the servers
themselves (D15), the gateway makes no outbound connection for signing
in. Each step that needs the network runs `mcp-oauth-helper` in a
transient unit like an instance: its own domain (`mcpsrv_oauth_t`), a
dynamic user, the sandbox, and `IPAddressAllow=` the addresses of the
one host the step talks to (resolved by the gateway, as for instances;
through the definition's `proxy` if it has one). It reads one request
from stdin and writes one answer to stdout (JSON), then exits; the client
secret, if any, reaches it as a credential. Steps:

1. *Discover* (talks to the server): the protected resource metadata
   (RFC 9728; the `resource_metadata` of the server's `401`, else
   `/.well-known/oauth-protected-resource` with the URL's path), whose
   first `authorization_servers` entry is the authorization server; then
   (talks to that) its metadata (RFC 8414, else OpenID Connect
   discovery). An authorization server without PKCE `S256`
   (`code_challenge_methods_supported`) is refused. The result is
   cached per server for an hour.
2. *Register* (talks to the authorization server; only without
   `client_id`, see below), once per server.
3. *Exchange* the authorization code for tokens, and *refresh* them
   (the token endpoint).
4. *Revoke* (RFC 7009, if the authorization server offers it), on sign
   out.

Every request names the server as the resource (RFC 8707 `resource`,
the definition's `url`), so tokens are bound to it.

**Client identity.** With `client_id` (registered with the
authorization server for the redirect URI above), the gateway uses it;
with `client_secret` it is a confidential client. Without, the gateway
uses a client ID metadata document if the authorization server supports
them (`client_id_metadata_document_supported`): the document is served
by the gateway at `<origin>/oauth/client.json` and its URL is the
client id. Else it registers dynamically (RFC 7591) if the
authorization server offers it, once per server, and keeps the result
in the token store. Else the definition is refused at the first sign-in
with an error naming `client_id`.

**Signing in.** A principal who has no token for the server sees, in
place of its tools, one tool `<server>__sign_in` ("Sign in to tickets
to use its tools"); such servers use `discovery: instance`, since what a
server lists may depend on the account. The tool is decided by policy
like the server's tools (`"tool": "sign_in"`; the shipped roles allow it
where they allow any tool of the server). A call of it, or of any of the
server's tools without a token, starts a sign-in:

- the gateway makes a *pending sign-in* with an id of 128 random bits
  (the OAuth `state`), a PKCE verifier, the principal and the server, valid
  for `sign_in.timeout` (default 10 min), kept in memory only;
- it builds the authorization URL (`response_type=code`, `client_id`,
  `redirect_uri`, `scope`, `state`, `code_challenge` with `S256`,
  `resource`) and sends it to the client as a URL-mode elicitation
  (`elicitation/create`, `mode: "url"`), the call waiting meanwhile, as
  for approvals (§5.6.1). A client without URL elicitations gets, at
  once, a tool error (and a `notifications/message`) with a link to the
  gateway, `<origin>/oauth/start/<state>`, which redirects to the
  authorization URL while the sign-in waits (step 22): the agent shows
  it, the principal opens it, and their next call goes on. Asking again
  before signing in gives the same link; opening it does not use it up
  (a chat program may preview it), the callback does. The sign-in also
  shows up for that principal on the Cockpit page and in `GET
  /v1/sign-ins`;
- the principal signs in at the authorization server, which redirects
  the browser to `/oauth/callback?code=…&state=…`; the gateway takes the
  pending sign-in by its `state` (once; an unknown, used or expired
  `state` gets an error page), runs the exchange, stores the tokens,
  answers with a page naming the server and principal it signed in for
  and saying to return to the agent, sends
  `notifications/elicitation/complete`, and tells the principal's
  sessions that the server's tools changed (`tools/list_changed`). A
  call of a server tool that waited goes on; a call of `sign_in`
  returns "signed in".

A declined elicitation, an error from the authorization server (its
`error` on the callback) or the timeout ends the sign-in, and the call
fails with the reason.

**Tokens.** The gateway keeps each principal's tokens per server in
`state_dir/tokens/tokens.json` (atomic writes, mode 0600), each entry
encrypted with AES-256-GCM under a key that only the gateway reads
(`state_dir/tokens/tokens.key`, made on first use, mode 0600; the
directory is `mcpgw_token_t`, which no other domain may read), the
server name and the principal's key
(transport, issuer, subject) as associated data, so that an entry cannot
be moved to another principal or server. The file holds, per entry, the
access token, the refresh token, the expiry, the granted scopes and the
time of the sign-in; the registration (dynamic clients) is kept the
same way.

**Tokens reach the connector as a credential.** Before starting the
principal's instance, the gateway makes sure the access token is valid
for at least five more minutes (else it refreshes it), writes it to
`/run/mcp-gateway/credentials/<unit>/access-token` (tmpfs, mode 0600,
`mcpgw_cred_run_t`, which systemd reads and no server domain may), and
starts the unit with `LoadCredential=sign-in:` that file, removing the
file once the unit runs; the connector sends `Authorization: Bearer
${CREDENTIAL:sign-in}`. The refresh token never leaves the gateway and
the helper.

**A running instance gets new tokens when asked** (step 22). The
instance outlives its access token: when the server answers `401`, the
connector writes a request `mcp-gateway/token` to its stdout, the pipe
to the gateway, with the refused token (`{"refused": …}`), and waits
(up to 150 s) for the answer on its stdin. The gateway takes the request
out of the instance's stream (it never reaches a client) and, under the
principal's refresh lock, refreshes the token if it is still the
refused one, or expires within five minutes, else answers with the
token another instance got meanwhile: `{"access_token", "expires_at"}`.
The connector sends the request that met the `401` again, once, with
the new token, also for its GET stream. If the gateway has none (the
refresh was refused, the principal signed out), it answers with an
error naming the refusal, and the connector exits (status 77) as before
a second `401` would make it: the principal signs in again. Units get
no `RuntimeMaxSec=` from the token's expiry, so the session with the
server and its resumable streams survive token changes. A client cannot
send `mcp-gateway/token` to an instance: the gateway answers unknown
client requests with "method not found" and drops unknown
notifications. A refresh that the authorization server refuses
(`invalid_grant`) deletes the tokens: the principal signs in again.

**Signing out and revoking.** `GET /v1/sign-ins` lists the caller's
sign-ins (server, since, expiry, scopes; never tokens), and an
administrator's all; `DELETE /v1/sign-ins/{server}` signs the caller out
(an administrator names the principal: `?principal=…`). Who may see and
end a principal's sign-in is policy, `data.mcp.approvals.manage_sign_in`,
with the approver rules (by default the principal themself and the
admin role). Signing out deletes the tokens, revokes them at the
authorization server if it offers that, and stops the principal's
instances of the server; the answer counts the sign-ins the
authorization server revoked (`revoked`), the others' tokens were only
deleted. Cockpit's Servers tab shows, per server with
`sign_in`, whether the user is signed in, with Sign out, and for
administrators all principals' sign-ins with Revoke.

**Tokens go with their definition** (step 22). Each entry records the
`url` it was signed in for (`resource`). When a reload removes a
definition with `sign_in`, removes its `sign_in`, or changes its `url`
(tokens are bound to it, RFC 8707), the gateway deletes the principals'
tokens for it at once, tells their sessions, and revokes the tokens in
the background with the previous definition (`mcp-sign-out` by
`mcp-gateway`, with the reason). At start it does the same for entries
whose server lost `sign_in` or whose `url` differs from the definition
(revoked with the recorded `url`); the tokens of a server that has no
definition any more are only deleted, as there is nothing to revoke
them with. Entries of 0.12 record no `url` and are kept. Discovered
metadata is cached per server and `url`, and dropped when the
definition changes.

**Audit.** `mcp-sign-in` (started, completed, failed, with the reason),
`mcp-sign-in-refresh` (each refresh, and refusals that delete tokens),
`mcp-sign-out` (by the principal, an administrator, or `mcp-gateway`
with the reason when the definition changed; revoked at the
authorization server or not): server, principal, scopes, never a token,
code or verifier.

**SELinux.** `mcpsrv_oauth_t` (the helper: HTTP ports, proxy ports, CA
certificates, its credentials; with `mcpsrv_http_connect_any` any port),
`mcpgw_token_t` (the gateway only),
`mcpgw_cred_run_t` (the gateway writes, `init_t` reads).

### 5.8 SELinux policy module (`mcp_gateway`)

Types:

| Type | Purpose |
|---|---|
| `mcpgw_t` / `mcpgw_exec_t` | gateway process / binary |
| `mcpgw_sock_t` | client unix socket |
| `mcpgw_ctl_sock_t` | internal control socket (Cockpit ↔ gateway) |
| `mcpopa_t` / `mcpopa_exec_t` | OPA sidecar |
| `mcpopa_sock_t` | OPA socket |
| `mcpgw_etc_t`, `mcpgw_var_lib_t`, `mcpgw_log_t` | config, state, logs |
| `mcpgw_cred_t` | backend secrets (`/etc/mcp-gateway/credentials`), read only by systemd |
| `mcpgw_signing_key_t` | policy bundle signing key on the host (`/etc/mcp-gateway/bundle/signing.pem`); `neverallow` for the gateway, OPA and backends |
| `mcpsrv_<name>_t` / `mcpsrv_<name>_exec_t` | per-backend domain / binary |
| `mcpsrv_generic_t` | fallback for backends without a dedicated type |
| `mcpsrv_exec_t` | `exec` (`mcp-server-exec`): commands an administrator allows, run as the calling user without network; reads system state, mounts and the rpm database |
| `mcpsrv_admin_t` | `gateway-admin` (`mcp-gateway-admin serve`, entered on `mcpsrv_admin_exec_t`): root without capabilities, reads configuration, state, journal, audit log and labels; under the same `neverallow`s as every backend |
| `mcp_port_t` | gateway HTTPS port |
| `mcp_metrics_port_t` | gateway metrics port (`metrics.listen`) |
| `mcp_opa_status_port_t` | OPA's status reports to the gateway (`policy.status_listen`, loopback) |

Key rules (sketch):

- `mcpgw_t` may: bind `mcp_port_t`, `mcp_metrics_port_t` and `mcp_opa_status_port_t`, create/listen on `mcpgw_sock_t`,
  `connectto` `mcpopa_t` via `mcpopa_sock_t`, talk to systemd over D-Bus,
  read `mcpgw_etc_t`, manage `mcpgw_var_lib_t`. It may **not** read user
  home directories or exec backends directly (systemd does).
- `init_t` (systemd) may transition to `mcpsrv_*_t` only on the
  corresponding `mcpsrv_*_exec_t` (or via explicit `SELinuxContext=`),
  constrained by a `typebounds`/`neverallow` set so that no backend domain
  gains more than `mcpsrv_generic_t` plus its declared extras.
- `mcpsrv_*_t` may **not** `connectto` `mcpgw_sock_t`, `mcpgw_ctl_sock_t`
  or `mcpopa_sock_t` (`neverallow`). Backends cannot talk to, or tamper
  with, the policy path.
- Per-backend extras via interfaces, e.g.
  `mcp_backend_home_rw(mcpsrv_fs_t)`, `mcp_backend_net(mcpsrv_git_t, http_port_t)`.
- `mcpopa_t`: read its bundles, listen on its socket; no network unless a
  remote bundle server is configured (boolean `mcpopa_can_network`, which
  also lets it report to the gateway's `mcp_opa_status_port_t`).

**MCS isolation per session** (sVirt-style): the supervisor allocates a
unique category pair per instance from `supervisor.mcs_range` (default
`c768.c1023`) and sets it in `SELinuxContext=`. Per-instance scratch
directories are labelled with the same pair. Two instances running as the
same Unix account (e.g. dynamic/service user for remote principals) thus
cannot access each other's processes or files.

**Coordination with libvirt and podman.** Both hand out random pairs as
well and know nothing about the gateway's. Type enforcement already keeps
`mcpsrv_*_t` apart from `svirt_t` and `container_t` and their files, so a
shared pair is not an access path by itself; coordination keeps MCS a
second, independent barrier:

- **libvirt** picks each machine's pair from the category range of its
  own daemon process (`virSecuritySELinuxMCSGetProcessRange` in
  `security_selinux.c`). The drop-ins in `/usr/share/mcp-gateway/mcs/`
  (`virtqemud.conf`, `libvirtd.conf`) start the daemon with
  `s0-s0:c0.c767`, so its machines never get a pair from the gateway's
  range. The gateway warns at start, and when such a daemon starts later,
  if a libvirt daemon's range overlaps its own.
- **podman** (go-selinux) picks from the whole range: go-selinux has
  `SetCategoryRange`, but podman (checked with v6.1.2) does not expose it,
  and it only avoids pairs of its own containers. With
  `supervisor.mcs_avoid: auto` (default) the gateway reads the contexts of
  running container and machine processes, skips their pairs when it
  allocates, and every 2 s stops an instance whose pair a container or
  machine started later holds too (logged and recorded as an
  `mcp-mcs-collision` audit event); its sessions get a new instance with a
  new pair on their next call. Containers given explicit levels
  (`--security-opt label=level:…`) should use categories below c768.

The policy lets the gateway read the process state of container, virtual
machine and libvirt domains only, not of all processes.

**Client label as policy input:** `SO_PEERSEC` delivers the client's
context; it is part of `input.principal.selinux`, allowing rules such as
"only `staff_t`/`unconfined_t` clients may use `db__*`" or "clients in a
sandbox domain get read-only tools". Client domains allowed to `connectto`
the socket are controlled by an interface `mcp_gateway_client(domain)`.

**Optional kernel-backed check:** a custom class
`mcp_tool { list call }` can be defined and checked via
`selinux_check_access(client_ctx, backend_ctx, "mcp_tool", "call")` as a
coarse, admin-controlled second opinion before OPA. This is off by default
and aimed at MLS-style deployments.

#### 5.8.1 AppArmor (SLES 15 SP7, D26)

On a host whose security module is AppArmor (SLES 15 SP7), profiles
take the place of the domains above; the gateway finds the module at
start (`internal/lsm`) and uses the entry of a definition's
`confinement` for it, ignoring the other.

| SELinux | AppArmor | Set by |
|---|---|---|
| `mcpgw_t` | `mcp-gateway` | its unit |
| `mcpopa_t` | `mcp-opa` | its unit |
| (root's domain; it writes `mcpopa_rbac_t`) | `mcp-policy-render` | its unit (#525) |
| `mcpsrv_<name>_t` (`confinement.selinux`) | `mcp-server-<name>` (`confinement.apparmor`, `^mcp-server-[a-z0-9-]{1,52}$`) | `AppArmorProfile=` on the instance's transient unit |
| `mcpsrv_generic_t` | `mcp-server-generic` | the default without `confinement.apparmor` |
| `mcpsrv_http_t`, `mcpsrv_oauth_t` | `mcp-server-http`, `mcp-server-oauth` | the default with `url:`; the sign-in helper's unit |
| booleans (`mcpgw_can_send_mail`) | includes under `/etc/apparmor.d/local/` | the administrator |

- **Loaded by the package, never by the gateway.** The profiles are in
  `mcp-gateway-apparmor` (`apparmor/`), loaded in `%post`; the gateway
  has no `CAP_MAC_ADMIN`, so it cannot change the host's confinement. A
  server whose profile is not loaded does not start, as one whose
  SELinux type is missing does not. Without the gateway's profiles at
  all, instances run in systemd's sandbox only, and privileged servers
  do not start unless `supervisor.allow_unconfined_privileged` says so
  (#523): no wall would be left between them and root. The gateway reads the loaded
  profiles from `/sys/kernel/security/apparmor/profiles`; where that
  list is root's only, its own label (`mcp-gateway (enforce)`) tells it
  that the package's profiles are in force.
- **What every server profile includes** (`abstractions/mcp-server`):
  its inherited stdio, its own process and the system's state, its
  credentials and private temporary directories, and `mcp-landlock`,
  which runs in the server's profile; denied, and logged (`audit deny`):
  the gateway's state and sockets (`/var/lib/mcp-gateway`,
  `/run/mcp-gateway`), as `neverallow` keeps them from every server
  domain. A kernel without AppArmor's af_unix mediation (SLES 15 SP7:
  no `network/af_unix` feature) refuses opening the sockets as files
  but not connecting to them; the gateway refuses those clients itself
  (see client labels, #601). `abstractions/mcp-server-etc` adds `/etc` read-only without
  the shadow files (every profile but `mcp-server-storage`'s);
  `abstractions/mcp-server-no-gateway-etc` denies the gateway's
  configuration (every profile but `mcp-server-exec`'s, which reads its
  commands in `exec.d` and denies the rest itself, and
  `mcp-server-admin`'s: gateway-admin, as `mcpsrv_admin_t`, reads the
  configuration without the credentials and the bundle's signing key,
  OPA's rendering of the role data and the logs, #568).
- **exec** runs each command in a child profile of its own, stacked on
  `mcp-server-exec` (`Pix -> &mcp-server-exec//<child>`): the server
  runs with `no_new_privs`, under which AppArmor refuses a plain
  transition to a child (#557), so the command is confined by both and
  the server's profile allows what it needs too. The profiles are
  defined beside the command's entry in `exec.d`, in
  `/etc/apparmor.d/local/mcp-server-exec`; a command without one is
  not executed (AppArmor denies the exec, and the server reports a
  refused command). The package ships child profiles for the commands
  of `examples.yaml`; `mcp-gateway-tools profile` drafts one for a
  command from a run in complain mode (#524).
- **Client labels:** `SO_PEERSEC` gives the client's profile and mode
  (`unconfined`, `/usr/bin/foo (enforce)`), which reaches the policy as
  `input.principal.security_label` with `module: apparmor`;
  `input.principal.selinux` is absent. A kernel without af_unix
  mediation gives no `SO_PEERSEC` (`ENOPROTOOPT`): the client's label
  then does not reach the policy. AppArmor can restrict only confined
  clients from the socket; the rest is the socket's mode 0660 and group
  `mcp-users`.
- **Servers refused on the sockets** (#601): where AppArmor confines
  the servers, both sockets (`mcp.sock`, the control socket) close a
  client whose label is a server's (`mcp-server-*`, also a stacked or
  child profile of one, profiling's and `exec apparmor -learn`'s
  temporary profiles), OPA's or the renderer's, and log it (`local
  client refused`). The label is the socket's (`SO_PEERSEC`), else the
  peer process's own: the gateway takes a pidfd of the `SO_PEERCRED`
  pid, reads `/proc/<pid>/attr/apparmor/current` and the real uid, and
  refuses unless the process is still alive (the pidfd not readable)
  and of the peer's uid, so that a reused pid of another account cannot
  lend its label; a label it cannot read is refused too. A server
  cannot step out of its profile before connecting: it runs with
  `no_new_privs`, as does everything it starts. Under SELinux the
  policy refuses these connections in the kernel.

What AppArmor does not give, and what takes its place:

- **No MCS.** Two principals' instances of one server share its
  profile. They are kept apart by their uids (`run_as: principal`,
  `DynamicUser`), the systemd sandbox (`PrivateTmp`, `ProtectHome`, a
  state directory per instance) and, for definitions with `landlock:`,
  by Landlock, which bounds each instance to its own trees; on such a
  host an instance of a definition with `landlock:` does not start
  without Landlock.
- **No port types.** The network of an instance of a `url:` server is
  per instance as on SELinux (`IPAddressDeny=any`, `IPAddressAllow=`
  its addresses, from systemd). Which ports it, the hosts of its
  sign-in and its proxy may use is checked by the gateway instead
  (`mcp-gateway --check`, at start and at every reload, and before each
  sign-in step): 80 and 443; for proxies also the ports of
  `squid_port_t` and `http_cache_port_t`; and `servers.http_ports` in
  `gateway.yaml`, which a definition cannot extend.
- **Landlock is to be turned on.** The SLES 15 SP7 kernel builds it, but
  a default installation boots with `security=apparmor`, which leaves
  it out of the modules the kernel runs; `lsm=lockdown,capability,
  landlock,apparmor,bpf` in its place runs both, with Landlock ABI 6
  (measured on SP7, #527). Chapter 2 says how; the doctor names the
  line for the host's list.
- **No Unix socket or D-Bus mediation** in the SP7 kernel (no `unix` or
  `dbus` feature) and in its dbus-daemon 1.12. Paths are still
  mediated: a server cannot write, so not connect to, the gateway's
  sockets. The systemd server's `dbus` rules are not enforced there:
  polkit decides what it may do.
- **No ioctl filtering.** `mcp-server-storage` is bounded to its
  capabilities, `/dev/sd*` and `/dev/nvme*` (and `DeviceAllow`), not to
  the ioctls it issues on them, as `mcpsrv_storage_t` is.

The doctor checks such a host with AppArmor's counterparts of its
SELinux checks (#522): the profiles loaded and enforcing, a child
profile for each exec command, and AppArmor's denials of the gateway's,
OPA's and the servers' profiles from the audit log.

`mcp-policy-render`, which renders the role data for OPA as root, has a
profile of its own (#525): the role data and the shipped policy read,
`/run/mcp-opa` written, the gateway's secrets and the bundle's signing
key denied, no network. `mcp-landlock` has none, by design: it
restricts itself and executes the server's program in the profile the
instance's unit put it in, the server's (`abstractions/mcp-server` lets
every server profile run it), so the server never runs outside that
profile; the gateway's own profile runs it in `mcp-server-generic` for
development mode's instances.

### 5.9 Audit

- Every enforced message produces a structured audit record (a JSON line
  with `"audit":true` on stderr, i.e. in the journal of
  `mcp-gateway.service`): session, principal, action, server, target,
  effect, reason, grant id, backend instance, `decision_id` and the
  arguments.
- Arguments are logged as `args_hmac`, an HMAC-SHA256 of their JSON
  encoding keyed with a per-installation key (`state_dir/audit.key`,
  created on first start, mode 0600), so digests can be compared with
  each other but not matched against guessed values without the key. The
  full values are logged only when the decision carries the obligation
  `audit: full`.
- Security-relevant events are also sent to the kernel audit subsystem as
  `AUDIT_TRUSTED_APP` records (`ausearch -m TRUSTED_APP`), next to the
  SELinux AVC records of the same host: denials (`op=mcp-decision`),
  approval decisions (`op=mcp-approval`, declines as `res=failed`), grant
  revocations (`op=mcp-grant-revoke`) and policy changes
  (`op=mcp-policy-change`). Values that are not plain tokens are
  hex-encoded, as auditd does for untrusted strings. This needs
  `CAP_AUDIT_WRITE` (granted by the unit as an ambient capability) and
  the SELinux permission `logging_send_audit_msgs`; `audit.kernel: auto`
  (default) uses it when available, `on` refuses to start without it.
- OPA logs every decision to its journal (`decision_logs.console`). The
  gateway puts a random `decision_id` into each policy input
  (`input.context.decision_id`) and into its audit record, which links
  the two. The mask policy `policy/mcp/log.rego` removes the arguments
  from OPA's log unless the decision asked for `audit: full`.

### 5.10 Cockpit integration

The gateway serves a small **control API** on
`/run/mcp-gateway/control.sock` (`mcpgw_ctl_sock_t`, same group as the MCP
socket), HTTP with JSON:

| Request | Meaning |
|---|---|
| `GET /v1/whoami` | the caller as the gateway sees them |
| `GET /v1/approvals`, `GET /v1/approvals/{id}` | pending approvals the caller may decide on |
| `POST /v1/approvals/{id}` `{"decision": "approve"\|"deny", "scope": "…"}` | decide |
| `GET /v1/grants`, `DELETE /v1/grants/{id}` | the caller's grants (all for admins); revoke |
| `GET /v1/servers` | the server registry (without command and environment) and the running instances the caller may manage |
| `DELETE /v1/instances/{id}` | stop an instance; its sessions get a new one on their next call |
| `GET /v1/tasks`, `POST /v1/tasks/{id}/cancel` | the agents' tasks the caller may manage (§5.11.6; the approver rules of instances); cancel one, as its agent would |
| `GET /v1/sessions`, `DELETE /v1/sessions/{id}` | the clients the caller may manage (step 34): sessions with client, the MCP version asked for and negotiated and a cap; agents of 2026-07-28 as last seen; end one, as if it had gone |
| `GET /v1/sign-ins`, `DELETE /v1/sign-ins/{server}` | sign-ins to servers with `sign_in` the caller may see (never tokens) and the caller's pending ones with their link; sign out (§5.7.3) |
| `GET /v1/policy` | policy mode (directories or bundle) and the active bundle revisions |
| `POST /v1/policy/whatif` | "what changes?": the decisions proposed role data would change (`data.mcp.whatif.changes`, for reviewers per `data.mcp.approvals.review_policy`) |
| `GET /v1/events` | server-sent events: the pending approvals the caller may decide on, then changes (§5.6.3) |

Callers are identified by the socket's peer credentials, so the API needs
no tokens: a Cockpit page reaches it with `cockpit.http({unix: …})` as the
logged-in user, who has authenticated to Cockpit, not to the agent.
Anything not the caller's is reported as not found. Who may see and stop
an instance is policy (`data.mcp.approvals.manage_instance`, the same
approver rules as for grants: by default the principal themself and the
admin role), and so is who may see and cancel a task
(`data.mcp.approvals.manage_task`, by default the same rules; a policy
without it decides by `manage_instance`), and who may see and end a client
(`data.mcp.approvals.manage_session`: the rules of every server of its
endpoint; a policy without it decides by `manage_instance` for those
servers).

The Cockpit page ships in this repository (`cockpit/mcp-gateway`,
installed to `/usr/share/cockpit/mcp-gateway`), with six tabs, each
showing one thing so that it fits the window (counts on Approvals,
Clients and Tasks tell what waits there):

- **Approvals:** pending approvals with their details and one button per
  offered scope plus Deny, and the grants list with Revoke. Approval links
  (`#/approvals/<id>`) highlight the request.
- **Servers:** the registry (SELinux domain, isolation, network, run as)
  and the running instances the user may manage, with their journal and
  Stop. Instances start on demand, so there is no Start. Reload and the
  self-check's summary sit above the servers.
- **Clients:** the clients (step 34) with the MCP version they speak,
  and End.
- **Tasks:** the agents' tasks (step 31) with their state, and Cancel.
- **Policy:** the policy mode and bundle revisions; role bindings (add or
  remove roles of users and groups), roles with their permissions (folded),
  approver rules, and the whole role data as JSON. Edits are validated
  (structure, bindings to unknown roles) and written to
  `/etc/mcp-gateway/policy/rbac/data.json` with Cockpit's administrative
  access; OPA reloads it by itself. With a signed bundle file and the
  signing key on the host, **Sign and apply** runs `mcp-policy-bundle`
  as root, which signs a new bundle with the revision
  `cockpit-<user>-<time>` (recorded in the gateway's policy change audit
  event) and restarts OPA. Without the key the page explains how to
  create one; with a bundle server, changes must go into the bundle
  published there.
- **Audit:** the gateway's audit records from the journal (`journalctl
  -u mcp-gateway.service`, which needs journal access), newest first,
  filtered by kind (denials, allowed calls, events) and text.

`cockpit/test/smoke.js` checks the page in headless Chrome against a stub
of `cockpit.js` (CI job `cockpit`). Policy tests (`opa test`) are not run
from the page: the Rego tests are not installed.

### 5.11 Protocol revision 2026-07-28

*Roadmap steps 24 and 25, decision D18 (accepted). Servers (step 24):
done. Agents (step 25): done; the client suite runs the TypeScript SDK 2.3,
the Python SDK 2.3 and mcp-go 1.1 on 2026-07-28 against the gateway.
Sources: the specification of 2026-07-28 (changelog, versioning,
Streamable HTTP, stdio, MRTR, subscriptions, discovery, caching) and
SEP-2575 (stateless MCP), SEP-2567 (sessionless MCP), SEP-2322 (MRTR),
SEP-2549 (TTLs), SEP-2243 (request headers).*

MCP 2026-07-28 removes the `initialize` handshake and protocol
sessions. Every request carries its protocol version and the client's
capabilities in `_meta` (`io.modelcontextprotocol/protocolVersion`,
`…/clientCapabilities`, optionally `…/clientInfo` and `…/logLevel`);
`server/discover` advertises versions and capabilities; servers no
longer send requests to clients, they answer a call with an
`InputRequiredResult` (`resultType: "input_required"`, `inputRequests`,
an opaque `requestState`) and the client retries the call with
`inputResponses` (multi round-trip requests, MRTR); change
notifications come on a `subscriptions/listen` stream; Streamable HTTP
loses the GET stream, `Mcp-Session-Id` and resumability, and gains
required `Mcp-Method`/`Mcp-Name` headers that must match the body. The
specification calls revisions with the handshake *legacy* (2025-11-25
and earlier) and the new ones *modern*; an implementation that speaks
both is *dual-era*.

Two facts decide the plan. A legacy client cannot use a modern-only
server (the specification's compatibility matrix: it fails), and the
gateway is a legacy client to its servers (it initializes them with
2025-06-18): as servers drop the handshake, the gateway loses
them. And agents keep speaking legacy for a while (Claude Code does
today) while others go modern (the Python SDK 2 and mcp-go 1.1 probe
`server/discover` first and fall back, roadmap step 15). So the
gateway becomes **dual-era on both sides**, and translates between the
eras where agent and server differ.

**Era per request.** Toward agents, a request whose `_meta` names a
modern version is served statelessly; an `initialize` opens a legacy
session as today, on the same endpoint (HTTP) or connection (unix
socket, where the stdio framing applies unchanged). Toward servers, the
gateway learns each definition's era when it starts an instance: on
stdio by probing `server/discover` and falling back to `initialize` on
any error that is not a modern one (the specification's rule), over
HTTP (the connector, §5.7.2) from a modern request's `400` body. The era
is kept per definition and probed again when the definition changes or
a probe assumption fails; legacy is kept only once `initialize`
worked, since a probe over HTTP also fails while a server is
unavailable, and a refused access token is the sign-in's error, not an
answer about the era.

**Version per client.** `agents.max_version` caps the version the
gateway speaks with an agent by the name in its `clientInfo` (step 26).
An agent capped below the modern version is answered as by a legacy
gateway: `server/discover` is unknown (`-32601`), other modern requests
get `UnsupportedProtocolVersion` naming the versions it may use, and
`initialize` agrees on the cap at most. The dual-era SDKs (TypeScript
2.3, Python 2.3, mcp-go 1.1) then fall back to the handshake. The name
is self-asserted, like `clientInfo` everywhere (§5.2): it chooses the
protocol, never what is allowed. As shipped, Kit is capped at
2025-11-25. For clients named in `agents.no_request_timeout` (Kit, as
shipped), a round of an approval or a sign-in waits until it is decided
instead of `approvals.retry_wait` (§5.11.2).

#### 5.11.1 Agents (modern)

- **HTTP.** Each request is a POST; the response is JSON or an SSE
  stream scoped to it (progress and log messages of that request only).
  The gateway checks, before anything else, the required headers
  against the body: `MCP-Protocol-Version` against `_meta`,
  `Mcp-Method` against `method`, `Mcp-Name` against `params.name` or
  `params.uri` (Base64 sentinel values decoded), and the
  `Mcp-Param-*` headers of tools whose schema marks parameters with
  `x-mcp-header` (the gateway knows the schemas from discovery). A
  mismatch or a missing header is `400` with `HeaderMismatch` (`-32020`):
  policy decides on the body, and a proxy in front must not be able to
  route or rate-limit by a header that says otherwise. A missing
  required `_meta` field is `-32602`; an unsupported version is `400`
  with `UnsupportedProtocolVersionError` (`-32022`) listing the versions
  the gateway speaks (modern and legacy). An unknown method is `404`
  with `-32601`. Closing a response stream cancels that request (no
  `notifications/cancelled`). The token's expiry does not: the response
  ends with an error saying the call goes on and its answer is withheld
  (logged), and the call runs to its end (D20, roadmap step 31 stage C);
  `subscriptions/listen` simply ends. `Mcp-Session-Id`, GET, DELETE and
  `Last-Event-ID` keep their meaning for legacy sessions only; on a
  modern request they are ignored. SSE responses carry
  `X-Accel-Buffering: no`; long-lived streams send comment keep-alives.
- **Unix socket** (`mcp-connect`, local agents): the same messages,
  newline-delimited; cancellation by `notifications/cancelled`.
- **Request sessions.** Each modern request is served in a session of
  its own for its duration (no session id, not counted as a session):
  its capabilities, client and log level come from its `_meta`, its
  instances are the principal's (also for `isolation: session`), and
  what a call needs of the server's tools (annotations for policy,
  declared arguments, `x-mcp-header` parameters) the gateway lists from
  the server (a shared discovery instance's cache where there is one).
- **Identity and policy input.** The principal comes from the token or
  the peer credentials of each request, as today. `input.context`
  gains `protocol_version`; `client_capabilities` and `client` come from
  the request's `_meta` (self-asserted, as `clientInfo` is today:
  convenience, never a boundary); `session_id` is absent.
- **`server/discover`** answers with the versions the gateway speaks,
  the capabilities the principal may use (as the `initialize` result
  does today: tools, prompts, resources, completions; logging while it
  is not removed), the gateway's `serverInfo`, and on a single-server
  endpoint the server's `instructions`; `cacheScope: "private"`.
- **Lists** are a function of the deployment and the principal, never
  of a connection (SEP-2567), which is what the gateway's filtering
  already does. Every list and `resources/read` result carries
  `cacheScope: "private"` (it is filtered per principal; a shared cache
  must not serve it to another) and `ttlMs`: for lists
  `http.list_ttl` (default 60 s), shortened to 0 for the next
  answer after a policy or definition change; for reads the server's
  own `ttlMs` (0 if it gives none). Aggregated lists are sorted by name
  (deterministic order, as the specification asks).
- **Subscriptions.** `subscriptions/listen` opens a stream for the kinds
  the client opts in to; the acknowledgement names the subset the
  gateway honours. Policy and definition changes go out as
  `toolsListChanged`, `promptsListChanged`, `resourcesListChanged` to
  the principal's open streams (the change events of §5.3, today sent
  to sessions), and so do the servers' own list changes (from a shared
  discovery instance, or the principal's). `resourceSubscriptions` are
  admitted only for URIs the principal may subscribe to
  (`resources.subscribe`, audited), and an update is delivered only while
  that still holds; the gateway subscribes at the server on the
  principal's instance (`subscriptions/listen` toward a modern server,
  counted per URI and undone with the stream; `resources/subscribe` on a
  legacy one, not undone, since the instance is the principal's and
  updates reach only the streams that subscribed). What comes before the
  acknowledgement waits for it. A stream ends without a response when the
  agent cancels it (closing it on HTTP, `notifications/cancelled` on the
  socket) or its token expires, and with the request's response when its
  server is removed from the definitions; on HTTP it sends comment
  keep-alives. Streams count against a per-principal limit (below).
- **Logging.** The level is per request (`…/logLevel`); log messages go
  only on that request's stream, and only if the request asked.
  `logging/setLevel` and its replay to new instances (§5.3) remain for
  legacy sessions.

#### 5.11.2 Approvals and sign-in as multi round-trip requests

Today a call that needs an approval waits, open, until someone decides
(§5.6.1), with progress to keep the client from giving up; clients give
up anyway (the TypeScript SDK after 60 s unless progress extends it).
MRTR removes the wait:

1. The first call is decided `ask`. The gateway answers at once with an
   `InputRequiredResult`: for the channels `form` and `url`, an
   `inputRequests` entry `approval` (`elicitation/create`, form or URL
   mode, as the dialog is built today), provided the request's
   capabilities declare that mode; otherwise the decision's `fallback`
   applies (`oob`, or deny). For `oob` it carries no `inputRequests`.
   Always with a `requestState` (below).
2. The client retries with `inputResponses.approval` (form: the choice
   and scope; URL: `accept` after the page). The gateway records the
   decision, as an answer on the approval page or in Cockpit is recorded
   today, decides again with the grant, and forwards the call.
3. A retry before anyone decided (URL, `oob`) waits up to
   `approvals.retry_wait` (default 25 s, below the clients' timeouts,
   with progress) and then answers another `InputRequiredResult` with
   only a `requestState`, which the client may retry at once. Each round
   trip stays shorter than any client timeout; the approval keeps its
   own expiry (`approvals.timeout`), after which the call is denied.
   For clients without a request timeout of their own, named in
   `agents.no_request_timeout` (Kit, as shipped), a round waits until
   the decision or the expiry instead: mcp-go 1.1 gives up after three
   rounds in a row that ask for nothing (step 26). Sign-in rounds wait
   alike.

Approvals in the inbox, push notices and approval pages are keyed by
the approval's id, carried in the `requestState`, not by a session.
Grant scopes are `once` (bound to this call's digest) and durations;
`session` is not offered to modern clients (there is no session), as it
is not offered today where the client cannot keep one. Signing in to a
server (§5.7.3) follows the same pattern: the sign-in link is a URL-mode
input request; the retry finds the token or asks again.

**The gateway's `requestState`.** The client must echo it unchanged;
the specification makes it attacker-controlled input and asks for
integrity, principal binding, expiry and request binding. The gateway's
is sealed with AEAD (a key held in memory, new at each start, so a
restart turns outstanding retries into an error the client answers by
calling again) and holds: the principal (transport, issuer, subject),
the endpoint, the method and a digest of the call's parameters
(without `_meta`, `inputResponses` and `requestState`), the approval
or pending sign-in id, the server's own `requestState` if any
(§5.11.4), and an expiry. A state that fails to open, belongs to
another principal or call, or has expired is refused (`-32602`); it is
never logged. Single use is enforced where it matters: an approval
answer is recorded once. A "once" grant that allowed the call travels
in the state for the call's later rounds (a sign-in, a server's input
requests), so that the approval is not asked again; a server's input
requests that policy refused are answered by the gateway, and its
answers travel in the state too. The state expires after 30 minutes.
An approval decided while no retry waited is kept as for a call that
went away (§5.6.1): the next retry finds its grant. An `oob` approval
has nothing to show the agent first, so its first round already waits.
For the clients' sake an `InputRequiredResult` always carries
`inputRequests` (empty if there is nothing to ask) and the method's own
result field, empty (`content`, `contents`, `messages`): mcp-go 1.1
refuses a result without the latter, the Python SDK 2.3 takes one with
it but without `inputRequests` for a final result.

#### 5.11.3 State that belonged to the session

| Today (legacy session) | Modern requests |
|---|---|
| Pseudonym vault per session (§6.3.1) | per principal and endpoint, with the same bound and an idle expiry (`pseudonymize.vault_idle`, default 1 h). Pseudonyms stay consistent across calls, which the model needs; the vault cannot live in `requestState`, which spans the round trips of one call only. |
| Grants `session` | not offered (above) |
| `isolation: session` instances | one instance per principal, as `isolation: principal`, which SEP-2567 names for gateways that bridged sessions to stdio processes ("route by authenticated principal"). Legacy sessions keep their own instances. The specification asks such servers to move their state to handles in tool arguments; for those that do not, `contexts: true` has the gateway make the handles (D22): an instance per context the agent opens. |
| Sessions per principal (D14) | in-flight requests and open subscription streams per principal: `limits.requests_per_principal`, `limits.streams_per_principal`; tasks (§5.11.6, in both eras): `limits.tasks_per_principal` |
| `logging/setLevel` | per-request `logLevel` |
| Replay of 256 events per stream | none: a broken stream loses its request, and the client issues it again |

#### 5.11.4 Translating between the eras

| Agent | Server | What the gateway does |
|---|---|---|
| modern | modern | Passes a server's `InputRequiredResult` on after policy has decided each input request as a request from the server is decided today (`client` permissions, `allow_sensitive`, pseudonymization of sampling messages). The server's `requestState` travels inside the gateway's; the retry goes to the principal's instance with the server's state restored. |
| modern | legacy | Calls pass as today. A request the legacy server sends while it runs a modern agent's call (`elicitation/create`, `sampling/createMessage`, `roots/list`) is refused: an elicitation is declined, the others get an error, each audited. The gateway does not park the server's request to turn it into an `InputRequiredResult` (decided: not worth the state it needs); such servers keep elicitation and sampling with legacy agents, and get them with modern agents once they speak 2026-07-28. |
| legacy | modern | The server answers `InputRequiredResult`. The gateway asks the agent over its session (the requests the server wants, decided by policy as above), retries the call at the server with `inputResponses` and the server's `requestState`, and the agent sees one call. An elicitation policy or the agent refuses is answered as declined; a refused sampling or roots request ends the call, since answers have no error form. At most 8 rounds per call. `inputResponses` and `requestState` an agent puts into its own request are removed: the answers are the gateway's to give, after policy. |
| legacy | legacy | as today |

#### 5.11.5 Servers (modern)

The gateway sends each request with `_meta`: the modern version, its
`clientInfo`, and as `clientCapabilities` what the agent of this request
declared and policy lets the server use (elicitation and each of its
modes, sampling, roots; decided without the arguments of a particular
request, which policy still decides on each), so a server asks only for
what the agent can give. Only the requests that may be answered with
`InputRequiredResult` (`tools/call`, `resources/read`, `prompts/get`)
carry them; others declare none; to a legacy server it
keeps declaring a fixed set at `initialize`. It opens
`subscriptions/listen` on an instance for the changes it relays, and
answers `UnsupportedProtocolVersionError` by choosing from the server's
list. The connector (§5.7.2) sends the required headers, computed from
the body as forwarded (after re-identification), including
`Mcp-Param-*` for the tool's `x-mcp-header` parameters. Instances stay
per principal; discovery instances (`discovery: shared`) fit the model
better than before, since lists may no longer depend on a connection.
Extensions are not passed through unless the gateway implements them:
it declares none to servers and strips unknown ones from what agents
declare. The MCP Apps extension (`io.modelcontextprotocol/ui`,
server-rendered HTML shown by the agent) does not pass the gateway
(decided for now: its content is not something policy and obligations
can judge). The tasks extension (`io.modelcontextprotocol/tasks`) the
gateway implements toward agents itself (§5.11.6); servers' own tasks
are not relayed.

#### 5.11.6 Tasks

The gateway offers agents tasks for `tools/call` (D20, roadmap step 31):
the agent gets a task id at once, and the gateway makes the call to the
server as for any other call, in a session of its own (the task
session) that ends neither with the agent's connection nor with its
token. Servers stay synchronous: none needs to support tasks, and a
server's own tasks are not relayed (the gateway does not ask for them).

| | Agents of 2025-11-25 | Agents of 2026-07-28 |
|---|---|---|
| Offered | capability `tasks` (`list`, `cancel`, `requests.tools.call`) at `initialize`; every tool listed with `execution.taskSupport: "optional"` (earlier versions are offered nothing) | extension `io.modelcontextprotocol/tasks` in `server/discover` (no `execution.taskSupport`, which 2026-07-28 removed) |
| Asked for | the `task` parameter of `tools/call` | the extension in the request's `clientCapabilities`: each `tools/call` of the request is a task |
| Answer | `CreateTaskResult` (`task`) | `resultType: "task"` with the task |
| Status | `tasks/get` | `tasks/get`, with `inputRequests`, `result` or `error` by status |
| Result | `tasks/result`: blocks until the task ended, asks the agent on its stream what the call asks of the client, and answers the result with `_meta["io.modelcontextprotocol/related-task"]` | in `tasks/get` once `completed` |
| Input | asked over `tasks/result` | `tasks/update` with `inputResponses` |
| Other | `tasks/list`, `tasks/cancel` | `tasks/cancel` |

A task belongs to its principal (issuer and subject, or the local user,
and the client certificate if any), not to a session: another session or
request of the same principal finds it, another principal does not
(`-32602`, as for an unknown task). What the call asks of the client (a
`form` or `url` approval, a server's elicitation, sampling or roots,
each decided as in any call) makes the task `input_required` until the
agent answers; out-of-band approvals leave it `working`. An approval for
a task offers no `session` scope, since the call may outlast the
session. Progress and log messages go to the session that started the
task while it lasts. A task keeps the result as the server gave it; one
larger than `tasks.max_result_bytes` (default 4 MiB) fails the task.
Each fetch is a delivery: policy decides again for the fetching
principal and the obligations of that decision apply (§6.2 `phase`,
roadmap step 31 stage B). A
result is kept for `tasks.retention` after the call ended (default 1 h,
reported to agents as the task's `ttl`), a principal has at most
`limits.tasks_per_principal` tasks (default 32), and none survives a
restart of the gateway (whose instances end with it). Cancelling a task
cancels its call as an agent's `notifications/cancelled` does. Task
sessions run in the gateway's own context: a stopping gateway drains
privileged calls first, then ends them. Recorded in the journal as
`mcp-task` (`event`: `created`, `delivered`, `cancelled`, `expired`
with `reason=result not fetched`; not in the kernel audit log). Each
change of a task's status or input requests is also sent (roadmap step
32): `notifications/tasks/status` to the sessions of 2025-11-25 that
started, listed or asked for the task, `notifications/tasks` (the
detailed task) on the `subscriptions/listen` streams of 2026-07-28
that ask for it in `notifications.taskIds`, accepted in the
acknowledgement for the principal's own tasks only; a result there
passes the delivery check for the stream's principal. Agents may still
poll, at the suggested 2 s.

**Errors and audit.** Error codes follow the request's era (a missing
resource is `-32602` for modern requests, `-32002` for legacy ones).
Decision records carry the protocol version; the round trips of one call
share the approval or decision id.

**Authorization.** As a resource server nothing changes: each request
carries its token, as today. As an OAuth client (the sign-in,
§5.7.3) the gateway validates `iss` in the authorization response
(RFC 9207) against the issuer of the metadata it signed in with, exact
string comparison, before it uses the code or shows an error from the
response; a server that announces `iss`
(`authorization_response_iss_parameter_supported`) must send it. It
sends `application_type: "web"` (`"native"` for a redirect URI on the
local host) when it registers dynamically and in its client ID metadata
document, and keeps registrations keyed by the
authorization server's issuer; client ID metadata documents, which the
specification now prefers to dynamic registration, the gateway already
serves.

#### 5.11.7 Idempotency keys

A client whose connection is cut while a `tools/call` runs cannot tell
whether the call ran (an agent behind a proxy that closes connections
at every token renewal; Custos R8). It may name the call with a key in
its `_meta`, `io.github.sdrahn.mcp-gateway/idempotencyKey` (1 to 128
printable ASCII characters), which the gateway takes out before
forwarding. Per principal and key the router keeps the call's outcome
in memory for `idempotency.window` (10 min) after it ended:

- The first call with a key runs as any other, but on a context that
  the client's connection ending or a cancellation does not end: the
  request waits for the call, keeping its instance, and the outcome is
  kept: the result, with its delivery (`deliver`, D20), or the error.
- A call with the same key and the same server, tool and arguments
  (compared as a digest of the arguments as decided) is not decided nor
  run again: it waits for the first if that runs, and gets its outcome,
  the result delivered as policy decides now for the principal as it is
  now. A pending approval stays the one approval.
- The key with another server, tool or arguments is refused (invalid
  params) and nothing runs. Without a key nothing changes.
- An answer that is not an outcome (a modern agent asked for input, a
  tool of the gateway's own) is not kept: the key may be used again. A
  result larger than `tasks.max_result_bytes` is not kept; a repeat is
  told the call ran. A principal keeps at most 1000 keys.

The audit shows one run as one decision and one `mcp-result`, both with
`idempotency_key`; each repeat is an event `mcp-repeat` (the key, the
first call's decision id, `answered`, `waiting` or `refused`).

### 5.12 Containers and Kubernetes (2.0)

*Status: implemented in 2.0 (D23, roadmap steps 46–48): container mode
(step 46), the Kubernetes launcher (step 47) and the console (step 48).
Several replicas (§5.12.5) are step 49, after 2.0 (D24, accepted;
done, #432);
servers discovered from labelled Services (§5.12.8) step 50 (D25,
accepted; done, #465).*

The gateway is built for a host: it starts instances as systemd units,
confines them with SELinux domains and MCS pairs, knows local clients by
their socket credentials, and writes to the kernel audit log. The same
gateway is wanted in front of the MCP servers of a Kubernetes cluster,
where none of that exists in the same form. Most of the gateway does not
depend on the host: the router, the HTTP listener with OAuth and mTLS,
the policy (OPA), approvals, obligations and pseudonymization, servers
that speak HTTP (§5.7.2) and the audit records themselves. What does
sits behind one interface, the launcher of instances
(`supervisor.Launcher`, `Start(ctx, backend, principal, id)`), and a few
startup checks. 2.0 carves out a container mode from that seam instead
of forking the gateway: one code base, the same configuration, policy
inputs and audit records on both levels.

#### 5.12.1 What depends on the host

| Part | On a host | In a container / Kubernetes |
|---|---|---|
| Starting instances | systemd transient units over D-Bus (`supervisor.Systemd`) | the container launcher (§5.12.2) or the Kubernetes launcher (§5.12.3) |
| Confining an instance | `DynamicUser`, `run_as: principal` or an account, the systemd sandbox, `DeviceAllow`, a SELinux domain per server and an MCS pair per instance, Landlock | step 1: none beyond the gateway's own pod (so only servers that speak HTTP); step 2: a pod per instance with its `securityContext`, a NetworkPolicy, seccomp and an MCS level (§5.12.3) |
| Local principals | the Unix socket, `SO_PEERCRED` / `SO_PEERSEC`, local accounts, polkit | none: every principal is remote (§5.12.4) |
| Audit | the journal and the kernel audit log (`TRUSTED_APP`) | the same records as JSON on the standard error, as on a host, for the cluster's log pipeline; no kernel audit (`audit.kernel: off`) |
| Approvers | Cockpit, the CLI on the host, the approval page, webhooks, mail | the approval page, `approvals --gateway`, webhooks and mail (D21): no Cockpit |
| State | `/var/lib/mcp-gateway` (grants, keys, clients, reviews); in memory: sessions, pending approvals, tasks, idempotency keys, contexts | a persistent volume, one replica; several replicas with the shared store in the Kubernetes API (§5.12.5, D24, step 49) |
| Configuration | `/usr/etc` and `/etc/mcp-gateway`, watched with inotify | the same files from ConfigMaps (role data, server definitions, `gateway.yaml`) and Secrets (TLS key, credentials) |

#### 5.12.2 Container mode (step 46)

A setting, `deployment: container` (default `host`), and an image: the
gateway, `mcp-http-connector` and OPA (a second container of the pod, as
the `mcp-opa` service is on a host).

- **Instances** start as child processes of the gateway (the existing
  exec launcher, which is no longer for development only in this mode):
  the connectors of servers that speak HTTP (§5.7.2). The servers
  themselves run as their own Deployments and Services, outside the
  gateway's pod. A definition with `command` (a stdio server) is never a
  child process in this mode: one would share the gateway's pod, its
  account and its secrets, which is no isolation at all. It is refused,
  unless the Kubernetes launcher (§5.12.3, step 47; `supervisor.mode:
  kubernetes`) runs it in a pod of its own.
- **What has no meaning here is refused, not ignored:** `run_as` other
  than the default, `confinement.selinux`, `privileged`, `sandbox.*`,
  `network_view`, `landlock`, `requires` with a host path, the Unix
  socket listener and local principals, polkit, Cockpit. `mcp-gateway
  --check` names each key it refuses and why.
  The control socket stays, inside the pod: the approval page and the
  url channel go through the broker it serves, and nothing outside the
  pod reaches it (approvers outside use `--gateway`, D21).
- **Principals** come from the HTTP listener only (§5.12.4); policy
  inputs are unchanged (`transport: http`), so the shipped policy and
  custom ones work as they are.
- **Audit:** the records go to the standard error as on a host (they
  are JSON already), which the container runtime collects; kernel audit
  is off (`audit.kernel: "on"` is refused). The doctor checks what applies to a container
  (the listener, OPA, the identity provider, the servers' URLs) and
  skips the host's (SELinux labels, units, polkit).
- **Packaging** (as built, #375): an OCI image built from the same
  sources as the RPMs on SUSE's BCI (`make image`,
  `packaging/container/Containerfile`, uid 10001, no writable root),
  and plain manifests for `kubectl apply -k` (`deploy/kubernetes`): a
  Deployment with one replica, the gateway, OPA from its own image and
  `mcp-policy-render` in one pod, the policy copied from the gateway's
  image by an init container, a Service for the listener, ConfigMaps
  and the TLS Secret, a PersistentVolumeClaim for the state; and a Helm
  chart of the same pod (`deploy/helm/mcp-gateway`), its values holding
  `gateway.yaml`, the servers and the role data, a checksum of
  `gateway.yaml` rolling the pod. The gateway's pod has a projected
  token of its own for the API server, with which it reads the cluster
  issuer's key set (`token_file`, sent to the issuer's origin only); the
  default token mount stays off.
- **Servers in the cluster:** plain `http://` to a cluster's Service
  names (`name.namespace.svc`, `….svc.cluster.local`) in container mode
  only, the traffic staying on the cluster's network; `https://`
  elsewhere, with a definition's `ca_file` for a private CA. Issuers
  take a `ca_file` too (the cluster's CA, for its API server), and a
  `token_file`.

#### 5.12.3 A Kubernetes launcher for stdio servers (step 47)

An instance (per principal, session or context, as now: §5.7, D22) is a
pod the gateway creates through the Kubernetes API, in a namespace of
its own, with a ServiceAccount allowed to create, watch and delete pods
there and nothing else.

- **stdio across the pod boundary:** the server's container runs a small
  shim, `mcp-stdio-bridge`, as its entrypoint: it starts the server and
  relays its stdio to the gateway over one Streamable HTTP or gRPC
  stream, authenticated with a token the gateway gave the pod (not
  `kubectl attach`, which needs more rights and loses messages on
  reconnects). The server needs no change, as on a host. The stream is
  plain HTTP on the pod network, guarded by that token and the
  instance's NetworkPolicy (only the gateway's pods reach the bridge):
  a cluster that must not carry the calls and their results in the
  clear needs a network that encrypts between nodes (a CNI with
  WireGuard or IPsec) (#413).
- **The sandbox, translated:** each systemd property of §5.7 maps to the
  pod: `NoNewPrivileges` to `allowPrivilegeEscalation: false`,
  `ProtectSystem=strict` to `readOnlyRootFilesystem`, `PrivateTmp` to an
  `emptyDir`, `CapabilityBoundingSet=` to `capabilities.drop: [ALL]`,
  `SystemCallFilter` to the
  `RuntimeDefault` seccomp profile, `MemoryMax` to a memory limit
  (`TasksMax` has no field in a pod: the nodes' `podPidsLimit` bounds
  it), `RuntimeMaxSec` to `activeDeadlineSeconds`, "no
  network" to a NetworkPolicy that denies all egress, `network: true` to
  one that allows it, `IPAddressAllow` of a connector to one naming the
  server's addresses. `run_as` becomes `runAsUser` / `runAsNonRoot`
  (`dynamic`: a high uid per instance), and the instance's MCS pair goes
  into `seLinuxOptions.level` where the nodes run SELinux, so that two
  instances of one image still cannot touch each other. A domain per
  server (`confinement.selinux`) needs the node's policy, which the cluster
  administrator owns: the launcher passes `seLinuxOptions.type` only
  where the definition names one and a setting allows it.
- **As built (part 1, #380):** `supervisor.InstancePod` turns a
  definition and its principal into the instance's Pod, NetworkPolicy and
  Secret (`internal/kube`: the API's objects, sent over its REST
  interface, without client-go), and its tests compare each with the
  systemd properties of the same definition. The pod runs as
  `runAsNonRoot` with a uid of its own (`InstanceUID`, from the instance's
  id), no ServiceAccount token, no service links, `restartPolicy: Never`
  (the pool restarts instances, with its backoff); an init container
  copies `mcp-stdio-bridge` from the gateway's image, so a server's
  image needs nothing of the gateway's. The NetworkPolicy lets only the
  gateway's pods reach the bridge's port. What a pod cannot give is
  refused with the reason (`config.Backend.PodProblems`), not dropped:
  `privileged`, `run_as` other than the principal or dynamic,
  `network_view`, `landlock`, `requires`, `sandbox.protect_home`,
  `read_write_paths`, `state_directory`, `read_devices`, and
  `sandbox.capabilities`: Kubernetes gives a container that does not run
  as root no ambient capabilities, so an added capability would reach
  its bounding set only, never the server (the design's
  `sandbox.capabilities` to `add` does not hold).
- **As built (part 2, #382):** `supervisor.mode: kubernetes` (container
  mode only, `supervisor.kubernetes`): `supervisor.Split` starts the
  connectors of servers that speak HTTP as child processes and stdio
  servers with `supervisor.Kubernetes`. It creates the pod, then its
  NetworkPolicy and its Secret, both owned by the pod (deleting the pod
  deletes them; the policy is in place before the pod can start, which
  waits for its Secret), waits until the pod runs (an image that does
  not pull fails at once), and dials its bridge. `mcp-stdio-bridge`
  answers one `GET /stdio` with the instance's token and `Upgrade:
  mcp-stdio`, starts the server, and relays; either side ending ends the
  other, and the pod. The Kubernetes API is spoken over REST
  (`internal/kube.Client`) with the pod's projected token, read anew
  for each request. At start the gateway deletes the pods of an earlier
  run. The bridge is a static binary in the gateway's image
  (`make image`).
- **As built (part 3, #384):** the manifests and the chart create the
  instances' namespace (`mcp-instances`, Pod Security `restricted`), a
  Role there for the gateway's ServiceAccount (pods: create, get, list,
  delete, deletecollection; Secrets and NetworkPolicies: create,
  delete), and set `supervisor.mode: kubernetes`. The kind job runs a
  stdio server in pods of its own: one per principal, each with a
  NetworkPolicy without egress (the server cannot reach another pod),
  owned by its pod, deleted after the idle timeout. Addresses on the
  nodes' host network, the API server's among them, are covered by a
  NetworkPolicy or not as the network plugin implements it (kind's
  kindnet does not); instances have no token for the API server either
  way.
- **Lifecycle:** the pool (idle timeout, limits per principal, restart
  backoff, stopping on session end) is the gateway's, as now; the
  launcher creates and deletes pods and reports a pod that ended. Image,
  resources and node selection come from the definition (new keys
  `image`, `resources`, `node_selector`, `tolerations`), checked as
  definitions are.
- **Credentials** (`credentials`) become a Secret mounted into the pod
  at `$CREDENTIALS_DIRECTORY`; `MCP_GATEWAY_PRINCIPAL` and the other
  environment variables are set as on a host.

#### 5.12.4 Principals in a cluster

There is no local client: every principal is remote, authenticated by
the HTTP listener (§5.1, §5.2) with a bearer token, or mTLS.

- **Agents in the cluster** present projected ServiceAccount tokens
  (their audience is what the pod asks for, a name such as
  `mcp-gateway`), validated against the cluster's OIDC issuer, which is
  configured as an issuer like any other. Their
  subject is `system:serviceaccount:<namespace>:<name>`; role data binds
  roles to those names, or to the groups the token carries.
- **People and outside agents** sign in with the organization's
  identity provider as on a host.
- **More than one issuer** (as built, #373): a cluster's agents and its
  people usually have different issuers, while a host gateway has one
  (`http.issuer`). `http.issuers` adds more, each with its own
  `audience` (any string), `jwks_url`, `groups_claim`, `scopes` (`[]`
  for none: ServiceAccount tokens carry no scope) and
  `local_user_claim` (never inherited from `http`). A token is validated
  by the issuer its `iss` names, with that issuer's keys only; an
  issuer not configured is refused. People sign in (the approval page,
  `--gateway`) with `http.issuer`, else the first of `http.issuers`;
  the protected resource metadata names them all. `iss` is already part
  of a principal and of its key (`principalKey`, grants, sign-ins), and
  `MCP_GATEWAY_PRINCIPAL` names it (§5.7); the instance key of §5.7
  takes it too now, which a single issuer made unnecessary.
- **Names in the role data:** bindings name subjects and groups, not
  issuers, so two issuers that name different people alike would meet
  there. An issuer's `subject_prefix` (`"k8s:"`, `"partner:"`) goes
  before its tokens' subjects and groups, so that role data binds
  `k8s:system:serviceaccount:agents:custos`; policy also sees `iss`.
- `local_user_claim` has no meaning (no local accounts) and is refused
  in container mode.

#### 5.12.5 State and replicas

The gateway keeps state that a second replica would not see: sessions
and their streams, pending approvals and their waiting calls, grants,
tasks, idempotency keys (§5.11.7), contexts, the pseudonym vaults.
2.0 runs **one replica**, with its files on a persistent volume, as a
host runs one gateway; a restart ends what lives in memory there as it
does on a host. That stays the default, and needs nothing of what
follows.

**Several replicas** (step 49, D24) serve more principals than
one pod can, and keep the gateway answering while one replica is
replaced or lost. They are for container mode only: a host runs one
gateway, as before.

*What the state is.* Sorted by who reaches it:

| State | Today | Reached by | With several replicas |
|---|---|---|---|
| Instances (stdio pipes, the bridge's stream, connectors) | the replica's processes and pods | the principal's calls | stay on the replica that started them: they cannot move |
| Legacy sessions, their streams and replay; request sessions of modern agents; subscription streams | memory | the principal's client | the owner replica (below) |
| Tasks, their results; idempotency outcomes; contexts | memory | the principal's agent | the owner replica |
| Pseudonym vaults; `rate_limit` counters (D11); `session` grants; the limits per principal; denials remembered for the next attempt | memory | decisions on the principal's calls | the owner replica |
| The MRTR `requestState` key (§5.11.2) | memory, new at each start | the principal's retries | stays per replica: a retry reaches the owner that sealed it |
| `duration` grants (`grants.json`), pending `url` and `oob` approvals (`pending.json`), notices (`notices.json`), reviews (`reviews.json`) | files in `state_dir` | approvers on any replica, the principal's calls | the shared store |
| Pending sign-ins (PKCE verifier, by `state`) | memory | the principal's browser, at the callback | the owner replica; the callback is forwarded there |
| Principals' upstream tokens (§5.7.3) and their key | encrypted files in `state_dir` | the principal's instances, the console | the shared store, encrypted as now; the key in a Secret |
| Clients seen (`clients.json`, D14) | a file | the console, `clients` | the shared store, last-seen written at most once a minute per client |
| The key of argument digests (`audit.key`) | a file | the audit | a Secret, the same for all replicas, so that digests compare |
| Local users seen (`principals.json`) | a file | approval mail to primary groups | not used in container mode (no local users) |

Most of it belongs to one principal and is used only by that
principal's calls. So the design does not share it: it **sends each
principal's requests to one replica**, its owner, and shares only what
other people reach: approvals, grants, notices, reviews, tokens and the
clients seen.

*Owners.* A replica that receives a request authenticates it (the token,
the client certificate) and looks up the principal's owner. If it is
another replica, it forwards the request there as it came, streams
included. If the principal has no owner, it takes the principal itself.
Ownership is a lease in the shared store (one per principal key, which
names the issuer, §5.12.4): renewed while the principal has instances,
sessions, tasks or idempotency outcomes, released after
`supervisor.idle_timeout` without them. A principal therefore stays where
its instances are, and a new replica takes new principals rather than
moving running ones; nothing rebalances by itself. Each replica holds a
lease of its own too, renewed every few seconds. A principal whose owner
lost that lease is taken by the next replica its requests reach, with
what a restart loses (its instances, sessions, running tasks, contexts,
idempotency outcomes, vault).

*Forwarding.* Between replicas on a peer listener of their own
(`replication.listen`, not exposed by the Service), with mTLS: the
replicas' certificate from a Secret, its CA trusted on that listener
only, and only a client certificate for the replicas' name
(`replication.peer_server_name`) accepted on it. The forwarded request keeps the client's `Authorization` header,
and the owner validates the token itself, so a replica cannot speak for
a principal it has no token of. It adds, as headers only a peer may
send, the client's certificate as the receiving replica verified it
(where mTLS is used), the client's address, and that it was forwarded
once (a forwarded request is never forwarded again: it fails if the
receiver is no longer the owner, and the client retries). Responses,
SSE streams included, pass through as they come. Sign-in callbacks
carry no token: their `state` names the replica that started the
sign-in, which the callback is forwarded to.

*The shared store* is the Kubernetes API, in the gateway's namespace:
Leases for the replicas and the owners, Secrets for the records
(approvals and reviews hold call arguments, tokens are tokens), each
written with its `resourceVersion` so that two replicas cannot both
decide one approval. Every replica watches them: an approval decided on
the replica where the approver happens to be wakes the call waiting on
the owner within the watch's delay; a grant revoked anywhere stops
counting at the owner the same way. A replica whose watch broke treats
grants as absent until it has listed them again (it asks instead of
allowing on stale data). The volume of this state is small and written
at the pace of people (decisions, sign-ins), which the API server
carries; what changes with every call stays in the owner's memory. The
gateway already speaks to the API server (the Kubernetes launcher), so
the store needs a Role, not a new service. It sits behind an interface,
so that another store (PostgreSQL) can be added if a cluster needs one.

*Instance pods* carry the label of the replica that started them. A
replica deletes its own at start (not every gateway's, as with one
replica), and the replicas delete the pods of a replica whose lease
expired.

*Approvals and notices* are made once, by the owner: mail, webhooks and
push are sent from there and not again by every replica. Inbox, the
approval page, `approvals --gateway` and the console read the store, on
any replica.

*The console and the control API* (§5.12.7) show the whole gateway: the
replica serving a view asks its peers for theirs (instances, sessions,
tasks) and merges them, naming each row's replica; an action (stopping
an instance, ending a session, cancelling a task) is forwarded to the
replica that holds it, and decided by policy there as now. The doctor
reports per replica.

*Ending a replica.* On `SIGTERM` a replica gives up its lease for new
principals: the requests of an owned principal without an open session
or a running task move at once (its instances end with the replica, as
they would after waiting); one with sessions or tasks stays until those
end or the pod's grace period runs out, then moves with what a restart
loses. The replica serves a few seconds at least, while the Service
drops it, and a replica whose forward finds the owner gone, or no
longer the owner, asks again and sends it to the new one: nothing ran
there, so the request is not run twice. A rolling update (a new pod
before an old one goes, one at a time) thus ends no more than a restart
of one replica does, and a client with short sessions sees nothing of
it.

*What stays per replica:* the configuration (each watches its own
mounts, and converges within the reload's delay), OPA (a sidecar of each
pod), metrics (each pod scraped), the audit (each replica writes its
records, with a field `replica`), and `limits.instances`, which bounds
each replica.

*What it does not give:* one principal's calls are not spread (an agent
with many parallel calls is served by one replica); a lost replica ends
what its principals had in memory, as a restart does today; instances
do not move between replicas.

#### 5.12.6 What stays out

- **Privileged servers** (§5.7.1) change a host as a whole: they stay on
  the host, behind a host gateway, which a cluster gateway may reach as
  a server that speaks HTTP.
- **Cockpit** is a host's console; in a cluster the gateway's own
  console takes its place (§5.12.7), next to webhooks and mail for
  approvers (D21) and `mcp-gateway-admin --gateway` for the command
  line.
- **Server setups** (`mcp-gateway-profile-*`) configure host services
  (systemd, firewalld, zypp): they stay host packages.

#### 5.12.7 Managing the gateway in a cluster (step 48)

On a host an administrator manages the gateway with `mcp-gateway-admin`
and the Cockpit page, both over the control socket, and edits the files
in `/etc/mcp-gateway`. In a cluster there is no shell on the host and no
Cockpit, and the files are the cluster's objects. Management splits in
two, by what Kubernetes already does well:

- **What the gateway is told (declared): Kubernetes.** `gateway.yaml`,
  the server definitions and the role data are ConfigMaps, the TLS key,
  client secrets and server credentials Secrets, kept in Git and applied
  with Helm, Kustomize or a GitOps tool. The gateway reloads them as it
  reloads its files (§12: the ConfigMap's `..data` swap), checks them as
  `mcp-gateway --check` does, and keeps the definitions it runs when a
  change is refused. Nothing in the gateway writes them: the console
  shows the configuration and its reload status but does not edit it,
  so the cluster's copy stays the one source and a change goes through
  the same review as any other change to the cluster. Keys that need a
  restart (`restart_needed`) are applied by rolling the Deployment (the
  chart puts a checksum of the ConfigMap into the pod template).
  Declaring servers as custom resources (an `MCPServer` kind, turned
  into definitions by a controller) can come later; files in a
  ConfigMap are what both levels share. Servers discovered from
  labelled Services (§5.12.8, D25) join them, the ConfigMap winning.
- **What the gateway does (operated): its console, the command line
  over `--gateway`, and the platform's probes and metrics.** Approvals,
  reviews, grants, sessions, instances, tasks and sign-ins live in the
  gateway, not in the cluster's objects, and are operated through the
  control API, as on a host.

**The console** is the approval page (§5.6, D21) grown into the
gateway's management page, served by the HTTPS listener at `/console/`
(the approval page stays at `/approvals/`), with the same sign-in
through the identity provider, the same session cookie, CSRF protection
and framing rules, and nothing an agent's token can open. It reaches
the browsers through the gateway's Service and an Ingress, a Route or a
Gateway API route (TLS passed through or re-encrypted to the listener).
It is not tied to Kubernetes: a host gateway with the HTTPS listener
serves it too, next to Cockpit.

- **Views:** the gateway's status (version, policy revision, reload
  status of `gateway.yaml` and the definitions, keys waiting for a
  restart); the servers with their definitions, refusals and
  instances; sessions and their history; tasks; sign-ins; approvals,
  grants, reviews and notices; the doctor's results; the audit records
  of an approval or a decision id.
- **Actions:** decide approvals and reviews, revoke grants, stop an
  instance, end a session, cancel a task, sign a principal out of a
  server, and the what-if of role data (§6: paste role data, see the
  decisions it would change) before the change goes to Git.
- **Who may do what** is policy, as for the control API: the same
  decisions of `data.mcp.approvals` (`allow`, `manage_grant`,
  `manage_instance`, `manage_task`, `manage_session`,
  `manage_sign_in`, `review_policy`) by the approver rules of
  `data.mcp.rbac.approvers`, per server. A signed-in operator without a
  local account matches the rules `remote-user:<sub>` and
  `remote-group:<group>` (a group of the token's groups claim), so the
  role data names a cluster's operators as it names its approvers;
  without such a rule one sees and does only what is one's own. Every
  action is audited with `via=console`, as decisions on the page are
  with `via=page`.
- **One API:** the console calls the control API's routes over the
  listener (below `/console/api/v1/`, as the page does below
  `/approvals/api/v1/`), the routes `mcp-gateway-admin --gateway` uses;
  the console, the command line and the Cockpit page stay three faces of
  one interface, and nothing is managed only in one of them. As built
  (#388): the approval page serves `/console/api/v1/<route>` as the
  control API's `/v1/<route>` (`control.WithCaller`), signed in by the
  page's session cookie (with `X-CSRF-Token` and the page's origin for
  anything but `GET`; `GET /console/api/v1/session` gives the token) or
  by the device client's ID token as the bearer token; the caller is the
  page's remote approver, never root and asked for no local password;
  `via` is `console` (`remote-cli` with a bearer token) whatever the
  request names, and every change adds an `mcp-console-action` record.
  The pages (#390): `/console/` (status), `servers`, `sessions`,
  `tasks`, `sign-ins`, `policy` (with the what-if), rendered on the
  gateway without scripts in the approval page's layout, each reading
  and acting through the control API's routes as the signed-in caller;
  approvals, grants and reviews stay on `/approvals/`, linked from the
  console's tabs.
- **The doctor in the gateway:** in container mode the checks that apply
  (the listener and its certificate, OPA, the identity providers, the
  servers' URLs, the state volume) run in the gateway itself, on start,
  on reload and on demand, so the console and `mcp-gateway-admin
  doctor --gateway` show them; on a host the doctor stays a command.
  As built (#391): `cmd/mcp-gateway/selfcheck.go` runs, in container
  mode, the configuration's reload state, OPA's decision, `doctor.TLS`,
  each issuer's key set (`authn.OAuth.CheckIssuers`, as validation
  fetches it), the approval page's client, the webhooks (on request
  only: a ping to the receiver), a TCP
  connection to each URL server (or its proxy), a write to the state
  volume and the launcher's list of pods (`Kubernetes.Check`): at the
  start, after each reload and on `POST /v1/doctor`, logging failures
  and warnings; `GET /v1/doctor` answers the last run, for root and
  `review_policy`. The console's Doctor page and `mcp-gateway-admin
  doctor --gateway URL` show it; the plain doctor with a configuration
  of container mode asks the control socket.

**The platform's side:**

- **Probes:** `/healthz` (the process serves) and `/readyz` (OPA answers
  and the definitions are loaded) on the metrics listener, for the
  liveness and readiness probes; a refused reload does not make the pod
  unready (it keeps serving what it ran), but shows in the console, the
  metrics and the logs. As built (#386): `/readyz` asks OPA's own
  `/health` (the definitions are loaded before the gateway listens at
  all); the manifests and the chart listen on `:9464`, probe there, and
  name the Service's `metrics` port; the chart's `serviceMonitor`.
- **Metrics** on the metrics listener, scraped by Prometheus (the chart
  can add a ServiceMonitor); **logs and audit records** on the standard
  error, for the cluster's log pipeline.
- **The command line in the pod:** `kubectl exec deploy/mcp-gateway --
  mcp-gateway-admin …` reaches the control socket as on a host, as the
  gateway's account: for an operator with exec rights on the
  namespace, an emergency path, not the daily one.

#### 5.12.8 Servers discovered in the cluster (step 50, D25, accepted)

A cluster gateway serves the servers of its `mcp-gateway-servers`
ConfigMap (§5.12.7). In a cluster where teams run their own MCP servers,
each new one then needs a change to the gateway's ConfigMap, made by
whoever owns the gateway. With discovery, a team marks its server's
Service, and the gateway serves it without that change. The ConfigMap
stays the one source of what the gateway serves on purpose: a definition
there overrides or masks a discovered one, and discovery grants no
access.

*What is discovered.* Services, in namespaces the gateway's
configuration names and in no other, that carry a label:

```yaml
# gateway.yaml
server_discovery:
  namespaces:
    - namespace: team-a
      prefix: team-a-        # discovered servers are named team-a-<name>
    - namespace: mcp-servers # prefix: mcp-servers- by default
  selector: mcp-gateway.io/server=true   # the default
```

```yaml
# a team's Service, in team-a
apiVersion: v1
kind: Service
metadata:
  name: tickets
  namespace: team-a
  labels: {mcp-gateway.io/server: "true"}
  annotations:
    mcp-gateway.io/name: tickets     # default: the Service's name
    mcp-gateway.io/port: mcp         # a port's name or number; default: the port named mcp, else the only one
    mcp-gateway.io/path: /mcp        # the default
spec: ...
```

The Service becomes a definition of a server that speaks HTTP, named
`team-a-tickets`, with `url: http://tickets.team-a.svc:<port>/mcp`
(plain HTTP to a cluster Service, as container mode allows, §5.12.2),
and nothing else: its other keys have their defaults. The annotations
set the name, the port and the path, and no other key, because the
Service's owner writes them: keys that carry credentials, widen what the
server reaches or change how the gateway trusts it (`credentials`,
`headers`, `sign_in`, `proxy`, `ca_file`, `isolation`, a URL to
elsewhere) come from the ConfigMap only. A team that needs them asks for
a definition there, which then replaces the discovered one.

*How.* The gateway lists and watches the Services of each namespace
(the API's watch, as the shared store does, §5.12.5), with a Role in
each that allows get, list and watch of Services and nothing else; no
ClusterRole, and no namespace the configuration does not name. The
definitions found join the vendor and the administrator's files in the
reload of server definitions (step 18): checked as any definition, put
in force as a reload puts them, so that a Service added, changed or
deleted adds, changes or removes its server as a changed file does,
instances and sessions included. A definition in the ConfigMap with the
same name wins, and masks the discovered one, as an administrator's file
masks a vendor file (an empty file masks it without replacing it). Two
Services that would give one name, or a Service whose definition fails
its checks, give no server; the doctor names them.

*No access by discovery.* A discovered server is in the policy's input
as discovered (`input.resource.discovered`, with its namespace and
Service). In the shipped policy, a permission whose `server` is a glob
does not match a discovered server unless it says so
(`discovered: true`): the default role data's `viewer`, which may list,
read and get on `'*'`, does not reach a team's server by that, and
neither does any custom role written before discovery existed. A
permission that names the server, or a glob with `discovered: true`
(`{server: 'team-a-*', discovered: true, tool: '*'}`), grants it; a
deny matches it without `discovered`, so the administrator's guards
(`{server: '*', tool: 'delete_*', effect: deny}`) hold for it. The
prefix keeps a Service from taking a name role data already grants (a
team cannot call its Service `git`), and no namespace's prefix may start
another's, so a namespace cannot take another's names (`team-` would
reach `team-a-tickets`). Approval rules, obligations and
audit apply as to any server.

*Seen as such.* The console's Servers view, `mcp-gateway-admin servers`
and the doctor show a discovered server with its namespace and Service;
the audit records a server discovered, changed and gone
(`mcp-server-discovered`, with the Service and the server's URL).

*What stays out.* Stdio servers (a Service is a network endpoint); a
Service of another kind than ClusterIP; a cluster-wide watch.

## 6. Policy model

### 6.1 Packages

```
policy/
  mcp/authz.rego          # main decision: data.mcp.authz.decision
  mcp/filter.rego         # batch visibility for */list
  mcp/elicitation.rego    # rules for backend-initiated elicitation
  mcp/lib/*.rego          # helpers (arg matching, time windows)
  mcp/*_test.rego         # policy tests (opa test)
  mcp/log.rego            # masking for OPA's decision log
  mcp/rbac/data.json      # data.mcp.rbac: roles, permissions, bindings, approvers
                          # (installed as /etc/mcp-gateway/policy/rbac/data.json)
```

Everything the gateway uses lives below `data.mcp`, so the policy can
share an OPA with other policies (D8): `mcp-opa.service` loads the
administrator's data files with the prefix `mcp:` (`rbac/data.json` is
`data.mcp.rbac`), sets `decision_logs.mask_decision` to `/mcp/log/mask`
instead of OPA's default `/system/log/mask`, and bundles from
`mcp-policy-bundle` declare the single root `mcp`.

### 6.2 Input document

```json
{
  "version": 1,
  "principal": { "...": "see §5.2" },
  "action": "tools.call",
  "resource": {
    "server": "fs",
    "kind": "tool",
    "name": "write_file",
    "annotations": { "destructiveHint": true, "readOnlyHint": false }
  },
  "args": { "path": "/home/alice/project/x.txt", "content": "…" },
  "grants": [ { "...": "see §5.6.1" } ],
  "context": {
    "time": "2026-09-27T14:03:11Z",
    "transport": "unix",
    "request_id": "42",
    "decision_id": "5f0c…",
    "client_capabilities": { "elicitation": { "form": {}, "url": {} } }
  }
}
```

`principal.scopes` holds a remote principal's token scopes; the shipped
policy uses them only as a ceiling (§6.7).

`resource.sign_in` is `true` for the tool `sign_in` the gateway offers
in place of a server's tools until the principal signed in to it
(§5.7.3).

`resource.context` is `true` for the tools `gateway_new_context` and
`gateway_end_context` the gateway offers modern agents for a server with
contexts (D22).

`phase` is `"delivery"` when policy decides whether a call's result goes
to the principal (D20, roadmap step 31): the call's input, with the
principal as it is then and the arguments as forwarded; absent when the
call itself is decided. A new field within input version 1.

`version` is the version of the input documents (D10); the OPA client
adds it to the input of every query, also the filter's and the approver
rules'.

Tool annotations are taken from the backend's `tools/list` and are
**untrusted hints**; policy may use them for defaults (e.g. destructive ⇒
ask) but never to grant access.

### 6.3 Decision document

`data.mcp.authz.decision`:

```json
{
  "version": 1,
  "effect": "allow | deny | ask",
  "reason": "human-readable, safe to show to the client",
  "ask": {
    "channel": "url | form | oob",
    "prompt": "Allow alice to write /home/alice/project/x.txt?",
    "scopes": ["once", "session", "8h"],
    "fallback": "oob | deny"
  },
  "obligations": {
    "redact_output": ["(?i)password=\\S+"],
    "max_output_bytes": 1048576,
    "rate_limit": ["30/m"],
    "arg_constraints": { "path": ["^/home/alice/"] },
    "audit": "digest | full",
    "pseudonymize": {
      "detect": ["email", "iban", "credit_card", "phone", "ipv4", "ipv6"],
      "patterns": { "customer": "CUST-[0-9]{6}" },
      "fields": { "name": "person" }
    },
    "reidentify": ["customer"]
  }
}
```

`version` is optional; a decision naming a version other than the one
the gateway enforces is invalid and denies (D10).

Obligations, as the gateway enforces them:

| Obligation | Effect |
|---|---|
| `redact_output` | regular expressions; matches in every string of the result are replaced with `[redacted]` |
| `max_output_bytes` | results larger than this (after redaction) are withheld; the call returns an error |
| `rate_limit` | `N/s`, `N/m` or `N/h`, one or a list; each counts calls per principal, action and target; exceeding denies |
| `arg_constraints` | per argument, regular expressions that must all match; a missing or non-string argument fails |
| `audit` | `full` logs the arguments verbatim instead of a digest |
| `pseudonymize` | values found by built-in detectors, named patterns or JSON field rules are replaced by per-session pseudonyms (`[EMAIL_1]`) in results and in sampling requests to the client's model (§6.3.1) |
| `reidentify` | argument names in which the session's pseudonyms are replaced by the original values before forwarding; OPA is asked again with the real arguments, and that decision must allow |

A malformed obligation (bad regex, bad rate, unknown detector) makes the
whole decision invalid, which fails closed. The shipped policy takes
obligations from the matching permissions' `obligations` objects and
merges them. Redactions, rate limits, argument constraints, detectors,
patterns, field rules and arguments to re-identify add up, the smallest
output limit wins, and `full` audit wins.

#### 6.3.1 Pseudonymization

Customers who use external models want their internal data to stay
inside. The gateway sees everything MCP servers return, so it can replace
personal or confidential values before the agent (and with it the model
provider) sees them.

- **Reversible and consistent.** Each MCP session has a vault (in memory,
  `internal/pseudo`) mapping values to tokens of the form
  `[<CLASS>_<n>]`. The same value always gets the same token within the
  session, so the model can relate records and refer to them. The vault
  ends with the session and is never persisted; its size is bounded
  (10,000 values, then values are replaced irreversibly).
- **Deterministic detection.** Field rules (JSON keys, also inside JSON
  returned as text), validated detectors (e-mail, IBAN with checksum,
  payment cards with Luhn check, international phone numbers, IP
  addresses) and named regular expressions. Statistical recognition of
  names in free text (e.g. Presidio as a confined sidecar) is left open;
  it would be another detector behind the same obligation.
- **Controlled re-identification.** Only arguments named by `reidentify`
  are translated back, and only with this session's tokens. Because any
  re-identifying tool can turn a token back into its value, the gateway
  asks OPA again with the arguments as forwarded, so that `args`
  conditions and approvals see real values.
- **Scope.** Results of calls, prompts, resource reads and completions,
  and `sampling/createMessage` requests from backends (which go to the
  client's model). Not covered: lists, notifications, what the user types
  and tools outside the gateway. Approvals show the arguments with tokens;
  the model's answer contains tokens, which the gateway cannot translate
  for the user since it never sees the answer.
- **Audit.** `mcp-pseudonymize` journal events with classes and counts,
  never values; `reidentified` counts on decision records.

Pseudonymized data remains personal data under the GDPR (Art. 4(5)): the
feature reduces risk, it does not replace agreements with the model
provider. Policy can combine it with client identity (e.g. client
certificates of agent hosts that use an internal model) to pseudonymize
only for external models.

`data.mcp.filter.visible` returns, for a principal and a list of
resources, the subset to show — one OPA query per `*/list`, not one per
item. Each item is decided as if it were used (`decision` with
`"discovery": true`); the parts that depend on the principal only (its
roles and permissions, the role definitions, the ceilings of token
scopes, and per server the permissions naming it) are worked out once
per query and given to every item's decision (1.7; before, OPA worked
them out again for each item, as `with` starts afresh, which made a
listing of 60 tools take half a second on a Raspberry Pi 4). For the visible tools, `data.mcp.filter.hints` returns what the
principal's matching permissions say about calling them (the approval
channel; the `args` constraints, expanded, when every covering
permission has some), which the gateway adds to the tools' descriptions
(roadmap step 29). Advice for the agent only: every call is decided.

On the aggregated endpoint the gateway has one tool of its own,
`gateway_capabilities` (one underscore: no `<server>__<tool>` name can
equal it). Policy decides on it as on any tool, as the resource
`{server: "mcp-gateway", kind: "tool", name: "capabilities", builtin:
true}`; the shipped `mcp/builtin.rego` covers it for principals holding
a permission that is not a deny and needs no approval. It returns the
principal's servers (from the filtered `tools/list`), each with its
instructions (from shared discovery, or from the principal's own
instance for a server without it or whose command names the principal:
`${HOME}`, `${USER}`) and its tools with their
descriptions and hints, and where the gateway's own files are. The
instructions of an aggregated session point to it; they stay a fixed
text, so that connecting asks neither servers nor policy.

### 6.4 RBAC data

A permission names a backend (`server` glob) and exactly one target: a
`tool`, `prompt` or `resource` (URI) glob, or `client` for requests a
backend sends to the client (`roots/list`, `sampling/createMessage`,
`elicitation/create`). Globs have no separators (`*` matches `/`) and may
use `${sub}` and `${home}`. Optional fields: `effect: "deny"` (explicit
deny, wins over everything), `require_approval`, `approval_channel`,
`args` (regular expressions per tool/prompt argument, deciding whether the
permission applies), `require_client_cert` (applies only to remote
clients with a verified TLS client certificate, §5.1; ignored for explicit
denies, which always apply), `obligations` (§6.3, conditions on an allowed call),
and for `client` permissions `allow_sensitive` (backend elicitations that
look like they ask for secrets, §5.6.2).

An optional `version` (1) names the format of the role data (D10).

`approvers` maps a server name, or `default`, to the rules for who may
decide on that server's approvals and manage its grants: `self`,
`role:<role>`, `group:<group>`, `user:<user>` (§5.6.1). Without it, only
`self` applies.

Server setup packages (roadmap step 10) ship roles for their server in
`data.mcp.profiles.<setup>.roles`. The policy merges them below the roles
of `data.mcp.rbac`: a role of the same name there replaces the shipped
one. Bindings and approvers come from `data.mcp.rbac` only, so installing
a setup grants nothing by itself.

Completions follow their target: a prompt's like `prompts.get`; a resource
template's (and its visibility in `resources/templates/list`) wherever the
principal may read some resource of that backend.

```json
{
  "roles": {
    "viewer":    { "permissions": [ { "server": "*", "tool": "read_*" },
                                    { "server": "*", "prompt": "*" } ] },
    "developer": { "permissions": [
        { "server": "git", "tool": "*" },
        { "server": "fs",  "tool": "read_*" },
        { "server": "fs",  "resource": "file://${home}/*" },
        { "server": "fs",  "tool": "write_file", "require_approval": true,
          "args": { "path": "^${home}/" } },
        { "server": "fs",  "tool": "delete_*", "effect": "deny" } ] },
    "admin":     { "permissions": [ { "server": "*", "tool": "*" },
                                    { "server": "*", "resource": "*" },
                                    { "server": "*", "prompt": "*" },
                                    { "server": "*", "client": "*" } ] }
  },
  "bindings": {
    "groups": { "dev": ["developer"], "wheel": ["admin"] },
    "users":  { "bob": ["viewer"] }
  },
  "approvers": { "default": ["self", "role:admin"] }
}
```

### 6.5 Example rule

```rego
package mcp.authz

import rego.v1

default decision := {"effect": "deny", "reason": "no matching permission"}

perms contains p if {
	some role in data.mcp.roles_of[input.principal.sub]
	some p in data.mcp.rbac.roles[role].permissions
}

matches(p) if {
	glob.match(p.server, [], input.resource.server)
	glob.match(p.tool, [], input.resource.name)
	args_ok(p)
}

decision := {"effect": "allow"} if {
	some p in perms
	matches(p)
	not p.require_approval
}

decision := {
	"effect": "ask",
	"ask": {
		"channel": "url",
		"prompt": sprintf("Allow %s to call %s/%s?", [input.principal.sub, input.resource.server, input.resource.name]),
		"scopes": ["once", "session"],
		"fallback": "deny",
	},
} if {
	some p in perms
	matches(p)
	p.require_approval
	not granted
}

decision := {"effect": "allow"} if {
	some p in perms
	matches(p)
	p.require_approval
	granted
}

granted if {
	some g in input.grants
	g.server == input.resource.server
	g.tool == input.resource.name
	time.parse_rfc3339_ns(g.expires) > time.now_ns()
}
```

(Simplified. The shipped policy, `policy/mcp/authz.rego`, handles all
target kinds, explicit denies and precedence: deny > allow > allow with
grant > ask > default deny.)

### 6.6 Policy lifecycle

- Rego logic lives in git with `opa test` and `opa check --strict` in CI.
- RBAC data may be edited through Cockpit; with signed bundles, edits
  take effect with a new bundle revision (`mcp-policy-bundle`), keeping
  git as source of truth for logic.
- Bundle activation is atomic; the gateway notices the change (§5.3,
  item 6), emits `list_changed` notifications and records a
  `mcp-policy-change` audit event.

### 6.7 Token scopes as a ceiling

*Roadmap step 23 (0.15), decision D17 (accepted 2026-10-06). Not
implemented yet.*

An OAuth scope says what a client may do on the user's behalf: the
client asks for it, the user consents, the authorization server grants
it, often by the client's configuration rather than the user's (a
Keycloak client scope assigned to a client is granted to each of its
users unless role scope mappings restrict it). A scope is a delegation,
not an entitlement. So scopes never grant a role; who the principal is
and which roles they hold stays with `sub`, the groups claim and the
bindings (§5.2, §6.4). What scopes may do is narrow: an administrator's
automation agent gets a token with `mcp:read` and may list and read,
not change anything, although its user could.

**Input.** `input.principal.scopes`: the token's scopes (`scope`, else
`scp`), for remote principals only. Local principals and principals of
`mcp-connect` have no token and no scopes. A new optional key: the input
stays version 1 (D10). Custom policy can use it at once.

**Role data.** An optional `scopes` object maps a scope to a ceiling:

```json
{
  "scopes": {
    "mcp:read":  { "roles": ["viewer"] },
    "mcp:fs":    { "permissions": [ { "server": "fs", "tool": "*" },
                                    { "server": "fs", "resource": "*" } ] },
    "mcp:admin": { "unlimited": true },
    "default":   { "unlimited": true }
  }
}
```

- A ceiling is the permissions of named roles (`roles`), permissions of
  its own in the form of §6.4 (`permissions`: targets and globs; the
  fields that qualify an allow, such as `require_approval` or
  `obligations`, are refused here), or `unlimited`.
- A token's ceiling is the union of the ceilings of its scopes that the
  map names: scopes add up, as they do in OAuth. Scopes the map does not
  name are ignored (`openid`, `profile`, …).
- `http.scopes` stays what it is: scopes every token must carry to be
  accepted at all, checked before any of this.
- `default` is the ceiling of a token that carries none of the named
  scopes. Absent, it is `unlimited`: role data without `scopes`, or tokens
  without such scopes, behave as today. Set to a ceiling (or to
  `{"permissions": []}`, nothing), it makes narrowing the rule rather
  than the exception.

**Decision.** A request is allowed only if the roles allow it **and** it
lies within the ceiling: explicit denies still win, the ceiling only
removes. A request the roles would allow, or allow after an approval,
but the ceiling does not is denied, not asked: the ceiling limits the
token, and an approval by the same user, or a standing grant, does not
lift it. Lists (`data.mcp.filter.visible`) show what the roles and the
ceiling both allow. The decision marks such a denial (`outside_scopes`)
and names the scopes whose ceilings would allow the request
(`required_scopes`); the reason says it lies outside the token's scopes.
A role named in a ceiling contributes its permissions without its
explicit denies, which still deny through the roles.

**Step-up.** For a call outside the ceiling over HTTP, the gateway
answers the request with `403` and `WWW-Authenticate: Bearer
resource_metadata=…, error="insufficient_scope", scope="<the token's
scopes> <a required scope>"` (RFC 6750 §3.1), as the MCP authorization
specification describes for a scope challenge, so that a client that
supports it has the user authorize the wider scope and retries. The
required scope is the first of `required_scopes`, which lists narrower
ceilings first and unlimited ones last. The body is the JSON-RPC
response, whose text names the scopes that would allow the request
("…; a token with the scope mcp:write or mcp:admin would allow it");
clients that do not step up show it. The router marks such a response
(`ScopeChallenge`, never sent) and the HTTP transport turns it into the
challenge while the response's headers are unwritten: a JSON response,
a modern request's response before anything streamed, and an SSE
request stream, whose headers wait up to 2 s for the first message
(a decision comes sooner). Afterwards, and on the socket, the response
is the denial as usual. Legacy sessions and modern requests are
treated alike; each round of a multi round-trip call is decided with
that round's token.

**Checks and tools.** `mcp-gateway --check-policy-data` refuses a ceiling
naming an unknown role or with qualifying fields; Cockpit's Policy tab
shows the map next to the roles; `mcp-gateway-admin setup http --token`
shows the token's scopes and the ceiling they set in the role data
(`policydata.CeilingOf`, which chooses the ceiling as the policy does);
decision records in the audit trail carry the token's scopes and
whether the ceiling denied.

**Managing roles in the identity provider** needs none of this: a claim
with the user's realm or client roles (a mapper in Keycloak), named in
`http.groups_claim`, and bindings of gateway roles to those names make
the identity provider the place where roles are assigned. The claim
must be a top-level list: nested claims (Keycloak's
`realm_access.roles`) are not read. The user guide (chapter 5) shows
both with Keycloak.

## 7. Key flows

### 7.1 Local `tools/call` requiring approval

```
Client        mcp-connect   Gateway/Router   PEP      OPA     Broker    Cockpit   Supervisor  Backend(fs)
  │ tools/call   │               │            │        │        │          │          │           │
  │─────────────▶│──────────────▶│ identify (SO_PEERCRED/SO_PEERSEC)       │          │           │
  │              │               │──input────▶│───────▶│        │          │          │           │
  │              │               │            │◀─ask───│        │          │          │           │
  │              │               │            │───────────────▶ │ URL elicitation      │           │
  │◀───────────── elicitation/create (url) ───────────────────── │          │          │           │
  │  human opens URL, logs into Cockpit, approves "session" ──────────────▶ │          │           │
  │              │               │            │        │        │◀─grant───│          │           │
  │              │               │            │───────▶│(re-query with grant)          │           │
  │              │               │            │◀─allow─│        │          │          │           │
  │              │               │─────────── get/start instance (alice, fs) ─────────▶│──spawn───▶│
  │              │               │─────────────────── tools/call (stdio) ─────────────────────────▶│
  │              │               │◀───────────────────────── result ───────────────────────────────│
  │              │               │ apply obligations, audit  │          │          │           │
  │◀─────────────│◀──────────────│            │        │        │          │          │           │
```

### 7.2 Remote session setup

1. Client hits `POST /mcp` without token → `401` with
   `WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource"`.
2. Client performs OAuth 2.1 (auth code + PKCE, or client credentials for
   machine agents) against the IdP, with `resource=https://host:8443/mcp`.
3. Client retries with bearer token; gateway validates and builds the
   principal, maps to local account if configured.
4. `initialize`; gateway returns `Mcp-Session-Id`; normal flow continues.

### 7.3 Discovery

1. `tools/list` from client.
2. For backends with `discovery: shared` (the default), the list comes
   from a cache filled by one **discovery instance** per backend, which the
   gateway runs for its own principal (`mcp-discovery`, no local account:
   a dynamic user under systemd, home `/`) and which only ever receives
   list requests. The cache holds `tools/list`, `prompts/list` and
   `resources/templates/list`; it is dropped when any instance of the
   backend sends the matching `list_changed` (sessions that did not get it
   from their own instance are told too) and when the discovery instance
   stops (idle timeout). A single-server endpoint's `initialize` also
   answers from the discovery instance. Connecting and listing thus start
   no per-principal instance, and no user's view of a server is shown to
   another. If the discovery instance cannot run, the session's own
   instance answers.
3. One batch query to `data.mcp.filter.visible`; filtered, namespaced list
   returned: visibility stays per principal.

`resources/list` is user data (e.g. the files in the user's home) and
always comes from the principal's own instance, as do calls; with
`discovery: shared` it is asked only of servers whose discovery instance
declares the `resources` capability, so that listing does not start the
principal's instance of every server. Servers
whose tool or prompt lists depend on the user set `discovery: instance`.
`logging/setLevel` reaches running instances and is replayed to
instances started later, without starting any.

## 8. Threat model (summary)

Reviewed for 1.0 (roadmap step 14). Who is trusted: administrators;
users as far as their accounts go (they decide their own approvals unless
policy says otherwise); not the agents, not the MCP servers, and not what
either says about itself (client info, tool annotations).

| Threat | Mitigation | Residual risk |
|---|---|---|
| Agent calls tools it shouldn't | RBAC + OPA per call; discovery filtering; default deny | the policy's quality |
| Agent auto-approves its own elicitation | URL / OOB approvals authenticated outside the agent; `form` only for low-risk | `form` approvals are answered by the agent's client; an agent that knows its user's password (or `approvals.self_needs_password: false`) approves that user's `self` approvals over the control socket (D21, step 40) |
| Prompt-injected agent exfiltrates via allowed tool | argument constraints, rate limits, output limits, approvals on destructive/egress tools, pseudonymization, audit | what an allowed tool returns reaches the model |
| Parser differential: policy decides on parameters the server reads differently | requests whose objects repeat a key or have keys differing only in case, and keys differing only in case from one the gateway reads or from an argument the tool or prompt declares, are refused (`invalid params`); found and checked by fuzzing (step 14) | a server with its own notion of argument names (e.g. aliases) |
| Path arguments leaving an allowed tree through symbolic links | path constraints are on the string (D13); servers confine their own file access (`os.Root`, `openat2` `RESOLVE_BENEATH`; the file server does), and account, sandbox and SELinux domain bound what any path reaches; with `landlock` (D19), the kernel bounds the instance to its trees, following the real hierarchy | servers that follow links without confining themselves, within what their account, domain and (with `landlock`) ruleset may access |
| Access revoked while activity goes on | grants and decisions apply when a call starts (D12); updates of subscribed resources are decided again; instances can be stopped (Cockpit, control API) | a call in progress runs to its end; a privileged call is not stopped halfway |
| Malicious/compromised backend | per-backend SELinux domain (AppArmor profile on SLES 15, D26), no access to gateway/OPA sockets (on SLES 15, whose AppArmor does not mediate connecting to them, the gateway refuses servers' connections itself, #601), systemd sandboxing (memory and task limits), no network by default, per-session MCS (not with AppArmor: uids, the sandbox and Landlock instead); with `landlock` (D19) the instance's trees and ports, our own servers restricting themselves in any case | what its own domain and ruleset allow (a profile drafted too wide); with AppArmor, the ioctls a server issues on a device it may open |
| Compromised privileged backend (D9) | admin-only definitions, `run_as: root` explicitly, approval for every call not explicitly allowed, kernel audit, the MCP-facing part confined | root while it runs |
| Backend phishing the user via elicitation | policy on `elicitation.create`, origin labelling, secret-field blocking | the user's judgement |
| Cross-tenant data leakage | instance per principal (or session), MCS categories, separate Unix users where possible; with `landlock` (D19), an instance's trees per principal (the shipped `fs`: the user's home only, even for another user's world-readable files); with AppArmor (D26), which has no MCS, the uids, the sandbox and Landlock | principals sharing a dynamic user rely on MCS and the instance split (with AppArmor, on the instance split and Landlock alone); without `landlock`, files another user made readable |
| Token theft / confused deputy | audience-bound tokens, optional certificate binding (mTLS), no token passthrough, backend creds via systemd credentials | a stolen token until it expires; an open SSE stream outlives its token (§12) |
| Approval spoofing | approval ids from 128 random bits; decisions only over the control socket with kernel-identified approvers and approver rules, or the Cockpit page (Cockpit login) | an approver tricked into approving |
| Policy tampering | signed bundles verified by OPA (file or bundle server; never with `--watch`), OPA in own domain, config/bundle dirs writable only by admin; OPA's socket reachable only by the gateway's account and domains (its API has no authorization of its own: whoever controls the gateway, the PEP, can skip the policy anyway) | root; the gateway's account |
| OPA outage | fail closed; `mcp-gateway-admin doctor` and metrics show it | no service while it lasts |
| Gateway hang | watchdog (`WatchdogSec=60s`) on the locks of sessions, instances and approvals; goroutine dump on SIGABRT | sessions end with the restart |
| Resource exhaustion by a client | message size limits (32 MiB), on the HTTPS listener header and body deadlines (10 s, 30 s), an idle timeout and `http.max_connections`, instance memory and task limits, idle stop, restart backoff, rate-limit obligations, limits on sessions and instances per principal (D14) | many principals together, unless `limits.instances` is set; memory per session (replay buffers) within the session limit |
| Rate limits reset by a restart | counters in memory (D11); a restart needs root or a crash, both audited | an agent that can crash the gateway; no such crash is known |
| Theft of principals' upstream tokens (§5.7.3) | tokens encrypted in `state_dir` under a key only the gateway reads, bound to server and principal; refresh tokens never leave the gateway and the helper; a connector gets the access token for its own server and principal only, as a credential | root; a compromised connector uses its access token until it expires |
| Sign-in link forwarded to someone else (login confusion: another person's account bound to the principal) | the link goes only to the principal's client or their own Cockpit view; its `state` is single-use and expires (10 min); PKCE; the authorization server's consent page names the client | a principal who passes their link on, and someone who signs in with it |
| Compromised sign-in helper | own domain, a dynamic user, reaches one host per run, no access to the token store; Landlock keeps it to its credentials and that host's port (D19) | the tokens of the one exchange or refresh it runs |
| A server pointing the sign-in helper into the gateway's network (SSRF through its metadata) | hosts from a server's metadata are reached at public addresses only, except the server's own host and `sign_in.private_hosts`; HTTP ports only (SELinux; with AppArmor, checked by the gateway before each step: 80, 443 and `servers.http_ports`, D26) | through a proxy, the proxy resolves names |
| Telemetry disclosure | metrics only for root on the control socket; the HTTP listener is opt-in and carries counts, no names or arguments | counts per server and action to whoever reaches the listener |
| Local user spoofing identity | kernel-provided peer credentials; `clientInfo` never trusted | — |

## 9. Decisions

These resolve the open questions from the initial architecture discussion.
D1–D7 were accepted on 2026-09-27, D8 on 2026-09-28, D9 on 2026-10-01.

**D1 — Run-as identity for remote principals.**
*Decision (accepted):* configurable per deployment, default **mapped local account**
when a mapping exists (SSSD/IPA: `sub` → Unix user), otherwise
`DynamicUser=yes` + per-instance MCS pair. Local principals always run as
their own uid.
*Rationale:* keeps DAC meaningful where accounts exist, still isolates
where they don't.
A dynamic user (or any `run_as` account) identifies no principal, so
every instance is told whom it serves in `MCP_GATEWAY_PRINCIPAL`
(§5.7): a backend under a fixed account can act for a remote principal
it knows by issuer and subject.

**D2 — Endpoint style.**
*Decision (accepted):* offer **both**: aggregated `/mcp` (and `mcp-connect --server all`)
plus per-server `/mcp/<server>`. Same pipeline, only the naming layer
differs.
*Rationale:* aggregated suits general agents; per-server keeps original tool
names for clients configured per server.

**D3 — Default approval channel.**
*Decision (accepted):* policy chooses per decision; the shipped default policy uses
**`url`** for anything `require_approval`, with `oob` fallback, and
`form` only for rules explicitly marked low-risk.
*Rationale:* the approval must not be answerable by the governed agent.

**D4 — Policy authoring.**
*Decision (accepted):* Rego logic in git (tests in CI); RBAC data editable through
Cockpit, which generates signed bundle revisions.
*Implementation:* bundles are built and signed by `mcp-policy-bundle`
(§5.5). Cockpit signs when the administrator keeps the signing key on the
host (`mcp-policy-bundle -G`); keeping it off the host (CI) is the
stronger setup, then Cockpit only edits the role data.

**D5 — Trust in backends.**
*Decision (accepted):* treat all backends as **untrusted** by default
(`mcpsrv_generic_t`, no network, read-only home). Vetted backends get a
dedicated domain and wider sandbox via their registry entry and policy
interfaces. Output inspection is an obligation hook: redaction and size
limits are implemented; content-safety filtering (prompt-injection
detection) is not.

**D6 — Implementation language and dependencies.**
*Decision (accepted):* **Go**: memory-safe, one compiled program per
component without a runtime to install, and the language of OPA, of
systemd's and D-Bus' client libraries and of the MCP servers the gateway
fronts most (mcp-go, the official Go SDK).
*Dependencies, as built (amended 2026-10-12):* few, and each for what is
hard to get right alone. Direct modules: `github.com/coreos/go-systemd`
and `github.com/godbus/dbus` (transient units, the session bus of
`mcp-gateway-notify`), `github.com/golang-jwt/jwt` (token
verification), `github.com/santhosh-tekuri/jsonschema` (tool argument
schemas), `go.yaml.in/yaml/v3` (the YAML organization's continuation
of `gopkg.in/yaml.v3`, unmaintained since April 2025; switched
2026-10-12, as v3.0.1 panicked on a complex key beside a merge key),
`golang.org/x/sys` (Landlock, inotify, extended attributes) and
`golang.org/x/text`. OPA is not linked in: it
runs as the distribution's `/usr/bin/opa` in its own domain (D7, §5.5).
Written in this repository instead:
- **JSON-RPC and MCP** (`internal/jsonrpc`, `internal/mcpserver`): the
  proxy forwards messages it does not need to understand and must keep
  ids, params and results as sent (values, key order and the spelling
  of ids; only whitespace between tokens is dropped), so that what
  reaches a backend is what policy decided on and each client gets its
  own id back; an SDK decodes and encodes again. The router,
  with the aggregated endpoint, works on that framing; the servers this
  project ships (`mcp-server-fs`, `mcp-server-exec` and the diagnostics
  server of `mcp-gateway-admin`) share a small server core on it. The
  client suite (step 15) checks the gateway against the official
  TypeScript and Python SDKs and mcp-go; fuzzing (step 14) covers the
  parser. Libraries evaluated 2026-10-12, with the same request read and
  encoded again: the go-sdk's `jsonrpc` package (v1.8.0) turns the id
  `1.0` into `1` and `1e2` into `100`, folds every id past 64 bits into
  one value (two requests in flight could swap answers) and makes a
  request with the id `null` a notification; `sourcegraph/jsonrpc2`
  (v0.2.3) refuses those ids, turns `-3` into `18446744073709551613`,
  reorders the keys of params, reads without a size bound and is an RPC
  endpoint with its own dispatch, not framing a proxy can use
  (`golang.org/x/exp` no longer has `jsonrpc2`). `TestIDsKept` and
  `TestClientIDsKept` hold what these lack. Not to look at again unless
  a library keeps ids and params raw and leaves dispatch to its caller.
  The HTTP side (`internal/transport`, `mcp-http-connector`) was
  evaluated the same day against the go-sdk's Streamable HTTP (v1.8.0):
  its `StreamableServerTransport`, served alone, passed `1.0` on as `1`
  and `1e2` as `100`, turned two different ids past 64 bits into one and
  refused the second (`400 duplicate in-flight request ID
  -9223372036854775808`), and refused the id `null`; its client
  transport decodes the same way. Its bearer middleware checks fixed
  scopes before the handler, where the gateway turns a call that policy
  denied for a missing scope into `403 insufficient_scope` naming that
  scope; and the connector's exit code on a refused token, token
  refresh through the credential file and egress rules (D16, D19) are
  this gateway's. Not used, besides Go 1.25 and eight modules; to look
  at again if its transports gain a mode that leaves messages raw and a
  way to set the status after the handler decided.
- **SELinux**: through selinuxfs (`/sys/fs/selinux/context`), the
  `security.selinux` attribute and the system's tools (`matchpathcon`,
  `restorecon`, `ausearch`, `semanage`; `internal/syscmd`), not a
  library: the questions asked are few, and the tools answer them as
  the administrator's own would. Whether SELinux is on comes from the
  mount table, not from selinuxfs, which a confined process may not be
  allowed to look at. `github.com/opencontainers/selinux` (v1.15.1,
  evaluated 2026-10-12) covers only the kernel calls (the context check,
  `getxattr`, `SO_PEERSEC`; about 40 lines here), none of the tools'
  work (file contexts, relabeling, port types, AVCs, policy modules),
  and is made for container runtimes: it decides whether SELinux is on
  with `statfs` on selinuxfs, which a policy may deny, and calls a
  read-only selinuxfs off; and where it finds no selinuxfs,
  `SecurityCheckContext` writes a file `context` into the current
  directory and returns success (reproduced). Two modules, about 5,100
  lines. To look at again if the gateway needs labeling or context
  computation the tools do not give it.
- **Landlock** (`internal/landlock`): system calls through `x/sys`. The
  launcher, self-restriction by executing the program again (so that
  every thread shares one domain) and opening paths without `stat`
  (SELinux denies getattr on some devices) are this project's needs
  (D19). `github.com/landlock-lsm/go-landlock` (v0.10.1, evaluated
  2026-10-12) passed the same tests with `Restrict` on it, but is not
  used: before ABI 8 (Linux 7.0) it restricts every thread through
  libcap's `psx`, which with cgo (the default where gcc is installed)
  links C code that wraps `pthread_create` into every program importing
  the package, the gateway included; it gives each thread a domain of its
  own, so `Self` would still execute the program again (6.12, on Leap 16
  and SLES 16, may refuse signals between such threads); and it fails on
  missing or refused paths and leaves file or directory rights to the
  caller, which needed a pre-pass of our own. About 200 lines would have
  given way to 125 lines of glue and two modules (3,500 lines, with C).
  To look at again when the distributions' kernels have ABI 8: its
  `landlocktsync` build tag then drops `psx`, and the kernel's
  all-threads flag puts every thread in one domain.
- **OAuth client, metrics, file watching**: one flow (D16), a few
  counters in Prometheus' text format, inotify on a few directories:
  narrower than the libraries for them. `golang.org/x/oauth2`
  (evaluated 2026-10-12, v0.35.0, the last for Go 1.24) covers the
  authorization URL with PKCE and the code exchange only, not discovery
  (RFC 9728, 8414), registration (RFC 7591) or revocation (RFC 7009); it
  refreshes without the resource indicator (RFC 8707) the MCP
  specification asks for, with no way to add it; and it is built around
  a token source refreshing in the calling process, where here the
  gateway keeps the tokens and the helper makes one request at a time
  (D16). It would replace about 80 lines and add a second way of making
  token requests: not used, to look at again if it gains discovery,
  registration and refresh with parameters.
  `github.com/prometheus/client_golang` (v1.23.2, the last for Go 1.24)
  brings ten modules (protobuf, `prometheus/common`, `procfs` and
  others; about 76,000 lines) and makes `mcp-gateway` 23.2 MB instead
  of 19.6 MB, for runtime and process metrics, OpenMetrics, exemplars
  and native histograms the gateway does not use; a few gauges in
  `internal/metrics` would give the runtime and process figures. To
  look at again if those formats are needed.
  `github.com/fsnotify/fsnotify` (v1.10.1; one module, about 3,500
  lines) cannot be asked for "written and closed" (`IN_CLOSE_WRITE`):
  in that version the choice of operations and that one are
  unexported, so every write is reported and the gateway would read
  files half-written without a debounce of its own. It would replace
  about 60 lines; the diffing of watched directories, `Tree` and the
  coalescing stay. To look at again when those options are exported.
*Rationale:* the gateway is a policy enforcement point in front of
servers that may run as root, and is packaged for SLES and Leap with
OBS, which builds offline from a vendored tree (`vendor.tar.gz`): every
module is code SUSE ships, declares in the spec's `License` and follows
for security fixes. A short list keeps that reviewable.
*Costs:* changes of the MCP specification are implemented here, not
taken with an SDK update (the protocol work of steps 24 and 25), and
the code above is this project's to get right; the client suite,
fuzzing and the VM tests are what check it. Each program is a Go
position-independent executable (`-buildmode=pie`) that links only the
C library dynamically; there is no cgo.
*The shipped servers stay on `internal/mcpserver` (evaluated
2026-10-12):* `mcp-server-exec` ported to the official Go SDK (v1.8.0)
answered tools/list and tools/call alike, but the SDK needs Go 1.25
(the spec builds with 1.24), adds eight modules (15 instead of 7; the
vendored tree 13 MB instead of 9 MB) and makes the program 12.8 MB
instead of 4.7 MB. It also behaves worse where the gateway relies on
the server: a message over the line limit ends the connection, and with
it the instance, where the core answers "message too large" and goes on;
a cancelled request is still answered. `mcp-server-fs` lists its files
as resources live, page by page, which the SDK's registered resources do
not do without middleware around them. To look at again when a server
needs what the core lacks (requests to the client, the 2026-07-28
protocol natively, an HTTP transport) and the distributions' Go has
caught up.

**D7 — OPA deployment.**
*Decision (accepted):* sidecar over unix socket for v1 (§5.5).

**D8 — Policy engine: OPA rather than Cedar.**
*Decision (accepted 2026-09-28):* **OPA with Rego** is the only policy
engine. No second engine (such as Cedar) is planned; the engine stays
behind the `pep.Decider` and `Filterer` interfaces, so the option remains.
*Rationale:*
- **One tool on all levels of the stack.** OPA is the policy engine of
  the cloud-native world (CNCF graduated; Kubernetes admission with
  Gatekeeper, Envoy/Istio external authorization, Conftest for
  infrastructure code and CI). Using it for MCP as well means one
  language, one test and lint toolchain (`opa test`, Regal), one bundle
  pipeline and one decision-log pipeline for platform and security teams.
  Red Hat's MCP gateway (Kuadrant/Authorino) also uses OPA, so mixed
  estates see a single policy language.
- **Rich decisions.** The gateway's contract is a decision document
  (§6.3): `ask` with channel, prompt and scopes, merged obligations
  (redaction, output and rate limits, argument constraints), the visible
  subset for listings, approver rules and mail recipients. Rego returns
  these directly.
- **Expressiveness where needed.** Argument patterns, `${home}`
  substitution and path checks need regular expressions and string
  functions.
- **Operations included.** Signed bundles, bundle servers and OCI
  registries, decision logs with masking.

*Alternative considered:* **Cedar** (policies over principal, action,
resource and context; `forbid` overrides `permit`). Its strengths are
readable policies, schema validation, guaranteed termination, a formally
verified core and solver-based analysis ("does this change grant new
access?"); it is used by ToolHive, ContextForge and AWS. It was not
chosen because it only answers allow or deny (ask and obligations would
have to be carried as policy annotations and merged in Go), has no
regular expressions, cannot compute result sets such as the visible
tools, and brings no bundle distribution or decision logging.

*Consequences:*
- Rego's weak points stay: "undefined" versus "false", rules defined
  twice fail only at evaluation time, and there is no static proof of a
  policy's effect. Mitigations: a JSON Schema for the role data
  (`rbac.schema.json`, done in 0.2: checked by `mcp-gateway --check` and
  `--check-policy-data`, Cockpit before saving and `mcp-policy-bundle`
  before signing, together with regular expressions and role
  references); Regal in CI (0.2, pinned version, `.regal/config.yaml`;
  the queries the gateway makes are marked as entrypoints); a "what
  changes?" check (0.2, `POST /v1/policy/whatif`, shown by Cockpit
  before saving): OPA evaluates, with the current and with the proposed
  role data, the decision for every principal the bindings name and
  every tool, prompt, resource template and client request the servers
  offer, and returns those that differ. It is a comparison over what
  exists, not a proof: arguments are not known (decisions are made as
  for discovery), and servers with per-user discovery are not covered.
- Integration with an existing OPA estate becomes a requirement:
  - **Bundle roots** (done in 0.2): the policy, the role data and the
    decision-log mask all live below `data.mcp`, and `mcp-policy-bundle`
    declares the single root `mcp` (§6.1), so the bundle can share an
    OPA with other teams' bundles.
  - **Decision logs** (done in 0.2) go to the estate's collector
    through OPA's decision-log service: the `decision-logs.conf`
    drop-in, an OPA configuration file and the SELinux boolean
    `mcpopa_can_network`; masking and decision ids carry over.
  - **Versions.** The policy is Rego v1 and needs OPA 1.x.
  - **Shared libraries.** Custom policy may import company-wide Rego
    packages; a namespace convention keeps them apart from `mcp.*`.

**D9 — Package installation through privileged backends.**
*Decision (accepted and implemented 2026-10-01):* servers that change
the whole system, first of all package installation with
mcp-server-zypp, run as **privileged backends** (§5.7.1) instead of
being left to tools outside the gateway.
*Rationale:* package management is a core administration task for
agents on SLES; leaving it outside the gateway would leave it outside
policy, approval and audit. The price is that the kernel no longer
contains such a server: a compromised privileged backend is root. This
is limited by admin-only definitions, approval for every call not
explicitly allowed, kernel audit, and confinement of the part that
speaks MCP.

**D10 — Interface stability and deprecation.**
*Decision (accepted 2026-10-02, roadmap step 12):* what administrators
write and what other programs use is a stable interface: `gateway.yaml`,
server definitions, role data, the policy input and decision documents
(§6.2, §6.3) and the control API. The files carry a format `version`
(1; a file without one is read as 1). A gateway refuses a version it
does not read, naming the version it reads, rather than misreading a
newer file. Within a version, changes are compatible: new optional
keys and values, never a changed meaning. A key that goes away, or
whose meaning changes, is **deprecated** in a minor release: it keeps
working, the gateway logs a warning at start and with `--check`, and
the changelog lists it under "Deprecated". It is removed in the next
minor release. A change that cannot be made that way raises the
version, and the gateway reads the old version for one more minor
release. CI loads the configuration of the previous minor release
(`test/compat`, taken from its tag by `snapshot.sh`), and fails, as
`tools/check-release` does for a minor release, while the snapshot is
of an older one. The fields of the
policy documents and of the control API's requests and responses are
listed in `testdata/contract` files (internal/pep, internal/broker,
internal/control); a test fails when a field disappears, and when a new
one is not added to the list. The control API carries its version in
the path (`/v1`). The rule holds from 0.4 on,
so that 1.0 does not start with a break.
*Rationale:* administrators upgrade with `zypper up` and must not find
their gateway refusing to start, or worse, reading their policy
differently. One minor release of warnings fits the release rhythm of
the target distributions, where a minor release reaches users through
maintenance updates.

**D11 — Rate-limit counters stay in memory.**
*Decision (accepted 2026-10-02, roadmap step 14):* the sliding windows
of `rate_limit` obligations live in the gateway's memory, per principal,
action and target, and start anew when the gateway does. Counters of
principals and targets not seen for longer than any window (an hour) are
dropped.
*Rationale:* rate limits brake a runaway or manipulated agent; they are
not a quota to bill against. Resetting them takes a restart, which needs
root or a crash; both are audited, and a crash an agent could cause is a
bug to fix rather than a reason to persist counters. Persisting them
would add state to keep consistent across restarts and gateways for
little gain. A quota that must hold across restarts belongs in the
server or in a policy with data of its own.

**D12 — Decisions and grants apply when a call starts.**
*Decision (accepted 2026-10-02, roadmap step 14):* policy, and grants
from approvals, are checked when a call starts. A call in progress is
not interrupted when its grant expires, is revoked, or the policy
changes; it runs to its end. What a server sends later on its own is
decided anew: updates of subscribed resources reach the client only
while policy still allows the subscription (an `allow` for
`resources.subscribe`); requests to the client (sampling, elicitation,
roots) are decided when they arrive. To end work in progress, stop the
instance (Cockpit, `DELETE /v1/instances/{id}`); a privileged instance
is not stopped during a call.
*Rationale:* interrupting a call halfway leaves the system in an
unknown state (half-installed packages, partly written files); a grant
authorizes an action, and the action is taken when it starts. The
window is the length of one call, bounded by the server, and revocation
takes effect for the next call.

**D13 — Path arguments are constrained as strings.**
*Decision (accepted 2026-10-02, roadmap step 14):* `args` and
`arg_constraints` match the path as the client sends it; the policy
rejects `..` segments. The gateway does not resolve paths: it does not
share the server's mount namespace, account or sandbox, and a path
resolved by the gateway could change before the server opens it.
Servers that take paths confine their own file access to their tree,
through symbolic links too (Go `os.Root`, Linux `openat2` with
`RESOLVE_BENEATH`); the file server does. Account, sandbox and SELinux
domain bound what any path can reach.
*Rationale:* only the server can resolve a path in its own view and
without a race; the gateway's string check plus the server's own
confinement plus the instance's confinement are three independent
layers.

**D14 — Sessions and instances are limited per principal.**
*Decision (accepted 2026-10-02, roadmap step 15):* a principal
(transport, issuer, subject) may have at most
`limits.sessions_per_principal` open sessions (64) and
`limits.instances_per_principal` running instances (32); optionally,
`limits.instances` bounds the instances of all principals (off by
default). At the session limit, the principal's longest-idle HTTP session
without a request in flight or a stream attached is ended to make room;
without one, the new session's `initialize` is refused. At an instance
limit, the longest-idle instance no session uses (one waiting out its
idle timeout) is stopped; without one, the request needing the instance
fails. Discovery instances do not count. Refusals are audited
(`mcp-limit`) and counted (`mcp_gateway_limit_refusals_total`).
*Rationale:* the clients tested in step 15 keep one session per server
and window (Claude Code: tens at most), but over HTTP some never end
their sessions (Kit), which then linger until
`http.session_idle_timeout`; ending the idle ones keeps such clients
working without raising the limit. Instances of `isolation: principal`
servers are bounded by the number of servers anyway; the instance limit
matters for `isolation: session`, where each session starts one.
Refusing beats queueing: the agent sees a clear error at once.

**D15 — Servers that speak HTTP run as a connector instance.**
*Decision (accepted 2026-10-04, roadmap step 20):* a server defined with
`url` is reached through an instance of `mcp-http-connector` per
principal, started by systemd like any server instance, in its own
domain and with its network limited to the server's addresses; the
gateway's domain gets no outbound network for it. Headers carry a
secret per server (`credentials`); signing in for each principal is not
done.
*Rationale:* the gateway stays a process that makes no outbound
connections to servers, so a flaw in relaying HTTP is contained like a
flaw in any server, in a domain that reaches one address; the instance
pool, limits, isolation per principal and the audit trail apply without
a second code path. The cost is a process per principal and server, as
for stdio servers.

**D16 — Principals sign in to servers through the gateway, which
keeps their tokens.**
*Decision (accepted 2026-10-04, roadmap step 21):* a server defined with
`url` and `sign_in` gets an OAuth 2.1 token per principal (§5.7.3). The
gateway runs the authorization code flow with PKCE as the client: the
sign-in link reaches the principal as a URL elicitation (else as a
link to the gateway in the call's error, step 22), the callback comes to the gateway's HTTP listener, and the
tokens are kept encrypted in `state_dir`. Network steps (discovery,
registration, code exchange, refresh, revocation) run in a confined,
short-lived helper; the access token reaches the principal's connector
instance as a systemd credential at its start, and a new one when the
connector asks after a `401` (amended in step 22: before, the token was
fixed for the instance's life, which ended when the token expired or
was refused).
*Rationale:* the principal consents at the server's own authorization
server and the agent never sees a token, as the MCP specification asks
of servers that act for users. Keeping the gateway free of outbound
connections (D15) contains a flaw in parsing an authorization server's
answers like a flaw in a server. Tokens stay off command lines. A
token fixed per instance cost a new instance, and a new session with
the server, every time a token expired (typically hourly); from step 22
the connector asks for a new token over its stdio when the server
refuses one (pull), a request only the gateway answers, so sessions
survive expiry at the cost of tokens crossing the gateway's pipe to the
instance, which the gateway reads anyway.
*Considered:* the gateway pushing a new token shortly before expiry: no
slow first request after expiry, but a timer per instance and messages
the connector did not ask for; worth it only if servers drop streams at
expiry instead of answering `401`. The callback on the Cockpit page (which would tie the browser
to a local account): remote principals have no Cockpit login. Tokens
in the kernel keyring or a TPM-sealed key: not available in containers
and not on every host; a key sealed with `systemd-creds` may follow.

**D17 — Token scopes limit what an agent may do; they never grant.**
*Decision (accepted 2026-10-06, roadmap step 23; proposed 2026-10-05):* a remote
principal's token scopes are part of the policy input
(`input.principal.scopes`), and role data may map scopes to ceilings
(§6.7). A request must be allowed by the principal's roles and lie
within the ceiling of the token's scopes; outside it, the request is
denied (no approval), lists hide it, and over HTTP the gateway answers
with an `insufficient_scope` challenge naming a scope that would allow
it. Without a `scopes` map, or for a token with none of its scopes and
no `default` ceiling, nothing changes.
*Rationale:* in OAuth a scope is what a client may do for its user,
requested by the client and often granted by the client's
configuration; letting it grant roles would tie privileges to how a
client is set up, and a permissive client would hand out more than the
user's roles. As a ceiling, a scope can only take away, so a mistake in
the identity provider or in the map denies too much, never too little,
and an administrator can give an automation agent a token narrower than
their own rights. The user's entitlements stay in claims that follow the
user (groups, roles), which bindings already use.
*Considered:* scopes as a source of roles (rejected: above); a scope per
server or tool (`mcp:fs:write_file`): exact, but the identity provider
fills with scopes and every new tool needs one there, so a map from a
few coarse scopes to ceilings is kept in the gateway's role data;
approvals lifting a ceiling: the same user would approve what their
token was narrowed not to do; an audience per server endpoint
(`/mcp/fs`) as a ceiling: complements this for whole servers and may
follow.
*Settled with it* (the questions left open by the proposal, as §6.7
answers them):
- Lists show only what the roles and the ceiling both allow. Clients step
  up when a call is refused, not from the list.
- `default` stays `unlimited` when absent. Narrowing by default remains
  a choice in the role data, not a later change of the default.
- The user guide recommends `mcp:read`, `mcp:write`, `mcp:admin` and
  `mcp:<server>` as scope names; the gateway itself names none.

**D18 — The gateway speaks both eras of MCP, on both sides.**
*Decision (accepted 2026-10-05, roadmap steps 24 and 25):* the
gateway serves modern (2026-07-28, stateless) and legacy
(handshake-based) agents on the same endpoints, chosen per request, and
starts each server in the era it speaks, translating between them
(§5.11). Approvals and sign-ins become multi round-trip requests, whose
`requestState` the gateway seals with AEAD and binds to the principal,
the call and an expiry. State that was the session's is re-scoped: the
pseudonym vault to the principal and endpoint, `session` grants are not
offered, `isolation: session` instances become per principal. The
server side comes first (step 24): a legacy client cannot use a
modern-only server, so servers that drop the handshake would become
unreachable through the gateway, while modern agents fall back to legacy
today.
*Rationale:* the specification removes sessions on purpose (SEP-2567:
their scope differed between clients), so the gateway should not invent
one for modern agents; its state is per principal already (instances,
grants, limits), and only the vault and `session` grants were tied to a
session. MRTR fits the gateway better than the open waiting call: each
round trip ends before the client's timeout, which progress
notifications only partly worked around. Sealing `requestState` in the
gateway, with the server's state inside, keeps a client from replaying
or altering an approval or a server's state, and from presenting
another principal's. Translating between eras keeps every combination
of agent and server working during the specification's deprecation
window, which a gateway that spoke one era would break for either the
agents or the servers.
*Considered:* staying legacy-only (modern agents fall back today; but
modern-only servers would be lost); the pseudonym vault in
`requestState` (it spans one call, pseudonyms must stay consistent
across calls); holding approval calls open for modern clients as today
(the timeouts remain); a sealing key kept in `state_dir` so retries
survive a restart (outstanding approvals would survive too, but a key on
disk is one more secret; a restart only costs a repeated call);
parking a legacy server's requests during a modern agent's call to turn
them into an `InputRequiredResult` (rejected 2026-10-05: not worth the
state; such servers lose elicitation and sampling with modern agents
until they speak 2026-07-28).
*Settled with it:* the defaults `http.list_ttl` 60 s and
`approvals.retry_wait` 25 s; the MCP Apps extension does not pass the
gateway for now; legacy servers' requests are not parked;
`isolation: session` gives modern agents one instance per principal.
Also considered for `isolation: session`: an instance per request
(isolated, but state is lost between calls, the reason for the
setting); a header or cookie the gateway issues (named in SEP-2567, but
no standard client sends it back); separate instances per `clientInfo`
(self-asserted, and it does not separate two conversations of one
client); handles the gateway makes on a server's behalf (a
`<server>__new_context` tool returning an id that later calls carry,
each id an instance of its own): the only per-conversation isolation for
modern agents, kept for later since it means the gateway changes
servers' tool schemas; done with D22 (roadmap step 43), where a
definition chooses it with `contexts: true`.

**D19 — Landlock as a second wall around instances.**
*Decision (accepted 2026-10-08, roadmap step 30):* a server definition
may restrict its instances with Landlock (`landlock`: trees to read,
write and execute, `${HOME}` and `${USER}` expanded per instance; TCP
ports to connect to and bind; `required`). Such an instance starts
through `mcp-landlock`, which restricts itself to the rules and a fixed
base (the system's programs and configuration, `/proc`, `/sys`, a few
devices, the private temporary directories, the unit's credentials),
scopes signals and abstract unix sockets to the instance (ABI 6), and
executes the server, which keeps the restriction. What the kernel cannot
apply is left out and logged, unless `required`, which refuses to start.
In SELinux, `mcp-landlock` (`mcp_landlock_exec_t`) is an entry point of
every server domain, which executes its own program from it. The
shipped definitions restrict `fs` to the user's home, `gateway-docs` to
the documentation, `exec` to reading the system and its state; a tree
that expands to `/` (the discovery instance's home) is read, never
written. Our own programs restrict themselves at startup (stage B):
each restricts a thread locked to it and executes itself again from
that thread (`landlock.Self`), so that every thread of the program
shares one restriction; `mcp-server-fs` to its `--root` trees,
`mcp-server-exec` to the trees its commands name (the system read,
their programs executed, the paths in `dir` and `argv` written, or
read for `read_only` commands), widened by a command file's `landlock`,
`mcp-http-connector` and `mcp-oauth-helper` to their credentials, the
CA certificates and the resolver configuration, and TCP to the ports
of their server or proxy (and 53).
*Rationale:* the domain and the unit's sandbox work on types and whole
trees, and home files carry no MCS categories that tell users apart:
what kept one user's `fs` instance out of another's home was DAC alone.
Landlock adds the per-instance tree, binds root too, follows the real
hierarchy (a link leads nowhere else), and stacks with SELinux (both
must allow). On the 6.12 kernels of SLES 16 and Leap 16 (ABI 6) it
covers file access, TCP and scoping, without audit records of denials.
A launcher in front of the command is the only way to apply it to
servers the gateway does not write; restricting before the exec, on the
thread that executes, is the only way to apply it to a multi-threaded
Go launcher, and for our own programs, executing themselves again: the
6.12 kernels restrict one thread at a time, and with scoping, threads
of one process left in different domains may be refused the signals
the Go runtime sends between them. A command
file widening the derived trees keeps an administrator able to run
what the derivation cannot foresee, within the definition's ruleset.
`profile` drafts a definition's trees by sampling, every 50 ms, what
the instance's processes (its unit's cgroup) have open: file
descriptors with their mode, working directories and mapped files,
with the paths of the run's SELinux denials; files open only between
two samples are missed, which `--verify` under the drafted ruleset
shows. Sampling needs nothing of the kernel or the server; fanotify
would see every open but takes a mount mark and CAP_SYS_ADMIN over the
whole system for the run, ptrace slows the server and stops at its
setuid helpers, and audit watch rules need every path in advance. Best effort by default keeps definitions working on
kernels without Landlock, where the doctor warns.
*Considered:* rules derived from the principal's roles (they change with
the policy, while a ruleset is fixed for the life of an instance, and
argument patterns are not trees); systemd's mount-namespace options
(`InaccessiblePaths`, `TemporaryFileSystem`) per instance (they need the
paths at unit creation as well, but bind only what a mount namespace
can hide, and nothing outside systemd); a seccomp-unotify broker
(heavier, and a broker in the gateway's path); waiting for audit
records of denials (later kernels; diagnosis without them is stage D).

**D20 — A token's expiry ends delivery, never work.**
*Decision (accepted 2026-10-13, roadmap step 31):* when the token of a
call in progress expires, the call runs to its end (D12): the gateway
never cancels work at a server because a token expired. Only the
agent's cancellation, the call's own timeout or the instance's stop end
it. What expiry ends is delivery: a result goes only to the principal
whose call it was, presented with a currently valid token, and policy
is asked again when it is delivered. In a session this holds today (the
stream ends at `exp`; the answer is replayed when the client resumes
with a fresh token); stateless calls (2026-07-28) follow the same rule
instead of answering on the open connection past `exp`. For calls that
outlast a token, the gateway offers tasks to agents: the call is
answered at once with a task id, runs on whatever happens to the
connection and the token, and its result is fetched later with a valid
token, through the same delivery check. Servers stay synchronous; the
gateway holds the result. That a change completes or does not happen at
all is the server's to guarantee (a transaction, snapper's pre and post
snapshots around a zypp transaction, transactional-update), never the
gateway's: it only never interrupts one.
*Rationale:* expiry is freshness, not revocation: the principal was
allowed the call when it started, and a token runs out on a timer (often
an hour) while an installation or an approval may take longer.
Cancelling a change halfway (an update stopped between packages) is the
worst outcome there is, and would make long changes impossible for
short-lived tokens. Where authorization does matter after the start is
the result: a large query answered to someone whose role was removed
meanwhile. A check on delivery covers that, and covers revocation, not
only expiry. Tasks decouple the call's life from the connection and the
token without asking every server to implement them, and the result
still passes the gateway's policy and obligations (redaction, size).
One rule for sessions, stateless calls and tasks keeps the behaviour
predictable: what started runs, what is delivered is decided again.
*Considered:* cancelling the call at expiry (stops changes halfway; a
read-only call could be cancelled to save the server's work, but the
gain is small and the result can still be fetched); delivering
regardless, as stateless calls do today (a result to a principal whose
access was revoked); ending the session at expiry (loses its grants and
state, while refreshing the token is the client's job); tasks only where
a server implements them (few do, and each would hold results the
gateway cannot judge on delivery); introspecting the token at the
identity provider on every message (a round trip per message and a
dependence on the provider's availability; `exp` and the delivery check
bound the window instead).
*Amended 2026-10-26 (security review):* a session follows the tokens of
its requests: each request's principal (its groups, scopes, mapped
account and expiry) is the one policy decides on, not the principal of
the token that opened the session. Before, a session kept the groups
and scopes of its first token until it went idle, so that a group the
identity provider took away, or a narrower token, applied only to
sessions opened afterwards; the delivery check covered revocation in
the role data, not at the identity provider.

**D21 — Approvals are decided wherever the approver is, never by the agent.**
*Decision (proposed 2026-10-25, roadmap step 39):* the gateway offers
several places to decide an out-of-band approval: Cockpit, the command
line over the control socket, its own approval page and API on the HTTPS
listener (signed in through the identity provider), and authenticated
webhook callbacks. All of them identify the approver on their own,
independently of the agent and its client, apply the same approver
rules, scopes and audit, and record the way the decision came (`via`).
None is required: a gateway without Cockpit, or without the HTTPS
listener, still has a way to decide. An agent that cannot wait visibly
is told what it waits for at once, instead of blocking silently.
*Rationale:* the trust in an out-of-band approval comes from the
approver authenticating somewhere the agent cannot reach, not from
Cockpit. Requiring Cockpit makes approvals work on lab systems and fail
where it is not running or not reachable, which is where gateways are
spread out (one per host). The control socket already authenticates its
peer, so the command line costs little and works over SSH; the identity
provider already authenticates agents, so it can authenticate approvers
too. Webhooks bring approvals to where teams already decide on changes,
and give many gateways one inbox. Telling the agent at once turns a
silent wait into a message the user sees.
*Considered:* keeping Cockpit as the only page (fails without it);
approving from mail or chat buttons without authentication (links are
forwarded, anyone can click); a `form` approval with a one-time code
(the agent's client sees the code); a central approval service for all
gateways (another component to run and secure; webhooks give one inbox
without it); approvals in the agent's own terminal (the agent's user is
often the requester, and the agent could answer).
*Amended 2026-10-26 (security review):* the command line and Cockpit
identify the approver by the account they run as, and so does the
control socket for any process; an agent that runs commands as the
requesting user (a shell tool) can therefore decide that user's own
approvals wherever the approver rules let the user decide them
(`self`, the shipped default). That holds for every process of the
user, not only the command line: the control socket cannot tell the
user from the user's agent. Since 1.11 (roadmap step 40), approving
one's own request over the control socket where only `self` allows it
asks for the user's password through polkit (`auth_self`, never kept),
which an agent that runs as the user does not have; denying, other
approver rules, root and the HTTPS ways (page, remote command line,
webhooks) are unchanged. `approvals.self_needs_password: false` keeps
1.10's behaviour, with a warning of the doctor.

**D22 — Contexts: per-conversation instances for modern agents.**
*Decision (accepted 2026-10-27, roadmap step 43; open since D18):* a
server definition with `isolation: session` may set `contexts: true`.
Agents of MCP 2026-07-28, which have no session and so share one
instance per principal (D18), then get two tools of the gateway on that
server, `gateway_new_context` and `gateway_end_context`, and an optional
argument `gateway_context` on each of the server's tools. A call naming
a context runs in the context's own instance, one started for it; a
call without one runs in the principal's, as before. The gateway removes
the argument before policy and the server see the call. A context
belongs to the principal and the server it was opened for (another
principal's, or another server's, call naming it is invalid params), and
ends with `gateway_end_context`, which stops its instance, or after
`supervisor.idle_timeout` without a call; its instance outlasts that by
a minute, so that a call just in time finds it, and is never stopped to
make room at `limits.instances_per_principal` (it holds the agent's
state). `limits.contexts_per_principal` (default 8) bounds the open
contexts. Contexts live in memory: a gateway restart ends them, as it
ends every instance. Legacy sessions are not offered contexts: each has
its own instance already.
*Policy:* the context tools are tools of the server
(`input.resource.context`); the shipped policy lets them follow the
server's tools as `sign_in` does: a permission naming any tool of the
server covers them, a denial only if it names every tool (`"*"`), and an
approval needed for every tool is needed to open a context too. Calls in
a context are decided like any other call of the tool. Opening and
ending are recorded in the journal (`mcp-context`).
*Rationale:* SEP-2567 asks stateful servers to move their state to
handles in tool arguments; the gateway makes those handles for servers
that do not, so that two conversations of one agent (two browser tasks,
say) need not share a browser. The handle is the gateway's, so policy,
limits and the audit see it, and a server needs no change. An id that
names an instance, bound to its principal, cannot reach anyone else's.
*Considered:* an instance per `clientInfo` (self-asserted, and one client
has many conversations); a header or cookie (no standard client sends
one back); handles for every `isolation: session` server without
setting (it changes servers' tool schemas, which administrators should
choose); contexts that survive a restart (the instances do not).

**D23 — The gateway in containers and Kubernetes: one gateway, a
launcher per platform.**
*Decision (accepted 2026-11-27 for 2.0.0, roadmap steps 46–48):* the
gateway runs in a container and in front of a Kubernetes cluster's MCP
servers as the same program, with `deployment: container`: the router,
policy, approvals, obligations and audit are unchanged; what depends on
the host is replaced behind the launcher interface and a few startup
checks (§5.12). Step 46 ships a container image that serves remote
principals only and servers that speak HTTP (their connectors as child
processes; stdio servers refused); step 47 adds a Kubernetes launcher
that runs each instance as a pod of its own, the systemd sandbox
translated into the pod's security context and a NetworkPolicy, with an
MCS level per instance where the nodes run SELinux, and a bridge in the
pod that carries stdio; 2.0 accepts more than one token issuer (a
cluster's ServiceAccount tokens next to the organization's identity
provider). One replica, with its state on a volume; several replicas
need a shared store (step 49). Host deployments keep working as they
are: host configuration, policy inputs and audit records stay
compatible, and anything removed follows the deprecation rule of 1.x
(deprecated in one minor release, removed in the next).
*Rationale:* the policy model, approvals and audit are what the gateway
is for, and they do not depend on the host; one code base keeps them
identical on both levels and lets a policy written for one apply to the
other. Isolating each instance is what the host gives through systemd
and SELinux; in a cluster a pod per instance gives the same boundary
with the platform's own means. Servers that speak HTTP need no new
isolation, so they come first.
*Considered:* the gateway as a sidecar of each MCP server (no
per-principal instances, policy and approvals per pod); a separate
"cloud" gateway (two code bases, two policy models); running the host
gateway privileged in a pod with systemd (it would need the node's
systemd and SELinux policy, and confine nothing the cluster sees);
`kubectl attach` for stdio (more rights, messages lost on reconnect);
several replicas in 2.0 (needs a shared store for state that is in
memory today).
*Why a major version:* a new deployment target with its own
configuration keys and a multi-issuer `http` block; the host package
stays compatible, so upgrading a host from 1.x needs no changes.
*Settled in review (2026-11-27):* the mode is one explicit setting,
`deployment: container` (default `host`), not detected from the
environment; stdio servers (definitions with `command`) are refused in
container mode until the Kubernetes launcher (step 47) runs them in pods
of their own, never as unisolated child processes in the gateway's pod;
more than one token issuer is supported (`http.issuers`, with
`http.issuer` kept as the one-issuer form); a server definition names
its pod with the keys `image`, `resources`, `node_selector` and
`tolerations`.
*Amended 2026-11-27 (managing a cluster gateway, roadmap step 48):*
2.0.0 includes a console (§5.12.7): the approval page grown into the
gateway's management page on the HTTPS listener, signed in through the
identity provider, showing the gateway's state and offering the control
API's actions, each decided by policy and audited. Kubernetes manages
what the gateway is told (ConfigMaps and Secrets from Git, rolled out
with the Deployment); the console manages what it does and never edits
the configuration. Probes (`/healthz`, `/readyz`) and the doctor's
container checks run in the gateway. Several replicas move to step 49.
*Settled in review (2026-11-27):* the console at `/console/`, beside the
approval page at `/approvals/`; `/healthz` and `/readyz` on the metrics
listener; the configuration read-only in the console, changed through
Git.
*Rationale:* without Cockpit and a host's shell, a cluster gateway
would leave its operators the command line through `kubectl exec`,
which needs exec rights on the namespace and acts as the gateway's
account, not as the operator. The approval page already signs people in
and is served where browsers reach the gateway, and the control API
already decides by policy what each caller may do, so the console adds
views and routes, not a new trust model. Keeping the configuration
declared keeps one source of truth and the cluster's review of changes.
*Considered:* an operator with custom resources for servers and roles
in 2.0 (more to build and to secure; the files in ConfigMaps serve both
levels, and resources can come later); editing the configuration in the
console (two sources of truth, and a write path from a browser into the
cluster); the Kubernetes Dashboard (shows pods, not approvals or
sessions); Cockpit in a pod (a host's console, needs the host's
accounts).

**D24 — Several replicas: each principal served by one, what people
reach shared.**
*Decision (accepted 2026-11-27, roadmap step 49; open since D23):* in
container mode the gateway may run as several replicas of one
Deployment (`replication` in `gateway.yaml`; one replica stays the
default and needs none of it). Each principal has an owner, one replica
that serves all of its requests, holds its instances, sessions, tasks,
contexts, idempotency outcomes, pseudonym vault and rate-limit counters
in memory as today, and makes its decisions. A replica that receives a
request of a principal it does not own authenticates it and forwards it
to the owner over a peer listener with mTLS; the owner validates the
token again. Ownership is a lease in the Kubernetes API, held while the
principal has something running and released after the idle timeout;
a principal whose owner is gone is taken by the next replica its
requests reach. What other people than the principal reach, `duration`
grants, pending approvals, notices, reviews, the principals' upstream
tokens and the clients seen, moves from `state_dir` to Secrets in the
gateway's namespace, written with compare-and-set and watched by every
replica; approvals, notices and their mail and webhooks are made once,
by the owner. The console and the control API show all replicas and
forward actions to the replica that holds what they act on. Policy
inputs do not change; audit records name their replica. Hosts are not
affected: a host runs one gateway.
*Rationale:* nearly all state the gateway keeps in memory belongs to one
principal and is used only by that principal's calls, and the largest
part of it, the instances, cannot move at all. Serving a principal in
one place keeps that state where it is, exact (rate limits, limits per
principal) and without a store round trip per call; only what approvers
and the console reach on another replica needs sharing, and that is
small and written at the pace of people. The Kubernetes API is already
there, already backed up with the cluster, and already spoken by the
gateway (the Kubernetes launcher): the store needs a Role, not a new
service to run and secure. Forwarding the request as it came, with the
owner checking the token, keeps one replica from speaking for a
principal it holds no token of.
*Considered:* all state in a shared store, any replica serving any call
(instances cannot move, so calls would still need an owner; every call
would touch the store; rate limits and vaults would need atomic shared
updates); affinity at the Ingress (MCP clients send no cookie, client
addresses hide behind NAT, and a hash of the `Authorization` header
moves a principal at every token renewal); owners by hashing the
principal over the replicas (a replica that comes or goes moves
principals and loses their instances); PostgreSQL or Valkey as the store
(another service to run, secure and back up; left possible behind the
store's interface); the existing files on a ReadWriteMany volume (file
locks over NFS, and no change notification across nodes); one active
replica and a standby (availability without more capacity, and the
standby still loses the instances); redirecting the client to the owner
instead of forwarding (needs every replica reachable at an address of
its own, and clients that follow redirects of a POST with an SSE
response).
*Settled in review (2026-11-27):* the store is the Kubernetes API
(Leases and Secrets), behind an interface, with no second store for now;
a forwarded request that finds the receiver no longer the owner fails,
and the client's retry is forwarded to the new owner, so that no replica
takes a principal on a peer's word; `limits.instances` bounds each
replica, so that starting an instance needs no store round trip (the
chart's replicas times the limit bounds the gateway).

**D25 — Servers discovered from labelled Services, granted by name.**
*Decision (accepted 2026-11-28, roadmap step 50, #465):* a cluster gateway may
discover MCP servers from Services that carry a label
(`mcp-gateway.io/server=true` by default) in namespaces its
configuration names (`server_discovery.namespaces`), each with a prefix
for the servers' names (`<namespace>-` by default). A Service becomes a
definition of a server that speaks HTTP at its cluster address; its
annotations set the name, the port and the path, nothing else. The
gateway watches the Services with a Role per namespace (get, list,
watch), and the definitions found join the reload of server definitions,
checked and put in force as files are. A definition in the ConfigMap of
the same name overrides or masks the discovered one. Discovery grants no
access: in the shipped policy a permission whose server is a glob
matches a discovered server only with `discovered: true`, so a server
is reached only by permissions that name it or say they mean discovered
ones. The console, the CLI, the doctor and the audit show a discovered
server's namespace and Service. Container mode only; hosts unchanged.
*Rationale:* in a cluster, a team adding an MCP server should not need
a change to the gateway's own configuration to make it reachable, but
it must not be able to give itself, or anyone, access by doing so: what
a server may do stays decided in the role data, which the gateway's
owner reviews. Services are what a team already creates for a server;
a label and three annotations are all it adds. The reload of definitions
already handles servers that come, change and go, so discovery is one
more source of definitions, not a new path. The ConfigMap staying in
charge keeps D23's one source for what the gateway is told.
*Considered:* an `MCPServer` custom resource with a controller (more
explicit, but a CRD, a controller and cluster-admin to install them;
it can still come, on top of the same reload); a generator outside the
gateway that writes the ConfigMap from the labelled Services (keeps Git
as the only path, but is not live, and needs a job with rights to write
the gateway's ConfigMap); discovery across the whole cluster (a
ClusterRole to read every Service, and any namespace could add servers);
taking all definition keys from annotations (a Service's owner could set
credentials, headers or a URL elsewhere); letting `server: '*'` match
discovered servers (the default viewer role would reach every team's
server the moment it is labelled); the MCP server card at a well-known
URL (not settled in the specification; it can feed the same definitions
later).
*Open for review:* the key's name (`server_discovery`) and the
annotations' prefix (`mcp-gateway.io/`); whether the prefix may be empty
for a namespace the gateway's owner trusts; whether HTTPS to a
discovered Service (with the cluster's CA) is in scope.

**D26 — SLES 15 SP7 hosts, confined with AppArmor.**
*Decision (accepted 2026-12-07, #496, #499):* the host packages build
for SLE 15 SP7 (`%{sle15}` in the spec), where AppArmor is the
mandatory access control, besides SLES 16 and Leap 16 with SELinux;
earlier service packs and Leap 15 are not targets. The gateway finds
the host's module at start (SELinux, AppArmor or none) and decides in
one place how an instance is confined (§5.8.1). A definition's
confinement is one key with an entry per module,
`confinement: {selinux, apparmor}`, defaulting to `mcpsrv_generic_t`
and `mcp-server-generic` (`mcpsrv_http_t` and `mcp-server-http` with
`url:`); `selinux_type` is deprecated, read as `confinement.selinux`
until it is removed. The profiles of the gateway, OPA, the built-in
servers, the systemd server, the generic server, the HTTP connector and
the sign-in helper ship in `mcp-gateway-apparmor`, loaded by the
package; the gateway sets `AppArmorProfile=` on each instance's unit
and starts no instance whose profile is not loaded. exec runs each
command in a child profile of its own, stacked on the server's (its
instances run with `no_new_privs`, under which AppArmor allows no other
change of profile), which the administrator keeps beside the command's
entry. Without MCS, instances of one server are
kept apart by uid, sandbox and Landlock, and a definition with
`landlock:` does not start without Landlock. The ports of servers that
speak HTTP, which SELinux's port types bound, are checked by the
gateway: 80 and 443, the SELinux proxy ports for proxies, and
`servers.http_ports` in `gateway.yaml`, never in a definition. The
client's label reaches the policy as `input.principal.security_label`
(`module`, `label`). On SLE 15 there is no `-selinux` or `-cockpit`
subpackage, and only the systemd profile server; container mode and
Kubernetes are unchanged.
*Rationale:* SLES 15 hosts are widely deployed, and the gateway's host
features (local clients, stdio servers, the system-management servers)
are what their users want; the container image gives none of them.
AppArmor profiles give the gateway, OPA and each server a wall
comparable to their domains, and Landlock gives the per-instance
separation of files that MCS gives. A server that asks for Landlock
never runs with less. One `confinement` key keeps a definition's
confinement in one place, with room for another module. A child profile
per exec command makes each command a separate, reviewable grant, as
its entry in `exec.d` is. Which ports servers reach stays the decision
of whoever owns `gateway.yaml`.
*Considered:* the container image only on SLES 15 (no stdio servers, no
local clients); host packages without mandatory access control (the
privileged servers would run as root without a profile); a profile per
instance, generated at run time (the closest thing to MCS, but loading
profiles needs `CAP_MAC_ADMIN` in the gateway, which could then change
the host's confinement); AppArmor's variables or hats per instance (they
do not separate two processes in one profile as categories do); ports
in definitions (whoever installs a definition would decide its network).
*Open for review:* which of the other profile servers (zypp, snapper,
podman, firewalld, suseconnect) follow, each with its profile; when
`selinux_type` is removed (the next minor release, by the compatibility
rule). Not yet done: the tests on SLES 15 SP7 itself (#526). Its minimums are measured (#527): cgroup2 only, systemd 254 with what the units use, Landlock ABI 6 once it is turned on (section 5.8.1).

## 10. Repository layout

```
cmd/
  mcp-gateway/            # daemon
  mcp-gateway-admin/      # doctor, the server gateway-admin; runs mcp-gateway-tools
  mcp-gateway-tools/      # inspect, profile, review (package mcp-gateway-tools)
  mcp-connect/            # stdio ↔ unix-socket shim
  mcp-http-connector/     # instances of servers defined with url (D15)
  mcp-oauth-helper/       # the requests of principals' sign-ins (D16)
  mcp-landlock/           # starts instances of definitions with landlock (D19)
internal/
  transport/              # unix, http (streamable), shim protocol
  authn/                  # peercred/peersec, OAuth resource server
  lsm/                    # which security module the host enforces (D26)
  principal/
  router/                 # MCP session, namespacing, filtering
  pep/                    # OPA client, decision application, obligations
  pseudo/                 # pseudonymization: detectors, per-session vault
  broker/                 # approvals, grants store, elicitation
  contract/               # JSON field lists of the stable interfaces (D10)
  metrics/                # counters and histograms, Prometheus text format
  doctor/                 # mcp-gateway-admin doctor: checks of an installation
  inspect/                # mcp-gateway-admin inspect: server inventory, draft roles, role check
  profile/                # mcp-gateway-admin profile: permissive run, denials, drafted module
  review/                 # mcp-gateway-admin review: source scan for what a server does to the system
  supervisor/             # systemd transient units, instance pool, MCS allocator
  landlock/               # Landlock rulesets: ABI, restricting a thread before exec, a program itself (D19)
  egress/                 # HTTP clients of the connector and the helper: -resolve, proxy
  oauth/                  # OAuth 2.1 client side: metadata, PKCE, the helper's steps
  signin/                 # principals' sign-ins, token store, tokens for instances (D16)
  audit/
  config/
policy/                   # default Rego bundle + tests
selinux/                  # mcp_gateway.te / .fc / .if
apparmor/                 # the servers' AppArmor profiles, for hosts with AppArmor (D26)
systemd/                  # mcp-gateway.service, mcp-gateway.socket, mcp-opa.service
packaging/                # OBS/RPM (suse/), sysusers, polkit, file server definition
profiles/                 # server setups (mcp-gateway-profile-*)
test/compat/              # previous minor release's configuration (D10)
test/tools/               # tests of tools/changelog and tools/check-release
tools/                    # changelog, check-release, check-tree, … (CI and releases)
changes.d/                # the changelog entries since the last release (tools/changelog)
docs/
```

## 11. Roadmap

1. **Design doc** (this document).
2. **Skeleton:** Go module, layout above, Makefile, CI (build, `go test`,
   `opa test`), placeholder SELinux module and systemd units.
3. **PoC** (done; `examples/dev` runs the gateway from a checkout):
   - unix-socket transport + `mcp-connect`;
   - protocol router for one backend (no aggregation yet);
   - OPA sidecar with the example policy; `allow`/`deny`/`ask`;
   - `form`-mode elicitation for `ask`;
   - one backend spawned via systemd in its own SELinux domain (the
     confined path is implemented but not yet exercised on a real host;
     the end-to-end test uses the unconfined `exec` supervisor);
   - pulled forward from step 4: `tools/list` filtering, audit records.
4. **Aggregation** (done): aggregated endpoint with namespacing; policy
   and filtering for resources, resource templates, prompts, completions
   and backend requests; instances shared by a principal's sessions with
   idle timeout; cancellation and progress mapping.
5. **Remote access** (done): Streamable HTTP transport and OAuth resource
   server (JWT/JWKS validation, RFC 9728 metadata, local account mapping).
6. **Approvals** (done): URL-mode and out-of-band approvals, control API,
   Cockpit approvals page, persistent grants.
7. **Packaging and hardening** (done, pending tests on a real host):
   openSUSE/SLES packages via OBS (`packaging/suse`), vendor/admin file
   layout, tighter systemd sandboxes; MCS allocation and per-session
   isolation were done with steps 3 and 4.
8. **Operations** (done): obligations, backend credentials, approver
   rules, sensitive elicitations; `list_changed` on policy changes; kernel
   audit, keyed argument digests and correlated OPA decision logs; signed
   policy bundles; restart backoff; mTLS with certificate-bound tokens;
   Cockpit tabs for servers, policy and audit.
9. **Data protection** (done): pseudonymization of results and sampling
   requests with per-session reversible tokens, policy-controlled
   re-identification (§6.3.1).

Steps 1–9 made a proof of concept with all designed functions. Running it
with real MCP servers (systemd, firewalld, snapper, zypp, suseconnect)
showed where it is not yet a product: every server needed SELinux rules,
polkit rules or sandbox settings worked out by hand, the packages broke
on SLES 16 although CI (Tumbleweed only) was green, and agents differ in
how they use sessions. Steps 10–15 lead to a 1.0 for SLES 16 and Leap 16.

10. **Server profiles, tested on the target distributions:**
    - setup packages `mcp-gateway-profile-<name>` (installing one
      enables the server) for systemd-mcp (openSUSE/systemd-mcp),
      firewalld-mcp (janvhs/firewalld-mcp), mcp-server-zypp,
      suseconnect-mcp (SUSE/connect-ng) and mcp-server-snapper
      (aschnell/mcp-server-snapper): server definition with sandbox
      settings, account and polkit rule where needed, and shipped roles
      (`data.mcp.profiles`, §6.4) to bind users to; the SELinux domains
      in `mcp-gateway-selinux` (done);
    - privileged backends (§5.7.1, D9) for package installation with
      mcp-server-zypp, with a VM test that installs and removes a
      package through the gateway after an approval (done);
    - what a server cannot do behind a gateway (own interactive polkit
      checks, unused options, fixed state paths) goes to its upstream
      as an issue or patch rather than into a workaround here;
    - the VM test (SELinux enforcing, no denials) runs these servers, not
      only the file server, and reads and changes something through each,
      with an approval;
    - CI builds the servers from their upstream sources at pinned
      versions and VM-tests on Leap 16 and Tumbleweed (SLES 16 through
      the OBS builds; testing it in CI would need a registration code),
      plus an upgrade test from the previous release.
11. **Server onboarding:** tools that draft what step 10 worked out by
    hand for each server. They propose and an administrator decides:
    who may call what is a policy decision, and what a server says about
    its tools (MCP tool annotations) is not to be trusted.
    - `mcp-gateway-admin inspect` starts a server (through its definition and
      the supervisor, or a bare command) and asks it for its tools,
      prompts and resource templates. It reports names, argument
      schemas, annotations and a read/change classification, drafts a
      server definition and roles (a reader role with the tools the
      server marks read-only and whose names do not say otherwise, an
      operator role that adds every other tool with approval), and checks role
      data against the tools the server really has: a permission that
      names a missing tool is an error (a shipped systemd role named
      `list_units`, which systemd-mcp does not have) (done);
    - `mcp-gateway-admin profile` runs a server in its own domain, permissive
      for that domain only (a new domain from the template for a server
      without one), calls its reading tools with arguments from their
      schemas (others only from a calls file or on request, on a
      throwaway system) and records the SELinux denials in both
      directions (D-Bus replies, polkit reading the process); from these
      it drafts the module, file contexts and definition (domain,
      network), and reports what allow rules cannot express: helpers
      that need a transition, capabilities (the account), refused
      authorizations (polkit), SELINUX_ERR records. `--verify` repeats
      the calls enforcing and fails on a denial; the VM test profiles
      firewalld-mcp as an unknown server and verifies the draft (done);
    - `mcp-gateway-admin review` scans the server's source (Go, Python,
      JavaScript/TypeScript, C/C++, Rust; for Go only the packages its
      main package imports) for programs it runs, D-Bus names and polkit
      actions, paths, network access, root checks and environment
      variables, with file and line and the SELinux type on the system;
      with a profiling run's denials it marks what that run did not reach
      (as `rpm -qdf` in systemd-mcp's `list_log`, found by hand in step
      10). The CI job that builds the setup servers reviews their sources
      (done).
12. **Stable interfaces** (D10):
    - versioned `gateway.yaml`, server definitions and role data
      (`version: 1`; other versions are refused with a clear error);
      deprecated keys are read with a warning at start and with
      `--check`; CI loads the previous minor release's configuration
      (`test/compat`) (done);
    - versioned policy input and decision documents (`version`), and
      the control API (`/v1`), with their fields fixed by contract
      tests so that a field cannot be renamed or dropped unnoticed
      (done).
13. **Operability:**
    - `Type=notify` with a systemd watchdog for the gateway: ready once
      its sockets are up, a status line (sessions, server instances,
      pending approvals), and watchdog pings only while the locks of the
      router, the instance pool and the approval broker can be taken, so
      that a deadlocked gateway is restarted (after the Go runtime wrote
      every goroutine's stack to the journal on SIGABRT) (done);
    - metrics (decisions, pending approvals, instance starts and
      failures, OPA latency) in the Prometheus text format, for root on
      the control socket (`GET /v1/metrics`) and optionally over plain
      HTTP (`metrics.listen`, port type `mcp_metrics_port_t`), without
      names or arguments in labels (done);
    - a self-check command that finds what had to be debugged by hand:
      servers that do not start, SELinux denials for a backend, missing
      polkit rules, role data that does not validate, principals without
      roles: `mcp-gateway-admin doctor` also checks the services, that OPA
      decides, and roles naming tools a server does not offer (done).
14. **Security assurance:**
    - fuzzing of the JSON-RPC parser, the HTTP transport and the policy
      input, as Go fuzz targets with security properties (no request
      without a valid token reaches a session, none reaches another
      principal's; what policy decides on is what the server reads); CI
      runs each for a minute. It found that a server decoding arguments
      case-insensitively could read `{"Path": …}` or a repeated key
      differently from policy; such requests are refused now (§8)
      (done);
    - a review of the threat model (§8), with residual risks per threat
      (done);
    - an external review of identity, approvals and the control socket;
    - decisions on the open items that matter in production: rate-limit
      counters stay in memory (D11), decisions and grants apply when a
      call starts while updates of subscribed resources are decided
      anew (D12), path arguments are constrained as strings and servers
      confine their own file access (D13, the file server with
      `os.Root`) (done).
15. **Client compatibility:** tested and documented behaviour with Kit,
    Claude Code and other MCP clients (sessions, elicitation, approval
    timeouts, `list_changed`), in three stages:
    - client libraries in CI (`test/clients`, `e2e/clients_test.go`): the
      official TypeScript and Python SDKs and mcp-go (Kit's), over
      `mcp-connect` and HTTPS, on discovery, calls, both kinds of
      approval, `list_changed` and cancellation. Found and fixed: calls
      waiting for approval reported nothing, so clients with request
      timeouts (the TypeScript SDK: 60 s) gave up before the approval
      timeout (120 s); they report progress now. Task and experimental
      capabilities of servers were passed on, though the gateway routes
      neither; a `server/discover` probe (MCP 2026-07-28) was audited as
      a denial (done);
    - Kit, Claude Code and other agents: setup, session behaviour,
      timeouts, approvals and policy changes per agent, from Kit's source
      and Claude Code's behaviour against a probe server, in the user
      guide (chapter 5) (done);
    - a limit on sessions and instances per principal, decided with what
      the clients showed (D14) (done).
16. **A smaller gateway** (0.7): the daemon keeps only what runs the
    gateway; the tools for administrators move to a program of their
    own, so that the gateway's entry point, package and SELinux domain
    carry nothing but the gateway:
    - `mcp-gateway-admin` with the commands `doctor`, `inspect`,
      `profile`, `review` and `serve` (the MCP server `gateway-admin`,
      until now `mcp-gateway admin-server`); `mcp-gateway` keeps running
      the gateway, `--check`, `--check-policy-data`, `--version` and
      `help` (done);
    - its own program type (`mcpsrv_admin_exec_t`, as other servers
      have): `mcpsrv_admin_t` is entered on it instead of on the
      gateway's `mcpgw_exec_t`, so that, from 0.8 on, no backend domain
      has an entry point on the gateway binary (done);
    - packages: `doctor` and `serve` in `mcp-gateway`, which needs them
      to check itself and to offer `gateway-admin`; `inspect`, `profile`
      and `review`, which onboard servers, in `mcp-gateway-tools` (done);
    - `mcp-gateway inspect` and the others keep working in 0.7: they run
      `mcp-gateway-admin` with a deprecation warning, as D10 has keys go
      (changelog "Deprecated"), and go away in 0.8; so does a
      definition starting `mcp-gateway admin-server`, which gets a
      warning, and the entry of `mcpsrv_admin_t` on `mcpgw_exec_t` it
      needs (done);
    - the program name `mcp-fs-demo`, deprecated in 0.6, goes away: the
      link, its file context and the warning for definitions naming it
      (done).
17. **Cleanup and stream expiry** (0.8):
    - what 0.7 deprecated goes, as D10 has it: `mcp-gateway inspect`,
      `profile`, `review`, `doctor` and `admin-server` are unknown
      commands (status 2, naming `mcp-gateway-admin`), a definition
      starting `mcp-gateway admin-server` is reported (`--check`, at
      start, the doctor) as one that cannot start, naming
      `mcp-gateway-admin serve`, and `mcpsrv_admin_t` loses its
      entry on `mcpgw_exec_t`: no backend domain has an entry point on
      the gateway binary (done);
    - an HTTP stream ends when the token that opened it expires (§12):
      the gateway closes a session's GET stream and its request streams
      at the token's `exp`, as it refuses new requests then; a client
      resumes with a fresh token (`Last-Event-ID`), and a pending call's
      answer is replayed to it. The expiry is audited
      (`mcp-token-expired`) and counted (done).
18. **Live server definitions and what 0.7 showed** (0.9):
    - the gateway reloads the server definitions when a file in
      `servers.d` changes (noticed like policy changes, every
      `policy.watch_interval`) and on `systemctl reload` (SIGHUP), so
      that a setup package installed or updated with the gateway
      running takes effect without a restart: new and changed servers
      start their next instances from the new definition (a session's
      next call moves it to an instance of the new definition; the old
      instance runs until no session uses it and no call on it is
      running; instances of removed servers stop once their calls are
      answered), and clients get `notifications/tools/list_changed`.
      A reload never stops or crashes the gateway: the new definitions
      are loaded and validated completely before they replace the old
      ones, and anything that goes wrong (a file that does not parse or
      validate, a duplicate name, a file removed while it is read, even a
      panic in the loader) keeps the previous definitions in force,
      logged at error and reported by the doctor, and the gateway goes on
      serving; tests feed it such files while sessions run. The change
      is audited (`mcp-config-reload`); `GET /v1/status` reports a failed
      reload (`servers_error`). A gateway still ran from definitions
      it loaded before an update otherwise, as seen on a 0.7.0 system
      whose setup servers then started in `mcpsrv_generic_t` (done);
    - the doctor checks the labels of every program the gateway's and the
      setups' SELinux modules give a type to, not only the servers'
      commands: a helper the server starts (zypp's `zypp-mcp-tool`,
      `rpm_exec_t`) labeled `bin_t` runs in the wrong domain too (done);
    - approval mail reaches the users whose primary group an approver
      group is, which NSS does not list as members (done).
19. **The rest of the configuration live, and what a reload leaves
    behind** (0.10):
    - `gateway.yaml` is reloaded like the server definitions (when the
      file changes, and on `systemctl reload`): keys that can change
      without ending sessions take effect at once (`approval_timeout`,
      `approvals.url_template` and `progress_interval`,
      `notifications.email`, `limits`, `supervisor.idle_timeout` and
      `start_timeout`, `policy.timeout` and `watch_interval`), and the
      TLS certificate
      and key of `http` and the SMTP password are read anew, so that a
      renewed certificate needs no restart. Keys bound to what the
      gateway set up at start (sockets and their group, `http.listen`
      and the identity provider, `metrics.listen`, `state_dir`, the
      supervisor's mode, SELinux and MCS range, the servers
      directories) keep their running values: the gateway logs them,
      `GET /v1/status` lists them (`restart_needed`) and the doctor
      warns until a restart. The same rules as for server definitions
      hold: the whole file is validated before anything changes, a file
      that does not load (or a panic) keeps the configuration in force,
      is logged at error, audited (`mcp-config-reload`) and reported
      (`config_error`), and the gateway goes on serving. A renewed
      certificate or password file counts as a change of the
      configuration (done);
    - instances that run from a previous server definition (step 18)
      show as such: `GET /v1/servers` marks them (`definition:
      "previous"`), Cockpit's Servers tab shows them apart and
      shows a failed reload or a pending restart, with the error, and
      offers to reload the configuration (administrative access,
      `systemctl reload`); a removed server is listed while instances of
      it run (`removed`) (done);
    - HTTP streams: a server's notification or request that belongs to
      a client request (progress, logging during the call, elicitation,
      sampling) goes to that request's stream, not to the most recently
      opened one (§12); what belongs to no request goes to the GET
      stream. A backend's request or log message belongs to a client
      request when the session has exactly one call in flight on that
      backend: JSON-RPC does not say which call a backend means (done).
20. **Changes at once, a doctor that names what to do, and MCP servers
    that speak HTTP** (0.11):
    - changes to `gateway.yaml`, `servers.d`, the TLS certificate and
      key and the SMTP password file are noticed when they are written
      (inotify on the files and their directories, which also catches a
      file replaced by rename, as certbot and editors do), not within
      `policy.watch_interval`; a burst of writes is reloaded once, after
      the last. Polling stays as the fallback (a file system without
      inotify, a watch that could not be set) and keeps its interval
      (done);
    - the doctor warns only about what an administrator can change, and
      each warning names the change; a check that cannot tell whether
      something is wrong (as `polkit` for a server that may not use
      polkit at all) reports OK with a note, or nothing. Every WARN is
      gone through against this rule and the cases are tested. Its
      output is stable for monitoring: the exit status stays 1 for a
      failure and 0 otherwise, `--strict` exits 3 when there are
      warnings, and `--json` gives each result a stable `check` id and
      `status`, documented in the reference; Cockpit's
      Servers tab shows the doctor's summary with a link to the details
      (done);
    - approval mail reaches the users whose primary group an approver
      group is also where the user database does not enumerate (SSSD,
      LDAP without `enumerate = true`, §12): besides `getent passwd`,
      the gateway looks at the local principals it has seen (kept in
      `state_dir` by name, their primary group read with `getent passwd
      NAME`, which needs no enumeration). The doctor warns about an approver group in
      which neither finds anyone, naming `user:` approvers as the way
      out (done);
    - MCP servers that speak Streamable HTTP, on the host or elsewhere,
      go through the same pipeline as stdio servers (policy, approvals,
      obligations, audit, limits): a definition gives `url` instead of
      `command`. The gateway's domain gets no outbound network: each
      principal's instance of such a server is a connector
      (`mcp-http-connector`, in its own domain `mcpsrv_http_t`), started
      by systemd like other instances, which speaks stdio to the gateway
      and HTTP to the server, with the instance's network limited to the
      server's address (`IPAddressAllow`, resolved at start). Headers
      (an API key, a bearer token) come from `credentials`, per server;
      the server's notifications, requests (elicitation, sampling) and
      its own session and stream resumption are relayed as for stdio
      servers. `mcp-gateway-admin inspect`, `profile` and the doctor
      handle such servers; a VM test runs one. Signing in to the server
      for each principal (OAuth to the upstream) is not part of 0.11
      (§12) (done);
21. **Policy at once, releases that check themselves, and HTTP servers
    behind proxies and per-user sign-in** (0.12):
    - the Release workflow refuses a tag that does not match what it
      releases: the spec's `Version` and the first CHANGELOG heading
      must name the tag's version, and the tarball must equal `git
      archive` of the tag; a mismatch fails the run before anything is
      published, naming the file to fix (0.10.1 shipped a spec saying
      0.10.0); `tools/check-release` runs the same check before tagging,
      and the published files are downloaded again and verified (done);
    - policy changes are noticed when written: with local policy (the
      directories OPA runs with `--watch`, and the role data), the
      gateway watches them with inotify as it does its configuration
      (step 20) and checks OPA's fingerprint right after a change
      settles, so agents are told to list their tools again at once.
      Bundles from a bundle server keep being polled every
      `policy.watch_interval` (§12) (done);
    - a server defined with `url` may name a proxy (`proxy:
      http://host:port`, credentials for it from `credentials`): the
      connector tunnels through it (`CONNECT`; TLS still ends at the
      server, whose certificate it verifies), and the instance may then
      reach the proxy's addresses only. No proxy is taken from the
      environment (§5.7.2) (done);
    - signing in to a server defined with `url` for each principal
      (OAuth 2.1 with PKCE, as the MCP authorization specification
      describes): the server's protected resource metadata names its
      authorization server; a principal's first call asks them to sign
      in through a URL elicitation (the approval page, or the client's
      own URL handling), the callback comes to the gateway's HTTP
      listener, and the tokens are kept per principal and server in
      `state_dir`, encrypted with a key only the gateway reads. The
      gateway makes no outbound connection for it either: the code
      exchange and refreshes go through a confined helper that reaches
      only the authorization server, and the access token reaches the
      principal's connector instance as a credential, never a command
      line (§5.7.3, decision D16). A principal
      can sign out (Cockpit, control API), and an administrator can
      revoke a principal's tokens; the audit trail records sign-ins,
      refreshes and revocations, never tokens (done).

22. **Sign-in that lasts, for every client, and releases without
    stray files** (0.13):
    - a signed-in principal's instance outlives its access token: a
      connector whose server answers `401` asks the gateway for a new
      token over its stdio (`mcp-gateway/token`, a request only the
      gateway answers; never passed to a client, never on a command
      line), sends the request again with it, and exits (status 77)
      only when the gateway has none (the principal must sign in
      again). Instances no longer get `RuntimeMaxSec=` from the token's
      expiry, so the principal's session with the server, and its
      resumable streams, stay (§5.7.3, decision D16 amended, §12)
      (done);
    - signing in works with clients without URL elicitation: the call's
      error, and the `notifications/message`, carry a short link to the
      gateway's HTTP listener (`<origin>/oauth/start/<id>`, valid while
      the sign-in waits, `sign_in.timeout`; the callback uses it up)
      that leads to the authorization server, so the agent can show it
      and any principal, remote ones without a local account included,
      can sign in without the Cockpit page. The page after the callback
      names the principal and server it signed in for (§12) (done);
    - tokens do not outlive their server's definition: when a definition
      with `sign_in` is removed, loses `sign_in`, or changes its `url`
      (tokens are bound to it, RFC 8707), the gateway revokes the
      tokens at the authorization server where it offers revocation
      (through the helper, with the previous definition) and deletes
      them, auditing each as a sign-out by the gateway. Today they stay
      in the token store. `DELETE /v1/sign-ins/{server}` and Cockpit
      report whether the tokens were revoked at the authorization
      server or only deleted (done);
    - nothing but sources reaches a release: CI, `tools/check-release`
      and the Release workflow refuse a tree holding a program (an ELF
      file or any file with NUL bytes) or a file of more than 1 MiB,
      naming each (0.12.0 and 0.12.1 shipped two programs built in the
      top directory, 27 MB) (done);
    - the doctor tells systemd-mcp versions apart: it warns about a
      missing `com.suse.gatekeeper.readlog` rule only when the server
      reports a version before 0.3.5 (or none) at the doctor's probe,
      and with 0.3.5 or later notes that the rule is no longer needed,
      so that the systemd setup can drop it once its package requires
      systemd-mcp 0.3.5 (done);
    - remote access is set up and checked in one command:
      `mcp-gateway-admin setup http` fills in the `http` block of
      `gateway.yaml` from the public URL and the issuer (keeping the
      other keys and the comments; the new file must load before it
      replaces the old one), and checks the chain end to end, each
      failure saying what to do: the identity provider's discovery
      document and keys as the gateway fetches them (the issuer exactly
      as tokens carry it, a CA the system trusts, PKCE S256), the
      certificate and the firewall as the doctor checks them, the SELinux
      labels of the listener's port and of the identity provider's port,
      the listener as a client reaches it, and an access token as the
      gateway takes it: the principal and groups it makes, or why it is
      refused (audience, issuer, expiry, scope). The gateway's domain
      also reaches the identity provider on `http_cache_port_t` (8080,
      Keycloak's default), where it could not fetch the keys before.

23. **Scopes that narrow** (0.15, §6.7, D17):
    - token scopes as a ceiling (§6.7, decision D17, accepted): the
      token's scopes in the policy input; an optional `scopes` map in the
      role data from scopes to ceilings (roles, permissions, or
      unlimited; a `default` for tokens without a named scope); requests
      outside the ceiling denied without approval and hidden from lists,
      with an `insufficient_scope` challenge over HTTP for clients to
      step up; checks in `--check-policy-data`, the ceiling in `setup
      http --token`, Cockpit and the audit trail; the user guide with
      Keycloak client scopes, and with roles assigned in the identity
      provider through `http.groups_claim` (done);
    - for agents of MCP 2026-07-28 (§5.11) the same per request: a
      request outside the ceiling is answered with the `insufficient_scope`
      challenge (`403`) over HTTP, and a call's tool error on the
      socket; a ceiling also applies to subscriptions (`resources.subscribe`)
      and to the requests of a multi round-trip call (done: each round is
      decided with its token; a resource subscription outside the ceiling
      is left out of a `subscriptions/listen` stream, as other refused
      ones are);

24. **Modern MCP servers** (0.14, §5.11, D18):
    - the server side dual-era over stdio: era probed per definition
      (`server/discover`, fallback to `initialize`, a server that exits
      on the probe started again and initialized), requests with
      `_meta`, `subscriptions/listen` toward servers (list changes,
      resources clients subscribed to), the log level per request,
      `UnsupportedProtocolVersionError` handled, `resultType` removed for
      legacy agents; legacy servers moved to 2025-11-25; `inspect` and
      the doctor probe the same way (done);
    - the connector modern: era by a modern request's `400`, the required
      headers (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`), no session
      (done);
    - the agent's capabilities in requests as policy allows (done);
    - servers' `InputRequiredResult` passed to legacy agents as requests
      over their session and retried at the server (§5.11.4), with policy
      on each input request (done);
    - the sign-in: `iss` validated (RFC 9207), `application_type`
      in dynamic registration (done);
    - tests against modern servers built with the SDKs that speak
      2026-07-28, stdio and HTTP (done: `test/servers`,
      `e2e/servers_test.go`, Go, Python and TypeScript SDKs).

25. **Modern MCP agents** (0.14, §5.11, D18):
    - requests served statelessly beside legacy sessions: headers checked
      against the body, `server/discover`, per-request capabilities and
      log level, `ttlMs` and `cacheScope` on lists and reads, error codes
      per era (done);
    - `subscriptions/listen` (done);
    - approvals and sign-ins as multi round-trip requests with a sealed
      `requestState`; waiting rounds bounded by `approvals.retry_wait`;
      a modern server's input requests passed on to modern agents
      (done);
    - session state re-scoped (pseudonym vault per principal and
      endpoint, limits on requests and streams per principal) (done);
    - legacy servers' requests during a modern agent's call refused and
      audited (§5.11.4) (done);
    - the client suite with the modern SDKs (Python `mcp` 2.3, mcp-go
      1.1, the TypeScript SDK 2.3's `@modelcontextprotocol/client`)
      over the socket and HTTPS, and serving modern agents switched on
      (done).

26. **Kit's approvals as long as before** (0.15, backported to 0.14.1;
    a regression of 0.14):
    - the problem: since 0.14, mcp-go 1.1 (Kit 0.121) speaks MCP
      2026-07-28 with the gateway. It gives up on a call after three
      answers in a row that ask for nothing (`maxLoadSheddingRoundTrips`,
      a constant), so an approval out of band or on the page ends for
      Kit after about three rounds of `approvals.retry_wait` (75 s).
      Before 0.14 the call waited up to `approval_timeout`. Kit declares
      neither elicitation nor roots, so the gateway cannot ask it for
      something that resets the count;
    - in the gateway: `agents.max_version` caps the MCP version per
      client name (`clientInfo`), shipped with `kit: "2025-11-25"`
      (§5.11, "Version per client"). Kit falls back to the handshake
      and waits up to `approval_timeout` again, with a session. The
      name is self-asserted; it chooses the protocol, never what is
      allowed (§5.2). Reloadable; `{}` caps no client (done);
    - the client suite checks it: the TypeScript SDK 2.3, the Python
      SDK 2.3 and mcp-go 1.1, named as a capped client, fall back to
      2025-11-25, and an approval out of band longer than their request
      timeout is one call (done);
    - in the gateway, for clients that speak 2026-07-28 (the cap
      removed): `agents.no_request_timeout` names clients without a
      request timeout of their own, shipped with `[kit]`; a round of an
      approval or a sign-in waits for them until it is decided (up to
      `approval_timeout`, `sign_in.timeout`) instead of
      `approvals.retry_wait`, so mcp-go never sees three rounds that
      ask for nothing (done);
    - upstream, later: a change to mcp-go that treats an answer without
      input requests as "retry later" with a backoff and a bound on
      rounds, as the Python and TypeScript SDKs do. Then the shipped
      cap and list can go;
    - considered: offering tasks to clients that declare them (Kit
      does), so that an approval becomes a task the client polls (more
      general, but tasks would need policy and obligations on their
      results, which the gateway does not offer yet).

27. **Documentation that costs fewer tokens** (0.16; done):
    - the problem: agents read the gateway's documentation through the
      `gateway-docs` server (`mcp-server-fs --read-only` on the docs
      directory). Its only search, `search_files`, matches file names,
      and `read_text_file` returns a whole file or its first or last
      lines. So an answer costs the index (about 2k tokens) and a whole
      chapter (6k to 12k), or `architecture.md` (about 41k), or the
      changelog (about 23k), most of it beside the question;
    - text search in `mcp-server-fs`: a tool `search_text` (read-only,
      every `fs` server) returning the lines below a path that contain a
      text or match a regular expression (`regexp: true`; RE2, so no
      backtracking), case-insensitive by default, with the file, the
      line number and a few lines of context (`context`, default 2),
      capped by count (`maxResults`, default 50) and by `--max-read`,
      with `truncated` when there are more. It skips binary files and,
      as `search_files` does, btrfs `.snapshots` directories and
      `excludePatterns`; its `path` argument is the other tools', so
      `args` conditions and `arg_constraints` on `path` apply to it;
    - line ranges in `read_text_file`: `offset` (the first line, from 1)
      and `limit` (how many lines) beside `head` and `tail`, so that an
      agent reads the section around a match; the result says which
      lines it holds and how many the file has;
    - the `gateway-docs` server's instructions: search first
      (`search_text`), then read the lines around a match
      (`read_text_file` with `offset` and `limit`); read
      `architecture.md` and `CHANGELOG.md` by section, never whole;
      `README.md` still names the file for a question and the error
      messages;
    - policy: the tool is new, so a role must allow it. The shipped
      role `gateway-docs-reader` allows every tool of the server; the
      shipped role data's `developer` gets `search_text` beside
      `search_files` (an installed `rbac/data.json` is kept on update:
      the CHANGELOG says to add it). It is not named `read_*`: roles
      written for reading do not gain it unnoticed;
    - tests: the tool's unit tests (literal and regular expression,
      case, context at file edges, caps, binary files, symbolic links
      out of the root refused as for the other tools); `read_text_file`
      ranges; the client suite reads the docs as an agent would (search,
      then the range), and a test that the instructions name only tools
      the server has.

28. **An outline of the documentation** (0.16; done):
    - the problem: search (step 27) finds a precise term (a setting, an
      error message, "D17"), but a broad question ("how do approvals
      work for modern agents?") has no such term, matches in many
      places, and an agent falls back to reading a whole chapter or
      `architecture.md`;
    - a tool `outline_file` in `mcp-server-fs` (read-only, every `fs`
      server): the ATX headings of a file (`#` to `######`) with their
      line numbers and the lines and bytes of each section, to the next
      heading of the same or a higher level; `maxLevel` leaves out
      deeper headings (their lines stay in their parent's section).
      Lines in fenced code blocks (backticks or tildes) are not
      headings: the docs have `# /etc/…` comments in examples. Setext
      headings (a line underlined with `=` or `-`) are not recognised,
      as a line of dashes is as often a rule. The file is read as a
      stream, so its size is not bounded by `--max-read`; the outline
      is small (about 3 KB for `architecture.md`, 5 KB for the changelog);
    - chosen over outlines generated into the docs at build time: always
      current, works for any Markdown file of any `fs` server, and no
      build step or check that line numbers are current;
    - the `gateway-docs` instructions: for a broad question, read the
      outline, then the one section (`read_text_file` with `offset` and
      `limit` from the outline);
    - policy: a new tool, as `search_text`: `gateway-docs-reader` and
      `viewer` allow every tool of `gateway-docs`; the shipped role
      data's `developer` gets `outline_file` for `fs`. Not named
      `read_*`, for the reason given in step 27;
    - limits: the roadmap and decisions sections keep their items as
      list entries, not headings, so the outline does not split them
      (about 34 KB and 22 KB); search covers those ("step 26", "D17");
    - tests: headings and section extents, fenced code (backticks and
      tildes, a fence of the other kind inside one), `#tag` and indented
      code not headings, `maxLevel`, files without headings, directories,
      binary files and links out of the root refused; the section's
      line range read back with `read_text_file`; an end-to-end test
      reads the docs through the gateway by outline (outline, then the
      section).

29. **Tools that tell the agent what it may do** (0.17; done:
    descriptions and `tool_notes`, denials, `gateway_capabilities`
    with a pointer in the instructions, §6.3):
    - the problem: an agent learns what a user may do only by trying.
      The gateway's instructions are a fixed text (name prefixes, where
      the gateway's configuration and documentation are); a backend's
      own instructions reach the agent only in a session for that one
      server; a tool's description is the server's, which knows nothing
      of the user's roles; and a denial says "denied by policy" without
      what the roles allow or what to use instead. Agents probe: `fs`
      outside the home, the systemd server's `get_file` on `/run`, a
      relative time where a server wants RFC 3339. The gateway knows the
      answers per principal, from the role data the policy decides on;
    - tool descriptions with the principal's limits: in `tools/list`,
      each tool's description gets one line from the principal's
      matching permissions: the `args` and `arg_constraints` patterns,
      in words where they are simple ("only paths under /etc/systemd and
      /usr/lib/systemd") and as the pattern otherwise, and
      `require_approval` with its channel ("needs a human approval, in
      Cockpit or by mail"). Only role data is summarised, not custom
      Rego, so the line says "according to your roles". The line changes
      when the roles do; the gateway already sends `list_changed` then;
    - denials that say why and what instead: a denial names the rule
      that failed (the argument and the patterns the roles allow, the
      tool no role grants, the scope missing), and, where the shipped
      servers are there, where to look instead (the gateway's
      configuration: `gateway-admin` `show_config`). Custom policy keeps
      its own `reason`. Only what the principal's own roles allow is
      named, never other users' roles;
    - per-principal instructions: the instructions of an aggregated
      session list the servers the principal sees, one line each (what
      it reaches, its limits, a short form of the server's own
      instructions), after the fixed text of today. Within a budget
      (about 600 tokens; longer server instructions are cut, with a
      pointer to the capabilities tool), since clients put instructions
      into every request. (Not done: the instructions only point to the
      capabilities tool. A per-principal list at connect would have
      cost each first connect up to the discovery of every server, for
      what the tool gives on demand);
    - a capabilities tool: `gateway_capabilities` (offered to every
      principal, decided by policy like any tool) returns the
      principal's servers, tools, argument limits and approval rules in
      full, and the paths and services no visible server reaches. Pulled
      when the agent is unsure, so it costs nothing until then. (A
      resource with the same content was left out: every client calls
      tools, fewer read resources);
    - notes per tool from the administrator: `tool_notes` in a server
      definition (`list_log: "from: RFC 3339, e.g.
      2026-10-07T11:00:00+02:00; relative times are refused"`), appended
      to the tool's description and listed by the capabilities tool, for
      what an upstream server's schema does not say. Reloadable like the
      rest of the definition; `check_config` warns on a note for a tool
      the server does not have;
    - what it does not change: the policy still decides every call; the
      text is advice to the agent, derived from the same data, never
      trusted back. A principal learns only its own limits, which it can
      find out by trying anyway;
    - tests: the description line for `args`, `arg_constraints` and
      approvals (and none without a matching permission); denial texts
      for each failing rule; the instructions within budget and per
      principal; the capabilities tool against the role data;
      `tool_notes` in descriptions and in `check_config`; e2e: an agent
      that reads a limit from the description does not make the call
      that would be denied.

30. **Landlock as a second wall** (0.18, D19; stage A done: the
    launcher, `landlock`, the rulesets of the shipped `fs`,
    `gateway-docs` and `exec`, the doctor's check; stage B done: `fs`,
    `exec`, the connector and the sign-in helper restrict themselves,
    `exec` to the trees its commands name, widened by a command file's
    `landlock`; stage C done: `inspect` with a command or `--exec` runs
    the server under Landlock, `--home`, `--network`, `--allow`;
    `profile` runs through systemd and `review` runs no server; stage D
    done: the doctor and Cockpit name the ruleset as the likely cause,
    `profile` drafts the trees from what the instance had open; the
    setups' rulesets done: `systemd`, `firewalld`, the unprivileged
    `zypp`; snapper, the privileged zypp and suseconnect have none):
    - the problem: an instance's isolation works on types and whole
      trees. Its SELinux domain allows a type (`mcpsrv_fs_t` reads any
      `user_home_t`; home files carry no MCS categories that tell users
      apart), its unit's sandbox shows whole trees (`ProtectHome=read-write`
      shows all of `/home`), and what keeps alice's `fs` instance out of
      `/home/bob` is DAC alone: a world-readable file in bob's home, or a
      group set too wide, is readable through the gateway. The policy
      checks path arguments as strings (D13, §8); a server that follows a
      link without confining itself leaves the allowed tree within what
      its account and domain allow. And the tools that run servers
      without systemd (`inspect`, `profile` and `review` with a command or
      `--exec`, the supervisor's `exec` mode) have no sandbox at all;
    - Landlock (in the kernels of SLES 16, Leap 16 and Tumbleweed) lets a
      process restrict itself and its children to file hierarchies, for
      good: unprivileged, stacked with SELinux (both must allow), binding
      root too (capabilities do not bypass it), following the real
      hierarchy rather than path strings. It is a second wall, not a
      replacement: no labels, no D-Bus or other IPC, TCP ports but no
      addresses, per process and not per call;
    - first, the facts. On a 16.1 system (kernel 6.12.0-160100.7) the
      LSM list is `lockdown,capability,landlock,yama,selinux,bpf,ima,evm`
      (Landlock active, stacked with SELinux: each must allow) and the
      Landlock ABI is 6: file access (ABI 1 to 3, 5: refer, truncate,
      device ioctls), TCP bind and connect (4), and scoping of signals and
      abstract unix sockets (6); no audit records of denials, which later
      kernels add. The VM tests record the same for Leap 16 and
      Tumbleweed (`/sys/kernel/security/lsm`, the ABI from
      `landlock_create_ruleset` with `LANDLOCK_CREATE_RULESET_VERSION`);
      a decision (D19) records the design;
    - stage A, a launcher: `mcp-landlock` (in `/usr/libexec/mcp-gateway`)
      applies a ruleset and executes the server; the supervisor puts it
      in front of the command of every instance with a ruleset. The
      definition gets `landlock` (`read`, `write`, `exec`: lists of
      trees, `${HOME}` and `${USER}` expanded per instance as in
      `command`; `tcp_connect`: ports), and every instance is scoped
      (signals, abstract unix sockets) whether or not it has rules.
      Rulesets for the shipped definitions: `fs` the user's home
      (read-write) and the system trees it needs to run (read, exec);
      `gateway-docs` the documentation (read); `exec` the system trees
      (read, exec), as its instructions already say; the setup packages'
      servers the trees they work on (the systemd profile: `/etc/systemd`,
      `/usr/lib/systemd`, the journal, `/run/systemd`; zypp's privileged
      variant what an installation writes). Best effort by ABI: on a
      kernel without Landlock, or without a right a ruleset names, the
      instance starts with what the kernel has and the doctor says so;
      `landlock: {required: true}` refuses to start instead. The rules
      cannot be relaxed while an instance runs: a changed definition gets
      new instances, as today (step 18);
    - stage B, our own programs restrict themselves at startup, without
      configuration: `mcp-server-fs` to its `--root` trees (beyond
      `os.Root`), `mcp-server-exec` to the trees its commands name,
      `mcp-http-connector` and `mcp-oauth-helper` to their credentials
      and nothing else of the file system, the connector's TCP to the
      ports of its URL and proxy. This also holds in the supervisor's
      `exec` mode and under `inspect`;
    - stage C, the commands that run untrusted servers without systemd
      (`inspect`, `profile`, `review` with a command or `--exec`) run
      them under Landlock: the system read-only, a private writable
      temporary directory, the caller's home only with `--home`, no TCP
      unless `--network`. "Without sandbox" becomes "without systemd and
      SELinux, under Landlock";
    - stage D, diagnosis: without audit records a denial is an `EACCES`
      the server reports in its own words. The doctor reports the kernel's
      Landlock ABI, whether `landlock` is in the LSM list, and per server
      whether its instances run with a ruleset and which rights the kernel
      left out; for a server failing with "permission denied" and no
      SELinux denial, the doctor and Cockpit name the ruleset as a
      likely cause. `profile` drafts `landlock` trees from the files a
      server opens in its test run, as it drafts SELinux rules from AVC
      denials (by sampling what its processes have open, D19);
    - not in this step: rules from the principal's roles (the permitted
      paths of a server per principal): they change with the policy,
      while a ruleset is fixed for the life of an instance, and argument
      patterns are regular expressions, not trees; Landlock for the
      gateway daemon and OPA, whose file access is broad and already
      confined by their domains; network rules where `IPAddressAllow`
      already bounds addresses;
    - §8 (threat model): the residual risks of "path arguments leaving an
      allowed tree" and "cross-tenant data leakage" narrow to what the
      instance's ruleset allows;
    - tests: the launcher (rulesets, `${HOME}` expansion, best effort and
      `required` on a kernel lacking a right, scoping); in the VMs, alice's
      `fs` instance cannot read a world-readable file in bob's home (it
      could before), cannot follow a link out of her home, cannot signal
      another instance; the systemd server reads outside its trees no
      more; `inspect --exec` of a server that writes to `$HOME` fails
      under Landlock; the doctor's report on both distributions.

31. **Long calls outlive tokens, results reach only valid ones**
    (0.19, D20; done):
    - the problem: a call's life is tied to its connection and token
      where it should not be, and its result is not where it should be.
      A session's streams end at the token's `exp` and the answer waits
      for a resume with a fresh token (step 17); a stateless call
      (2026-07-28) is not cut at all and answers on the open connection
      past `exp`, so a result can reach a principal whose access was
      revoked meanwhile. Cancelling at expiry instead would stop a
      `zypper` installation halfway, and make long changes impossible
      with hour-long tokens. Agents that hold no connection for a long
      call have no way to come back for its result;
    - stage A (done), tasks in the gateway, for `tools/call`, in both eras (the
      experimental tasks of 2025-11-25 toward legacy agents, the tasks
      extension `io.modelcontextprotocol/tasks` toward modern ones,
      §5.11). An agent that asks for a task gets its id at once; the
      gateway makes the call to the server as today (servers stay
      synchronous, no server needs to support tasks) and keeps the
      result: per principal (issuer and subject, and client certificate
      if any), for `tasks.retention` after the call ends (default 1 h),
      up to `tasks.max_result_bytes`, with a per-principal limit
      (`limits.tasks_per_principal`, D14). A task survives the agent's
      disconnection and its token's expiry, not a restart of the gateway
      (whose instances end with it). `tasks/get` answers the status and,
      once done, the result; cancelling a task cancels the call, decided
      by policy as the call's own cancellation. Approvals work as for any
      call: the task waits for the decision (`input_required` where the
      era has it). Audited: task created, delivered, expired unfetched,
      cancelled;
    - stage B (done), a check on delivery: every result (an answer on its
      stream, an answer replayed on resume, a task's result) goes only
      with a valid token of the call's principal, and policy is asked
      again before it goes: the call's input with `phase: "delivery"`
      (a new field; the input contract stays at version 1, §6.2). The
      shipped policy allows delivery while the principal still holds a
      permission for the tool; a deny, or a role removed meanwhile,
      withholds the result (audited `mcp-result-withheld`, with the
      reason); an `ask` does not ask again, the call was decided.
      Obligations (redaction, size limits) apply on delivery, as now on
      the answer. A custom policy without a rule for `phase` sees the
      same input as for the call and decides as it did then. As built,
      the gateway decides when it hands a result out: when the server
      answered, and for a task at each fetch; an answer the HTTP
      transport replays on a resume was decided when it was produced
      (the replay buffer keeps 5 minutes) and is not decided again;
    - stage C (done), stateless calls follow sessions: a call's response stream
      ends at the token's `exp` (audited `mcp-token-expired`), the call
      runs on, and its result is kept as a task's would be, so that the
      agent can fetch it with a fresh token if it asked for a task; an
      agent that did not loses the answer, and the gateway logs that it
      withheld it. Chapter 5 tells agents to use a task, or a session,
      for calls that may outlast their token;
    - stage D (done), servers that change the system: the user guide (chapter
      4) asks server authors for changes that complete or do not happen
      (a transaction, a snapshot to return to), for `destructiveHint` on
      such tools, and never to rely on the connection staying open; the
      `zypp` setup's notes recommend snapper's snapshots around each zypp
      transaction (`snapper-zypp-plugin`), or transactional-update
      where the system offers it;
    - (done) Cockpit lists a principal's running and finished tasks (server,
      tool, started, state) and lets an administrator cancel one;
      `GET /v1/tasks` in the control API;
    - not in this step: keeping tasks across a restart of the gateway;
      tasks for methods other than `tools/call`; relaying the tasks of
      servers that offer their own (the gateway's tasks cover them);
      introspecting tokens at the identity provider;
    - tests: a task outlives its agent's disconnection and its token,
      and its result is fetched with a fresh token; a task's result is
      withheld after the principal's role is removed, and delivered after
      a role change that keeps the tool; a stateless call's stream ends
      at `exp` while the call completes at the server (no cancellation
      reaches it); retention and the per-principal limit; obligations on
      a fetched result; in the VMs, a `zypp` installation outlasting a
      short token completes, and its result is fetched afterwards.

32. **Tasks that report, and a rule of their own** (0.20, D20; done):
    - the problem: agents poll their tasks (every 2 s, as the gateway
      suggests), so an approval waiting in a task, or its end, reaches
      the agent up to a poll late, and each poll is a request with its
      token and a decision log entry. Seeing and cancelling tasks in the
      control API follows the approver rule of instances
      (`manage_instance`), so a policy cannot let helpdesk staff cancel
      a user's task without letting them stop the user's instances;
    - stage A (done), status notifications: every change of a task's status
      (and of its input requests) is sent to its agent as the agent's
      era has it, besides polling, which stays. Agents of 2025-11-25
      get `notifications/tasks/status` (the task) on the session that
      started the task, and on the user's other sessions of 2025-11-25
      that listed it (`tasks/list`) or asked for it (`tasks/get`,
      `tasks/result`); agents of 2026-07-28 get `notifications/tasks`
      (the detailed task, with `inputRequests`, `result` or `error`
      by status) on their `subscriptions/listen` streams that ask for
      it (`notifications.taskIds`), which the acknowledgement lists as
      accepted for the task ids of the principal only. A notification
      that carries a result passes the delivery check (stage B of
      step 31) for the stream's principal, as a fetch would; one
      withheld carries the withholding ("result withheld: …") as its
      result. The suggested polling interval stays 2 s;
    - stage B (done), `data.mcp.approvals.manage_task`: who may see and cancel
      a task in the control API and Cockpit, with input `task` (server,
      tool, the principal's `sub`, `uid`, `iss`, `transport`). The
      shipped rule is the instances' (the approver rules of the
      server: the principal themself, and the approvers named for it);
      a policy that does not define the rule falls back to
      `manage_instance`, so custom approval policies keep working;
    - not in this step: deciding replayed answers again (the replay
      buffer keeps 5 minutes), per-conversation state for modern agents
      (§12), Kit at 2026-07-28 (waits for mcp-go to implement the tasks
      extension);
    - tests: a task's approval and end reach a 2025-11-25 session and a
      2026-07-28 listen stream without polling; a stream asking for
      another principal's task ids gets none accepted and nothing sent;
      a notification for a principal whose role was removed carries no
      result; a custom policy without `manage_task` decides by
      `manage_instance`; one with it lets an approver cancel a task but
      not stop the instance.

33. **Ready for 1.0** (1.0.0, D10, D20; done):
    - the problem: steps 10–15 led to a 1.0 for SLES 16 and Leap 16, and
      what came after them (modern MCP, sign-in, Landlock, tasks) is
      done. Three things stand in the way of calling it 1.0. An answer
      the HTTP transport replays when a client resumes a stream was
      decided when it was produced and is not decided again (step 31,
      stage B), so for up to 5 minutes a principal whose role was
      removed can still receive it. `test/compat` holds the
      configuration of 0.4, while D10 promises that the previous minor
      release's configuration works, and nothing checks that the
      snapshot is taken at each release. Chapter 10 says
      `mcp_gateway_decisions_total` counts decisions enforced, without
      the delivery decisions it has counted since 0.19;
    - stage A (done), replayed answers decided again: when a client
      resumes a stream (`Last-Event-ID`), each answer to a call among
      the replayed events, and each task notification that carries a
      result (step 32), passes the delivery check for the principal of the resuming
      token, as an answer on its stream does: the call's input with
      `phase: "delivery"`, its obligations, `mcp-result-withheld`
      audited for one withheld, which the client receives as the
      withholding ("result withheld: …") in place of the result. Other
      replayed events (notifications, requests to the client) go as
      before. As built: the router writes an answer that passed the
      delivery check (a `tools/call`'s, a `tasks/result`'s) with how
      to make it again (`transport.ReplayWriter`); an HTTP session's
      stream keeps that with the event and, on a resumption, makes the
      events it replays again for the resuming principal; events that
      arrive after the resumption go as written. The streams of modern
      agents carry no event ids and are not resumed, so their task
      notifications are never replayed;
    - stage B (done), the previous release's configuration tested:
      `test/compat` holds 0.20's configuration (`snapshot.sh v0.20.0`)
      in place of 0.4's; `tools/check-release` refuses a minor release
      X.Y.0 whose tree has no snapshot of the minor release before it,
      and the release steps (`packaging/suse/README.md`) take a new one
      after each minor release. As built: the previous minor release is
      the latest earlier one CHANGELOG.md names (the release workflow's
      checkout has no tags); `test/compat` also fails CI while its
      snapshot is older than the minor release before the one the spec
      builds, so main's move to the next minor carries the snapshot;
    - stage C (done), the documentation of what 1.0 promises: chapter 10's
      decision counter names delivery decisions; the user guide and
      README state what stays compatible from 1.0 on (D10: configuration,
      role data, the policy input and decision, the control API), as
      they do for 0.x now. As built: chapter 10, "What stays
      compatible", with what is not part of the promise (log texts,
      metric names, audit fields, the Cockpit page, the admin tool's
      output);
    - then 1.0.0-rc1 (done, 2026-10-14): main builds as 1.0.0, a
      release branch `release-1.0` carries the candidate, tagged
      `v1.0.0-rc1` and published as a pre-release, to be tested on
      SLES 16 and Leap 16; between the candidate and 1.0.0, fixes only.
      As built: on `release-1.0`, `_service` makes the package version
      of a candidate `1.0.0~rc1` (RPM allows no `-`, and `~` sorts
      before `1.0.0`); the commit releasing 1.0.0 sets the rewrite back.
      The VM test's `exec` check expected a 0.x version and now
      expects the installed package's;
    - then 1.0.0 (done, 2026-10-14), after the second candidate (step
      34): `release-1.0` takes no change but documentation from rc2,
      `_service` maps `v1.0.0` to the package version `1.0.0`, and main
      builds as 1.1.0 and tests the configuration of 1.0
      (`test/compat/1.0`);
    - not in this step: per-conversation state for modern agents (§12,
      D18), Kit at 2026-07-28 (waits for mcp-go to implement the tasks
      extension);
    - tests: a client that resumes after its principal's role was
      removed receives the withholding instead of the replayed answer,
      and one whose role still holds the tool receives the answer;
      replayed notifications go unchanged; the compatibility test reads
      0.20's configuration; `check-release` refuses a tree whose
      snapshot is older than the previous minor release.

34. **The clients, seen and ended** (1.0, with 1.0.0-rc2; D14, D18; done):
    - the problem: what a client is and which MCP version it speaks
      shows only in the gateway's log ("session initialized", "agent
      discovered", added after 1.0.0-rc1 and released with 1.0.0-rc2),
      and only to someone who reads
      the journal; asking why Claude Desktop spoke 2025-11-25 with the
      first candidate took a look at `journalctl`. Nobody can see which
      clients use the gateway now, and an administrator who wants one
      gone can stop its instances, not the client. It joins 1.0
      although step 33 took fixes only between the candidates: decided
      on 2026-10-14, with a second candidate to test it;
    - stage A (done), the clients in the control API: `GET /v1/sessions`
      lists the clients the caller may manage, newest first. A session
      (MCP up to 2025-11-25): its id, the principal (`sub`, `iss`,
      `uid`), transport (socket or HTTP), endpoint (a server or the
      aggregated one), the client's name and version as it gave them,
      the version it asked for and the one it got, the cap that lowered
      it (`agents.max_version`), when it started and was last active,
      and the instances it uses. An agent of 2026-07-28 has no session:
      it is listed by principal, client name and version, as last seen
      (the last hour, at most `limits.sessions_per_principal` entries
      per principal), with its open `subscriptions/listen` streams and
      requests in flight. Who may see and end a client is
      `data.mcp.approvals.manage_session` (input `session`: principal,
      transport, endpoint, client), by default the instances' approver
      rules: the principal themself and the approvers named for the
      servers of its endpoint; a policy without the rule decides by
      `manage_instance` for those servers. The client's name is its own
      claim, shown as such: it chooses the protocol, never what is
      allowed;
    - stage B (done), ending a client: `DELETE /v1/sessions/{id}` ends a
      session as if the client had gone: its calls in flight are
      cancelled at their servers (a privileged server's instance runs
      until its call ends, as when the gateway stops), its streams
      close, its session-scoped grants and instances go as at the end
      of a session; an HTTP
      client gets `404` for the session id and starts a new session,
      which it may, as before. For an agent of 2026-07-28 it ends its
      open streams and requests in flight; its next request is served
      as any other. Ending a client keeps nobody out: that is the
      principal's role or token. Audited `mcp-session-ended`, with who
      ended it;
    - stage C (done), Cockpit: a Clients table on the Servers tab, per
      row the user, client and version, the protocol version
      negotiated (marked when capped), transport, endpoint, since and
      last active, and **End** with a confirmation; the user guide
      (chapters 8 and 11, chapter 5's "The version per client" points
      to it), the CHANGELOG;
    - then 1.0.0-rc2 (done, 2026-10-14): the steps land on main and are
      taken to `release-1.0`, tagged `v1.0.0-rc2` as a pre-release; from
      it to 1.0.0, fixes only. The setup package for podman-mcp-server
      (`mcp-gateway-profile-podman`: each user's own rootless Podman, as
      that user; chapter 13 of the user guide) joins the candidate too,
      decided on 2026-10-14;
    - as built: `manage_session` needs the approver rules of every
      server of the client's endpoint (an approver of one server is not
      one of the aggregated endpoint), and a policy without it falls
      back to `manage_instance` for each of them. An agent of 2026-07-28
      with nothing open has nothing to end: Cockpit greys out its End.
      Ending an agent answers its open streams and requests with
      "mcp-gateway: ended by an administrator". The VMs list and end an
      `mcp-connect` client through the control API, which the Cockpit
      page uses; the page itself is tested against a stub (`cockpit/test`).
      The podman setup lists its tools per user (`discovery: instance`:
      the server does not start without the user's Podman socket), and
      the doctor now skips such servers instead of starting them for no
      one;
    - not in this step: blocking a client by name (the name is
      self-asserted; policy decides by principal), ending a task (its
      own Cancel, step 31);
    - tests: a session and a modern agent are listed with client,
      version, the negotiated version and a cap; a user sees their own
      clients, an administrator all, another user none; a custom policy
      without `manage_session` decides by `manage_instance`; ending a
      session cancels its call at the server and its next request gets
      `404`, a privileged call finishes; ending a modern agent closes
      its listen stream; `mcp-session-ended` is audited; in the VMs,
      Cockpit lists a `mcp-connect` client and ends it.

35. **Clients and tasks from the command line** (1.1; D10, D14; done):
    - the problem: the clients using the gateway and the agents' tasks
      can be listed, ended and cancelled in Cockpit and through the
      control API only (steps 31 and 34). An administrator on a host
      without Cockpit, over SSH or in a script, has `curl` against the
      control socket and the API's JSON; `mcp-gateway-admin`, the
      administrator's command, has nothing for them;
    - stage A (done), the commands: `mcp-gateway-admin clients` lists
      the clients the caller may manage (`GET /v1/sessions`), one per
      line: user, client and version, the MCP version (marked when
      capped), endpoint, since and last active, and the id; `clients end
      ID` ends one (`DELETE /v1/sessions/{id}`) after a confirmation,
      which `--yes` skips. `mcp-gateway-admin tasks` lists the tasks
      (`GET /v1/tasks`): server and tool, user, started, state; `tasks
      cancel ID` cancels a running one (`POST /v1/tasks/{id}/cancel`).
      `--json` prints the API's JSON for scripts, `--socket` names
      another control socket. An id may be given by an unambiguous
      prefix, as the list shows ids shortened;
    - who may do what is the control API's, as for Cockpit: the
      commands connect to the control socket as the user who runs them,
      so the kernel names the caller and `manage_session` and
      `manage_task` decide (your own, everyone's for administrators). A
      refusal and an unknown id read alike ("no such client"), as in
      the API. Exit status: 0, 1 for a refusal or an unknown id, 2 for
      wrong usage, 3 when the gateway does not answer (not running, or
      no access to the socket: the message names the socket group);
    - not an agent's tool: the `gateway-admin` MCP server does not get
      these commands, and its domain may not write the control socket
      (the `neverallow` every backend domain is under, §5.8). Ending
      clients and cancelling tasks stays with people;
    - stage B (done), the docs: the user guide (chapter 10 next to the
      doctor, chapter 11's command reference, chapters 5 and 8 pointing
      to it), `mcp-gateway-admin help`, the CHANGELOG;
    - as built: the lists shorten ids to 8 characters (after the
      `agent-` of an agent's), more where two would look alike; an exact
      id wins over a prefix it is part of, and a prefix that names
      several is refused with exit status 1, as an unknown id. Options
      may come after the words (`clients end ID --yes`). `tasks cancel`
      asks nothing, as this entry has it (Cockpit's Cancel asks).
      Without `--socket` the commands use `approvals.control_socket` of
      the configuration in force, else the default; without access to
      the socket the message names its group (from the socket, else
      `socket_group`). The VMs also start a task through `mcp-connect`
      and check that its command ends when it is cancelled; the task
      client sends its call only after the initialize answer, as MCP
      asks: a call sent before it runs as a plain call, the session
      having no version with tasks yet;
    - not in this step: approvals, grants, instances and sign-ins from
      the command line (Cockpit and the API have them; worth a step of
      their own if asked for), a live view (`watch mcp-gateway-admin
      clients` does);
    - tests: the commands against a control API with fixtures (listing,
      `--json`, end and cancel with and without `--yes`, a prefix, an
      ambiguous prefix, a refusal, a gateway not running); in the VMs,
      a user lists their `mcp-connect` client and ends it with the
      command, another user sees none, and a running task is cancelled.

36. **Settings from the command line, in a file of their own** (1.3;
    D10; done):
    - the problem: a setting of `gateway.yaml` is changed by editing the
      file. A reloadable key is in force as soon as the file is written
      (steps 19 and 20), but nothing says which keys reload, whether the
      change took, or where a value in force comes from, the file or
      the built-in default. And there is one file:
      `/etc/mcp-gateway/gateway.yaml` replaces
      `/usr/etc/mcp-gateway/gateway.yaml` as a whole, so changing one
      key means copying the whole default and freezing every other
      default in it, which package updates then no longer reach;
    - the gateway does not change its own configuration: the file stays
      the only record of it. A command that changed the running gateway
      only would be lost at the next start, leave a file that no longer
      says what runs, and be undone unseen by the next edit or by
      configuration management. The commands of this step write files,
      and the gateway reloads them as any edit; it runs as
      `mcp-gateway` with `/etc` read-only (`ProtectSystem=strict`) and
      keeps no way to write there;
    - stage A (done), drop-ins: `/etc/mcp-gateway/gateway.d/*.yaml`, read in
      the order of their names over the file in force (`/etc`'s, else
      `/usr/etc`'s, else the built-in defaults), key by key: a section
      (a map) merges, a value or a list replaces. Each drop-in has the
      format version and the known keys of `gateway.yaml` (D10: its
      deprecations warn by file); the whole is checked before anything
      changes, as a reload does now, and a drop-in that does not parse
      or validate keeps the configuration in force and is reported by
      its name (`config_error`, the doctor, Cockpit's reload status,
      `mcp-config-reload` with `file=gateway.d/NAME`). The directory is
      watched as `gateway.yaml` is, its files labeled `mcpgw_etc_t`.
      `mcp-gateway --check` checks the whole; `show_config` of the
      `gateway-admin` server shows the drop-ins too. With
      `--config FILE`, no drop-ins are read, so that a test reads what
      it names;
    - as built (stage A): "a section merges" follows the types of the
      configuration, not the YAML: a key whose value is a struct of
      `gateway.yaml` (`limits`, `approvals`, `notifications.email`)
      merges, while a map of names (`agents.max_version`, whose `{}`
      caps no client) replaces as a value and a list does. A drop-in is
      decoded alone first, so that an unknown key or a wrong type names
      its line; the whole is then checked after each drop-in, so that
      one making it invalid is named. `version` may be left out of a
      drop-in. Empty drop-ins and hidden files (`.NAME.yaml`, a file
      being written) count for nothing. The gateway watches
      `gateway.d` itself, so that a drop-in added to an empty directory
      is noticed; the package owns the directory;
    - stage B (done), the commands: `mcp-gateway-admin config get KEY` prints
      the value in force and where it comes from (the file and line, or
      "default"), and, when the files say otherwise and the key needs a
      restart, that value too, waiting for the next start.
      `mcp-gateway-admin config set KEY VALUE` writes the key into
      `/etc/mcp-gateway/gateway.d/50-mcp-gateway-admin.yaml` (created
      with a comment that says who writes it; other comments kept),
      after checking the whole configuration it would make; it writes
      the file under a temporary name and renames it, then waits for the
      gateway's reload and says what happened: in force, takes effect at
      the next start (`restart_needed`), or the reload's error.
      `config unset KEY` removes the key from that file, so the value
      below it is in force again. `config show` lists every key in
      force with its source; `--json` for scripts. A key is named as
      the file has it (`limits.tasks_per_principal`); a value is YAML
      (`64`, `15m`, `[a, b]`). Exit status as step 35's commands: 0, 1
      for an unknown key or a value the check refuses (nothing is
      written), 2 for wrong usage, 3 when the gateway does not answer
      (the file is written all the same; the message says it applies
      when the gateway reads it);
    - as built (stage B): `get` does not know the value the gateway
      started with for a key that needs a restart (the API has no such
      value); it marks the key as taking effect at the next start, from
      `restart_needed`. To wait for the reload, `GET /v1/status` gained
      `config_reloads`, the count of reloads since the start (failed ones
      too); with a gateway without it, `set` writes and does not wait.
      `set` refuses, besides an invalid configuration, a key that a later
      drop-in sets (it would not be in force); `unset` of the file's last
      key removes the file. A value that starts with `-` comes after `--`,
      after which all are words. The explanation is in chapter 3 next to
      the drop-ins, not chapter 10, which points there; docs/README.md
      lists the commands' messages;
    - who may: who may write `/etc/mcp-gateway`, that is root; the
      control API changes nothing here. No secret passes the command
      line: `gateway.yaml` holds none, the keys that need one name a
      file (`notifications.email.password_file`). Not an agent's tool:
      the `gateway-admin` server gets no `config set`, and its domain
      may not write `mcpgw_etc_t` (the `neverallow` every backend
      domain is under, §5.8); `mcp-gateway-admin` run by an
      administrator runs in their domain, as now;
    - stage C (done), the docs: the user guide (chapter 3: drop-ins, and the
      reload table names the `tasks` section beside `limits`; chapter
      10 for the commands, chapter 11's command reference),
      `mcp-gateway-admin help`, the CHANGELOG;
    - not in this step: Cockpit editing settings (it could run the same
      command for an administrator; a step of its own if asked for),
      server definitions and role data (they have their directories
      already), settings per user;
    - tests: drop-ins merge in order (a section merges, a list
      replaces), an unknown key or a bad value in one keeps the
      configuration in force and names the file, a change in a drop-in
      reloads; `config set` of a reloadable key is in force without a
      restart and `get` names the drop-in, a restart key is reported as
      waiting, `unset` returns to the value below, a refused value
      writes nothing, without root nothing is
      written; in the VMs, `config set limits.tasks_per_principal`
      takes effect while a client stays connected, and the drop-in has
      `mcpgw_etc_t`.
37. **Role data in YAML** (1.5; D10; done):
    - the problem: the role data (roles, bindings, approver rules, scope
      ceilings; `data.mcp.rbac`) is JSON, `policy/rbac/data.json`. It is
      the one file administrators write by hand, and JSON has no
      comments, so it cannot say why a role allows what it does or who
      asked for a binding. Everything else they write is YAML
      (`gateway.yaml`, its drop-ins, server definitions);
    - the policy stays as it is: users write data, the shipped Rego
      (`mcp.authz`, `mcp.approvals`, …) evaluates it, and custom Rego
      (chapter 12) remains the way to add logic. The YAML is the same
      data with the same schema (`rbac.schema.json`) and the same
      `version`; nothing is compiled to Rego. Generating Rego from YAML
      would repeat what the shipped policy does with the data, make every
      role change a code change, and put what runs outside the shipped
      tests, what-if and the denial reasons;
    - stage A, the format and its priority:
      `/etc/mcp-gateway/policy/rbac/data.yaml` holds the role data in
      YAML. Where both it and `data.json` exist, **the YAML is in force**,
      and `data.json` is ignored: the doctor warns about it and names
      it, `mcp-gateway --check-policy-data` says which file it checked.
      `data.json` alone works as before (D10: no deprecation; the
      server setup packages keep shipping theirs as JSON). Every reader
      of the role data reads the file in force: the checker
      (`internal/policydata`, `--check-policy-data`), the control API's
      what-if and Cockpit's role editor, the doctor, the gateway's
      policy watch (`policywatch.go`, the fingerprint), `mcp-policy-bundle`
      (a bundle carries the file in force) and the tests;
    - stage A, how OPA follows the priority (to decide when the stage is
      built): OPA reads `data.yaml` natively, in directory mode as in a
      bundle, but merges every data file it finds, so with both files in
      `rbac/` it would merge them, refuse the overlapping keys and keep
      the previous policy (or, at start, deny everything). OPA must
      therefore see one of them only. Recommended: OPA no longer loads
      the role data from `/etc/mcp-gateway/policy/rbac` itself; a
      oneshot run by a path unit (`mcp-policy-render.path`, as root, on
      changes of `rbac/`) checks the file in force and writes it as JSON
      to `/run/mcp-opa/rbac/data.json`, which OPA loads as `mcp.rbac`;
      a file that does not check leaves the last one in place, as OPA
      keeps its previous policy now. This keeps the gateway without
      write access outside its runtime directory, gives OPA one input,
      and is where drop-ins of roles would merge (below). Its costs: a
      path unit and a runtime directory with a type of their own that
      `mcpopa_t` reads, and the data below `rbac/` (`rbac/managers/`,
      chapter 12) must be rendered along. The alternative is to refuse
      both files instead of preferring one (the doctor fails, OPA's
      merge error stands), which needs nothing new but is not the
      priority asked for. As built: the renderer is a service of its own
      (`mcp-policy-render.service`, `Type=notify`, ready after the first
      rendering, `Before=mcp-opa.service`) that watches `rbac/` with
      inotify, subdirectories included, and checks every minute, rather
      than a oneshot run by a path unit: systemd does not start a path
      unit's service again while it runs, so a change during a rendering
      could stay unrendered (the VM test found it);
    - stage B, Cockpit writes YAML: the role editor (Policy tab) reads
      the file in force and saves `data.yaml`, through a YAML library that
      keeps comments and key order where the structure is unchanged
      (comments in edited entries stay with their keys); the raw editor
      shows and checks YAML. Saving where only `data.json` exists
      writes `data.yaml` and leaves `data.json` in place, ignored from
      then on (stage A's priority), with a note that it may go; Cockpit
      does not delete it. The page has no third-party code so far;
      rather than vendoring a JavaScript YAML library, it can leave YAML
      to `mcp-gateway-admin` (run with `cockpit.spawn` as the
      administrator, as the page runs other commands): the command reads
      the file in force as JSON for the page, and writes the page's
      changes into `data.yaml` with the Go YAML library, which keeps
      comments (to decide when the stage is built). Either way the
      result is checked against the schema before it is written, as now.
      As built: `mcp-gateway-admin policy show` (the role data in force
      as JSON, its origin and its YAML text) and `policy write` (JSON
      merged into `data.yaml` by `policydata.UpdateYAML`, which keeps
      the comments, style and key order of what is unchanged and the
      comments of an edited entry, and checks that the result reads
      back as the data; or, with `--yaml`, the raw editor's text as it
      is; `--dry-run` checks only). The page needs no YAML library;
      the raw editor shows and saves YAML;
    - stage A2, the shipped role data leaves `/etc`: the package installs
      its default role data (the roles `viewer`, `developer`, …, the
      default approvers) as `/usr/share/mcp-gateway/policy/rbac/data.yaml`
      and no file in `/etc/mcp-gateway/policy/rbac` any more, as
      `gateway.yaml` has its default in `/usr/etc`. The file in force is
      the first of `/etc/…/data.yaml`, `/etc/…/data.json` and the
      shipped default, taken whole: an administrator's file replaces the
      default as now (no merging, so a role deleted there stays deleted).
      The rendering of stage A is where this order is applied. Without
      this, YAML priority would be a trap: a package that shipped a
      default `data.yaml` next to an administrator's changed
      `data.json`, which rpm keeps, would put the package's default in
      force over their roles. On update from 1.4, the package keeps an
      existing `/etc/…/data.json` owned and untouched (`%ghost
      %config(noreplace)`, so that rpm neither replaces it nor saves it
      as `.rpmsave`); a copy unchanged from a shipped default (its
      checksum matches one) is removed, so that it follows the shipped
      default from then on. What `rpm -e` does with the `%ghost` file,
      and chapter 2's note on `data.json.rpmsave`, are checked and
      updated with it. The server setup packages' and subpackages' role
      files (`profiles/*/roles.json`, `packaging/*/…-roles.json`,
      installed as `…/profiles/<setup>/data.json`) become YAML too; they
      are package files, so they change without a deprecation. As
      built: the default is `/usr/share/mcp-gateway/rbac/data.yaml`,
      outside the trees OPA loads (below `policy/` it would rest on
      `--ignore rbac` alone, and a bundle built with `-V` would carry
      it); `previous-defaults.sha256` next to it holds the checksums of
      the defaults of 0.4 to 1.4, which `%posttrans` compares. On
      `rpm -e`, a `%ghost %config(noreplace)` file stays in place
      without `.rpmsave` (checked with rpm 4.18; the VM test checks the
      distribution's rpm), so chapter 2 says that the role data stays.
      `mcp-policy-bundle` puts the role data into a bundle as rendered,
      where `mcp-policy-render` is installed: OPA would read a YAML file
      in a bundle with its own YAML parser, which resolves some plain
      scalars (`yes`, `on`) otherwise than the gateway's;
    - stage C, the docs: chapter 6 (role data, with YAML examples and
      JSON as the alternative), chapter 8 (Cockpit's editor), chapter 12
      (how OPA loads the role data now), chapter 11
      (`--check-policy-data`), the CHANGELOG, and the upgrade note that a
      `data.json` keeps working and how to convert it (one command:
      `mcp-gateway-admin policy convert`, which writes `data.yaml` from
      `data.json` and leaves `data.json` as it is);
    - not in this step: drop-ins of role data (`rbac.d/*.yaml`, a file per
      team or setup, merged in order as `gateway.d` is), which the
      rendering of stage A would make possible (a step of its own if
      asked for); Rego generated from YAML; deprecating JSON (step 38);
    - tests: `data.yaml` alone, `data.json` alone and both present
      (YAML in force, `data.json` reported); the checker names a YAML
      error's line; what-if and the denial reasons are the same for the
      same data in either format; a change to `data.yaml` is in force
      within seconds and changes the fingerprint (`list_changed`); a
      broken `data.yaml` keeps the previous role data; Cockpit saves YAML
      with comments kept and refuses data the schema refuses; a signed
      bundle built from `data.yaml`; in the VMs, the shipped role data
      converted to YAML gives the same decisions, and OPA never loads
      both files; an update from 1.4 keeps a changed `data.json` in force
      and removes an unchanged one, which then follows the shipped
      default.
38. **Configuration files in YAML only** (deprecated in 1.6, removed in
    1.7; D10; done):
    - the goal: the files administrators write are YAML, and only YAML:
      `gateway.yaml` and its drop-ins, server definitions (already), the
      role data, and the data files of custom Rego below
      `/etc/mcp-gateway/policy` (chapter 12). Not affected, as they are
      no configuration: the JSON Schema of the role data
      (`rbac.schema.json`, a published schema), Cockpit's
      `manifest.json` (Cockpit's format), the control API (JSON on the
      wire, also what-if's role data), and the state the programs write
      themselves in `/var/lib/mcp-gateway` (grants, `principals.json`,
      pending approvals);
    - what it needs first (step 37): YAML read and preferred, Cockpit
      writing it, `mcp-gateway-admin policy convert`, the package's
      default role data out of `/etc` and the shipped role files in
      YAML, all in 1.5. A deprecation can only start once nothing the
      packages install is JSON and every administrator has a way to
      convert;
    - stage A, 1.6, the deprecation: role data or custom data read from
      a `.json` file warns as D10 deprecations do: at start, with
      `mcp-gateway --check` and `--check-policy-data`, in the doctor
      (naming each file and the command that converts it), and in
      Cockpit, which offers the conversion. Nothing converts an
      administrator's files by itself: they may belong to configuration
      management, which would write the JSON back. `policy convert
      --to json` goes the other way, for going back to 1.5 or earlier;
      As built (1.6): `policydata.JSONFiles` lists the files, the role
      data in force in each directory below `rbac/` that is a
      `data.json` and every `*.json` OPA loads below the policy
      directory (outside directories named `rbac`); the gateway lists
      the directories only, it need not read the files. The doctor's
      check is `json-policy-data`. Custom data in YAML is read by OPA
      itself, which reads what `policy convert` writes as the JSON it
      was (a test runs OPA on it), and refuses a directory with both
      files ("merge error", keeping the data it had): so `policy
      convert` removes custom data's JSON once the YAML is written (the
      role data's stays, ignored), and `--to json` likewise the YAML;
    - stage B, 1.7, the removal: a `.json` role or custom data file is no
      longer read. Silently ignoring it would leave no role data where
      no `data.yaml` exists, and deny everything without saying why; so a
      leftover JSON file is an error that names it and the convert
      command (the doctor fails, `--check` refuses it, the rendering of
      step 37 keeps no role data from it, and the policy fails closed as
      for any broken configuration). The convert command stays: reading
      JSON to convert it is not reading it as configuration. The
      compatibility test (D10) reads 1.6's configuration, which the
      packages ship as YAML already;
    - how OPA is kept from JSON custom data: the role data goes through
      step 37's rendering; the other data files below
      `/etc/mcp-gateway/policy` are loaded by OPA itself, so either they
      are rendered along, or OPA is told to skip `*.json` in that tree
      (`opa run --ignore`; how its patterns match names and paths is to
      be checked before relying on it);
    - signed bundles: `mcp-policy-bundle` builds from the files in force
      and converts as it does in step 37. A bundle from a bundle server
      of your own is OPA's format, which allows JSON data; the gateway
      reads it as OPA does and does not police it;
    - tests: in 1.6, each JSON file warns with its name and the command,
      the converted file gives the same decisions, `--to json` round-trips;
      in 1.7, a leftover JSON file fails `--check` and the doctor by
      name and the policy fails closed, the compatibility test against
      1.6 passes, and an update from 1.6 with converted files changes
      nothing.
      As built (1.7): a leftover is what 1.6 read as configuration
      (`policydata.JSONFiles`): a `data.json` without a `data.yaml` in a
      directory of the role data, and a `*.json` data file below the
      policy directory outside `rbac/`; a `data.json` next to a
      `data.yaml` was ignored in 1.6 already (what `policy convert`
      leaves) and blocks nothing. `policydata.Read` refuses a file in
      JSON (`ErrJSON`, naming the convert command); standard input may
      still be JSON (`policy write`, as Cockpit sends it). The renderer
      renders nothing for a leftover's directory, not even the default
      for the top (exit status 3), and names its files `data.yaml` (JSON
      content, which is YAML): `mcp-opa.service` runs with `--ignore
      '*.json'`, so OPA reads no JSON below `/etc/mcp-gateway/policy`.
      Without that data, custom rules might allow what it denied, so the
      gateway fails closed itself: `pep.Guard` around OPA denies every
      decision with the leftover's problem as the reason (metric
      `policy_failures_total{reason="blocked"}`) and lists nothing while
      the `jsonGuard` finds one (it looks again at most every 2 s, and
      logs each file when found and the end when gone); not while OPA
      runs on bundles, which do not load the local policy.
      `mcp-gateway --check` and `--check-policy-data` fail, the doctor's
      `json-policy-data` and `role data` fail, `mcp-policy-bundle`
      builds no bundle, a package update (`%posttrans`) names each file,
      and Cockpit shows the JSON converted, for saving or converting.
      OPA's `--watch` watches only directories it loaded a file from, so
      a `data.yaml` written into a directory made after OPA started that
      held only (ignored) JSON goes unseen until another change; `policy
      convert` creates and removes a file in the policy directory, which
      OPA watches as given, to make it look again (found by the VM test).

39. **Approvals without Cockpit** (1.9.0, a release not marked as the
    latest; 1.10 once tested and fixed, the supported release with these
    features; D21; done, all five stages):
    - the problem: every out-of-band approval ends on the Cockpit page.
      Notifications and mail only link there, the control API is the
      local socket, and an agent like Kit shows nothing while a call
      waits. A user in a terminal with no mail, no desktop session and
      no way to reach Cockpit has a stuck agent and no idea why (seen
      with 1.8.0). The intended distributed setup is one gateway per
      host, so approvers deal with many gateways, mostly over SSH, and
      enterprises there have an OIDC identity provider;
    - stage A (done), the agent says what it waits for: for the
      clients `approvals.no_wait` names (by client name; `[kit]` as
      shipped, `"*"` for all), an `oob` approval no longer blocks the
      call, in either era. It is answered at once with a tool error the
      model passes on: the call, the approval id, until when it is open,
      and where to decide ("`mcp-gateway-admin approvals approve a-…`
      on *host*, or decides at" the approval page when `url_template`
      is set); the approval stays pending for `NoWaitTTL` (15 minutes),
      and a retry of the same call finds it: the same id while pending,
      the call runs once approved (the one-time grant of a call that
      went away), and a denial answers the next attempt with "declined
      by an approver" (once; the attempt after asks again). The tool
      error is not a refusal: the decision is logged as `ask`, the
      decision is still the approver's. As built, the key is a client
      list, not the planned `approvals.wait: false`: Kit is capped at
      2025-11-25 and so not covered by `agents.no_request_timeout`,
      which only applies to 2026-07-28 rounds. The doctor's `approval
      reach` check warns when `oob` approvals are possible but nothing
      reaches an approver (no mail, no `url_template`, the desktop
      package not installed);
    - stage B (done), approvals from the command line:
      `mcp-gateway-admin approvals list | show ID | approve ID
      [--scope S] | deny ID | watch` and `grants list | revoke ID`,
      over the control socket. The approver is the socket peer's
      account, as for Cockpit, with the same approver rules, the same
      scopes and the same audit records (`via: cli`); `watch` follows
      `/v1/events` as a terminal inbox. Over SSH this covers a gateway
      per host without anything else running;
    - stage C (done), the gateway's own approval page: on its HTTPS
      listener, `https://host:port/approvals/{id}` and an inbox, signed
      in with the identity provider the gateway already validates
      tokens from (OIDC authorization code with PKCE, the approver's
      own sign-in; a page session cookie, never an agent's token).
      Approver rules match the principal the sign-in maps to, as for a
      call. `url_template` defaults to this page when the listener and
      OIDC are configured, so URL elicitation, mail and desktop
      notifications work without Cockpit; Cockpit stays one way among
      others. The page shows the call as the approver decides it
      (server, tool, arguments unless policy hides them, the agent's
      self-reported client), protects decisions against CSRF, frames
      nothing, and gives no access beyond deciding and revoking one's
      own grants. As built: `approvals.page` (client id, secret file,
      scopes, session lifetime), `/approvals/` and `/approvals/{id}` on
      the listener; the approver is the principal the ID token maps to
      (`local_user_claim`), never root, with `remote` and `issuer` in the
      approver rules' input; sign-ins audited as `mcp-approver-sign-in`,
      decisions with `via=page`. After the security review: one without a
      local account matches only `remote-user:<sub>` and
      `remote-group:<group>` (never a local name or group), the sign-in
      in progress is a sealed cookie (nothing kept before the identity
      provider answers), the inbox's last-decision message comes from the
      session, and a sign-in lasts 1 h by default. With it, the doctor gets an `identity provider` check
      (the gateway-admin server's `doctor` tool skips it with the reason:
      that server has no network, `network: false`): the discovery document and the key set reachable, its
      issuer the one `http.issuer` names, the keys usable, the clock
      skew against the provider, and the gateway's own client (stages C
      and D: authorization code with PKCE, device flow, a redirect URI
      that matches the listener). It names the causes of a bare `401
      invalid token`. Setting up OIDC stays with root
      (`mcp-gateway-admin setup http`, extended by the client id and
      secret), not a tool an agent can call, and tokens are never shown
      to a model (no token-explaining tool; `setup http --token FILE`
      explains one on the command line);
    - stage D (done), the command line against a remote gateway:
      `mcp-gateway-admin approvals --gateway https://host:port …`
      signs in with the OAuth device flow (no browser on the host
      needed) and keeps the approver's token per gateway in the user's
      keyring or a file only they can read; the same API as stage C's
      page, so an approver on a laptop decides on any gateway without
      SSH. As built: `approvals login|logout --gateway`; the sign-in is a
      file (no keyring), `~/.config/mcp-gateway-admin/gateways/<host>.json`
      mode 0600, refused when others may read it, with the ID token and
      the refresh token that renews it; the gateway's approval API
      (`/approvals/api/v1/…`, the control API's requests and answers,
      events until the token expires) takes only ID tokens of
      `approvals.page.device_client_id` as bearer tokens (no nonce in the
      device flow; never an agent's access token, the page's sign-in or a
      cookie); decisions audited with `via=remote-cli`; the doctor's
      `approval page` check starts a device authorization for the client;
    - stage E (done), webhooks for chat and service management: the
      gateway posts each new pending approval (no arguments unless
      `include_args`) to configured URLs, signed (HMAC over the body
      and a timestamp); adapters, or the receiver itself, turn it into
      a Slack, Teams or Matrix message or a ServiceNow or Jira ticket. A
      decision comes back on an authenticated callback (mTLS, or a
      token per webhook) that names who decided; the gateway accepts it
      only for an approver its rules allow, records it like any
      decision (`via: webhook`) and audits the receiver and the named
      approver. For many gateways (one per host) this is the central
      inbox: they all post to one place. As built: `approvals.webhooks`
      (name, url, secret file of at least 32 characters, `include_args`,
      `servers`, `local_accounts`; at the next start) and the internal
      package `webhook`. Posts are `pending` (new approvals), `resolved`
      (those posted, once decided or gone) and `ping` (the doctor),
      with `X-MCP-Gateway-Signature: t=<unix>,v1=<HMAC-SHA256 of
      "<t>.<body>">`. The callback is authenticated the same way, with
      the webhook's secret (the token per webhook; mTLS left for when a
      receiver needs it), over `callback.<t>.<body>` so that nothing one
      side signed is taken as the other's: `POST
      /approvals/webhook/<name>` on the HTTPS listener, taken only with a
      signature at most five minutes old, only once (a replay is a 409),
      and only for an approval of the webhook's `servers` (another's is a
      404 even with its id). It names the approver as
      `remote-user:<name>` (with `groups`), or, with `local_accounts`,
      a local `user:<name>`, looked up through NSS and never root; the
      approver rules see it with `remote` and the issuer
      `webhook:<name>`, so the receiver vouches for the name as an
      identity provider does. Signed callbacks, taken or refused (a
      replay, an approver the rules do not allow), are audited as
      `mcp-webhook-callback` (webhook, approver, id, reason); unsigned
      ones are not, so that whoever reaches the listener cannot fill the
      audit trail. The
      doctor's `webhook <name>` check posts a signed ping (as root, who
      can read the secret) and warns when no listener takes callbacks.
      After the security review: posts follow no redirect (it would take
      the signed body, and the arguments, elsewhere); a secret file
      others may read (a webhook's, the page's client secret) makes the
      gateway warn at start and the doctor fail;
      `approval reach` counts webhooks;
    - releases: all five stages go into 1.9.0, published as a release
      that is not marked as the latest on GitHub (1.8 stays the latest);
      after testing and fixes they become 1.10, the supported release with
      them. Until then they may still change, configuration keys and
      commands included: 1.10 is where they are kept compatible (D10);
    - hardening for 1.10, after issue #298 (two approvable permissions
      with different channels failed the decision, and with it every
      listing: 1.9.1 lets the strictest channel decide): the doctor's
      check `policy listing` decides a listing for each principal the
      role data binds (the members of `socket_group`, the users bound
      by name, a member of each bound group) over the servers' tools,
      and fails naming the principal, the servers and OPA's error,
      where the `policy` check, deciding for an unknown principal, saw
      nothing; and a listing the policy cannot decide (OPA answers with
      an error) is decided again server by server, then tool by tool for
      the servers that fail, so that only what fails is hidden (still
      failing closed), logged per server with the tools and the error
      ("filtering failed; hiding what the policy cannot decide"); when
      every server fails, or OPA does not answer, everything stays
      hidden, as before, without deciding tool by tool;
    - not planned: a `form` approval strengthened with a one-time code
      (the agent's own client still sees and could answer it);
    - tests, dedicated per stage, and first of all for openQA: the VM
      test is what openQA runs from `mcp-gateway-tests`
      (`run-tests.sh --results` for TAP and JUnit), so everything a
      stage needs ships in that package and runs offline, without a
      browser or a service outside the host:
      - the tools: `mcpcall` gets a mode that behaves as Kit (no
        progress token, no elicitation, Kit's client name); `privsrv
        -idp`, the test identity provider of the sign-in sections, also
        answers the authorization code flow with PKCE (signing in a
        test user without a form) and the device flow; `privsrv
        -webhook` is a receiver that checks signatures, records what it
        got and calls back with a decision;
      - one section per stage in `run-tests.sh`, each with check names
        that say what failed, and skipped with a reason (not passed)
        where the system lacks what it needs (no HTTPS listener
        configured, no identity provider): "Approvals told to the agent"
        (A: the Kit-like call gets the tool error at once with the id
        and the command; the retry after a command-line approval runs;
        a deny makes the retry fail; audit says `ask`, then the
        decision; the doctor's new warning on a gateway without mail);
        "Approvals from the command line" (B: list, show, approve with
        each scope, deny, watch sees a new approval, grants list and
        revoke; another user is refused per the approver rules; root
        always; `via: cli` in the audit); "The gateway's approval page"
        (C: sign-in through the test identity provider with curl and a
        cookie jar, the inbox, approve, a decision without the CSRF
        token or from another origin refused, an approver the rules do
        not allow refused, an agent's token not accepted as a page
        session, the page in a frame refused; the doctor's `identity
        provider` check OK against the test identity provider, and
        failing with the cause for a wrong issuer, an unreachable key
        set and an unregistered redirect URI); "Approvals from another
        host" (D: device-flow sign-in, approve over HTTPS, the token
        file only the user can read, an expired token refused);
        "Approval webhooks" (E: the post signed and without arguments,
        a callback deciding, an unsigned or replayed callback and one
        naming a non-approver refused, `via: webhook` in the audit);
      - each section also checks that no SELinux denials appear for the
        new paths (the page, the callbacks, the command line), as the
        suite does at its end;
      - unit tests per stage beside them (the decision paths, CSRF and
        session handling, signature checks, the device flow), and the
        compatibility test (D10) unchanged: 1.8's configuration still
        works, with Cockpit as before.

40. **Self-approvals the agent cannot make** (1.11, D21; done): a
    decision the approver rules allow only through `self` (the user
    deciding their own request) and that comes over the control socket
    (the command line, Cockpit, any process of the user) needs the
    user's interactive authentication, so that an agent running
    commands as the user cannot make it:
    - the policy says whether another rule lets the approver decide
      (`data.mcp.approvals.allow_without_self`; undefined counts as
      no); when none does, the gateway asks polkit (`CheckAuthorization`,
      interaction allowed) for the action
      `io.github.sdrahn.mcp-gateway.decide-own` on the peer process
      (its pid and uid; polkitd reads its start time, which the
      gateway's sandbox cannot see in /proc), shipped as `auth_self` without keeping the
      authorization: every approval asks again, and the dialog names
      the call. Denying, other rules, root and the HTTPS ways do not
      ask; a refusal (403, `"code": "password_required"`) names the ways
      that work, and the approval stays pending;
    - the command line runs polkit's text agent for itself
      (`pkttyagent --process`, as `systemctl` does) when it has a
      terminal, so that the prompt appears there; without one (an
      agent's shell tool) no one can answer and the approval is
      refused;
    - Cockpit registers a polkit agent only while it gains
      administrative access (its bridge's `PolkitAgent`), so it cannot
      answer for this action: on a `password_required` refusal the
      Approvals tab asks for the password itself and approves through
      `mcp-gateway-admin approvals approve` in a pty
      (`cockpit.spawn(…, {pty: true})`), typing it at the prompt once;
    - `approvals.self_needs_password: false` keeps 1.10's behaviour;
      the doctor's `own approvals` warns about it, and fails when the
      polkit action is missing;
    - SELinux: the gateway's domain talks to polkitd over the system
      bus (`policykit_dbus_chat`);
    - tests: the policy rule; the control API (asked only for an
      approval only `self` allows, refused without the password, still
      pending, deny without one); e2e under a user other than root
      (refused without polkit); Cockpit's smoke test (the prompt, a
      wrong password, the approval in a pty); in the VM test (the
      openQA suite) against polkit itself: without a terminal refused,
      with a wrong password refused, with the right one (typed at
      pkttyagent's prompt in a pty) approved and the call run, deny,
      `user:` rules and root without a password, the doctor's check.

41. **Hardening from the security review** (1.11; done): the review of
    2026-10-26 found, besides what 1.10.2 fixed (tokens mapping to
    system accounts, sessions keeping their first token) and step 40:
    - the sign-in helper reaches hosts named in a server's metadata at
      public addresses only (not loopback, private, link-local, shared
      or reserved ones, also not hidden in NAT64 or IPv4-mapped
      addresses), unless the host is the server's own or listed in
      `sign_in.private_hosts`;
    - the HTTPS listener bounds what unauthenticated clients can hold:
      a body deadline (30 s, cleared once the body is read, so that
      response streams last), an idle timeout (2 min) and
      `http.max_connections` (1024);
    - approval mail to a mail server on another host requires STARTTLS
      unless `starttls` says otherwise; the doctor's `approval reach`
      warns about mail that may go out unencrypted;
    - `show_config` masks every header value, more names of secrets
      (`*_PAT`, `*_KEY`, `Authorization`, cookies), flow mappings and
      block scalars that hold one, and keeps references to credentials;
      the doctor's `secrets <server>` warns about secrets written into
      definitions;
    - a definition naming `${USER}` starts only for principals whose
      name is plain (letters, digits, `._@-`, no `..`);
    - the polkit rule allows units named as instances only
      (`mcp-<server>-<16 hex digits>.service`), no longer the gateway's
      own;
    - documented: pseudonyms are re-identified across servers; the token
      store's key protects copies of the tokens, not the tokens from the
      gateway's account; OPA's API has no authorization (threat model);
    - tests: unit tests for each (addresses, deadlines and the
      connection limit, the default, masking, the doctor checks, the
      plain-name check), and in the VM test (the openQA suite) the polkit
      rule refusing to stop the gateway's own units.

42. **Approval mail to directory users by primary group** (1.12; done):
    approval mail finds the users whose primary group an approver group
    is in SSSD's directories also when SSSD does not enumerate and they
    never used the gateway (§12 had it open since step 20):
    - NSS has no lookup of the users with a given primary group short
      of enumerating; SSSD's InfoPipe (`sssd-ifp`, package `sssd-dbus`)
      does it on the system bus. A wildcard lookup (`Users.ListByName
      "*"`), which SSSD runs against its directories whether or not it
      enumerates, brings their users into its cache, and
      `Users.ListByAttr gidNumber <gid>` lists those with the group's
      gid; the gid of each is checked again. A search returns at most
      10,000 users (SSSD's `wildcard_limit` may set less); one that
      stops there is reported. Each group's answer, and a refusal, is
      kept for 10 minutes: a lookup searches the directory for all its
      users;
    - InfoPipe answers only the users in `allowed_uids` of `[ifp]` in
      `sssd.conf` (root alone by default): the administrator adds
      `mcp-gateway`. Without InfoPipe nothing changes and nothing is
      logged; a refusal is logged once as a warning;
    - SELinux: the gateway's domain talks to SSSD over D-Bus
      (`sssd_dbus_chat`);
    - the doctor's `approver group` check asks InfoPipe as the mail does
      (as root) and warns, naming the users and `allowed_uids`, about
      members only InfoPipe finds while `sssd.conf` does not let the
      gateway ask, and about a search that stopped at the limit;
    - names SSSD qualifies (`user@domain`, `use_fully_qualified_names`)
      are left out as before: they do not make addresses by `to`;
    - tests: unit tests against a private D-Bus daemon with a fake
      InfoPipe (the lookup, the gid check, the limit, the refusals, what
      is kept and logged) and of the doctor check; in the VM test (the
      openQA suite) a directory user of 389 Directory Server whose primary
      group is the approvers' group gets the mail once SSSD lets the
      gateway ask, and not before, and the doctor says which.

43. **Contexts: per-conversation instances for modern agents** (1.12,
    D22; done): §12 had it open since D18:
    - `contexts: true` on a definition with `isolation: session`; the
      tools `gateway_new_context` (returns `{"context": "ctx_…"}`, also
      as structured content) and `gateway_end_context`; the optional
      argument `gateway_context` added to the server's tools in modern
      agents' lists (left out where a schema has it already or is no
      object), and removed from calls before policy and the server;
    - the pool keys a context's instance by the context (isolation
      `context`, listed with its `context` in the control API), lets it
      idle for `supervisor.idle_timeout` plus a minute, and does not
      stop it to make room; `gateway_end_context` stops it; contexts
      expire after the idle timeout without a call; at most
      `limits.contexts_per_principal` (8) per principal;
    - policy: `input.resource.context`, the context tools follow the
      server's tools (mcp/contexts.rego); the journal event `mcp-context` (`op`
      `open`, `end`);
    - tests: unit tests of the router (lists, schemas, an instance and
      state per context, the argument kept from the server, ending,
      ownership across principals and servers, the limit, expiry,
      eviction), policy tests, contract fields; in the VM test (the
      openQA suite) a modern agent opens two contexts of a stateful
      server, each with its own instance and state under its own unit,
      ends one (its unit stops), and another user cannot use it.

44. **Messages that keep to their call's stream** (1.12; done): a log
    message or request of a server that speaks HTTP while several calls
    of a session are in flight on its instance went where messages of no
    request go (§12):
    - `mcp-http-connector` puts the id of the gateway's request on what
      the server sends on that request's event stream (`_meta`
      `io.github.sdrahn.mcp-gateway/relatedRequest`); the gateway
      removes it from every server's messages and, for a server defined
      with `url`, routes the message to the client request the call
      serves: on HTTP, that request's stream. A stdio server's naming is
      not trusted (it could name any request): its messages go as
      before;
    - tests: unit tests of the connector (the name on a request's
      stream) and the router (two calls in flight on an HTTP server: each
      log message and elicitation with its call, nothing for a stdio
      server, the name never reaching the client), and an e2e test: a
      legacy agent over HTTPS with two calls in flight on an HTTP server
      gets each call's log message on that call's stream.

45. **Bundles noticed when OPA activates them** (1.12; done): policy from
    a bundle server was noticed up to `policy.watch_interval` late (§12):
    - OPA has no change notification over its REST API, and its REST
      client reaches services over TCP only: with `policy.status_listen`
      (a loopback `host:port`), the gateway takes OPA's status reports
      (the status plugin, `POST /status`), which OPA sends whenever it
      activates a bundle or fails to; each one has the gateway check the
      policy at once (as after a local policy file changed), and a failed
      bundle is logged. A report is a reason to look, not news: the
      gateway reads the policy from OPA, so a report from anyone else on
      the host changes nothing;
    - SELinux: port type `mcp_opa_status_port_t`, which the gateway binds
      and OPA connects to with `mcpopa_can_network` (which a bundle
      server needs anyway); the shipped `opa-config.yaml.example` names
      the gateway as OPA's status service;
    - tests: unit tests of the handler (a report has the policy checked,
      other methods and paths refused, a failed bundle logged, large
      reports refused), of the configuration (loopback only, distinct
      from the other listeners), and an e2e test: OPA polling a bundle
      server with the shipped drop-in and example configuration, the
      gateway with `policy.watch_interval` of an hour, a new bundle
      revision noticed within seconds (`mcp-policy-change` with the new
      revision).

Steps 46–48 are 2.0: the gateway in containers and in front of a
Kubernetes cluster's MCP servers (D23, §5.12). Step 49 follows it.

46. **Container mode** (2.0; D23; done: the setting and its checks,
    #369; several issuers, #373; the image, the manifests and the kind
    job, #375):
    - `deployment: container`: instances as child processes (the exec
      launcher, for connectors only); definitions with `command` and the
      host-only keys refused with the reason (`mcp-gateway --check`);
      remote principals only; audit to stdout, no kernel audit; the
      doctor's container checks;
    - more than one token issuer (`http.issuers`), each with audience
      and claims; the instance key with the issuer; `http.issuer` stays
      as the one-issuer form;
    - the image (openSUSE BCI, built from the same sources as the RPMs)
      and manifests or a Helm chart: one replica, the OPA container,
      ConfigMaps, Secrets, a volume for the state;
    - tests: unit tests of the mode's checks, an e2e test of the image
      with a test identity provider and a server that speaks HTTP, and a
      kind (Kubernetes in Docker) job in CI with a ServiceAccount token
      as the agent's credential; live reload from a ConfigMap (§12).
47. **A Kubernetes launcher for stdio servers** (2.0; D23; done: the
    definition keys and the translation to a pod, #380; the launcher and
    the bridge, #382; the manifests, the chart and the kind job, #384):
    - an instance as a pod in the gateway's instance namespace, created
      and deleted by the pool as instances are now; the sandbox of §5.7
      translated (§5.12.3); an MCS level per instance where the nodes run
      SELinux; the definition keys `image`, `resources`, `node_selector`,
      `tolerations`;
    - `mcp-stdio-bridge`: the pod's entrypoint, relaying the server's
      stdio to the gateway over one authenticated stream;
    - credentials as Secrets at `$CREDENTIALS_DIRECTORY`;
    - tests: unit tests of the translation (a definition to its pod
      spec, compared with the systemd properties of the same
      definition), the bridge, and the kind job with a stdio server per
      principal: one pod each, a NetworkPolicy without egress, the pod
      deleted after the idle timeout.
48. **The console** (2.0; D23; done: the probes, #386; the
    console's API, #388; the pages, #390; the doctor in the gateway,
    #391; the browser test, #405; §5.12.7):
    - the approval page grown into the gateway's management page at
      `/console/`: views of the status, the servers and their
      instances, sessions, tasks, sign-ins, approvals, grants, reviews,
      the doctor's results; the actions of the control API (decide,
      revoke, stop, end, cancel, sign out, what-if), each decided by
      policy (`data.mcp.approvals`, the approver rules with
      `remote-user:` and `remote-group:`) and audited with
      `via=console`;
    - the control API's routes on the listener below
      `/console/api/v1/`, the same `mcp-gateway-admin --gateway` uses;
    - the doctor's container checks in the gateway, at `GET
      /v1/doctor` and in `doctor --gateway`;
    - `/healthz` and `/readyz` on the metrics listener; the chart's
      probes, an Ingress or Route for the listener, a ServiceMonitor, a
      checksum of the ConfigMap in the pod template;
    - tests: the console's routes and their policy decisions (own,
      admin, refused), CSRF and framing as for the approval page, a
      browser test (Playwright) of the views and one action, the probes
      in the kind job.
49. **Several replicas** (after 2.0; D24; done: stage A #436, stage B
    #441, stage C #452; §5.12.5): each
    principal's requests served by one replica, its owner, and what other
    people reach in a shared store, the Kubernetes API:
    - stage A, the shared store: `replication` in `gateway.yaml`
      (container mode only); `duration` grants, pending approvals,
      notices, reviews, the principals' upstream tokens and the clients
      seen move from `state_dir` to Secrets in the gateway's namespace,
      watched by the gateway, written with their `resourceVersion`; the
      key of the tokens and of argument digests in Secrets; at the first
      start with the store, the files of a volume are imported once. A
      Role for Leases and Secrets in the manifests and the chart. Tests:
      the store against a fake API server; the kind job with one replica
      on the store;
      as built (part 1, #436): `internal/store`, collections of records
      (list, create, update and delete with a version, watch) and a
      mirror that keeps one in memory from a list and a watch, not
      synced while the watch is broken and the collection not listed
      again, with what this process deleted kept gone against older
      events and lists; the collection as Secrets (one per record, named
      after the collection and a digest of the record's name, labelled
      with the collection; `internal/kube` updates, deletes with a
      precondition and watches); `replication.store: kubernetes` with
      `replication.namespace`; `duration` and stored `once` grants as
      records (a `once` grant taken by deleting it with its version;
      while not synced, stored grants count as absent; expired ones
      deleted); tests against a fake of the Secrets API
      (`internal/kube/kubetest`), two and three brokers on one store;
      as built (part 2): pending approvals, notices and review items as
      records, a table each (`store.Table`): the broker saves its map
      as it saved the file, and the table's own writer creates, updates
      and deletes the records that changed, with their versions, so that
      the broker's lock is not held over the API server; it keeps the
      latest map only, retries, and lists again when a record changed
      under it; at a stop the gateway flushes it before the writers end;
      as built (part 3): the sign-in tokens and the clients registered
      for them as records of a collection of their own, sealed as in
      `tokens.json` (AES-256-GCM, the server and the principal as
      associated data), a write waiting until it is in the store (a
      rotated refresh token must not be lost); the keys of the tokens
      and of the audit's argument digests as records of a `keys`
      collection, made at the first start (two replicas making one at
      once agree on the one stored first);
      as built (part 4): the clients seen as records (a table; the
      latest 2000, so that a list of the collection stays a few
      megabytes); at the first start with the store the files of
      `state_dir` copied into it, once (a record `imported` in `keys`;
      a record the store has already is kept, a tokens key of its own
      keeps `tokens.json` out); the doctor's `shared-store` check; the
      chart's `replication.enabled` and the `deploy/kubernetes/replication`
      component with the Role (Secrets in the gateway's namespace: get,
      list, watch, create, update, delete); the kind job on the store,
      with a restart that keeps the audit key and imports nothing again;
    - stage B, owners and forwarding: the replicas' leases, a lease per
      principal, the peer listener with mTLS, forwarding of requests and
      their streams, sign-in callbacks forwarded by their `state`,
      approvals and notices made once by the owner, instance pods
      labelled with their replica and reaped when its lease expired.
      Tests: the kind job with three replicas (one principal's requests
      through each reach one instance; an approval decided on another
      replica wakes the call; a sign-in completed through another
      replica; a replica deleted: its principals taken by the others);
    - stage B as built (part 1, #441): each replica holds a Lease
      (`coordination.k8s.io/v1`) `mcp-gateway-replica-<name>`, its
      name the pod's (`replication.replica`, `$POD_NAME`) and its
      address in an annotation, renewed every 5 s for 15 s, given up
      at a stop (`internal/replicas`); instance pods carry their
      replica's name (`mcp-gateway.sdrahn.github.io/replica`), and the
      replicas delete the pods of a replica whose Lease ran out, and of
      none, at the start, when a replica comes or goes, and every minute
      (`supervisor.Kubernetes.Reap`), instead of every pod at the start;
      the Role has Leases; the kind job checks the label and the Lease
      handed over in a restart;
      as built (part 2): a Lease per principal key
      (`mcp-gateway-owner-<digest>`, the key not in it), taken by the
      first replica a request reaches, or when its holder's replica
      Lease ran out, renewed while the principal has sessions, instances
      or working tasks there or made a request within
      `supervisor.idle_timeout`, given up then and at a stop; the owner
      of another replica's principal is remembered 5 s
      (`replicas.Owners`); the peer listener (`replication.listen`)
      with TLS 1.3 and the replicas' certificate required of clients;
      the public listener's `Forwarder` validates a request's token
      only to find the owner, forwards it with a reverse proxy (streams
      flushed as they come) and the client's certificate (DER), its
      address and the forwarding replica in headers it drops from
      clients; the `PeerHandler` puts them in place of the peer's,
      checks that this replica is the owner (421 otherwise, and the
      forwarding replica asks again: part 6b) and serves
      the request as the public listener would; a sign-in's state
      starts with its replica's name (`<replica>~`), and its start page
      and callback are forwarded there;
      as built (part 3a): stage A's tables were written by one writer (a
      save deleted every record not in the writer's map); each replica
      now keeps its records of pending approvals, notices, reviews and
      clients seen named `<replica>/<id>`, writes and deletes those only,
      and follows the others' (`store.Shared`): the lists of approvals,
      notices, review items and clients show every replica's; a record
      of a replica that is gone, or of one replica before there were
      several, is adopted by a live one (copied under its name, the
      original deleted with its version: one adopter wins), at the start
      and every 30 s, approvals kept without a waiting call as after a
      restart; deciding, dismissing or judging a record another replica
      holds follows in part 3b;
      as built (part 3b): a decision, a dismissal or a verdict on a
      record another replica holds is checked where it is asked (the
      approver rules, the scope, the verdict) and written as a request
      (a `requests` collection), which the holder follows and carries
      out as its own: a decision wakes the call waiting there and makes
      the grant there (a session grant belongs to the call's session),
      and is audited there; a decision is claimed by its name
      (`decision/<id>`), by the holder too when it decides itself, so
      that the first decision wins wherever it was made; requests are
      kept 10 minutes; the approval page and the console show other
      replicas' approvals when they load, live updates of them come with
      stage C;
      as built (part 4): the chart's `replication.replicas`,
      `replication.peerSecret` (the peer listener, its port and the
      replicas' certificate) and `persistence.enabled: false` (the
      state directory an `emptyDir`); the kind job runs three replicas
      with both deploys: one principal's calls through each replica
      reach one instance, the replica that serves it deleted, its
      instance pods are reaped and another serves the principal with a
      new instance, and a restart hands all Leases over; an approval
      decided on another replica and a sign-in through another are
      tested against the fake API (they need an approver and a server
      with sign-in, which the kind job has not);
    - stage C (#452), the console and the control API across replicas
      (views merged from the peers, actions forwarded to the replica that
      holds them), draining on `SIGTERM`, the chart's `replicas` with a
      PodDisruptionBudget and spread over nodes, the Deployment's
      `RollingUpdate`; the user guide (chapter 16);
      as built (part 1): audit records carry `replica`; `GET /v1/status`
      names the replica that answers and the live ones, the doctor's
      report the replica that ran the checks; the console and
      `doctor --gateway` show them;
      as built (part 2): a sign-in on the approval page (the session,
      and the sealed login cookie of a sign-in in progress) stays in the
      memory of the replica it was made on; the values of its cookies
      start with that replica's name (`<replica>~`, as a server sign-in's
      state), and the public listener forwards a request with one to
      that replica; one of a replica that is gone is served where it
      lands, which does not know it;
      as built (part 3): `internal/cluster` wraps the router for the
      control API: its lists are this replica's rows and those the other
      live replicas serve on their peer listeners (below `/peer/v1/`,
      unfiltered, to replicas only), each naming its replica, another
      replica's id qualified as `<replica>~<id>`; the control API filters
      them by the approver rules as its own, and an action on another
      replica's row is carried out there (the replica that holds it
      does not decide again: the one that answers the caller did); a
      replica that does not answer within 3 s is left out and logged;
      the doctor's report carries the others' (`replicas`); sign-ins
      need nothing (their tokens are in the shared store) and neither
      does the clients' history;
      as built (part 4): the shared tables call back when the others'
      records change, and the broker publishes the events its own would
      (an approval new, changed or gone; a notice posted, dismissed for
      a reader or gone; a review item new, judged or gone), naming the
      replica that holds it (`Event.Replica`); mail and webhooks skip
      those, so that each is announced once, where it is held; an
      approval adopted from a replica that is gone is announced as this
      replica's but not as new;
      as built (part 5): at `SIGTERM` a replica marks its Lease as
      draining (`mcp-gateway.io/draining`), so that it takes no new
      principal: one no live replica holds goes to one that does not
      drain (the same for a principal on every draining replica, by its
      key), which takes it when the request reaches it; alone, or with
      every replica draining, it takes it itself; it gives up the
      principals with nothing running at once and the others as they
      end, for `replication.drain_timeout` (30 s) at most, while
      `/readyz` fails; then it stops as before;
      as built (part 6a): `mcp-gateway-admin instances` lists and stops
      the servers' instances over the control socket or, with
      `--gateway`, the console API (and so do `clients` and `tasks`);
      the kind job lists custos's instance on one replica through
      another, as the gateway's own account made an approver in its role
      data (`user:10001`), and stops it there;
      as built (part 6b): with several replicas the chart's Deployment
      is `RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`; one
      replica stays `Recreate` for its volume), with a
      PodDisruptionBudget (`maxUnavailable: 1`) and a spread over the
      nodes (`ScheduleAnyway`); a drain keeps only the principals with
      a session or a running task (`Owners.Kept`) and lasts 5 s at
      least; the `Forwarder` keeps a request's body (4 MiB at most) and,
      when the owner refuses it (421) or cannot be reached, forgets the
      owner, lists the replicas again (at most once a second) and asks
      for the owner anew, four tries in all; the kind job's caller
      (`echo -call`, a pod of the agents' namespace with a projected
      token) calls the stdio server through the Service during a
      `rollout restart`, and no call fails; OPA and
      `mcp-policy-render` are the pod's sidecars (init containers with
      `restartPolicy: Always`), which stop after the gateway: as plain
      containers they got `SIGTERM` with it, and OPA closed its socket at
      once, so a draining replica denied every call it decided ("policy
      evaluation failed", seen in the kind job); OPA starts after
      `mcp-policy-render -check` passes (a startup probe on the
      renderer): before, OPA either did not start (the rendered
      directory not there yet; restarted 10 s later) or, in the moment
      between the directory and its file, started with no role data,
      ready and denying every call ("no matching permission"); a
      principal's Lease held by a replica not in the last list makes
      the replica list again before it counts the holder as gone (a new
      replica of a rolling update took principals while the others,
      listing every 5 s, did not know it yet, and took them over: two
      owners, "unknown session" in the kind job); the peer listener
      reads a principal's Lease again before it refuses a forwarded
      request (421): a taker that still remembered the draining replica
      as the owner refused what that replica sent it, four times;
      a call that failed now and then in the kind job's rolling update
      (#541) had two causes: a replica deleted the instance pods of a
      replica not in its last list as a gone replica's, and a new
      replica's are just that (they died after a second or two, and the
      calls with them, "backend unavailable"); it now lists again before
      it deletes a replica's pods (`Members.LiveNow`), as it does before
      it takes a principal over. And a drain gave a principal up between
      the moment a request was sent to be served here and the session the
      request opened: the session's next request went to the new owner,
      which did not know it (404); a principal is now counted as served
      while a request of it is (`Owners.Serve`), and neither the drain nor
      the idle release gives it up meanwhile, nor in the round in which it
      was used; the kind job keeps the logs of the replicas the update
      stops, for a failure's report;

50. **Servers discovered in the cluster** (after 2.0; D25, accepted;
    done, #465; §5.12.8): `server_discovery` with its namespaces, prefixes and
    selector (container mode); the Services of those namespaces watched
    and turned into definitions of servers that speak HTTP (name, port
    and path from annotations), joined to the reload of definitions, a
    ConfigMap definition of the same name winning; `input.resource.discovered`
    and the shipped policy's globs matching discovered servers only with
    `discovered: true` in the permission; the servers' namespace and
    Service in the console, the CLI, the doctor and the audit; a Role
    per namespace in the chart and the manifests. Tests: definitions
    from Services against the fake API (names, ports, collisions, a
    ConfigMap definition winning, a Service deleted); the policy (a glob
    without `discovered: true` does not match, the default viewer
    reaches nothing discovered); the kind job (a labelled Service
    served, then denied until role data names it, then gone with its
    Service);
    as built (parts a and b, one PR so that no release discovers
    servers the old globs reach): `internal/discovery` lists the
    Services of each namespace with the selector and watches them from
    that list (listed again when the watch breaks or its version is too
    old), and turns each into a definition (`Definition`: the name with
    its prefix, the port by annotation, else the one named `mcp`, else
    the only TCP one, the path; `ClusterIP` only; checked as a server
    file is, and with container mode's rules) carrying `Discovered`
    (namespace and Service); `Merge` puts them after the server files,
    a file of the same name winning and an empty file masking the name;
    two Services of one name give neither; a change to what a Service
    gives (not to its other labels) reloads the definitions ("Service
    change" in the audit of the reload), as a changed file does; the
    first list at the start waits 10 s at most, a namespace not listed
    by then (a missing Role) following in the background; `pep.Guard`
    names a discovered server's Service in every resource of the
    policy's input (`input.resource.discovered`), and so does the
    catalog of the what-if; `server_ok` matches a discovered server
    with a glob only with `discovered: true` (in the role data's
    schema); the chart's `serverDiscovery` values and a Role per
    namespace, the manifests' `deploy/kubernetes/discovery` component;
    the user guide (chapters 3, 6, 12 and 16);
    as built (part c): `GET /v1/servers` has a discovered server's
    `discovered` (namespace and Service), the console's Servers page
    names its Service, and `mcp-gateway-admin servers` (new) lists
    every server with where it comes from; the doctor's `server
    discovery` check counts the servers discovered, fails for a
    namespace not followed, warns for the Services that give no server
    and lists the names a file overrides; each replica audits the
    discovered servers it puts in force, at the start and at every
    reload (`mcp-server-discovered`: `added`, `changed`, `removed`,
    with the namespace, the Service and the URL); the kind job (both
    deploys) discovers the labelled Services of `mcp-servers`, serves
    the one the role data names, does not reach the one only a glob
    without `discovered: true` covers, leaves an unlabelled Service
    out, sees each replica audit them and the server of a deleted
    Service go;

## 12. Open items

- HTTP streams: a request or log message of a stdio server while a
  session has several calls in flight on that server cannot be told
  apart (stdio says nothing of the request it belongs to) and goes where
  messages of no request go (the GET stream, else the most recent
  request stream). Clients treat all streams as one session, so this is
  harmless, but not precise. For servers that speak HTTP the connector
  names the request whose stream a message came on, and the gateway
  routes it precisely (step 44). Replay is bounded (256 events per
  stream) and lives in memory: a gateway restart ends all HTTP sessions
  anyway. With modern agents (§5.11) this goes away: what a server needs
  from the client travels with its call (MRTR); it remains for legacy
  sessions.
- Approval mail finds the users whose primary group an approver group is
  by enumerating users (`getent passwd`), among the local users who
  used the gateway or Cockpit's pages and, in SSSD's directories,
  through SSSD's InfoPipe (step 42). With a directory NSS reaches other
  than through SSSD (`nss_ldap`, winbind) that does not enumerate, one
  who never used the gateway is not found until then (the doctor warns
  about a group in which it finds nobody): name such approvers as
  `user:`.
- Exact JSON-RPC error codes for policy denials (align with any future
  MCP-spec guidance).
- Policy changes are noticed by polling (up to `policy.watch_interval`
  late) where nothing tells the gateway: OPA has no change notification
  over its REST API. Local policy is watched with inotify from step 21;
  bundles from a bundle server are reported by OPA's status plugin with
  `policy.status_listen` (step 45), else polled.
- The kernel audit subsystem is optional (`audit.kernel: auto`); in
  containers without `CAP_AUDIT_WRITE` only the journal records remain.
- Containers and Kubernetes (2.0, §5.12): whether the inotify watch of
  the configuration follows a ConfigMap's update (Kubernetes swaps the
  `..data` symlink of the mounted directory; the watched files do not
  change themselves) is tested by the kind job of step 46
  (`test/kind/run.sh`: a server added to the servers' ConfigMap, role
  data changed in its own); a cluster gateway
  reaches a host's privileged servers only through a host gateway.
- Servers with `sign_in` (§5.7.3): from step 22 a running instance gets
  a new access token when its server refuses one, so the first request
  after a token expired waits for a refresh (about a second); a server
  that drops its streams at expiry instead of answering `401` would cut
  them. Sign-in
  needs the HTTP listener, reachable from the principals' browsers; a
  gateway serving local clients only cannot offer it. A client without
  URL elicitation gets the link in the call's error (step 22), which the
  agent must show the principal; whoever opens it signs in for them, so
  the page after the callback names the principal.
- MCS pairs of stopped containers (their files keep the pair) are not
  known to the gateway (container storage is readable by root only), so a
  container started again, or a new one, can take an instance's pair; the
  two share it for up to 2 s before the instance is replaced (§5.8).
