# 6. Policy

Every request an agent makes, and every request an MCP server sends back
to the agent, is decided by the Open Policy Agent (`mcp-opa.service`).
The policy has two parts:

| Part | Where | Who maintains it |
|---|---|---|
| **logic** (Rego): how roles, permissions, grants and approver rules are evaluated | `/usr/share/mcp-gateway/policy/` | the package |
| **data**: roles, bindings, approver rules | `/etc/mcp-gateway/policy/rbac/data.yaml`; until you write one, the shipped default `/usr/share/mcp-gateway/rbac/data.yaml` | you (by hand or in Cockpit) |

For most installations, editing the data is all that is needed.

## The role data

`/etc/mcp-gateway/policy/rbac/data.yaml`:

```yaml
version: 1
roles:
  # Developers use git freely and their home directory with care.
  developer:
    permissions:
      - {server: git, tool: '*'}
      - {server: fs, tool: 'read_*'}
      - {server: fs, tool: 'list_*'}
      - {server: fs, resource: 'file://${home}/*'}
      - server: fs
        tool: write_file
        require_approval: true          # asked in the browser
        approval_channel: url
        args: {path: '^${home}/'}
      - {server: fs, tool: 'delete_*', effect: deny}
      - {server: '*', prompt: '*'}
bindings:
  users:
    alice: [developer]                  # ticket 4711
  groups:
    dev: [developer]
    wheel: [admin]
approvers:
  default: [self, 'role:admin']
  db: ['role:dba']
```

- **version**: the version of the format (optional, `1`); a gateway
  refuses role data of a version it does not read.
- **roles**: named sets of permissions.
- **bindings**: which users (by principal name) and groups hold which
  roles. A principal's roles are the union of its user binding and the
  bindings of all its groups.
- **approvers**: who may decide on approvals, per server (see
  [Approver rules](#approver-rules)).
- **scopes**: what a token's scopes let remote principals do at most
  (optional; see [Token scopes](#token-scopes)).

### YAML, not JSON

The role data is YAML, `data.yaml`: comments (`#`) say why a role
allows what it does or who asked for a binding. Until you write one, the
shipped default `/usr/share/mcp-gateway/rbac/data.yaml` is in force;
your file replaces it as a whole. To add to the role data in force
instead of replacing it, use [drop-ins](#drop-ins-your-additions).

### Drop-ins: your additions

Files `*.yaml` in `/etc/mcp-gateway/policy/rbac.d/` (next to `rbac/`,
not in it) are merged into the role data in force, in the order of
their names, so the shipped default stays in force and its later
changes still apply. The package installs the directory, empty. A drop-in has the keys of the role data and
`remove`:

```yaml
# /etc/mcp-gateway/policy/rbac.d/50-local.yaml
bindings:
  users:
    schubi: [tukit-operator]     # added to the roles schubi has
roles:
  my-role:                       # a role of that name is replaced
    permissions:
      - {server: fs, tool: 'read_*'}
approvers:
  fs: ['role:admin']             # the list of this key is replaced
remove:                          # taken away first, then the above is added
  bindings:
    groups: {wheel: [admin]}     # wheel loses admin; [] drops the name
  roles: [old-role]
  approvers: [default]
```

- `bindings` add roles to a user or group (nothing is lost, a role is
  not listed twice); `roles` replace a role of the same name;
  `approvers` replace the list of each key named.
- The merged result is what the schema checks (`mcp-gateway --check-policy-data`,
  the doctor): a finding names the drop-in that caused it, and a
  drop-in that does not parse or has an unknown key is an error that
  keeps the last rendering in force.
- `mcp-policy-render.service` merges and watches `rbac.d` as it
  watches `rbac/`; it logs `merged drop-in <file>` when it renders.
- Signed bundles: `mcp-policy-bundle` renders the role data with
  `mcp-policy-render` where that is installed (on the gateway host), so
  the bundle carries it with the drop-ins merged in. Built elsewhere
  without the renderer (for example in CI), it takes `rbac/data.yaml`
  only and no drop-ins; merge them into it first. A bundle server of your
  own serves OPA's format, which knows no drop-ins.

Role data in JSON, `data.json`, was read until 1.6 (deprecated since
1.6) and is **no longer read since 1.7**. A `data.json` without a
`data.yaml` next to it is an error, and the policy fails closed: OPA has
no role data from it (not the shipped default either), and the gateway
denies every request and lists nothing until it is converted. Each
names the file and the command that converts it: the gateway's log
("configuration in JSON is no longer read since 1.7; every request is
denied until it is converted"), a denied call's reason,
`mcp-gateway --check` and `--check-policy-data` (which fail), the
doctor (`policy data in JSON`, `json-policy-data`, and `role data`
fail), `mcp-policy-render.service`'s journal, a package update and
Cockpit's Policy tab, which offers the conversion. The same goes for
the data files of custom Rego in JSON (chapter 12). Nothing converts
your files by itself: they may belong to configuration management, which
would write the JSON back; convert them there, or with

```bash
mcp-gateway-admin policy convert      # data.json → data.yaml, the same data in the same order
```

which writes `data.yaml` next to `data.json`, in force from then on, and
leaves `data.json` as it is, ignored, until you remove it (a `data.json`
next to a `data.yaml` blocks nothing; the doctor and the renderer name
it as ignored). `mcp-gateway-admin policy convert --to json` goes the
other way, for going back to an earlier release (without the comments;
1.4 and earlier read only `data.json` and refuse both files, so remove
`data.yaml` for them).

A few things to know about YAML here:

- Quote values with `*`, `[`, `{`, `:` or `#` in them, and values that
  start with `'` or `"`, with single quotes: `'read_*'`,
  `'role:admin'`, `'file://${home}/*'`. Within single quotes a backslash
  is just a backslash, so regular expressions need no doubling:
  `'\b\d{16}\b'` (in JSON, `"\\b\\d{16}\\b"`).
- `yes`, `no`, `on` and `off` are strings, as written; `true` and
  `false` are booleans.
- A key given twice, and merge keys (`<<`), are refused, with the line;
  anchors and aliases (`&x`, `*x`) work.
- An error in the file leaves the role data in force as it was (chapter
  12, "How OPA loads the policy"); `mcp-gateway --check-policy-data`
  names the line.

### The shipped roles

In the shipped default role data (`/usr/share/mcp-gateway/rbac/data.yaml`):

| Role | Permissions |
|---|---|
| `viewer` | tools named `list_*`, `read_*`, `get_*` on every server; the documentation (`gateway-docs`); all prompts |
| `developer` | everything on `git`; on `fs`: reading, listing and searching, resources below the home directory, `write_file`, `edit_file`, `create_directory` and `move_file` below the home directory with approval (approval page), never `delete_*`; the documentation; all prompts |
| `admin` | everything, including requests servers send to the client (sampling, elicitation, roots); on privileged servers it asks (see "Obligations" below) |

With the packages of their servers ("Roles of server setups" below):

| Role | Package | Permissions |
|---|---|---|
| `gateway-docs-reader` | `mcp-gateway-fs-server` | the documentation server `gateway-docs` only (chapter 10, "Asking an agent") |
| `gateway-admin` | `mcp-gateway` | the diagnostics server `gateway-admin`: `doctor` and `check_config`; with approval `show_config`, `explain_decision`, `recent_audit`, `selinux_denials` |
| `exec-operator` | `mcp-gateway-exec-server` | every command of the server `exec`, with approval |
| `systemd-reader`, `zypp-installer`, … | `mcp-gateway-profile-*` | the system management servers (chapter 13, "Setup packages") |

Bindings as shipped: group `dev` → `developer`, group `wheel` → `admin`.
Adjust both to your organisation; they are examples, not a
recommendation.

### Roles of server setups

The server setup packages (chapter 13) ship roles for their server, for
example `systemd-reader`. They are installed as
`/usr/share/mcp-gateway/policy/mcp/profiles/<setup>/data.yaml`, and the
policy adds them to the roles of the role data:

- Bind users and groups to them like to your own roles; a setup never
  binds anyone, and the approver rules stay yours.
- A role of the same name in the role data replaces the shipped one, so
  you can change a shipped role without editing package files.
- `mcp-gateway --check-policy-data` knows them (bindings to them are not
  "unknown"), and Cockpit offers them and shows their permissions.
- Two setups shipping the same role name is an error that
  `--check-policy-data` reports; the policy would fail on it.

## Permissions

A permission is an object with a `server` glob and exactly one target:

| Target field | Matches | Used for |
|---|---|---|
| `tool` | tool name | `tools/call` |
| `prompt` | prompt name | `prompts/get` (and completions of its arguments) |
| `resource` | resource URI | `resources/read`, `subscribe`, `unsubscribe` |
| `client` | request method | requests an MCP server sends to the agent: `sampling/createMessage`, `elicitation/create`, `roots/list` (the method, not the policy action `sampling.create`, `elicitation.create`, `roots.list`) |

Names are the server's own names, never the aggregated endpoint's
prefixed ones.

Further fields:

| Field | Meaning |
|---|---|
| `effect: "deny"` | forbid what the permission matches; a deny always wins |
| `require_approval: true` | allowed only with a human's approval (chapter 7) |
| `approval_channel` | `url` (default), `form` or `oob`: how approval is obtained |
| `approval_scopes` | the scopes the approver may choose from (chapter 7): `once`, `session` and durations such as `30m` or `8h` (at most `720h`); default `["once", "session"]`. `once` is always offered. |
| `args` | map of argument name → regular expression; the permission applies only if every listed argument is a string matching its expression |
| `obligations` | conditions on an allowed call, see [Obligations](#obligations) |
| `require_client_cert: true` | applies only to remote clients that presented a verified client certificate (mTLS) |
| `allow_sensitive: true` | for `client` permissions: also covers elicitation requests that appear to ask the user for secrets (passwords, tokens), which are otherwise refused |
| `discovered: true` | with a `server` glob: it also matches servers discovered from a cluster's Services (`server_discovery`, chapter 16). Without it a glob such as `'*'` or `'team-a-*'` matches only the servers of the server files, so a Service a team labels gives no one access by itself; a permission that names a discovered server (`server: team-a-tickets`) matches it without `discovered`. A deny (`effect: deny`) matches a discovered server without it: `{server: '*', tool: 'delete_*', effect: deny}` holds for every server |

### Patterns

- `server`, `tool`, `prompt`, `resource` and `client` are **globs**:
  `*` matches any sequence of characters (including `/`), `?` one
  character, `[abc]` and `{a,b}` as usual. `"tool": "*"` is every tool.
- `${sub}` is replaced by the principal's name, `${home}` by its home
  directory (both escaped). A pattern with `${home}` never matches for a
  principal without a home (remote users without a local account).
- Resource URIs containing `..` segments (also percent-encoded) never
  match, so `file://${home}/*` cannot be escaped.
- `args` values are **regular expressions** (anchor them: `^…$`).
  `${sub}` and `${home}` are substituted as above. A string argument
  containing a `..` path segment never matches, so `^${home}/` does not
  admit `/home/alice/../bob/x`. Symbolic links are left to file
  permissions and SELinux.

### How a decision is made

For a request, all permissions of all the principal's roles whose
`server`, target and `args` match are collected. Then, in this order:

1. any matching permission has `effect: "deny"` → **deny**
   ("denied by policy");
2. a matching permission without `require_approval` → **allow**;
3. a matching permission requires approval and the principal holds a
   valid grant for this server and tool → **allow** ("approved");
4. a matching permission requires approval → **ask**, through its
   `approval_channel`, offering the scopes in its `approval_scopes`
   ("once" and "session" by default; with several such permissions, only
   the scopes all of them offer, and "once" always), with out-of-band as
   fallback. With several such permissions naming different channels,
   the strictest decides: `oob`, then `url`, then `form` (the agent's
   own client answers a form; chapter 7, "Channels");
5. otherwise → **deny** ("no matching permission"; when a permission
   names the tool but its `args` do not match, the reason adds the
   patterns it allows, so that the agent can correct the call).

A call's result is decided again before it goes to the agent (when the
server answers, or for a task each time the agent fetches it): it goes
while the principal still holds a permission for the tool, approved or
not, and is withheld ("result withheld: …") once a role was removed or a
deny applies. The obligations of that decision apply to the result.

Everything not explicitly allowed is denied. If OPA does not answer
within `policy.timeout`, or answers something invalid, the request is
denied ("policy evaluation failed", "invalid policy decision").

### What agents see

`tools/list`, `prompts/list`, `resources/list` and
`resources/templates/list` are filtered: an item is shown unless using it
would be denied outright. Items needing approval are shown (the agent
can ask); `args` conditions are ignored for listing, since arguments are
not known yet. Resource templates are shown where the principal may read
some resource of that server.

A server with `sign_in` (chapter 4) offers a user who has not signed in
to it one tool, `sign_in`, instead of its tools. A permission naming any
tool of the server (`"tool": "*"`, `"tool": "read_*"`, `"tool":
"whoami"`, …) covers it; the policy input marks it with
`"resource": {"name": "sign_in", "sign_in": true, …}`, so a server's
own tool of that name is not covered this way.

### Obligations

Obligations attach conditions to an allowed call:

```yaml
- server: db
  tool: query
  obligations:
    redact_output: ['\b\d{16}\b', '(?i)password=\S+']
    max_output_bytes: 65536
    rate_limit: [10/m, 100/h]
    arg_constraints: {sql: ['^(?i)\s*select\b']}
    audit: full
```

| Obligation | Effect |
|---|---|
| `redact_output` | regular expressions (a string or a list); matches in any string of the result are replaced by `[redacted]` |
| `max_output_bytes` | a larger result is withheld; the agent gets "output withheld: …" |
| `rate_limit` | `N/s`, `N/m` or `N/h` (a string or a list); per principal, server and tool, sliding window; excess calls are denied ("rate limit exceeded"); counted in the gateway's memory, so a restart starts the windows afresh |
| `approval_over_rate` | rates as for `rate_limit`, counted the same way: within them the call runs (and is counted); over one, it is not denied but **waits for an approval**, out of band and for this call only (scope `once`: a grant for a session or a time would lift the rate), whose prompt names the rate reached ("Rate 20/h reached for …"). Approved, the call runs and is not counted; declined or timed out, it is denied. With `rate_limit` too, `rate_limit` is the hard cap and denies first |
| `arg_constraints` | argument name → regular expressions the (string) argument must all match, otherwise the call is denied |
| `audit: "full"` | the audit record contains the arguments verbatim instead of a keyed digest, and OPA's decision log keeps them |
| `pseudonymize` | replace personal or confidential values in the result by per-session pseudonyms such as `[EMAIL_1]`, see [Pseudonymization](#pseudonymization) |
| `reidentify` | argument names (a string or a list) in which pseudonyms are replaced by the original values before the call is forwarded |
| `review: true` | the tool call becomes a review item for its approvers once it ran (chapter 7, "Reviews"); a policy module can mark calls too, with its own rule `review_wanted` (chapter 12) |

When several matching permissions carry obligations, they are merged:
redaction patterns, rate limits (`rate_limit` and `approval_over_rate`)
and argument constraints add up (all
apply), the smallest `max_output_bytes` wins, and `audit: "full"` and
`review: true` win.
Pseudonymization detectors, patterns and field rules add up, and so do
the arguments to re-identify. A malformed obligation (an invalid
regular expression, a bad rate, an unknown detector) denies the call.

For **privileged servers** (chapter 4) a permission allows a call
without approval only if it names `server` and the target without
wildcards (`{"server": "zypp", "tool": "search_packages"}`). Other
allowing permissions ask instead, so a role like `admin`
(`"server": "*", "tool": "*"`) needs an approval there; `deny` still
denies.

`args` and `arg_constraints` differ: `args` decides whether a
permission applies (so a non-matching write can fall through to another
permission or to "no matching permission"), `arg_constraints` is checked
after the decision and denies.

### Pseudonymization

When agents use an external LLM, everything an MCP server returns ends up
at the model provider. The obligation `pseudonymize` replaces personal
or confidential values in results by pseudonyms before the agent sees
them; `reidentify` lets chosen tools receive the real values again when
the agent refers to a pseudonym.

```yaml
- server: crm
  tool: '*'
  obligations:
    pseudonymize:
      detect: [email, phone, iban]
      patterns: {customer: 'CUST-[0-9]{6}'}
      fields: {name: person, email: email, birthday: date}
- server: crm
  tool: update_customer
  obligations: {reidentify: [customer, email]}
```

A customer record the server returns as

```json
{"customer": "CUST-004711", "name": "Alice Doe", "email": "alice@example.com", "note": "call +49 911 1234567"}
```

reaches the agent as

```json
{"customer": "[CUSTOMER_1]", "email": "[EMAIL_1]", "name": "[PERSON_1]", "note": "call [PHONE_1]"}
```

and a later call `update_customer` with `{"customer": "[CUSTOMER_1]",
"email": "[EMAIL_1]"}` reaches the server with the real values.

**What is found.** Only what the rules describe:

| Rule | Finds |
|---|---|
| `detect` | built-in detectors: `email`; `iban` (with checksum); `credit_card` (13–19 digits, Luhn checksum); `phone` (international format, starting with `+`); `ipv4`; `ipv6` |
| `patterns` | name → regular expression; the upper-cased name is the pseudonym's class (`customer` → `[CUSTOMER_1]`) |
| `fields` | JSON key → class: the value of that key anywhere in the result, including JSON that a tool returns as text; for an object or list value, every value in it |

Names and classes are lower case letters, digits and `_`. Binary content
(images, audio, resource blobs) and the MCP fields `type` and
`mimeType` are left alone. Free text such as names in prose is only found
by field rules and patterns; there is no statistical name recognition.

**How pseudonyms behave.**

- Within one MCP session the same value always gets the same pseudonym,
  so the model can still relate records and refer to them. The mapping
  exists only in the gateway's memory and ends with the session; another
  session cannot resolve it.
- Agents of MCP 2026-07-28 have no session: their pseudonyms belong to
  the user and endpoint, across requests and connections, and go when
  the user sent no request there for `pseudonymize.vault_idle` (1 h,
  chapter 3).
- A session (or a user's endpoint) holds at most 10,000 pseudonyms;
  further values are replaced irreversibly (`[EMAIL_REDACTED]`).
- Pseudonymization applies to results of tool calls, prompts, resource
  reads and completions, and to sampling requests MCP servers send to the
  agent's model (decided with `client` permissions, see below; redaction
  and the size limit apply to those too). It runs after `redact_output`
  and before `max_output_bytes`.
- Tool and resource lists, server log messages and progress
  notifications are not pseudonymized.

**Re-identification.** For the arguments named by `reidentify`, the
gateway replaces pseudonyms of this session (or, for agents of MCP
2026-07-28, of the user and endpoint) by the original values: an
argument that is exactly one pseudonym gets the original value with its
type (a number stays a number), pseudonyms inside longer text are
replaced by the value's text. Then it asks the policy **again**, with the
arguments as they will be forwarded: the call runs only if that decision
also allows it ("policy did not accept the re-identified arguments"
otherwise), and its obligations apply. Name only the arguments of tools
that need real values; every re-identifying tool can be used to turn a
pseudonym back into its value. The pseudonyms are the session's, not a
server's: a pseudonym from one server's output is re-identified in the
arguments of another server's tool too, if that tool's permission names
the argument. A tool that sends data elsewhere (mail, a ticket, the
web) should not re-identify what other servers pseudonymized.

**Merging.** All matching permissions contribute: pseudonymization set
on `"tool": "*"` applies even when another permission for the same tool
has no obligations. The same pattern or field name with two different
definitions is a conflict that makes the decision fail, so the call is
denied.

**Audit.** Each pseudonymized result is recorded as an event
`mcp-pseudonymize` with the classes and counts (`"values":"EMAIL:2
PERSON:1"`), never the values; decision records carry `reidentified`
with the number of pseudonyms replaced in the arguments.

**Limits.**

- Pseudonymization covers what flows through the gateway from MCP
  servers. What the user types, files the agent reads by itself and
  tools outside the gateway are not covered.
- Detection is rule-based. Values that the rules do not describe, or
  that a tool returns in another form (upper case, split, encoded), pass
  unchanged.
- Approvals show the arguments as the agent sent them, that is with
  pseudonyms.
- The model's answer contains pseudonyms; the gateway does not see the
  answer and cannot translate it back for the user.
- Under the GDPR, pseudonymized data is still personal data (Art. 4(5)):
  pseudonymization reduces risk but does not replace a data processing
  agreement with the model provider.

### Requests from MCP servers

MCP servers can ask the agent for things: an LLM completion (sampling),
input from the user (elicitation), the agent's root directories. These
are decided like tool calls, with `client` permissions:

```yaml
- {server: research, client: sampling/createMessage}
- {server: '*', client: roots/list}
- {server: setup, client: elicitation/create, allow_sensitive: true}
```

Without such permissions, servers cannot make these requests (only
`admin` has them as shipped).

## Token scopes

Over HTTP, a token can carry OAuth scopes. The optional `scopes` map
turns them into a ceiling: a scope names what a token with it may do at
most, and the principal's roles decide within that.

```yaml
scopes:
  'mcp:read': {roles: [viewer]}
  'mcp:write': {roles: [developer]}
  'mcp:git':
    permissions: [{server: git, tool: '*'}]
  'mcp:admin': {unlimited: true}
  default: {roles: [viewer]}
```

A scope's ceiling is the permissions of the roles it names, the
permissions it lists (with `server`, a target and optionally `args`, as
in roles), or everything (`"unlimited": true`).

- A ceiling only narrows: a request must be allowed (or asked) by the
  roles **and** lie within the ceiling of one of the token's scopes.
  Ceilings of several scopes add up. A scope never grants what the
  roles do not.
- A request outside the ceiling is **denied**, not asked: an approval
  does not lift the token's limit. The decision says "outside the
  token's scopes", is marked `outside_scopes` and names the scopes that
  would allow it (`required_scopes`, narrower ones first, unlimited
  ones last); the audit trail records the token's scopes.
- **Step-up.** The agent gets the denial with the scopes that would
  allow it ("outside the token's scopes; a token with the scope
  mcp:write or mcp:admin would allow it"). Over HTTPS the request is
  answered with `403` and an `insufficient_scope` challenge asking for
  the token's scopes plus the first of them, as the MCP authorization
  specification describes: an agent that supports it (the TypeScript
  SDK with an OAuth provider, for example) has the user authorize the
  wider scope and sends the request again. That holds for legacy
  sessions and agents of MCP 2026-07-28 alike, while nothing of the
  response has been streamed yet (a request answered after progress
  gets the denial as its result); other agents show the error.
- Explicit denies of the roles come first. A role named in a ceiling
  contributes only its allowing permissions; its denies still apply
  through the principal's roles.
- Lists show only what lies within the ceiling.
- Scopes not in the map (`openid`, `profile`, …) are ignored. A token
  with none of the map's scopes gets the ceiling of `default`; without
  `default`, such a token is not limited.
- Without a `scopes` map, and for local principals (Unix socket), there
  is no ceiling.

Recommended names: `mcp:read`, `mcp:write`, `mcp:admin`, and
`mcp:<server>` for a single server. Define them as client scopes in the
identity provider (chapter 5, "Roles and scopes from the identity
provider", for Keycloak), and let agents request only what they need.
Cockpit's Policy tab lists the ceilings next to the roles;
`mcp-gateway-admin setup http --token FILE` shows a token's scopes and
the ceiling they set. The
token scopes required of every token (`http.scopes`, chapter 3) are a
separate check.

## Approver rules

`approvers` maps a server name, `<server>/<tool>`, or `default`, to a
list of rules; the first key that exists applies (`<server>/<tool>`,
else `<server>`, else `default`, else `["self"]`). A key whose server
part names no server never applies: with a typo such as `envv` or
`envv/run`, the requests it was meant for follow `default`'s rules,
which may let more people decide. `mcp-gateway-admin doctor` warns
about such keys (`approver keys`):

| Rule | Who |
|---|---|
| `self` | the principal themself (same local uid); not available for remote principals without a local account |
| `role:<role>` | users holding the role through the bindings |
| `group:<group>` | members of a group (local, or of a directory through SSSD) |
| `user:<user>` | a local user |
| `remote-user:<sub>` | an approver signed in on the gateway's approval page (chapter 7) without a local account, with that token subject; or one a webhook's callback names so (chapter 7, "Webhooks") |
| `remote-group:<group>` | one such approver whose token's groups (`http.groups_claim`), or the callback's `groups`, have the group |

`self`, `role:`, `group:` and `user:` match local accounts only, and a
sign-in on the approval page that maps to one (`http.local_user_claim`);
`remote-user:` and `remote-group:` only sign-ins without a local
account. A remote subject or token group named like a local user or
group never gets its rights. A webhook's callback names a local account
(`user:<name>`) only where the webhook has `local_accounts: true`; that
approver then matches as the account does, but never as root.

The same rules decide who may **see and revoke grants**, who may
**see and stop instances** of a server, who may **see and cancel
tasks** on it (`data.mcp.approvals.manage_task`), who may **see and end
the clients** using it (`data.mcp.approvals.manage_session`: the rules of
every server of the client's endpoint), who may **see and end sign-ins**
to a server with `sign_in` (`data.mcp.approvals.manage_sign_in`,
chapter 4), who **reads notices** about a principal and whom approval
and notice **e-mail** goes to (chapter 7). Approvers are identified by the kernel on the
control socket, never by what an agent says. An agent that runs commands
as the requesting user is that user to the kernel, though: approving
where only `self` allows it therefore asks for the user's password
(chapter 7).

Examples:

```yaml
approvers:
  default: [self, 'role:admin']
  db: ['group:dba']
  'prod-*': ['user:oncall']   # a server literally named so
```

(Keys are server names, not globs: `prod-*` above would only match a
server literally named so. List servers individually.)

A key `<server>/<tool>` names who may decide on that tool's requests,
in place of the server's rules: one tool of a server can need someone
else's decision than the others. It is a tool's (or a prompt's, a
resource's) name, not a glob, and it applies to deciding (an approval,
and the verdict on a review of that tool's calls) and to approval
e-mail only. A key that names a tool the server does not offer, a typo
such as `env/rest`, never applies: that tool's requests follow the
server's rules, so `mcp-gateway-admin doctor` warns about it.

Grants, instances, tasks, sessions and sign-ins follow the server's
rules: who may see and revoke a grant of that tool is who may for the
server. A per-tool approver who is not also in the server's rules can
approve a request and its grant, but not see or revoke that grant
afterwards; list them in both, as operations are below.

```yaml
approvers:
  default: [self, 'role:admin']
  env: ['remote-group:developers', 'remote-group:operations']
  env/reset: ['remote-group:operations']   # only operations decide on env's reset
```

For high-risk servers, leave out `self`: then neither the requesting
user nor their agent can approve the agent's calls.

## Changing the policy

To add a binding or a role and keep the shipped default in force, write a
[drop-in](#drop-ins-your-additions): the Policy tab in Cockpit (chapter 8)
does so as long as there is no `data.yaml` of yours, in
`rbac.d/50-mcp-gateway-admin.yaml`. To change the role data as a whole, edit
`/etc/mcp-gateway/policy/rbac/data.yaml` (`data.json` is no longer read
since 1.7). Until you write one, the shipped default is in force; start from a
copy of it, which then replaces it as a whole (the default's later changes no
longer apply):

```bash
cp /usr/share/mcp-gateway/rbac/data.yaml /etc/mcp-gateway/policy/rbac/data.yaml
```

A `data.json` of yours converts with `mcp-gateway-admin policy convert`,
which writes `data.yaml` next to it (in force from then on) and leaves
`data.json` as it is, ignored, until you remove it ([YAML, not
JSON](#yaml-not-json)). OPA watches the policy directories and loads
changes within seconds; the gateway notices right after OPA has loaded
them (it watches the same directories), tells connected agents to list
their tools again and writes a `mcp-policy-change` audit event. No
restart is needed. Policy from a bundle server is noticed when OPA
reports the bundle it activated (`policy.status_listen`, below), else
within `policy.watch_interval` (10 s).

Changes apply to calls that start afterwards; a call already forwarded to
the server runs to its end (chapter 9).

Check the file first:

```bash
mcp-gateway --check-policy-data
```

It checks the file in force (`data.yaml`; a `data.json` alone fails, as
it is no longer read): a YAML error with its line, then the file against the role data's JSON Schema
(`/usr/share/mcp-gateway/schema/rbac.schema.json`) and reports every
problem with its location, for example

```
/roles/developer/permissions/4: additional properties 'require_aproval' not allowed
/bindings/users/alice/0: unknown role "developr"
```

The policy ignores what it does not understand, so without the check a
misspelt field or role name only shows as denied requests. Besides the
schema (field names, types and allowed values), it checks that regular
expressions compile and that bindings and `role:` approver rules name
existing roles. `mcp-gateway --check` includes it; Cockpit checks the
same before saving (`mcp-gateway-admin policy write --dry-run`), and
`mcp-policy-bundle` before signing. Editors that support JSON Schema can
use the schema file while you edit; for YAML, a first line
`# yaml-language-server: $schema=/usr/share/mcp-gateway/schema/rbac.schema.json`
points the YAML language server (VS Code, Neovim, …) at it. A
`description` is allowed on roles and permissions, and comments on any
line, for your notes.

To see which decisions an edit would change before it takes effect
(Cockpit shows this before saving, chapter 8), send the edited copy to
the control API, as root or an admin:

```bash
cp /etc/mcp-gateway/policy/rbac/data.yaml /tmp/rbac.yaml && vi /tmp/rbac.yaml
# The control API takes JSON: the edited copy as the gateway reads it.
# .merged where drop-ins are in force, else .data
mcp-gateway-admin policy write --yaml --dry-run </tmp/rbac.yaml | jq '.merged // .data' >/tmp/rbac.json
curl -s --unix-socket /run/mcp-gateway/control.sock \
    --data-binary @/tmp/rbac.json http://localhost/v1/policy/whatif |
    jq -r '.changes[] | "\(.principal) \(.server) \(.kind) \(.name): \(.before) -> \(.after)"'
```

```
user:alice fs tool write_file: deny -> ask
group:dev git tool push: allow -> deny
```

A syntax error in a Rego file makes OPA keep the previous policy and log
an error:

```bash
opa check --ignore rbac /usr/share/mcp-gateway/policy mcp:/etc/mcp-gateway/policy mcp.rbac:/run/mcp-opa/rbac
journalctl -u mcp-opa.service -n 20
journalctl -u mcp-policy-render.service -n 20   # role data that does not parse
```

## Testing a decision

Ask OPA what it would decide, with the same input the gateway sends:

```bash
cat >/tmp/input.json <<'EOF'
{
  "principal": {"sub": "alice", "uid": 1000, "groups": ["users", "dev"],
                "home": "/home/alice", "transport": "unix", "session_id": "s1"},
  "action": "tools.call",
  "resource": {"server": "fs", "kind": "tool", "name": "write_file"},
  "args": {"path": "/home/alice/notes.txt", "content": "hi"},
  "grants": []
}
EOF
opa eval -f pretty --ignore rbac \
    -d /usr/share/mcp-gateway/policy -d mcp:/etc/mcp-gateway/policy -d mcp.rbac:/run/mcp-opa/rbac \
    -i /tmp/input.json 'data.mcp.authz.decision'
```

```json
{
  "ask": {
    "channel": "url",
    "fallback": "oob",
    "prompt": "Allow alice: tools.call fs/write_file?",
    "scopes": ["once", "session"]
  },
  "effect": "ask"
}
```

Actions are `tools.call`, `prompts.get`, `resources.read`,
`resources.subscribe`, `resources.unsubscribe`, `completion.complete`,
`sampling.create`, `elicitation.create` and `roots.list`. The gateway's
audit records and OPA's decision log (chapter 9) show the real inputs
and decisions.

Unit tests for your own rules can be written as Rego tests next to the
data and run with `opa test`; the repository's `policy/mcp/*_test.rego`
are examples.

## Custom policy logic

The shipped logic covers roles, approvals with the scopes "once" and
"session", obligations and approver rules. For more (time windows,
approval for a fixed duration, decisions on SELinux contexts or
client certificates, managers approving for their team, …), write your
own Rego: add rules to the shipped logic from files in
`/etc/mcp-gateway/policy/`, replace it with a modified copy, or write a
policy from scratch. Never edit the files below `/usr`, which package
updates overwrite.

[Chapter 12](12-custom-policy.md) describes the contract between the
gateway and the policy, all three approaches with tested examples,
testing and deployment.

## Signed policy bundles

By default OPA loads the policy directories. To make sure only policy you
signed is enforced, even if someone can write to `/etc/mcp-gateway/policy`,
switch OPA to a signed bundle.

### On the gateway host

```bash
# 1. a key pair: /etc/mcp-gateway/bundle/signing.pem (private) and verify.pem
mcp-policy-bundle -G

# 2. build and sign the bundle from the shipped logic and your role data
mcp-policy-bundle -n                 # -n: do not restart OPA yet

# 3. switch OPA to the bundle
install -D -m0644 /usr/share/mcp-gateway/opa/signed-bundle.conf \
        /etc/systemd/system/mcp-opa.service.d/policy.conf
systemctl daemon-reload && systemctl restart mcp-opa.service
```

After every change to the role data, run `mcp-policy-bundle` again (or
use "Sign and apply" in Cockpit): it builds a new revision and restarts
OPA, which verifies the signature. OPA refuses an unsigned or tampered
bundle; the gateway then denies everything until a valid bundle is in
place.

`mcp-policy-bundle` options:

| Option | Default | Meaning |
|---|---|---|
| `-k KEY` | `/etc/mcp-gateway/bundle/signing.pem` | private key (PEM, RSA) |
| `-G` | | create a key pair instead of a bundle |
| `-a ALG` | `RS256` | signing algorithm |
| `-o FILE` | `/etc/mcp-gateway/bundle/policy.tar.gz` | bundle file |
| `-r REV` | UTC timestamp | revision recorded in the bundle |
| `-n` | | do not restart `mcp-opa.service` |
| `-V DIR` | `/usr/share/mcp-gateway/policy` | policy logic |
| `-L DIR` | `/etc/mcp-gateway/policy` | role data |

The private key is labelled `mcpgw_signing_key_t`: neither the gateway
nor OPA can read it. It is safer still to keep it off the gateway host:
build and sign elsewhere with `-k`, and copy only `policy.tar.gz` (and
once `verify.pem`) to the gateway.

> **Never add `--watch` to OPA in bundle mode.** OPA does not verify
> signatures when `--watch` reloads a bundle file. The shipped drop-in
> leaves it out; new revisions take effect by restarting OPA.

### From a bundle server

For many gateways, serve signed bundles over HTTPS (any web server or
an OCI registry) and let OPA poll:

```bash
install -D -m0644 /usr/share/mcp-gateway/opa/bundle-server.conf \
        /etc/systemd/system/mcp-opa.service.d/policy.conf
cp /usr/share/mcp-gateway/opa/opa-config.yaml.example /etc/mcp-gateway/opa-config.yaml
$EDITOR /etc/mcp-gateway/opa-config.yaml        # bundle URL, verification key
setsebool -P mcpopa_can_network on
systemctl daemon-reload && systemctl restart mcp-opa.service
```

OPA verifies every download and keeps the active revision if a new one
does not verify. Until the first bundle is active, everything is denied.

So that agents learn of a new bundle at once, not within
`policy.watch_interval`, let OPA report each bundle it activates to the
gateway (the example configuration's `status` and `services.gateway`):

```bash
mcp-gateway-admin config set policy.status_listen 127.0.0.1:9465
semanage port -a -t mcp_opa_status_port_t -p tcp 9465   # -m where the port is labelled already
systemctl restart mcp-gateway.service mcp-opa.service
```

The gateway takes a report as a reason to look, not as news: it reads
the policy from OPA as it would at the next interval, so a report from
anyone else on the host changes nothing. A bundle OPA could not activate
is logged as a warning. The listener accepts loopback addresses only.

The Policy tab in Cockpit and `GET /v1/policy` on the control API show
the mode (`directories` or `bundle`) and the active revisions.
