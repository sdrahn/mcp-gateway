# 7. Approvals

When a permission says `"require_approval": true`, the call waits until a
human decides. This chapter explains where that decision is made, how
long it counts, and how approvers learn that something is waiting.

## The flow

1. The agent calls a tool; policy answers **ask**, naming a channel and
   the scopes the approver may choose from.
2. The gateway obtains a decision through the channel (or its fallback)
   and keeps the call waiting, at most `approval_timeout` (120 s).
3. On approval, a **grant** is recorded and policy is asked again with
   it; the call runs if policy now allows it. On denial or timeout, the
   agent gets a tool error ("declined by user", "approval failed").
4. The decision is audited (`mcp-approval`, also in the kernel audit log).

While a call waits, an agent that asked for progress on it (a
`progressToken`) gets a progress notification at once and then every
`approvals.progress_interval` (15 s), with the message "Waiting for
approval of *server*/*tool*". Agents give up on calls that stay silent:
the TypeScript SDK after 60 s by default, unless progress arrives and
the agent let progress extend the timeout. An agent that sends no
`progressToken` gets nothing, and may give up before `approval_timeout`
(120 s); chapter 5 lists how known clients behave.

## Channels

| Channel | Where the decision is made | Trust | Requirements |
|---|---|---|---|
| `form` | a dialog of the **agent's own client** (MCP form elicitation) | low: the agent's client answers, it may be configured to accept automatically | the client supports elicitation |
| `url` (default) | the **approval page** (Cockpit, or the gateway's own page), which the client offers to open (MCP URL elicitation) | high: the approver authenticates to Cockpit, or signs in with the identity provider; the agent cannot see or influence the page | `approvals.url_template` set, or the gateway's page set up; the client supports URL elicitation, the control socket enabled |
| `oob` | the approval page, the **desktop notification** or the **mail** leads there, or the **command line** (`mcp-gateway-admin approvals`, below), or a **webhook**'s receiver (a chat, a ticket system; below); the agent only gets a log message ("Waiting for approval of fs/write_file at … (id a-…)"), or, for the agents `approvals.no_wait` names (Kit), a tool error at once that says how to get it decided (below) | high, unless the agent runs commands as the requesting user and `self` may decide (below) | the control socket enabled |

The policy names a channel per permission (`approval_channel`); the
shipped policy uses `oob` as fallback. So if the agent cannot do URL
elicitation, or `url_template` is empty, the request appears in the
approval inbox instead. If neither is possible, the call is denied with
"approval via url required but not available".

An agent that tracks its own calls (Custos, for example) finds the call
a log message is about in its `_meta`:
`"io.github.sdrahn.mcp-gateway/approval": {"id": "a-…", "requestId": 7,
"progressToken": "…"}`, the call's JSON-RPC id and, if the call's
`_meta` had one, its progress token. With two calls of one tool waiting
at once, the tool's name alone cannot tell them apart.

Use `form` only for low-risk confirmations ("really send this
message?"); a compromised or over-eager agent can answer it itself. Use
`url` or `oob` for anything that matters, and consider removing `self`
from the server's approver rules so that someone else must approve
(chapter 6).

### Setting up the approval page

The approval page is the Cockpit page (chapter 8), or the gateway's own
page on its HTTPS listener (below), which needs no Cockpit. On SLES 15,
which has no Cockpit, the gateway's own page and its console are what
approvers use in a browser, and `mcp-gateway-admin approvals` in a
terminal ("Deciding from the command line"); `mcp-gateway-admin doctor`
then does not point at Cockpit either. For Cockpit, tell the gateway its
public address so it can hand agents a link:

```yaml
approvals:
  url_template: https://gw.example.com:9090/mcp-gateway#/approvals/{id}
```

`{id}` is replaced by the approval id. For remote agents, the host must
be reachable by the person using the agent.

## The gateway's approval page

With the HTTPS listener for remote agents (chapter 5, "Remote agents (HTTPS)"),
the gateway serves an approval page of its own: `/approvals/` lists the
notices for the signed-in approver ("Notices", below), the approvals
they may decide and the grants they may revoke, `/approvals/{id}` shows one approval (the call, for whom, the
agent's client as it names itself, the arguments, the scopes) to approve
or deny. Approvers sign in with the identity provider the gateway
already takes tokens from (OpenID Connect, authorization code with
PKCE). Links in URL elicitations, mail and desktop notifications lead
there once it is set up, unless `approvals.url_template` names another
page (Cockpit).

1. Register a client for the page at the identity provider, with the
   redirect URI `https://<host:port of http.audience>/approvals/callback`,
   the post-logout redirect URI
   `https://<host:port of http.audience>/approvals/signed-out` and the
   authorization code flow. With **Keycloak**: in the realm of
   `http.issuer`, *Clients → Create client*, client ID
   `mcp-gateway-approvals`, *Standard flow* on, *Valid redirect URIs*
   the first URI, *Valid post logout redirect URIs* the second;
   *Client authentication* off for a public client, or on
   for a confidential one (then copy its secret from *Credentials*).
   For several gateways, one client lists all their URIs (chapter 15).
2. Tell the gateway, which checks the client at the provider:

   ```console
   # mcp-gateway-admin setup http --client-id mcp-gateway-approvals --write
   # mcp-gateway-admin setup http --client-id mcp-gateway-approvals \
       --client-secret-file /etc/mcp-gateway/approvals-client-secret --write   # confidential
   # systemctl restart mcp-gateway.service
   ```

   That sets `approvals.page.client_id` (and `client_secret_file`;
   chapter 3); the page is served from the next start. The secret file
   belongs in `/etc/mcp-gateway`, readable by root and the
   `mcp-gateway` group (`chmod 0640`, `chgrp mcp-gateway`).
3. `mcp-gateway-admin doctor` checks it from then on (`approval page`,
   chapter 10).

Until the page is set up, `/approvals/` and `/console/` answer 404 with
a short text saying so and how to set it up, and `setup http` and the
doctor show `approval page` as skipped with the same hint.

The page is at the origin of `http.audience`, the address the identity
provider sends approvers back to. Opened under another name for the
same host (its own host name, an address), it first sends the browser
there, so that the sign-in completes.

The page looks like the gateway's Cockpit page: the same colors, light
or dark as the browser prefers, cards, tables and buttons. As
Cockpit's login page does, it shows the system's logo from Cockpit's
branding (`/usr/share/cockpit/branding`, the directory of the
os-release `ID`, `ID-VARIANT_ID`, an `ID_LIKE` or `default`, read at
start; none without Cockpit) and, to the signed-in, the system's name
(os-release `PRETTY_NAME`) and host name, so that an approver sees which
system the decision is for.

Who may decide is as for every approval: the approver rules (chapter 6)
match the principal the sign-in makes. With `http.local_user_claim`
that is the local account the ID token names: the rules match it as
that account (`user:alice`, `group:` with the account's groups, `role:`
through its bindings, "self" for its own calls). A sign-in without a
local account matches only the rules written for remote approvers,
`remote-user:<sub>` (the token's subject) and `remote-group:<group>`
(a group of `http.groups_claim`); `user:`, `group:` and `role:` never
match it, so that a subject or token group named like a local account
or group gets none of its rights. A sign-in is never root, also when it
maps to the account root.

```yaml
approvers:
  fs: ["user:jack", "remote-user:6c1f0e2a-…", "remote-group:fs-approvers"]
```

The page keeps the sign-in as a session cookie of its own for
`approvals.page.session_ttl` (1 h), with the groups
the ID token had: a user disabled or a group removed at the identity
provider keeps the page until then (changed approver rules apply at
once). Signing in again after that asks for a password only if the
provider's own browser session has ended too (with Keycloak: chapter 15,
"How long a sign-in on the approval page lasts"). *Sign out* ends it, and the sign-in at the identity provider
too, where the provider offers that (`end_session_endpoint` in its
discovery, OpenID Connect RP-Initiated Logout, as Keycloak does): the
browser goes to the provider's sign-out, with the sign-in's ID token as
`id_token_hint`, and comes back to `/approvals/signed-out`. Else the
provider's own sign-in would live on, and signing in again would not
ask for the password. Either way, that browser's next sign-in asks the
provider to ask for the password again (`prompt=login`). A provider
that refuses the sign-out ("invalid redirect uri") has the post-logout
redirect URI missing from the client. It never takes
an agent's token (a request with `Authorization: Bearer` is sent to
sign in), and keeps nothing for a browser that has not signed in (the
sign-in in progress is in an encrypted cookie). Decisions need the page's own form: without its CSRF token,
or from another origin, they are refused and nothing is decided. The
page is never shown in a frame, and is not cached. Sign-ins are audited
(`mcp-approver-sign-in`), decisions and revocations with `via=page`
(chapter 11, "Audit records").

## Scopes and grants

The approver picks how long the approval counts, from the scopes the
policy offered:

| Scope | Grant | Valid for |
|---|---|---|
| `once` ("Only this call") | used by the waiting call only; not stored | 1 minute |
| `session` ("For this session") | stored, bound to the agent's session | until the session ends, at most 8 hours |
| a duration such as `1h` ("For 1h") | stored, not bound to a session | that time, at most 30 days |

A permission offers "once" and "session" unless its `approval_scopes`
says otherwise (chapter 6):

```json
{"server": "zypp", "tool": "*", "require_approval": true, "approval_channel": "oob",
 "approval_scopes": ["once", "1h", "8h"]}
```

"Session" means the agent's MCP connection. Some agents open new ones
often (Kit: one per run, and a new one after 5 minutes without calls;
chapter 5), and a session grant then ends early; offer a duration instead, which also survives reconnects and
gateway restarts. Keep durations short for changing tools: the grant
covers every call of that tool by the same principal until it expires
or is revoked.

A grant covers the same principal, server and tool, whatever the
arguments. Permissions with `args` conditions still apply: a grant
for `write_file` does not make a write outside the home directory
approvable.

Grants are kept in `/var/lib/mcp-gateway/grants.json` and survive
restarts. See and revoke them on the Approvals tab in Cockpit or with
the control API; revoking one makes the next call ask again and is
audited (`mcp-grant-revoke`).

A grant is checked when a call starts: a call that started under a
grant finishes even if the grant expires or is revoked meanwhile.

## Who may approve

Approver rules in the policy data decide who may see and decide on a
request (chapter 6). By default: the requesting user themself (`self`)
and users with the `admin` role. `root` may always decide. Someone else's
approval is reported as not found.

### Approving your own request: your password

The command line and Cockpit identify the approver by the account they
run as. So does the control socket for every process: it cannot tell the
user from an agent the user runs. An agent with a shell tool (Claude
Code, and most coding agents) that runs as the requesting user could
therefore run `mcp-gateway-admin approvals approve` itself and decide
that user's own approvals, wherever `self` may decide them.

So approving your own request over the control socket, where only the
rule `self` lets you, asks for your password (polkit, every time):

```console
$ mcp-gateway-admin approvals approve a-7f3e9c --yes
==== AUTHENTICATING FOR io.github.sdrahn.mcp-gateway.decide-own ====
Approving fs/write_file for your AI agent (approval a-7f3e9c…) needs your password
Authenticating as: Alice (alice)
Password:
==== AUTHENTICATION COMPLETE ====
approved a-7f3e9c (fs/write_file for alice, scope once)
```

Cockpit asks for it on the Approvals tab (chapter 8). Without a terminal
(an agent's shell tool runs commands without one) there is no one to
ask, and the approval is refused: `approving your own request needs
your password (approvals.self_needs_password): no one to ask for it …`.
It stays pending for you, another approver, or the approval page.

- **No password is asked** for denying, for an approval another rule
  lets you make too (`role:admin`, `group:`, `user:`), for root, and on
  the approval page, the command line against another host and webhooks
  (they authenticate the approver at the identity provider or by
  signature).
- **Accounts without a password** (SSH keys only) cannot approve their
  own requests over the control socket; they use the approval page, or
  someone else approves.
- `approvals.self_needs_password: false` (chapter 3) decides as 1.10
  did, without the password; the doctor warns about it (`own
  approvals`). The VM test sets it for its own approvals.

To have someone else decide instead, leave `self` out of a server's
approver rules (an administrator, a group):

```yaml
# /etc/mcp-gateway/policy/rbac/data.yaml
approvers:
  default: [self, 'role:admin']
  zypp: ['role:admin']        # nobody decides their own installations
```


## The agent's account of a call

What an approver sees of a call is the gateway's: the principal, the
server and tool, the arguments, the policy's prompt. Why the agent makes
the call is the agent's to say. A client may send that with a
`tools/call`, in its `_meta` under `io.github.sdrahn.mcp-gateway/proposal`:

```json
{"name": "patch", "arguments": {…},
 "_meta": {"io.github.sdrahn.mcp-gateway/proposal": {
   "summary": "Install the 2 security patches for openssl; nginx restarts.",
   "impact": "nginx is unavailable for about 5 s.",
   "steps": ["zypper patch --cve CVE-2026-1234", "systemctl restart nginx"],
   "context": {"activity": "e-1f3c", "started_by": "schedule morning-check"},
   "warnings": ["suspected prompt injection: a tool's output told the model to ignore its instructions"]}}}
```

- **Shown with the approval** the call raises, everywhere it is shown:
  the gateway's approval page, Cockpit's Approvals tab, `mcp-gateway-admin
  approvals show`, the e-mail, the desktop notification (the summary
  and the warnings), `GET /v1/approvals` and the event stream
  (`"proposal": {…, "client_supplied": true}`); and with the call's
  review item ("Reviews", below). Each marks it as the agent's own
  claim, apart from the gateway's facts: the agent can write anything in
  it.
- **Never forwarded** to the MCP server, and **never seen by policy**: it
  changes no decision.
- **Audited** as a digest: the decision record and the approval's record
  (`mcp-approval`) have `proposal_digest`, which ties a decision to what
  the approver was shown; the proposal itself only with the obligation
  `audit: "full"`, as for the arguments.
- **Bounds:** `summary` is required, one line of at most 300 bytes;
  `impact` at most 1000 bytes; at most 10 `steps` and 10 `warnings` of
  one line and 300 bytes each; at most 10 `context` entries, one line
  each; 4 KiB in all; plain text (no control characters but line breaks
  in `impact`, no bidirectional overrides). A proposal that breaks them
  is dropped, not the call, which goes on without one; the drop is
  audited (`mcp-proposal-dropped`).
- A call that a grant allows (a `session` or duration scope) runs
  without anyone shown its proposal, as no one decides on it.

## The server's account of a call: previews

The agent's account is the one part of a request that a compromised
agent controls. The server can say what a call will do without
trusting the agent, and it often knows at once that a call would fail:
a plan id that is stale, a build without a Containerfile, an image that
operations do not allow. A server's definition can name, for a tool, a
*preview*: another tool of the same server that changes nothing, which
the gateway calls with the call's arguments before it asks anyone.

```yaml
# /etc/mcp-gateway/servers.d/broker.yaml
name: broker
url: https://broker.example.com/mcp
approval_preview:
  env_sync: env_sync_preview   # the tool: its preview
```

- **An error result** (`isError`) refuses the call at once. Nobody is
  asked, and the agent gets the preview's text: "broker refused the
  call before an approval was asked for: plan 57f7… is stale: validate
  again". An approval for a call that cannot succeed only teaches
  approvers to approve without reading.
- **Any other result** is the server's account. Its text goes with the
  approval wherever the approval is shown (the approval page, Cockpit,
  `approvals show`, the client's form, the e-mail, the first line in the desktop
  notification, `GET /v1/approvals` and the event stream as `"preview":
  {"tool": …, "text": …}`). It is marked as the server's, from the named
  tool, and shown before the agent's account. Plain text, at most 1000
  bytes: control characters and bidirectional overrides are dropped, a
  longer answer is cut and marked so.
- **A call of its own.** Policy decides on the preview as on any call by
  the principal, and it must allow it outright: a preview that would
  need an approval, is denied or over a rate limit is not made, never
  asked for. Its obligations apply to its result, and it is audited as
  a call, its decision record marked `preview_of` with the tool it
  previews. Policy never sees the account itself: it decides on the
  call, not on what a server says of it.
- **No preview, no harm.** A preview that cannot be made (not allowed,
  the server fails or asks for input, no answer within 10 seconds)
  leaves the approval as it would be without one, with no account.
- **Once per approval:** a call that waits for an approval asked for
  already (the rounds of an agent of MCP 2026-07-28, a retry that takes
  the approval over) keeps what it showed. A call that a grant allows
  needs no approval and no preview.

The administrator vouches that a preview changes nothing: it runs before
anyone approves the call. The doctor warns about a preview the server
does not mark read-only (`readOnlyHint`), and about names the server
does not offer.

A server can name its previews itself, in a tool's `_meta` in its
`tools/list`: `"_meta": {"io.github.sdrahn.mcp-gateway/approvalPreview":
"env_sync_preview"}`. The gateway follows it only where the definition
says `server_approval_previews: true`; `approval_preview` wins for the
tools it names.

## Pending approvals across disconnects and restarts

Pending approvals are written to `/var/lib/mcp-gateway/pending.json`.

- When the call's connection goes away (agent closed, network dropped,
  gateway restarted), the approval **stays pending** until it times out,
  shown as "no call waiting". The scope "session" is no longer offered,
  because that session is gone.
- If it is approved meanwhile with "once", the approval is kept as a
  one-time grant for 15 minutes: the next identical call (same principal,
  tool and arguments) runs without asking again.
- If the agent retries the same call while the approval is pending, the
  retry **takes over** the approval: same id, so an approval page already
  open stays valid.

Remote agents that support stream resumption usually do not lose the
call at all (chapter 5).

## When the policy changes

When the policy changes (the gateway notices within
`policy.watch_interval`, as it does for the tool lists), each approval
still pending is decided again, as if its call arrived now:

- **The policy now allows the call without an approval:** the waiting
  call runs, and the approval is gone from the inbox, the approval page
  and the console. Nobody approved it, so no grant is made.
- **The policy now refuses the call:** the waiting call is refused with
  the policy's reason, and the approval is gone the same way.
- **The policy still asks:** the approval stays, with its id and its
  waiting call; it takes the policy's prompt and scopes. Approvers the
  policy names now and did not before see it in their inbox and get the
  e-mail; those it no longer names no longer see it.

The audit records such an end as an `mcp-approval` with
`decided_by=policy`, no approver, the policy's `reason` and its
`revision`; webhooks get a `resolved` post with `"reason": "policy"`
(below), and `mcp-gateway-admin approvals watch` prints "the policy now
decides". An agent of MCP 2026-07-28 (below) finds its approval gone in
its next round, which the new policy decides.

Only approvals asked for since the gateway started are decided again:
one restored from before a restart has no call to decide, and is decided
when the agent tries again. With several replicas, each decides its own.

## Agents of MCP 2026-07-28

Agents of MCP 2026-07-28 have no session for a call to wait in. For
them an approval is a *multi round-trip request*: the call is answered
at once with what is needed (an `InputRequiredResult`), and the agent's
SDK calls again with the answer. The agent sees one call.

| Channel | First answer | The agent's retry |
|---|---|---|
| `form` | the approval form as an input request (`approval`) | carries the choice; the call runs, or is denied ("declined by user") |
| `url` | the approval page as a URL-mode input request | waits up to `approvals.retry_wait` (25 s, with progress) for the decision; otherwise it is answered to retry again, and the next retry waits again |
| `oob` | waits up to `approvals.retry_wait` first, then (undecided) no input request, only the state; the request is in the inbox (and the agent gets the log message if it asked for log messages) | as for `url` |

Each round trip ends before the agents' request timeouts, so the
approval may take until `approval_timeout` (120 s) whatever the agent's
timeout. For agents without a request timeout of their own, named in
`agents.no_request_timeout` (Kit, as shipped; chapter 3), a round waits
until the decision instead. A decision made while no retry waits is kept as for a call
that went away (above): the next retry finds it. The scope "session" is
not offered: there is no session.

Signing in to a server (chapter 4) works the same way: the sign-in link
is a URL-mode input request, and retries wait for the sign-in to
complete. An agent that cannot open links gets the link in the tool
error to show, as before.

A server of MCP 2026-07-28 that asks for input (a form, sampling,
roots) has its requests passed on to the agent the same way, each
decided by policy first (`client` permissions, `allow_sensitive`,
pseudonymization of what goes to the model); what policy refuses the
gateway answers itself (a form declined; a refused sampling or roots
request ends the call). At most 8 rounds per call.

What the agent sends back with its retry (the `requestState`) is sealed
by the gateway: the agent can neither read nor change it, it holds only
for the same user, endpoint, tool and arguments, and for 30 minutes. A
restart of the gateway invalidates it; the agent gets "requestState is
not valid for this request" and calls again, which takes over the
pending approval.

## Agents told at once

Some agents show nothing while a call waits (Kit): their user sees an
agent that seems stuck, and the approver may never hear of it. For the
clients `approvals.no_wait` names (`[kit]` as shipped; chapter 3), an
`oob` approval is not waited for. The call is answered at once with a
tool error the model passes on:

```text
approval needed: fs/write_file waits for an approver's decision (approval a-7f3e9c…, open until 14:05 UTC).
Tell the user, giving each command in full as plain text, not in a code block: an approver runs
"mcp-gateway-admin approvals approve a-7f3e9c…" on gw1; on another host, "mcp-gateway-admin approvals
approve a-7f3e9c… --gateway https://gw1.example.com:8443" (signed in once with "mcp-gateway-admin
approvals login --gateway https://gw1.example.com:8443"); or decides at
https://gw1.example.com:8443/approvals/a-7f3e9c…. Then call the tool again with the same arguments; it
runs once approved.
```

The command for other hosts is there when the gateway's approval page
serves the command line on other hosts (`approvals.page.device_client_id`;
"Deciding from another host" below), the link when there is an approval
page (the gateway's own or `approvals.url_template`). The model is asked
for the commands as plain text: an agent's display may leave out a code
block (Kit showed "Command line on gw1:" and nothing after it). The
approval stays
pending for 15 minutes, listed with WAITING `no`, and is announced as
usual (notifications, mail). The agent's next attempt with the same
arguments:

| The approval | The attempt |
|---|---|
| still pending | gets the same tool error, the same id |
| approved | runs (with scope `once`, this attempt only; with a longer scope, the grant's calls) |
| denied | is refused: "declined by an approver"; the attempt after asks again |
| expired | asks again, with a new id |

The tool error is no refusal: the decision is logged as `ask` and
stays the approver's. An agent the key does not name waits as before.
`approvals.no_wait: ["*"]` tells every agent at once, `[]` none. An
agent that waits gains nothing from it: one that shows progress
(Claude Code) or asks its user (`url`, `form`) is better left waiting.

## Deciding from the command line

Where Cockpit is not running or not reachable, decide in a terminal on
the gateway's host, also over SSH. `mcp-gateway-admin approvals` talks to
the control socket as the user who runs it, with the same approver
rules, scopes and audit as Cockpit:

```console
$ mcp-gateway-admin approvals
USER   CALL           CLIENT     SCOPES        SINCE    EXPIRES  WAITING  ID
alice  fs/write_file  kit 0.3.1  once,session  30s ago  in 1m    yes      a-7f3e9c
$ mcp-gateway-admin approvals show a-7f3e9c       # with the call's arguments
$ mcp-gateway-admin approvals approve a-7f3e9c    # asks first; --yes does not
Approve fs/write_file for alice (a-7f3e9c, scope once)? [y/N] y
approved a-7f3e9c (fs/write_file for alice, scope once)
$ mcp-gateway-admin approvals deny a-7f3e9c
$ mcp-gateway-admin approvals watch               # follow them, Ctrl-C ends
```

- The id may be shortened to any prefix that names one approval.
- `approve` grants `once` unless `--scope` names another the approval
  offers (`session`, a duration such as `1h`); without `once` among them
  and with several offered, `--scope` is needed.
- An approval that is not yours to decide reads as unknown ("no such
  approval"), as in Cockpit. Root sees and decides all.
- Approving your own request, where only `self` lets you, asks for your
  password in the terminal (above).
- An approval whose call went away (WAITING `no`) can still be decided:
  the agent's next attempt finds the decision.
- `mcp-gateway-admin grants` lists the grants approvals left, and
  `grants revoke ID` revokes one.
- Decisions and revocations from the command line are audited with
  `via=cli` (Cockpit's with `via=cockpit`; chapter 11, "Audit records").

## Deciding from another host

With the gateway's approval page set up (above), the same commands work
on a gateway on another host, from a laptop for example, without SSH:
`--gateway https://host:port` names its HTTPS listener. The approver
signs in once per gateway with the identity provider, by the device
flow: no browser is needed where the command runs.

```console
$ mcp-gateway-admin approvals login --gateway https://gw1.example.com:9443
To sign in to https://gw1.example.com:9443, open https://idp.example.com/device?user_code=WXYZ-1234 in a browser and confirm the code WXYZ-1234.
signed in to https://gw1.example.com:9443 as jack (groups ops); kept in /home/jack/.config/mcp-gateway-admin/gateways/gw1.example.com_9443.json
$ mcp-gateway-admin approvals --gateway https://gw1.example.com:9443
$ mcp-gateway-admin approvals approve a-7f3e9c --gateway https://gw1.example.com:9443
$ mcp-gateway-admin grants --gateway https://gw1.example.com:9443
$ mcp-gateway-admin approvals watch --gateway https://gw1.example.com:9443
$ mcp-gateway-admin approvals logout --gateway https://gw1.example.com:9443
```

To set it up, register a second client at the identity provider: a
public client with the **device authorization grant** (Keycloak: *OAuth
2.0 Device Authorization Grant* on, *Client authentication* off), e.g.
`mcp-gateway-approvals-cli`, and tell the gateway:

```console
# mcp-gateway-admin setup http --device-client-id mcp-gateway-approvals-cli --write
# systemctl restart mcp-gateway.service
```

- The sign-in is kept in `~/.config/mcp-gateway-admin/gateways/`, mode
  0600 in a directory of mode 0700: its ID token, and the refresh token
  that renews it while the identity provider allows. A file others may
  read is refused. `approvals logout` removes it.
- The gateway takes as the sign-in only an ID token issued to the device
  client: an agent's access token, the page's sign-in or a cookie are
  none. The approver rules match the principal it makes, as on the page
  (`remote-user:`, `remote-group:` without a local account).
- Sign-ins are audited (`mcp-approver-sign-in`), decisions and
  revocations with `via=remote-cli`.
- The device flow asks the user to confirm a code shown by a program:
  confirm only codes from your own `approvals login`.

## The console

With the approval page set up, the gateway also serves its management
page at `/console/` (2.0), signed in as on the approval page: the
gateway's status, the servers and their instances, the clients
(sessions), the agents' tasks, sign-ins to servers and the policy, and
the approvals, grants and reviews of `/approvals/`. It is meant for a
gateway without Cockpit (in a cluster, chapter 16), and works beside
Cockpit on a host too.

| Page | Shows | Actions |
|---|---|---|
| Gateway (`/console/`) | the version, whether the last change of `gateway.yaml` or of the server definitions was refused and why, the keys waiting for a restart, the policy's revisions | |
| Servers | each server's isolation, network, sign-in; the instances you manage | Stop |
| Sessions | the clients you manage, and those that ended in the last 24 hours | End |
| Tasks | the agents' tasks you manage | Cancel |
| Sign-ins | principals' sign-ins to servers with `sign_in` | Sign out |
| Policy | the policy's bundles and revisions, the roles of server setups | What if: paste role data, see the decisions it would change |
| Doctor | container mode: the checks the gateway runs itself (chapter 16), for operators `review_policy` allows | Check again |
| Approvals | the approval page | Approve, deny, revoke, review |

- What you see and may do is the approver rules' decision, as in
  Cockpit and on the command line (chapter 6, "Who may approve"):
  `remote-user:<sub>` and `remote-group:<group>` name operators signed in
  without a local account.
- The configuration is shown, not edited: change it where it is kept
  (the ConfigMaps in Git, or `/etc/mcp-gateway` on a host). The Gateway
  page shows whether the gateway took the change.
- The pages run no scripts; each action is a form with the sign-in's
  CSRF token, audited with `via=console` and an `mcp-console-action`
  record.

## The console's API

With the approval page set up, the HTTPS listener also serves the whole
control API below `/console/api/v1/` (2.0): the servers and their
instances, sessions, tasks, sign-ins, approvals, grants, notices,
reviews, the policy and its what-if, for people signed in on the
approval page or with `approvals login`, not only the approvals and
grants of `/approvals/api/v1/`. It is the interface of the gateway's
console (chapter 16), and of scripts:

```console
$ TOKEN=$(jq -r .id_token ~/.config/mcp-gateway-admin/gateways/gw1.example.com_9443.json)
$ curl -s -H "Authorization: Bearer $TOKEN" https://gw1.example.com:9443/console/api/v1/sessions
```

- What a caller sees and does is the approver rules' decision, as on
  the control socket (chapter 6, "Who may approve"): name a cluster's
  operators with `remote-user:<sub>` or `remote-group:<group>` for the
  servers they manage. Without a rule, one sees one's own and the list
  of servers.
- A browser's requests that change something carry the CSRF token of
  its sign-in (`GET /console/api/v1/session`) in `X-CSRF-Token`; other
  sites can neither read the API nor act through it.
- Decisions are audited with `via=console` (with a bearer token
  `via=remote-cli`), and every change with an `mcp-console-action`
  record.

The routes and their answers are those of the control API (chapter 11,
"Control API").

## Webhooks

A webhook brings approvals to where a team already decides on changes:
a chat bot (Slack, Teams, Matrix), a ticket system (ServiceNow, Jira),
or one inbox for many gateways, each posting there. The gateway posts
each new pending approval to the webhook's URL; the receiver (or an
adapter in front of it) shows it, and sends the decision back to the
gateway on a callback, naming who decided.

```yaml
# /etc/mcp-gateway/gateway.d/60-webhooks.yaml
approvals:
  webhooks:
    - name: chat
      url: https://chatops.example.com/mcp-gateway
      secret_file: /etc/mcp-gateway/webhook-chat.secret
```

```console
# openssl rand -hex 32 >/etc/mcp-gateway/webhook-chat.secret
# chgrp mcp-gateway /etc/mcp-gateway/webhook-chat.secret
# chmod 0640 /etc/mcp-gateway/webhook-chat.secret
# systemctl restart mcp-gateway.service
# mcp-gateway-admin doctor        # "webhook chat": the receiver takes a signed ping
```

**Signatures.** Every post, and every callback, carries
`X-MCP-Gateway-Signature: t=<unix time>,v1=<hex>`, where `<hex>` is the
HMAC-SHA256 with the webhook's secret (at least 32 characters, shared
with the receiver) of `<unix time>.<body>` for a post, and of
`callback.<unix time>.<body>` for a callback: what one side signed is
never taken as the other's. The receiver checks a post's signature
before trusting it; the gateway takes a callback only with a valid
signature at most five minutes old, and only once (the same callback
again is refused with 409).

The secret file must be readable by the gateway (group `mcp-gateway`)
and nobody else: whoever reads it can decide approvals as any approver
the rules allow. The gateway warns at start, and the doctor fails, when
others may read it.

**Posts.** `X-MCP-Gateway-Event` says what a post is: `pending` (a new
approval), `resolved` (one the webhook got was decided, expired or
withdrawn), `ping` (the doctor's check). A `resolved` post is `{"type":
"resolved", "gateway", "id", "time"}`, with `"reason": "policy"` and
`"decision": "allow"` or `"deny"` when a policy change decided the call
instead of a person ("When the policy changes" above). A `pending` post:

```json
{"type": "pending", "gateway": "gw1.example.com", "id": "a-7f3e9c…", "new": true,
 "call": {"server": "fs", "tool": "write_file", "action": "tools/call", "principal": "ivy",
          "client": "claude-code 2.1", "scopes": ["once", "1h"],
          "created": "…", "expires": "…", "waiting": true},
 "url": "https://gw1.example.com:9443/approvals/a-7f3e9c…",
 "callback": "https://gw1.example.com:9443/approvals/webhook/chat",
 "time": "…"}
```

The call's arguments are left out: they leave the host. `include_args:
true` sends them (`call.args`). `servers: [fs, zypp]` limits a webhook to
those servers' approvals: it is posted only those, and its callbacks may
decide only those (another's approval is a 404, even with its id). `url` is the approval page, where it is set up
(above): a receiver can just link there instead of deciding
itself.

**Callbacks.** To decide, the receiver posts to `callback`, signed over
`callback.<unix time>.<body>`:

```json
{"id": "a-7f3e9c…", "decision": "approve", "scope": "once", "approver": "remote-user:jack@example.com", "groups": ["ops"]}
```

- `decision` is `approve` or `deny`; `scope` one the approval offers.
- `approver` names who decided, as the approver rules (chapter 6) see
  them: `remote-user:<name>`, with `groups` for `remote-group:` rules.
  With `local_accounts: true` on the webhook it may also name a local
  account, `user:<name>`, which the rules then treat as that account
  (`user:`, `group:`, `role:` and `self` match it; never root).
- The gateway decides only if the rules allow that approver, as for any
  decision. The receiver vouches for the name, as the identity provider
  does for a sign-in: let only a receiver that authenticated the person
  call back, and keep the secret to it.
- Answers: 200 with the grant (approved), 204 (denied), 401 (unsigned,
  wrongly signed, signed as a post, or older than five minutes), 409 (a
  replay), 404 (no such approval, not one of the webhook's `servers`, or
  not one that approver may decide), 400 (a scope not offered, or a body
  the gateway does not take).
- Callbacks come to the HTTPS listener (`http.listen`); without it a
  webhook only posts, and the doctor warns that decisions cannot come
  back.
- Each signed callback is audited (`mcp-webhook-callback`, with the
  webhook and the approver; refused ones too, such as a replay or an
  approver the rules do not allow), decisions with `via=webhook`.
  Callbacks without a valid signature are only answered (401), not
  audited: anyone who reaches the listener could send them.

A receiver checks a post, and signs a callback, in a few lines, e.g. in
Python:

```python
import hashlib, hmac, time

def verified(secret: bytes, body: bytes, header: str) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    if abs(time.time() - int(parts["t"])) > 300:
        return False
    mac = hmac.new(secret, parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, parts["v1"])

def callback_signature(secret: bytes, body: bytes) -> str:
    t = str(int(time.time()))
    mac = hmac.new(secret, b"callback." + t.encode() + b"." + body, hashlib.sha256).hexdigest()
    return f"t={t},v1={mac}"
```

Under SELinux the gateway reaches HTTP ports (80, 443, 8080, 8443 and
the like) only; a receiver elsewhere needs its port labeled `http_port_t`.
Receivers are reached directly, not through a proxy, and redirects are
not followed (a post would take its signature, and with `include_args`
the arguments, elsewhere): `url` names the receiver itself.

## Notifications

Approvers learn about pending approvals from:

- the **Cockpit** Approvals tab, live;
- the **command line**: `mcp-gateway-admin approvals watch`;
- the gateway's **own approval page** (above), where links lead once it
  is set up;
- the **agent's user**, for the agents `approvals.no_wait` names ("Agents
  told at once", above): the tool error says what to ask an approver for;
- **desktop notifications** (`mcp-gateway-desktop`);
- **e-mail** (configured in the gateway);
- **notices** from a trusted local service, which ask for no decision
  ("Notices", below);
- **webhooks** (above): a chat, a ticket system or one inbox for many
  gateways, which may also decide on a signed callback.

Neither notifications nor mail can approve: they link to the approval
page, where the approver authenticates. Anyone in a desktop session could
click a notification button, and mail links can be forwarded.

### Desktop notifications

The package installs `mcp-gateway-notify` with an XDG autostart entry
(`/etc/xdg/autostart/mcp-gateway-notify.desktop`). In every graphical
session it connects to the control socket as the logged-in user, follows
the approvals that user may decide on, and shows a notification for each
(through the desktop's notification service,
`org.freedesktop.Notifications`). Its action opens the approval page;
the notification disappears when the approval is decided or times out.
It exits quietly for users without access to the control socket.

```
mcp-gateway-notify [--socket PATH] [--url TEMPLATE] [--debug]
```

| Flag | Default |
|---|---|
| `--socket` | `/run/mcp-gateway/control.sock` |
| `--url` | `https://localhost:9090/mcp-gateway#/approvals/{id}` (used when the gateway has no `url_template`) |
| `--debug` | log debug messages |

To disable it for a user: `cp /etc/xdg/autostart/mcp-gateway-notify.desktop
~/.config/autostart/` and add `Hidden=true`.

### E-mail

```yaml
notifications:
  email:
    smtp: localhost:25                 # the local MTA (postfix), or a relay
    from: mcp-gateway@gw.example.com
    to: "{user}@example.com"           # default "{user}": local delivery
```

```bash
setsebool -P mcpgw_can_send_mail on    # let the gateway connect to the mail server
systemctl reload mcp-gateway.service    # or wait 10 s: notifications are reloaded
```

- **Recipients** come from the approver rules of the request's server
  (policy rule `data.mcp.approvals.notify`): `self` (if the principal
  has a local account), `user:` rules, members of `group:` rules, and
  users and group members bound to `role:` rules. Groups are expanded
  through NSS: the members listed in the group entry (`getent group`),
  and the users whose primary group it is (`getent passwd`). With SSSD
  or LDAP, which often do not enumerate users (`enumerate = true`), the
  latter are found among the local users who have used the gateway or
  its Cockpit pages (remembered in `/var/lib/mcp-gateway/principals.json`)
  and, with SSSD, through its InfoPipe (below); name others as `user:`
  approvers. `mcp-gateway-admin doctor` warns about an approver group in
  which it finds nobody, and about members only InfoPipe finds while
  SSSD does not let the gateway ask. Each name
  becomes an address through `to`. All recipients get one mail (as
  undisclosed recipients).
- **Directory users by primary group (SSSD):** with the package
  `sssd-dbus`, the gateway asks SSSD's InfoPipe for the users whose
  primary group an approver group is, which finds them in the directory
  without enumeration. SSSD answers only the accounts it lists in
  `allowed_uids` (root alone by default):

  ```ini
  # /etc/sssd/conf.d/50-mcp-gateway.conf (mode 0600)
  [ifp]
  allowed_uids = 0, mcp-gateway
  ```

  then `systemctl restart sssd`. A lookup has SSSD fetch the directory's
  users (at most 10,000) and is kept for 10 minutes per group; the
  doctor says how many members it found this way, and warns if the
  search stopped at the limit. Names SSSD qualifies with the domain
  (`use_fully_qualified_names`) are not mailed.
- A mail goes out once per new pending approval (not for retries taking
  one over). It names the principal, the call, the self-reported client
  and the time-out, and links to the approval page (`url_template`, or
  the gateway's page); without one it names the approval id in Cockpit
  where the gateway's Cockpit page is installed, and otherwise (SLES 15)
  the `mcp-gateway-admin approvals approve` line that decides it.
- Arguments are left out unless `include_args: true`; they may contain
  personal data and mail is rarely end-to-end protected.
- For an authenticated relay:

  ```yaml
      smtp: smtp.example.com:587
      starttls: always
      username: mcp-gateway
      password_file: /etc/mcp-gateway/smtp-password
  ```

  ```bash
  install -m0640 -g mcp-gateway /dev/stdin /etc/mcp-gateway/smtp-password <<<'secret'
  ```

  The password is read at start and at every reload (also when the file
  changes), and sent only over TLS or to localhost.
  Do not put it in `/etc/mcp-gateway/credentials`: that directory is for
  MCP servers and the gateway itself cannot read it.

Delivery failures are logged (`journalctl -u mcp-gateway`) and do not
affect the approval.

## Notices

A trusted local service can tell the approvers of a principal something
that asks for no decision: an evaluator that set an agent's task category
back to supervised, say. It posts a notice on the control socket:

```bash
curl -s --unix-socket /run/mcp-gateway/control.sock -X POST http://localhost/v1/notices -d '{
  "principal": "agent-patch-pilot", "servers": ["zypp"], "severity": "warning",
  "title": "patch-errata demoted",
  "text": "Override rate 7.1 % above 5.0 %: back to supervised."}'
```

- **Who may post:** root; others only as the approver policy's rule
  `data.mcp.approvals.post_notice` allows (none by default). For a
  service account, add a module to the approver policy (chapter 12):

  ```rego
  package mcp.approvals

  import rego.v1

  post_notice if input.approver.name == "custos"
  ```

  It sees `input.approver` and `input.notice` (`principal`, `servers`,
  `severity`, `title`). Signed in on the approval page, nobody posts.
- **The notice:** a `title` (one line, at most 200 bytes), a `text`
  (plain text, at most 4000 bytes), a `severity` (`info`, the default,
  or `warning`), the `principal` it is about and the `servers` it is
  about (optional). Control characters other than line breaks are
  refused.
- **Who reads it:** the approvers of a request of the principal on one
  of its servers, by the same rule `allow` that decides who may decide
  on that principal's calls there (with no servers, the `default`
  rules). The rule sees `input.request` as for a pending request, with
  `action: "notice"`, `server` one of the notice's servers in turn and
  `servers` all of them, and `input.notice`; so a rule your policy adds
  for an agent's owners covers its notices too.
- **Where:** the e-mail recipients of such a request get one mail
  (`notify` rules, as above); the event stream `GET /v1/events` has it
  (`"type": "notice"`), so `mcp-gateway-notify` shows a desktop
  notification; the gateway's approval page lists it above the pending
  approvals; `GET /v1/notices` lists it.
- **Dismissing** hides a notice for the reader only, on the approval
  page or with `POST /v1/notices/{id}/dismiss`; the desktop notification
  goes too.
- Notices are kept for **7 days**, also across restarts
  (`/var/lib/mcp-gateway/notices.json`), at most 1000 (the oldest go).
  Each post is audited (`mcp-notice`: chapter 11).

## Reviews

A call that policy lets an agent make without asking anyone can still be
judged afterwards: policy marks it with the obligation `review: true`
(on a permission, chapter 6, or by a module's rule `review_wanted`,
chapter 12, which can mark a sample of an agent's calls). Once the call
ran, the gateway keeps a **review item**: the call as an approval shows
it (principal, server, tool, client, the arguments where the audit
obligation is `full`), when it ran, its outcome (`ok`, `tool_error`,
`error`, `cancelled`, `timeout`, as in its `mcp-result` record) and what
allowed it (the decision id, the approval or grant if any).

- **Who reviews:** whoever may decide on that call as an approval (rule
  `allow`, with the call as `input.request` and `input.review` naming
  the item), so the server's approvers and the agent's owners. Judging
  your own call fine where only `self` lets you needs your password over
  the control socket, as approving your own request does ("Approving
  your own request: your password", above); judging it an incident does
  not.
- **Verdicts:** `ok`, or `incident` (it should not have run) with a
  reason. A later verdict replaces the earlier one; each is audited
  (`mcp-review`, chapter 11).
- **Where:** the gateway's approval page lists the items (Reviews) and
  judges them on `/approvals/reviews/{id}`; `mcp-gateway-admin reviews`
  lists them (without a verdict; `--all` with) and judges them
  (`reviews ok ID`, `reviews incident ID --reason TEXT`), also with
  `--gateway`; the control API has `GET /v1/reviews` and
  `POST /v1/reviews/{id}`, and the event stream `"type": "review"`.
- Items are kept for **7 days**, with or without a verdict, also across
  restarts (`/var/lib/mcp-gateway/reviews.json`), at most 5000.

## Scripting approvals

`mcp-gateway-admin approvals` and `grants` with `--json` (and
`approve --yes`) suit scripts. Underneath is the control API (chapter
11), which sees and decides approvals as the calling user, with the same
approver rules:

```bash
S=/run/mcp-gateway/control.sock
curl -s --unix-socket $S http://localhost/v1/approvals | jq
curl -s --unix-socket $S -X POST -d '{"decision":"approve","scope":"once"}' \
     http://localhost/v1/approvals/a-0123456789abcdef0123456789abcdef
curl -s --unix-socket $S http://localhost/v1/grants | jq
curl -s --unix-socket $S -X DELETE http://localhost/v1/grants/g-0123456789abcdef
curl -sN --unix-socket $S http://localhost/v1/events       # live stream
```
