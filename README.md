# mcp-gateway

A policy-enforcing gateway that makes
[MCP](https://modelcontextprotocol.io/) servers available to local and
remote MCP clients: servers on the host that speak stdio, and servers
that speak Streamable HTTP, on the host or elsewhere (directly or
through a proxy, optionally with each user's own OAuth sign-in), with:

- access control / RBAC,
- permission elicitation (human approval of sensitive actions),
- agents told what the user may do: tool descriptions with the limits of
  the user's roles and the administrator's notes, denials that say why,
  and the gateway's own tool `gateway_capabilities`,
- [OPA](https://www.openpolicyagent.org/) as the policy engine,
- pseudonymization of personal data before it reaches external LLMs,
- SELinux confinement of the gateway, the policy engine and every MCP server,
  and Landlock as a second wall that keeps each server instance to its
  trees (a user's file server to that user's home).

Target distributions: SLES 16 and openSUSE Leap 16 (openSUSE Tumbleweed
for development), and SLES 15 SP7 with AppArmor instead of SELinux (user
guide, chapter 2), packaged with the Open Build Service; see
[packaging/suse](packaging/suse/README.md); the container image (2.0):
[packaging/container](packaging/container/README.md).

Status: released (2.3.2) for SLES 16, Leap 16 and SLES 15 SP7, ready to be used
(roadmap in [docs/architecture.md](docs/architecture.md), section 11).
Releases marked as pre-releases on GitHub (tags such as
v1.0.0-rc1) bring new features ahead of the next release recommended for
use.
Packages are built and tested in VMs on Leap 16 and Tumbleweed for every
change. From 0.4 on, and from 1.0 on as before, configuration, role
data, the policy input and decision, and the control API change
compatibly: what goes away is deprecated in one minor release and
removed in the next ([user guide, chapter 10](docs/user-guide/10-operations.md#what-stays-compatible),
[CHANGELOG](CHANGELOG.md)). Local clients connect over a unix socket,
remote clients over MCP Streamable HTTP with OAuth bearer tokens. The
[user guide](docs/user-guide/README.md) covers installation,
configuration, MCP servers, clients, policy (including custom Rego),
approvals and operations; see [docs/architecture.md](docs/architecture.md)
for the design and [examples/dev](examples/dev/README.md) to run it from a
checkout.

## Screenshots

**Cockpit** (on a host): the gateway's page in the administrator's
console, over the control socket.

| Approvals | Servers and instances |
|---|---|
| [![An agent's call waiting for approval, with the agent's own account of it](docs/images/cockpit-approvals.png)](docs/images/cockpit-approvals.png) | [![The servers with their sandbox and the running instances](docs/images/cockpit-servers.png)](docs/images/cockpit-servers.png) |

| Clients |
|---|
| [![The AI agents and other MCP clients using the gateway](docs/images/cockpit-clients.png)](docs/images/cockpit-clients.png) |

**The console** (in a Kubernetes cluster, or wherever the gateway serves
HTTPS): the gateway's management page at `/console/`, signed in through
the identity provider, each view and action decided by the approver
rules ([user guide, chapter 16](docs/user-guide/16-kubernetes.md)).

| Gateway | Servers and instances |
|---|---|
| [![The console's overview: counts, the configuration's reload status and the policy](docs/images/console.png)](docs/images/console.png) | [![The servers and the instances of agents with ServiceAccount tokens](docs/images/console-servers.png)](docs/images/console-servers.png) |

| Doctor | Approve or deny |
|---|---|
| [![The checks the gateway runs itself in the cluster](docs/images/console-doctor.png)](docs/images/console-doctor.png) | [![An agent's call waiting for an operator](docs/images/console-approval.png)](docs/images/console-approval.png) |

The screenshots are made with demo data by `make screenshots`.

## Repository layout

| Path | Contents |
|---|---|
| `cmd/mcp-gateway` | gateway daemon |
| `cmd/mcp-gateway-admin` | commands for administrators: doctor, the server `gateway-admin` (diagnostics for agents: doctor, configuration, policy explanations, audit records) |
| `cmd/mcp-gateway-tools` | inspect, profile and review, run by `mcp-gateway-admin` (package `mcp-gateway-tools`) |
| `cmd/mcp-connect` | stdio ↔ unix-socket shim for local clients |
| `cmd/mcp-gateway-notify` | desktop notifications for approvals (per-user agent) |
| `cmd/mcp-http-connector` | each instance of a server defined with `url`: relays between the gateway (stdio) and an MCP server that speaks Streamable HTTP, directly or through a proxy, in its own domain (`mcpsrv_http_t`) |
| `cmd/mcp-oauth-helper` | the requests of a user's sign-in to a server with `sign_in` (discovery, registration, code exchange, refresh, revocation), one step per run in its own domain (`mcpsrv_oauth_t`) |
| `cmd/mcp-landlock` | starts each instance of a server whose definition has `landlock`: restricts itself with the Landlock LSM to the definition's trees and ports, then executes the server (roadmap step 30) |
| `internal/` | `transport` (unix socket, peer credentials, hello; Streamable HTTP), `authn` (peer credentials; OAuth/JWT), `router` (MCP proxy core, live reload), `pep` (OPA client, fail-closed evaluation), `broker` (approvals via form/URL/out-of-band, grants), `control` (approvals, grants, servers and policy status API on a unix socket), `supervisor` (systemd / exec launchers, MCS allocation, network limits of HTTP servers), `landlock` (Landlock rulesets for instances), `fswatch` (inotify for configuration and policy), `signin` (users' sign-ins to servers, the encrypted token store), `oauth` (OAuth client side, the helper's steps), `egress` (the HTTP clients of the connector and the helper), `approvalpage` (the gateway's approval page and API), `webhook` (approval webhooks and their callbacks), `notify` (approval mail), `notifyagent` (desktop notifications), `pseudo` (pseudonymization), `doctor`, `inspect`, `profile` and `review` (the administrator's commands), `policydata` (role data checks), `contract` (fixed fields of the interfaces), `metrics`, `mcpserver` (protocol core of the shipped servers), `jsonrpc`, `audit`, `config`, `principal`, `statedir`, `version` |
| `cockpit/` | Cockpit page (approvals and grants, servers and instances, role bindings, audit records) and its smoke test |
| `cmd/mcp-server-fs/` | the file server (package `mcp-gateway-fs-server`) |
| `cmd/mcp-server-exec/` | the command server for commands an administrator allows (package `mcp-gateway-exec-server`) |
| `cmd/mcp-server-restarts/` | the server `restarts`: what an update left waiting (package `mcp-gateway-restarts-server`) |
| `cmd/mcp-server-storage/` | the server `storage`: disk SMART health and btrfs error counters, read only (package `mcp-gateway-storage-server`) |
| `examples/` | running the gateway from a checkout (`examples/dev`) |
| `e2e/` | end-to-end tests: OPA + gateway + mcp-connect or an HTTPS client with a test IdP + the file server |
| `test/` | reference-client compatibility suite (`clients/`: Go, Python, TypeScript), compatibility with earlier releases' files (`compat/`), VM tests on Leap 16 and Tumbleweed (`vm/`) |
| `policy/` | default OPA policy bundle (`data.mcp.authz.decision`, `data.mcp.filter.visible`, `data.mcp.filter.hints`), RBAC data and tests |
| `selinux/` | `mcp_gateway` SELinux policy module (domains, types, isolation invariants) and the modules of the server setups |
| `profiles/` | server setups for system management (zypp, systemd, firewalld, snapper, SUSEConnect) and the users' containers (Podman): definitions and roles, packaged as `mcp-gateway-profile-<name>` |
| `systemd/` | `mcp-gateway.service`, `mcp-opa.service` |
| `tools/` | `mcp-policy-bundle`: builds and signs a policy bundle; `check-release`: checks a commit is ready to be tagged (run by the Release workflow); `check-tree`: checks a commit holds sources only (run by CI) |
| `config/` | example `gateway.yaml` and backend definitions (`servers.d/`) |
| `packaging/` | OBS package for openSUSE/SLES (`suse/`), the container image and how to build it on SUSE systems (`container/`), `mcp-opa.service` drop-ins for signed bundles (`opa/`), sysusers.d, tmpfiles.d, polkit rule, the shipped servers' definitions and roles (`fs-server/`, with the server of the gateway's own docs; `exec-server/`; `admin/`), MCS settings for libvirt (`mcs/`), the notification agent's autostart (`desktop/`) |
| `docs/` | [user guide](docs/user-guide/README.md), [architecture](docs/architecture.md) |

## Development

Requirements: Go ≥ 1.25, [`opa`](https://www.openpolicyagent.org/docs/latest/#running-opa),
`golangci-lint`, and for the SELinux module the reference-policy devel
files (`selinux-policy-devel` on openSUSE/SLES and Fedora,
`selinux-policy-dev` on Debian/Ubuntu) plus `checkpolicy`.

```bash
make build      # bin/mcp-gateway, bin/mcp-gateway-admin, bin/mcp-gateway-tools, bin/mcp-connect, bin/mcp-gateway-notify, bin/mcp-server-fs, bin/mcp-server-exec, bin/mcp-server-restarts, bin/mcp-server-storage
make check      # gofmt/opa fmt, go vet, go test (incl. e2e if opa is found), opa check, opa test
make lint       # golangci-lint
make selinux    # selinux/mcp_gateway.pp
make screenshots # docs/images: the README's screenshots (node, playwright, Chromium)
make install install-selinux install-cockpit install-demo DESTDIR=... # see the Makefile's directory variables

bin/mcp-gateway --check --config config/gateway.yaml
```

CI builds the SELinux module against Ubuntu's reference policy and, in
the openSUSE job, against openSUSE's policy while building the RPMs; the
module uses `ifdef` shims where reference policy and Fedora-derived
policies (openSUSE, Fedora) differ.

## License

MIT; see [LICENSE](LICENSE).
