# mcp-gateway user guide

mcp-gateway makes the MCP (Model Context Protocol) servers installed on a
Linux host available to AI agents, locally and over the network, under
central control: every request is authorized by policy (OPA), sensitive
calls can require a human's approval, each server runs confined by
systemd, SELinux and the kernel's Landlock, and everything is audited.

This guide is for administrators who deploy and run the gateway, for
people who write policy and add MCP servers, and for users who connect
their agents to it. The design rationale lives in
[docs/architecture.md](../architecture.md). [docs/README.md](../README.md)
says which chapter answers which question and where each common error
message is explained.

| Chapter | Contents |
|---|---|
| [1. Introduction](01-introduction.md) | What the gateway does, concepts, components, security model |
| [2. Installation](02-installation.md) | Packages for openSUSE/SLES, first start, installing from source, development mode |
| [3. Configuration](03-configuration.md) | File layout, drop-ins, settings from the command line (`mcp-gateway-admin config`), `gateway.yaml` reference |
| [4. MCP servers](04-mcp-servers.md) | Registering MCP servers, isolation, sandbox, Landlock, secrets, SELinux domains, packaging |
| [5. Connecting clients](05-connecting-clients.md) | Local agents (`mcp-connect`), endpoints and naming, remote agents over HTTPS with OAuth and mTLS, long calls as tasks, agents in NVIDIA OpenShell sandboxes |
| [6. Policy](06-policy.md) | Roles, permissions, bindings, approver rules, obligations, testing, signed bundles |
| [7. Approvals](07-approvals.md) | Approval channels, agents told at once, the gateway's own approval page (OpenID Connect sign-in), deciding from the command line and from another host (device flow), scopes and grants, persistence, desktop and e-mail notifications |
| [8. Cockpit](08-cockpit.md) | The web console page: approvals, servers, clients, tasks, policy, audit |
| [9. Security](09-security.md) | SELinux, MCS isolation, sandboxing, Landlock, credentials, audit trail, hardening checklist |
| [10. Operations](10-operations.md) | Logs, monitoring, state, upgrades, troubleshooting, clients and tasks from the command line |
| [11. Reference](11-reference.md) | Commands, control API, audit records, paths, SELinux types and booleans |
| [12. Custom policy (Rego)](12-custom-policy.md) | The policy contract (queries, inputs, decisions), extending or replacing the shipped logic, writing policy from scratch, testing and deploying |
| [13. System management servers](13-system-management-servers.md) | systemd, firewalld, snapper, suseconnect and zypp MCP servers, podman for the users' own containers, the pending restarts after an update, and storage health: setup packages, accounts, SELinux domains, polkit, read freely and change only with approval |
| [14. Tuning](14-tuning.md) | What to measure, settings for slow server starts, policy decisions, many users, remote clients and approvals; starting points for a small host (Raspberry Pi), a typical server and many users |
| [15. Keycloak for one or more gateways](15-keycloak.md) | Keycloak in a container (Podman Quadlet), the realm for remote agents, the approval page and the command line, one token per gateway, token lifetimes and offline tokens, connecting each gateway |
| [16. Kubernetes](16-kubernetes.md) | The gateway in a container and in a cluster (2.0): a walkthrough from an empty cluster to an agent's first call and an operator's approval, troubleshooting, the image, the manifests, ServiceAccount tokens for agents, servers in the cluster, configuration from ConfigMaps, what container mode refuses |
| [17. Containers on one host](17-containers.md) | The gateway's pod with Podman (`podman kube play`, a Quadlet service) or Docker Compose (2.0): the configuration directory, starting and checking it, servers and agents, changes, upgrades, backups, rootless |
| [18. Tutorial: a demo on k3s in a Podman pod](18-k3s-podman.md) | A demo, never for production, on one SLES 16 or SL Micro 6.2 host, step by step: k3s in a Podman pod, a demo CA, Keycloak and the gateway in the cluster, an agent's calls with a ServiceAccount token, a stdio server in pods, an operator approving in the console; run in CI as written |

## Quick start (openSUSE Tumbleweed)

```bash
# 1. Install (repository: the OBS project that builds mcp-gateway);
#    mcp-gateway-fs-server brings the file server "fs"
zypper install mcp-gateway mcp-gateway-fs-server mcp-gateway-cockpit mcp-gateway-desktop

# 2. Let a user connect, and start the service
usermod -aG mcp-users alice
systemctl enable --now mcp-gateway.service

# 3. The server "fs" is registered already: the program is
#    /usr/libexec/mcp-servers/mcp-server-fs, its definition
#    /usr/share/mcp-gateway/servers.d/fs-demo.yaml (see below)
mcp-gateway-admin servers

# 4. Give the user a role (developers may use fs; see chapter 6): the
#    shipped role data binds the group "dev" to "developer"
groupadd -f dev && usermod -aG dev alice
#    or bind alice herself, in /etc/mcp-gateway/policy/rbac/data.yaml
#    (a copy of /usr/share/mcp-gateway/rbac/data.yaml):
#    bindings:
#      users: {alice: [developer]}

# 5. As alice (logged in again), point the agent at the gateway
#    { "command": "mcp-connect", "args": ["--server", "fs"] }
#    or, for Claude Code:
#    claude mcp add --scope user fs -- mcp-connect --server fs
```

**Where a server lives.** The programs of the servers that come with the
packages are in `/usr/libexec/mcp-servers/`, and each package installs the
definition that registers its server in `/usr/share/mcp-gateway/servers.d/`.
Do not edit those; to change one, copy it to
`/etc/mcp-gateway/servers.d/` under the same file name (an empty file of
that name disables the server).

A server of your own, or from a third party (for example an `npx` or
`uvx` server, or a program you built), is not registered by installing
it: write its definition in `/etc/mcp-gateway/servers.d/NAME.yaml`, with
the path of its program. Without that file the gateway does not know the
server, and with a wrong path `mcp-gateway-admin doctor` and the Cockpit
self-check report `program ...: not found`:

```yaml
# /etc/mcp-gateway/servers.d/mytool.yaml
name: mytool
command: ["/usr/local/bin/mytool", "--stdio"]
```

Chapter 4 describes the definition and its isolation.

Then open Cockpit (`https://<host>:9090`, "MCP Gateway") to decide on
approvals, watch the servers and read the audit records.
