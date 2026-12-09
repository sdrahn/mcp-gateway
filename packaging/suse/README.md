# Packaging for openSUSE and SLES (OBS)

`mcp-gateway.spec`, `_service` and `mcp-gateway-rpmlintrc` are ready to be
used in an Open Build Service project. CI builds the same spec in an
openSUSE Tumbleweed container (job `opensuse` in `.github/workflows/ci.yml`),
including rpmlint and an installation test.

## Setting up the OBS package

```bash
osc mkpac mcp-gateway            # in your project, e.g. home:<you>
cd mcp-gateway
cp <repo>/packaging/suse/{mcp-gateway.spec,_service,mcp-gateway-rpmlintrc} .
osc service manualrun            # fetch sources, set version, vendor Go modules
osc vc -m "Initial package"      # creates mcp-gateway.changes
osc add *
osc commit
```

The services run in `manual` mode: `tar_scm` fetches `main` from GitHub and
names the tarball `mcp-gateway-0.1.0+git<date>.<hash>.tar.gz`, `set_version`
puts that version into the spec, and `go_modules` creates `vendor.tar.gz`,
because OBS builds have no network access. Re-run `osc service manualrun` to
update, then `osc vc` and commit.

The services refresh the sources only: the spec, `_service` and
`mcp-gateway-rpmlintrc` in the OBS package are copies, and stay as they
were. Copy them again whenever they change here, before running the
services. A new subpackage or file the old spec does not list otherwise
fails the build with "Installed (but unpackaged) file(s) found".

### Releases

Each release has a branch `release-X.Y` and tags `vX.Y.Z`. Pushing a tag
publishes a GitHub release with `mcp-gateway-X.Y.Z.tar.gz`,
`vendor.tar.gz` and `SHA256SUMS` (`.github/workflows/release.yml`). On a
release branch, `_service` fetches that branch and takes the version from
its latest tag (`@PARENT_TAG@` without the leading `v`), so the package
version is `X.Y.Z`. While a branch carries release candidates (tags such
as `v1.0.0-rc1`, published as pre-releases), its `_service` rewrites the
version to `1.0.0~rc1`: RPM allows no `-` in a version, and `~` sorts
before `1.0.0`; the commit that releases X.Y.0 on the branch sets the
rewrite back. For an OBS project that follows a release, take the
spec, `_service` and `mcp-gateway-rpmlintrc` of the release's tag (or of
its branch), run `osc service manualrun`, then
`osc vc -m "Update to X.Y.Z"` with the release's CHANGELOG.md section, and
commit:

```bash
tag=vX.Y.Z                       # the release's tag, e.g. v1.0.0-rc2
for f in mcp-gateway.spec _service mcp-gateway-rpmlintrc; do
  curl -sSfL -o "$f" "https://raw.githubusercontent.com/sdrahn/mcp-gateway/$tag/packaging/suse/$f"
done
osc service manualrun
osc vc -m "Update to ${tag#v}"
osc commit
```

The release's CHANGELOG.md section is written on the release branch,
in the commit that sets the spec's `Version`: `tools/changelog release
vX.Y.Z` collects the entries in `changes.d/` (`changes.d/README.md`)
into it and removes them.

Before tagging, check the release branch: `tools/check-release vX.Y.Z`
(the spec's `Version`, the first CHANGELOG.md section and `_service` must
name the release, and `changes.d` must hold no entry left; a minor release X.Y.0 must carry the snapshot of the
minor release before it in `test/compat`; and the tree must hold no
binary file and nothing over 1 MiB, `tools/check-tree`, which CI runs on
every change). The Release workflow runs the same check before it
builds anything and refuses a tag that fails it, and after publishing it
downloads the files again and checks them against `SHA256SUMS` and `git
archive` of the tag.

After every release X.Y.Z, the change that brings its CHANGELOG.md
section to main (`tools/changelog adopt vX.Y.Z`, which also removes the
entries the release took from `changes.d`) also moves the k3s tutorial
(`docs/user-guide/18-k3s-podman.md`) to it: the gateway's image tag, the
sources it downloads and the chart's path. The tutorial's image is the
one OBS builds from the packages, and OBS publishes the latest build
only, so a tutorial left on the release before cannot pull its image
(the `k3s-tutorial` job fails). `tools/check-tutorial`, which CI runs,
fails until the tutorial names the release of the first section of
CHANGELOG.md:

```bash
sed -i 's/2\.1\.1/2.1.2/g' docs/user-guide/18-k3s-podman.md   # e.g. after 2.1.2
git diff docs/user-guide/18-k3s-podman.md   # only the gateway's release changed
tools/check-tutorial
```

After a minor release X.Y.0, the change that moves main to X.(Y+1)
also takes the release's configuration into `test/compat`
(`test/compat/snapshot.sh vX.Y.0`, removing the older snapshot): the
configuration of the previous minor release must keep working (decision
D10), and CI fails while the snapshot is older than that.

Build targets: SLES 16 and Leap 16 (supported), openSUSE Tumbleweed
(development); SLES 15 SP7 with AppArmor (D26: `%{sle15}` in the spec,
the CI job `sle15` on the SP7 base container). Leap 15 builds the same
way but is not tested.

## Packages

| Package | Contents |
|---|---|
| `mcp-gateway` | `mcp-gateway`, `mcp-connect`, `mcp-policy-bundle`, systemd units and OPA drop-ins, sysusers config, default configuration, policy, polkit rule |
| `mcp-gateway-selinux` | SELinux module `mcp_gateway` (installed with the `%selinux_*` macros); pulled in automatically where `selinux-policy-targeted` is installed |
| `mcp-gateway-apparmor` | SLES 15 only, instead of `mcp-gateway-selinux`: the AppArmor profiles of the gateway, OPA and the servers in `/etc/apparmor.d` (`local/` for additions), loaded on installation (`%apparmor_reload`); pulled in automatically where `apparmor-parser` is installed. SLES 15 also gets no `-cockpit`, no `-tests` and, of the server setups, `-profile-systemd` only |
| `mcp-gateway-cockpit` | the Cockpit page (`/usr/share/cockpit/mcp-gateway`): approvals and grants, servers and instances, role bindings, audit records |
| `mcp-gateway-desktop` | `mcp-gateway-notify`: desktop notifications for approvals the logged-in user may decide on (XDG autostart) |
| `mcp-gateway-fs-server` | the file server `mcp-server-fs`, registered as server `fs` (replaces `mcp-gateway-demo-server`), and as `gateway-docs` on the documentation; `profiles/gateway-docs-mcp-docs.yaml` runs `gateway-docs` on mcp-docs instead (Suggests: `mcp-docs`) |
| `mcp-gateway-container` | the files of the gateway's container image (2.0, container mode): the gateway, `mcp-gateway-admin`, the connector, the sign-in helper, `mcp-policy-render`, the stdio bridge of the Kubernetes launcher (`mcp-stdio-bridge`, linked statically) and the policy; no services, accounts or dependencies. For an image built from the packages (`packaging/container/obs`), not for a host: it conflicts with `mcp-gateway` and `mcp-gateway-tools`, whose files it shares |
| `mcp-gateway-tests` | the functional tests for openQA and other test systems (`/usr/libexec/mcp-gateway/tests/run-tests.sh --disposable --results DIR`: TAP and JUnit results), their test client and test server; they change the system for good, so only for test systems ([test/openqa](../../test/openqa/README.md)) |

`mcp-gateway` requires `opa` (the Open Policy Agent binary at
`/usr/bin/opa`). If your target repositories do not provide it, build it in
the same project or link it from a project that does.

## Filesystem layout

The layout separates vendor files (below `/usr`, owned by packages) from
the administrator's (below `/etc`), which suits transactional systems
(MicroOS, SLE Micro) and `/usr/etc` (UsrEtc):

| Path | What | Owner |
|---|---|---|
| `/usr/etc/mcp-gateway/gateway.yaml` | default configuration (`%{_distconfdir}`; `/etc` where the distribution has no `/usr/etc`) | package |
| `/etc/mcp-gateway/gateway.yaml` | local configuration; read instead of the default if it exists | admin |
| `/usr/share/mcp-gateway/servers.d/*.yaml` | MCP server definitions shipped by packages | packages |
| `/etc/mcp-gateway/servers.d/*.yaml` | local definitions; a file with the same name overrides a vendor file, an empty file or a symlink to `/dev/null` disables it | admin |
| `/usr/share/mcp-gateway/policy/` | policy logic (Rego) | package |
| `/etc/mcp-gateway/policy/rbac/data.json` | roles, bindings and approver rules (`%config(noreplace)`) | admin |
| `/usr/share/mcp-gateway/mcs/` | drop-ins confining libvirt's MCS categories to c0.c767, away from the gateway's (`virtqemud.conf`, `libvirtd.conf`) | package |
| `/usr/share/mcp-gateway/opa/` | `mcp-opa.service` drop-ins for signed bundles (`signed-bundle.conf`, `bundle-server.conf`) and for shipping decision logs (`decision-logs.conf`), with OPA configuration examples | package |
| `/etc/mcp-gateway/bundle/` | signed policy bundle (`policy.tar.gz`, from `mcp-policy-bundle`), its verification key (`verify.pem`) and, if signing happens on the host, the signing key (`signing.pem`, 0600, `mcpgw_signing_key_t`; `mcp-policy-bundle -G`) | admin |
| `/etc/mcp-gateway/credentials/` | secrets for MCP servers (`credentials:` in their definitions), mode 0700, label `mcpgw_cred_t`; read by systemd, never by the gateway | admin |
| `/var/lib/mcp-gateway/` | persistent grants and pending approvals, audit key (`StateDirectory=`) | service |
| `/run/mcp-gateway/` | sockets; created by `tmpfiles.d/mcp-gateway.conf` (0771, shared by both services) | service |

After installation:

```bash
systemctl enable --now mcp-gateway.service      # pulls in mcp-opa.service
usermod -aG mcp-users <user>                    # who may connect
```

## Packaging an MCP server for the gateway

An MCP server package makes itself available through the gateway by
installing a definition to `/usr/share/mcp-gateway/servers.d/<name>.yaml`
(see `config/servers.d/fs.yaml` and `packaging/fs-server/fs.yaml.in`):

```yaml
name: git
command: ["/usr/libexec/mcp-servers/mcp-git"]
confinement:
  selinux: mcpsrv_git_t      # default: mcpsrv_generic_t (most restricted)
network: true                   # default: false
```

For a dedicated SELinux domain, ship a small policy module that uses the
template from `mcp_gateway.if` (build-require `selinux-policy-devel` and
install `mcp_gateway.if` alongside, or copy the template):

```
policy_module(mcp_git, 1.0)
mcp_gateway_backend_template(git)
corenet_tcp_connect_http_port(mcpsrv_git_t)
```

and label the binary `mcpsrv_git_exec_t` in its `.fc` file. Without a
module, servers run in `mcpsrv_generic_t`.

## Before submitting to openSUSE:Factory or SLE

- **Licenses:** mcp-gateway is MIT. The binaries also contain the
  vendored Go modules: MIT (golang-jwt, go.yaml.in/yaml/v3),
  Apache-2.0 (go-systemd, parts of go.yaml.in/yaml/v3), BSD-2-Clause
  (godbus) and BSD-3-Clause (golang.org/x/sys), all permissive and
  compatible. Reviewers may ask for the bundled licenses in the
  `License:` tag (e.g. `MIT AND Apache-2.0 AND BSD-2-Clause AND
  BSD-3-Clause`).
- **polkit rule:** `50-mcp-gateway.rules` lets the `mcp-gateway` user
  start and stop its transient instance units,
  `mcp-<server>-<16 hex digits>.service`; the action
  `io.github.sdrahn.mcp-gateway.decide-own` (`auth_self`, never kept)
  asks users for their password before they approve their own requests
  over the control socket. polkit rules and actions need review
  and whitelisting by the SUSE security team (open a bug for
  "polkit-default-privs"/security review); `mcp-gateway-rpmlintrc` filters
  the rpmlint errors only to keep devel/home builds working.
- **opa:** must be available in the target distribution.
- **Security review:** the package runs a network-facing daemon; SUSE's
  security team reviews such packages as part of the Factory submission.
