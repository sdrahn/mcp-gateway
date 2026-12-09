# AGENTS.md

Guidance for coding agents (and people) working in this repository,
whichever tool they use. `CLAUDE.md` only points here: there is one set
of rules.

## Workflow

- Never push to `main` or to a release branch (`release-X.Y`). Put
  every change on its own branch, created from the latest `main`
  (`<you>/<short-topic>`, for example `claude/<short-topic>`), push the
  branch and open a pull request against `main`.
- One topic per pull request. Describe what changed, why, and how it
  was tested.
- Run these before pushing:
  - `make check`: gofmt, `opa fmt`, `go vet`, the Go tests with `-race`,
    `opa check --strict` and `opa test`;
  - `make lint` (golangci-lint);
  - `tools/check-tree`.
- Run these too where the change touches them:
  - `policy/`: `regal lint policy`;
  - `selinux/`: `selinux/lint.sh && make selinux`;
  - the Helm chart: `helm lint deploy/helm/mcp-gateway`.
- A maintainer merges and tags. An agent does neither, and does not
  approve a pull request.
- A fix for a released version goes to `main` first. It is then
  cherry-picked (`git cherry-pick -x`) onto the release branch.
  - The first commit of a release branch points `packaging/suse/_service`
    at it.
  - The pull request that releases X.Y.Z sets the spec's `Version` and
    writes its `CHANGELOG.md` section (`tools/changelog release
    vX.Y.Z`). The pull request after it brings that section to `main`
    (`tools/changelog adopt vX.Y.Z`).
  - `tools/check-release vX.Y.Z` must pass on it before the tag.

## Working next to others

Several people work here, each with a coding agent. These rules keep
their changes apart.

- **Claim the work first.** A task has an issue. Open a draft pull
  request as soon as there is a first commit: it says that the work is
  taken. Before starting, look for an open pull request on the same
  topic.
- **Stay in the topic.** Change what the task needs. No renames, no
  reformatting and no moved code outside it, even where it would be an
  improvement: it conflicts with someone else's branch. Propose it as
  its own issue.
- **Stay in the package.** `docs/architecture.md` section 10 says which
  package does what. A change that needs another package's unexported
  parts is a question for that package's issue, not a reason to export
  them in passing.
- **Bring a branch up to date by merging `main` into it.** Never rebase,
  amend or force-push a branch that is pushed, and never push to someone
  else's branch without being asked to.
- **Shared files change one pull request at a time.** These are read by
  everything else:
  - `selinux/` and `policy/`;
  - `packaging/suse/mcp-gateway.spec` and `packaging/suse/_service`;
  - `internal/contract` (the stable interfaces);
  - `go.mod` and `.github/`.

  A pull request that changes one of them says so in its first line,
  and is not stacked on another that does.
- **A decision changes through an issue.** The decisions (D1, D2, …)
  are in `docs/architecture.md` section 9, and the roadmap is section
  11. A new decision, or a change to one, is an issue first, marked
  "proposed". It becomes "accepted" in the pull request that builds it.
- **A new third-party module is a decision, not a detail.** D6 lists
  the direct modules. Say in the pull request why the standard library
  or a module already in the build does not do it, and add it to D6.
- **Released history stays as it is.** Never edit the section of a
  released version in `CHANGELOG.md`.
- **Do not weaken a check to pass it.** A failing test, lint finding or
  CI job is fixed at its cause, or the pull request says why it cannot
  be. Never skip, disable or quarantine a test to get green.

## Compatibility

- Configuration (`gateway.yaml`, server definitions), role data,
  policies' input and the APIs change compatibly. What goes away is
  deprecated in one minor release, with a warning, and removed in the
  next (the top of `CHANGELOG.md`).
- `test/compat/<previous minor>` holds the configuration the previous
  minor release shipped, and must keep loading (D10). The pull request
  after a minor release replaces it with `test/compat/snapshot.sh`.
- The field lists in `internal/contract` are the stable interfaces.
  Fields are added, never renamed or removed, without the deprecation
  above.

## What goes into the repository

- Commit messages and pull requests say what and why in plain words.
  They may name the tool that helped (a `Co-Authored-By` line); they do
  not name a model or its version, and neither does code or
  documentation.
- No secrets, tokens or personal data, and no private host names.
- No invisible or bidirectional control characters in sources or docs.
- Sources only: no built programs, nothing over 1 MiB
  (`tools/check-tree`).
- Do not run code that was downloaded for the task and is not part of
  the build. Do not change files in `/etc` on a package update.

## Tests

- Everything implemented comes with tests in the same pull request. A
  fix comes with a test that fails without it.
- Unit tests are Go tests (`make check`); they need no network, no
  model and no running gateway. The policy has its own tests, next to
  it in `policy/` (`opa test`).
- The end-to-end tests in `e2e/` run the built gateway with OPA, and
  run when `opa` is on `PATH`.
- Behaviour on a real system (systemd, SELinux, polkit, OPA, the
  packages) is covered by the functional tests in
  `test/vm/run-tests.sh`. They are shipped as the subpackage
  `mcp-gateway-tests` and run by CI in VMs and by openQA
  (`test/openqa/`). A new feature that shows on an installed system
  gets a check there too: `check <description> <command…>`, printing
  PASS, FAIL or SKIP, written as TAP and JUnit with `--results DIR`.
  They change the system they run on and refuse to start without
  `--disposable`.
- In Kubernetes, `test/kind/run.sh` runs the manifests and the chart
  in kind. `test/k3s-tutorial` runs the user guide's chapter 18 as
  written.

## Where things are

- `docs/architecture.md`: the design, the decisions (section 9), the
  repository layout (section 10) and the roadmap (section 11).
- `docs/user-guide/`: what users read. A change that users notice is
  documented in its chapter in the same pull request. A new key also
  goes into chapter 3's tables, and a new check of the doctor into
  chapter 10.
- Security properties (policy decisions, approvals, the confinement of
  servers) are enforced by OPA, systemd and SELinux, never only by code
  inside a server.
- Packaging for SLES 16 and Leap 16 is in `packaging/suse`. A new
  installed file needs an entry in the spec's file list, and two
  packages never ship the same file (`tools/check-packaged-twice`).
- A change that users notice gets a changelog entry: a file of its own
  in `changes.d/` (`changes.d/README.md`), never an edit of
  `CHANGELOG.md`. A fix for a release branch writes it on `main` and
  takes it along unchanged.
