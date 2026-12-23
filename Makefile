VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo devel)
GO      ?= go
OPA     ?= opa
# Distribution builds: PIE, reproducible paths. GOFLAGS (e.g. -mod=vendor)
# is passed through from the environment.
BUILDMODE ?= pie
GOBUILD    = $(GO) build -trimpath -buildmode=$(BUILDMODE)

SELINUX_DEVEL ?= /usr/share/selinux/devel/Makefile
SELINUXTYPE   ?= targeted

# Installation directories (override from the package build, e.g. the spec
# passes %{_libexecdir}, %{_distconfdir}, %{_unitdir}, ...).
PREFIX      ?= /usr
BINDIR      ?= $(PREFIX)/bin
SBINDIR     ?= $(PREFIX)/sbin
LIBEXECDIR  ?= $(PREFIX)/libexec
DATADIR     ?= $(PREFIX)/share
SYSCONFDIR  ?= /etc
# Where the default gateway.yaml goes: /usr/etc on openSUSE (UsrEtc),
# $(SYSCONFDIR) elsewhere.
DISTCONFDIR ?= $(SYSCONFDIR)
UNITDIR     ?= $(PREFIX)/lib/systemd/system
SYSUSERSDIR ?= $(PREFIX)/lib/sysusers.d
TMPFILESDIR ?= $(PREFIX)/lib/tmpfiles.d
POLKITDIR   ?= $(DATADIR)/polkit-1/rules.d
POLKITACTIONSDIR ?= $(DATADIR)/polkit-1/actions
COCKPITDIR  ?= $(DATADIR)/cockpit/mcp-gateway
SELINUXDIR  ?= $(DATADIR)/selinux/packages/$(SELINUXTYPE)
# mcp_gateway.if, for modules of dedicated backend domains.
SELINUXINCDIR ?= $(DATADIR)/selinux/devel/include/services
# AppArmor profiles (SLE 15, D26).
APPARMORDIR ?= $(SYSCONFDIR)/apparmor.d
# What confines the command server, as its instructions to agents say:
# on SLE 15, AppArmor (mcp-server-exec and a child profile per command).
EXEC_CONFINEMENT ?= SELinux (mcpsrv_exec_t)
DESTDIR     ?=

# mcp-gateway-admin finds mcp-gateway-tools in $(LIBEXECDIR)/mcp-gateway.
LDFLAGS := -X github.com/sdrahn/mcp-gateway/internal/version.Version=$(VERSION) \
	-X github.com/sdrahn/mcp-gateway/internal/version.LibexecDir=$(LIBEXECDIR)

BINARIES := bin/mcp-gateway bin/mcp-gateway-admin bin/mcp-gateway-tools bin/mcp-connect bin/mcp-gateway-notify bin/mcp-server-fs bin/mcp-server-exec bin/mcp-server-restarts bin/mcp-server-storage bin/mcp-http-connector bin/mcp-oauth-helper bin/mcp-landlock bin/mcp-policy-render

# The functional tests (test/vm/run-tests.sh), their test client and
# privileged test server, packaged as mcp-gateway-tests (openQA).
TESTBINARIES := bin/tests/mcpcall bin/tests/privsrv

# Server setups (profiles/<name>, SELinux module selinux/mcp_<name>.te),
# packaged as mcp-gateway-profile-<name>.
PROFILES := systemd firewalld zypp suseconnect snapper podman

.PHONY: all build test vet lint fmt-check policy-check policy-test selinux apparmor-check check image install-container screenshots \
	install install-gateway install-tools install-selinux install-apparmor install-cockpit install-desktop install-fs-server install-demo install-exec-server install-restarts-server install-storage-server \
	install-profiles build-tests install-tests install-tests-apparmor clean

all: build

build: $(BINARIES)

bin/%: FORCE
	$(GOBUILD) -ldflags '$(LDFLAGS)' -o $@ ./cmd/$*

# The pod entrypoint of the Kubernetes launcher runs in any server's
# image: static, without cgo (and so not PIE).
bin/mcp-stdio-bridge: FORCE
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $@ ./cmd/mcp-stdio-bridge

build-tests: $(TESTBINARIES)

bin/tests/%: FORCE
	$(GOBUILD) -o $@ ./test/vm/$*

FORCE:

# e2e/ runs when opa is on PATH (or $$OPA is set), and is skipped otherwise.
test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

lint:
	golangci-lint run

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	$(OPA) fmt --fail --list policy

policy-check:
	$(OPA) check --strict policy

policy-test:
	$(OPA) test policy -v

# The AppArmor profiles compile (apparmor_parser, without a kernel with
# AppArmor; D26).
apparmor-check:
	apparmor/lint.sh

selinux: selinux/mcp_gateway.pp $(PROFILES:%=selinux/mcp_%.pp)

selinux/mcp_gateway.pp: selinux/mcp_gateway.te selinux/mcp_gateway.if selinux/mcp_gateway.fc
	$(MAKE) -C selinux -f $(SELINUX_DEVEL) mcp_gateway.pp

# The setups' modules build on mcp_gateway.if, found next to them.
selinux/mcp_%.pp: selinux/mcp_%.te selinux/mcp_%.fc selinux/mcp_gateway.if
	$(MAKE) -C selinux -f $(SELINUX_DEVEL) mcp_$*.pp

# Everything CI runs, except lint and the SELinux build.
check: fmt-check vet test policy-check policy-test

# Everything but the SELinux module, the Cockpit page and the demo server,
# which distributions ship as subpackages.
install: install-gateway

install-gateway:
	install -Dm0755 bin/mcp-gateway $(DESTDIR)$(BINDIR)/mcp-gateway
	install -Dm0755 bin/mcp-gateway-admin $(DESTDIR)$(BINDIR)/mcp-gateway-admin
	install -Dm0755 bin/mcp-connect $(DESTDIR)$(BINDIR)/mcp-connect
	# Runs the instances of servers defined with url (config.HTTPConnector).
	install -Dm0755 bin/mcp-http-connector $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/mcp-http-connector
	install -Dm0755 bin/mcp-oauth-helper $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/mcp-oauth-helper
	# Starts the instances of definitions with landlock (config.LandlockLauncher).
	install -Dm0755 bin/mcp-landlock $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/mcp-landlock
	# Renders the role data for OPA (mcp-policy-render.service, as root).
	install -Dm0755 bin/mcp-policy-render $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/mcp-policy-render
	install -Dm0755 tools/mcp-policy-bundle $(DESTDIR)$(SBINDIR)/mcp-policy-bundle
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/opa
	install -m0644 packaging/opa/* $(DESTDIR)$(DATADIR)/mcp-gateway/opa/
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/mcs
	install -m0644 packaging/mcs/* $(DESTDIR)$(DATADIR)/mcp-gateway/mcs/
	install -Dm0644 config/gateway.yaml $(DESTDIR)$(DISTCONFDIR)/mcp-gateway/gateway.yaml
	install -d $(DESTDIR)$(SYSCONFDIR)/mcp-gateway/servers.d
	install -d $(DESTDIR)$(SYSCONFDIR)/mcp-gateway/gateway.d
	install -d -m0700 $(DESTDIR)$(SYSCONFDIR)/mcp-gateway/credentials
	install -d $(DESTDIR)$(SYSCONFDIR)/mcp-gateway/bundle
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/servers.d
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/policy/mcp
	install -m0644 $(filter-out %_test.rego,$(wildcard policy/mcp/*.rego)) $(DESTDIR)$(DATADIR)/mcp-gateway/policy/mcp/
	install -Dm0644 internal/policydata/rbac.schema.json $(DESTDIR)$(DATADIR)/mcp-gateway/schema/rbac.schema.json
	# The default role data, in force while /etc/mcp-gateway/policy/rbac has
	# none (mcp-policy-render), and the checksums of the defaults earlier
	# packages installed there (an unchanged copy is removed on update).
	install -d $(DESTDIR)$(SYSCONFDIR)/mcp-gateway/policy/rbac
	install -d $(DESTDIR)$(SYSCONFDIR)/mcp-gateway/policy/rbac.d
	install -Dm0644 policy/mcp/rbac/data.yaml $(DESTDIR)$(DATADIR)/mcp-gateway/rbac/data.yaml
	install -Dm0644 packaging/rbac/previous-defaults.sha256 $(DESTDIR)$(DATADIR)/mcp-gateway/rbac/previous-defaults.sha256
	install -Dm0644 systemd/mcp-gateway.service $(DESTDIR)$(UNITDIR)/mcp-gateway.service
	install -Dm0644 systemd/mcp-opa.service $(DESTDIR)$(UNITDIR)/mcp-opa.service
	install -Dm0644 systemd/mcp-policy-render.service $(DESTDIR)$(UNITDIR)/mcp-policy-render.service
	install -Dm0644 packaging/sysusers.d/mcp-gateway.conf $(DESTDIR)$(SYSUSERSDIR)/mcp-gateway.conf
	install -Dm0644 packaging/tmpfiles.d/mcp-gateway.conf $(DESTDIR)$(TMPFILESDIR)/mcp-gateway.conf
	install -Dm0644 packaging/polkit/50-mcp-gateway.rules $(DESTDIR)$(POLKITDIR)/50-mcp-gateway.rules
	install -Dm0644 packaging/polkit/io.github.sdrahn.mcp-gateway.policy $(DESTDIR)$(POLKITACTIONSDIR)/io.github.sdrahn.mcp-gateway.policy
	# The documentation, for the gateway-docs server: not as %doc, which
	# installations without documentation (rpm excludedocs) leave out.
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/docs/user-guide
	install -m0644 docs/user-guide/*.md $(DESTDIR)$(DATADIR)/mcp-gateway/docs/user-guide/
	install -m0644 docs/README.md docs/architecture.md CHANGELOG.md $(DESTDIR)$(DATADIR)/mcp-gateway/docs/
	# The documentation as a collection of mcp-docs, for agents that run
	# it themselves (packaging/docs).
	install -d $(DESTDIR)$(DATADIR)/mcp-docs/collections.d
	sed 's|@DATADIR@|$(DATADIR)|g' packaging/docs/mcp-docs-collection.yaml.in \
		>$(DESTDIR)$(DATADIR)/mcp-docs/collections.d/mcp-gateway.yaml
	chmod 0644 $(DESTDIR)$(DATADIR)/mcp-docs/collections.d/mcp-gateway.yaml
	# The gateway's diagnostics as the server gateway-admin, with its role.
	sed 's|@BINDIR@|$(BINDIR)|g' packaging/admin/gateway-admin.yaml.in \
		>$(DESTDIR)$(DATADIR)/mcp-gateway/servers.d/gateway-admin.yaml
	chmod 0644 $(DESTDIR)$(DATADIR)/mcp-gateway/servers.d/gateway-admin.yaml
	install -Dm0644 packaging/admin/gateway-admin-roles.yaml \
		$(DESTDIR)$(DATADIR)/mcp-gateway/policy/mcp/profiles/gateway-admin/data.yaml

# The onboarding commands (mcp-gateway-admin inspect, profile, review).
install-tools:
	install -Dm0755 bin/mcp-gateway-tools $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/mcp-gateway-tools

# The functional tests, for openQA: with SELinux (test/vm), or on SLE 15
# with AppArmor (test/sle15, install-tests-apparmor), both as run-tests.sh.
install-tests:
	install -Dm0755 test/vm/run-tests.sh $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/tests/run-tests.sh
	install -Dm0755 bin/tests/mcpcall $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/tests/mcpcall
	install -Dm0755 bin/tests/privsrv $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/tests/privsrv
	# The default role data of 1.4, the last in /etc, for the update test (an
	# unchanged copy goes; packaging/rbac/previous-defaults.sha256).
	install -Dm0644 test/vm/default-1.4.json $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/tests/default-1.4.json

install-tests-apparmor:
	install -Dm0755 test/sle15/run-tests.sh $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/tests/run-tests.sh
	# exec's local rules as shipped, which the tests start from.
	install -Dm0644 apparmor/local/mcp-server-exec $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/tests/apparmor-local-mcp-server-exec
	install -Dm0755 bin/tests/mcpcall $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/tests/mcpcall
	install -Dm0755 bin/tests/privsrv $(DESTDIR)$(LIBEXECDIR)/mcp-gateway/tests/privsrv

install-selinux: selinux
	install -d $(DESTDIR)$(SELINUXDIR)
	for m in gateway $(PROFILES); do \
		bzip2 -9 -c selinux/mcp_$$m.pp >$(DESTDIR)$(SELINUXDIR)/mcp_$$m.pp.bz2 && \
		chmod 0644 $(DESTDIR)$(SELINUXDIR)/mcp_$$m.pp.bz2 || exit 1; \
	done
	install -Dm0644 selinux/mcp_gateway.if $(DESTDIR)$(SELINUXINCDIR)/mcp_gateway.if

# AppArmor profiles of the gateway, OPA and the servers, their abstractions
# and the administrator's local/ additions shipped as a default (exec).
install-apparmor:
	for f in apparmor/mcp-* apparmor/abstractions/* apparmor/local/*; do \
		install -Dm0644 $$f $(DESTDIR)$(APPARMORDIR)/$${f#apparmor/} || exit 1; \
	done

# Server setups: definition (active once installed), shipped roles, polkit
# rule, service account and further definitions to enable
# (profiles/P/P-*.yaml) where the setup has them. PROFILES=systemd on
# SLE 15 (the spec).
install-profiles:
	for p in $(PROFILES); do \
		install -Dm0644 profiles/$$p/$$p.yaml $(DESTDIR)$(DATADIR)/mcp-gateway/servers.d/$$p.yaml && \
		install -Dm0644 profiles/$$p/roles.yaml $(DESTDIR)$(DATADIR)/mcp-gateway/policy/mcp/profiles/$$p/data.yaml && \
		{ [ ! -f profiles/$$p/polkit.rules ] || \
		  install -Dm0644 profiles/$$p/polkit.rules $(DESTDIR)$(POLKITDIR)/60-mcp-gateway-$$p.rules; } && \
		{ [ ! -f profiles/$$p/sysusers.conf ] || \
		  install -Dm0644 profiles/$$p/sysusers.conf $(DESTDIR)$(SYSUSERSDIR)/mcp-gateway-profile-$$p.conf; } && \
		for f in profiles/$$p/$$p-*.yaml; do \
			[ ! -f $$f ] || install -Dm0644 $$f $(DESTDIR)$(DATADIR)/mcp-gateway/profiles/$${f##*/} || exit 1; \
		done || exit 1; \
	done

install-cockpit:
	install -d $(DESTDIR)$(COCKPITDIR)
	install -m0644 cockpit/mcp-gateway/* $(DESTDIR)$(COCKPITDIR)/

# Desktop notification agent, started with graphical sessions (XDG
# autostart); it exits for users without access to the control socket.
install-desktop:
	install -Dm0755 bin/mcp-gateway-notify $(DESTDIR)$(BINDIR)/mcp-gateway-notify
	install -Dm0644 packaging/desktop/mcp-gateway-notify.desktop $(DESTDIR)$(SYSCONFDIR)/xdg/autostart/mcp-gateway-notify.desktop

# The file server, as the server "fs".
install-fs-server:
	install -Dm0755 bin/mcp-server-fs $(DESTDIR)$(LIBEXECDIR)/mcp-servers/mcp-server-fs
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/servers.d
	sed 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' packaging/fs-server/fs.yaml.in \
		>$(DESTDIR)$(DATADIR)/mcp-gateway/servers.d/fs-demo.yaml
	chmod 0644 $(DESTDIR)$(DATADIR)/mcp-gateway/servers.d/fs-demo.yaml
	# The gateway's documentation as the server gateway-docs, with its role.
	sed -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' -e 's|@DATADIR@|$(DATADIR)|g' packaging/fs-server/gateway-docs.yaml.in \
		>$(DESTDIR)$(DATADIR)/mcp-gateway/servers.d/gateway-docs.yaml
	chmod 0644 $(DESTDIR)$(DATADIR)/mcp-gateway/servers.d/gateway-docs.yaml
	install -Dm0644 packaging/fs-server/gateway-docs-roles.yaml \
		$(DESTDIR)$(DATADIR)/mcp-gateway/policy/mcp/profiles/gateway-docs/data.yaml
	# The same server on mcp-docs, for the administrator to enable.
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/profiles
	sed -e 's|@BINDIR@|$(BINDIR)|g' -e 's|@DATADIR@|$(DATADIR)|g' packaging/fs-server/gateway-docs-mcp-docs.yaml.in \
		>$(DESTDIR)$(DATADIR)/mcp-gateway/profiles/gateway-docs-mcp-docs.yaml
	chmod 0644 $(DESTDIR)$(DATADIR)/mcp-gateway/profiles/gateway-docs-mcp-docs.yaml

install-demo: install-fs-server

# The command server, as the server "exec": no commands until the
# administrator puts them into /etc/mcp-gateway/exec.d (examples in
# $(DATADIR)/mcp-gateway/exec).
install-exec-server:
	install -Dm0755 bin/mcp-server-exec $(DESTDIR)$(LIBEXECDIR)/mcp-servers/mcp-server-exec
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/servers.d
	sed -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' -e 's|@DATADIR@|$(DATADIR)|g' -e 's|@EXEC_CONFINEMENT@|$(EXEC_CONFINEMENT)|g' packaging/exec-server/exec.yaml.in \
		>$(DESTDIR)$(DATADIR)/mcp-gateway/servers.d/exec.yaml
	chmod 0644 $(DESTDIR)$(DATADIR)/mcp-gateway/servers.d/exec.yaml
	install -Dm0644 packaging/exec-server/examples.yaml $(DESTDIR)$(DATADIR)/mcp-gateway/exec/examples.yaml
	install -d $(DESTDIR)$(SYSCONFDIR)/mcp-gateway/exec.d
	install -Dm0644 packaging/exec-server/exec-roles.yaml \
		$(DESTDIR)$(DATADIR)/mcp-gateway/policy/mcp/profiles/exec/data.yaml

# The pending-restarts server: its definition is a profile the
# administrator links into /etc/mcp-gateway/servers.d (it names a
# capability, which only that directory may).
install-restarts-server:
	install -Dm0755 bin/mcp-server-restarts $(DESTDIR)$(LIBEXECDIR)/mcp-servers/mcp-server-restarts
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/profiles
	sed -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' -e 's|@DATADIR@|$(DATADIR)|g' packaging/restarts-server/restarts.yaml.in \
		>$(DESTDIR)$(DATADIR)/mcp-gateway/profiles/restarts.yaml
	chmod 0644 $(DESTDIR)$(DATADIR)/mcp-gateway/profiles/restarts.yaml
	install -Dm0644 packaging/restarts-server/restarts-roles.yaml \
		$(DESTDIR)$(DATADIR)/mcp-gateway/policy/mcp/profiles/restarts/data.yaml

# The storage health server: a profile, like restarts (it names
# capabilities and devices, which only the administrator's directory may).
install-storage-server:
	install -Dm0755 bin/mcp-server-storage $(DESTDIR)$(LIBEXECDIR)/mcp-servers/mcp-server-storage
	install -d $(DESTDIR)$(DATADIR)/mcp-gateway/profiles
	sed -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' -e 's|@DATADIR@|$(DATADIR)|g' packaging/storage-server/storage.yaml.in \
		>$(DESTDIR)$(DATADIR)/mcp-gateway/profiles/storage.yaml
	chmod 0644 $(DESTDIR)$(DATADIR)/mcp-gateway/profiles/storage.yaml
	install -Dm0644 packaging/storage-server/storage-roles.yaml \
		$(DESTDIR)$(DATADIR)/mcp-gateway/policy/mcp/profiles/storage/data.yaml

# The container image (container mode, D23): the gateway and its helpers
# from bin/, the policy and the default role data, staged below
# $(IMAGEROOT) and built on $(IMAGE_BASE) with $(CONTAINER) (docker or
# podman). OPA runs beside it from its own image (deploy/kubernetes).
IMAGE       ?= mcp-gateway:$(VERSION)
IMAGE_BASE  ?= registry.suse.com/bci/bci-micro:16.0
CONTAINER   ?= docker
IMAGEROOT   := build/image

install-container:
	install -Dm0755 bin/mcp-gateway $(DESTDIR)/usr/bin/mcp-gateway
	install -Dm0755 bin/mcp-gateway-admin $(DESTDIR)/usr/bin/mcp-gateway-admin
	install -Dm0755 bin/mcp-gateway-tools $(DESTDIR)/usr/libexec/mcp-gateway/mcp-gateway-tools
	install -Dm0755 bin/mcp-http-connector $(DESTDIR)/usr/libexec/mcp-gateway/mcp-http-connector
	install -Dm0755 bin/mcp-oauth-helper $(DESTDIR)/usr/libexec/mcp-gateway/mcp-oauth-helper
	install -Dm0755 bin/mcp-policy-render $(DESTDIR)/usr/libexec/mcp-gateway/mcp-policy-render
	install -Dm0755 bin/mcp-stdio-bridge $(DESTDIR)/usr/libexec/mcp-gateway/mcp-stdio-bridge
	install -d $(DESTDIR)/usr/share/mcp-gateway/policy/mcp
	install -m0644 $(filter-out %_test.rego,$(wildcard policy/mcp/*.rego)) $(DESTDIR)/usr/share/mcp-gateway/policy/mcp/
	install -Dm0644 internal/policydata/rbac.schema.json $(DESTDIR)/usr/share/mcp-gateway/schema/rbac.schema.json
	install -Dm0644 policy/mcp/rbac/data.yaml $(DESTDIR)/usr/share/mcp-gateway/rbac/data.yaml
	install -d $(DESTDIR)/usr/share/mcp-gateway/servers.d

# The README's screenshots (docs/images): the console's pages as the
# gateway renders them with demo data, and the Cockpit pages with the
# stub's fixtures, in a headless browser. Needs node, playwright and
# Chromium (CHROME names the binary for playwright-core).
screenshots:
	rm -rf build/screenshots && mkdir -p build/screenshots docs/images
	SCREENSHOTS_DIR=$(CURDIR)/build/screenshots $(GO) test -tags screenshots -run TestScreenshots -count=1 ./internal/approvalpage
	node tools/screenshots/shoot.js build/screenshots docs/images

image:
	$(MAKE) build bin/mcp-stdio-bridge
	rm -rf $(IMAGEROOT)
	$(MAKE) install-container DESTDIR=$(CURDIR)/$(IMAGEROOT)/root
	$(CONTAINER) build -f packaging/container/Containerfile \
		--build-arg BASE=$(IMAGE_BASE) --build-arg VERSION=$(VERSION) \
		-t $(IMAGE) $(IMAGEROOT)

clean:
	rm -rf bin build selinux/tmp selinux/*.pp $(PROFILES:%=selinux/mcp_%.if)
