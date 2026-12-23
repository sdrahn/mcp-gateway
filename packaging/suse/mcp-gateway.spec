#
# spec file for package mcp-gateway
#
# Built on the Open Build Service for openSUSE Tumbleweed, Leap and SLES;
# see packaging/suse/README.md. Sources: the tarball and vendor.tar.gz
# (Go modules, OBS builds are offline) come from the _service file.
#

%define selinuxtype targeted
%define modulename mcp_gateway
# /usr/etc (UsrEtc) where the distribution has it, else /etc.
%{!?_distconfdir: %global _distconfdir %{_sysconfdir}}
# SLE 15 and Leap 15 confine with AppArmor (D26): the AppArmor profiles
# (mcp-gateway-apparmor) instead of the SELinux modules, no Cockpit page
# (SLE 15 has no Cockpit), the AppArmor functional tests instead of the
# SELinux ones and, of the server setups, systemd-mcp only. /usr/libexec as on the newer distributions:
# the units, the server definitions and the profiles name it.
%if 0%{?suse_version} && 0%{?suse_version} < 1600
%define sle15 1
%global _libexecdir %{_prefix}/libexec
%define setups systemd
%define install_targets install-apparmor install-tests-apparmor
# SLE 15 has no /usr/libexec (its %%_libexecdir is /usr/lib), so the
# packages that install into it own it.
%define libexecdir_owned %dir %{_libexecdir}
# exec's instructions to agents name what confines its commands.
%define exec_confinement AppArmor (mcp-server-exec, a profile per command)
%else
%define setups systemd firewalld zypp suseconnect snapper podman
%define install_targets install-tests install-selinux install-cockpit
%define libexecdir_owned %{nil}
%define exec_confinement SELinux (mcpsrv_exec_t)
%endif

Name:           mcp-gateway
Version:        2.4.0
Release:        0
Summary:        Policy-enforcing gateway for MCP servers
# MIT for mcp-gateway; the others for the vendored Go modules linked in.
License:        MIT AND Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause
Group:          Productivity/Networking/Security
URL:            https://github.com/sdrahn/mcp-gateway
Source0:        %{name}-%{version}.tar.gz
Source1:        vendor.tar.gz
Source99:       %{name}-rpmlintrc
BuildRequires:  bzip2
BuildRequires:  gcc
BuildRequires:  golang(API) >= 1.25
BuildRequires:  make
BuildRequires:  pkgconfig(systemd)
# Owns /usr/share/polkit-1/rules.d, where the rules file goes (the build
# root of SLES 16.0 has no other owner; the file list check needs one).
BuildRequires:  polkit
%if 0%{?sle15}
# Owns /etc/apparmor.d, abstractions/ and local/, where
# mcp-gateway-apparmor installs (OBS's file list check wants an owner in
# the build root).
BuildRequires:  apparmor-abstractions
BuildRequires:  apparmor-rpm-macros
%else
BuildRequires:  selinux-policy-devel
%endif
BuildRequires:  sysuser-tools
BuildRequires:  systemd-rpm-macros
Requires:       opa
Requires:       polkit
# mcp-policy-bundle -G creates signing keys with openssl.
Recommends:     openssl
%if 0%{?sle15}
Requires:       (%{name}-apparmor if apparmor-parser)
%else
Requires:       (%{name}-selinux if selinux-policy-%{selinuxtype})
Suggests:       %{name}-cockpit
%endif
%sysusers_requires
%{?systemd_ordering}

%description
mcp-gateway makes MCP (Model Context Protocol) servers available to
local clients (unix socket) and remote clients (MCP Streamable HTTP with
OAuth bearer tokens): servers on the host that speak stdio, and servers
that speak Streamable HTTP, on the host or elsewhere. Every request is decided by
OPA policy (RBAC, argument constraints), sensitive calls can require a
human approval, and each MCP server instance runs as a confined systemd
transient unit in its own SELinux domain (AppArmor profile on SLE 15).

%package container
Summary:        The gateway's files for its container image
Group:          Productivity/Networking/Security
# The same files as mcp-gateway's and mcp-gateway-tools', for an image's
# root, not beside them on a host. Declared, OBS's packaged-twice check
# lets them share the files.
Conflicts:      %{name}
Conflicts:      %{name}-tools

%description container
The files of the gateway's container image (container mode,
packaging/container): the gateway and mcp-gateway-admin, the connector,
the sign-in helper, the role data renderer, the stdio bridge that the
Kubernetes launcher copies into each stdio server's pod, the policy and
the shipped role data. Without services, accounts or dependencies, for
an image built from the packages (zypper --installroot); on a host,
install mcp-gateway.

%if 0%{?sle15}
%package apparmor
Summary:        AppArmor profiles for mcp-gateway
License:        MIT
Group:          System/Management
BuildArch:      noarch
Requires:       apparmor-abstractions
Requires:       apparmor-parser

%description apparmor
AppArmor profiles for mcp-gateway, its OPA policy engine and the MCP
servers it starts, including the rule that MCP servers can never reach
the gateway's or OPA's sockets. The gateway starts its servers confined
once the profiles are loaded; restart mcp-gateway.service after
installing this package.

%else
%package selinux
Summary:        SELinux policy module for mcp-gateway
License:        MIT
Group:          System/Management
BuildArch:      noarch
Requires:       selinux-policy-%{selinuxtype}
Requires(post): selinux-policy-%{selinuxtype}
# matchpathcon: the doctor compares the programs' labels with the policy's.
Recommends:     selinux-tools
# %%selinux_requires asks for the build's selinux-policy version and
# release, so a build against a rebuild or maintenance update of the same
# policy version cannot be installed on a host without that update. The
# module needs the policy version only: drop the release. SUSE's
# version carries a git snapshot as well (20260826+git190.1d6a6b164),
# which a newer build of the same policy raises without a release to
# hosts: keep the date alone (>= 20260826).
%{?_selinux_policy_version:%global _selinux_policy_version %(echo '%{_selinux_policy_version}' | sed 's/[-+].*//')}
%{?selinux_requires}

%description selinux
SELinux domains for mcp-gateway, its OPA policy engine and the MCP
servers it starts, including the rule that MCP servers can never reach
the gateway's or OPA's sockets.

%package cockpit
Summary:        Cockpit page for mcp-gateway
License:        MIT
Group:          System/Management
BuildArch:      noarch
Requires:       %{name} = %{version}
Requires:       cockpit-bridge

%description cockpit
A Cockpit page for mcp-gateway, as the logged-in user: decide on pending
approvals and revoke grants, see MCP servers and stop their instances,
edit role bindings and view the audit records.
%endif

%package desktop
Summary:        Desktop notifications for mcp-gateway approvals
Group:          System/Management
Requires:       %{name} = %{version}
Requires:       xdg-utils

%description desktop
Shows a desktop notification in graphical sessions for every mcp-gateway
approval the logged-in user may decide on, with an action opening the
approval page. Started with the session (XDG autostart); does nothing for
users without access to the gateway.

%package fs-server
Summary:        File MCP server for mcp-gateway
Group:          System/Management
Requires:       %{name} = %{version}
# gateway-docs on mcp-docs: %{_datadir}/mcp-gateway/profiles/gateway-docs-mcp-docs.yaml.
Suggests:       mcp-docs
# The demo server it replaces (0.5).
Provides:       %{name}-demo-server = %{version}-%{release}
Obsoletes:      %{name}-demo-server < %{version}-%{release}

%description fs-server
mcp-server-fs, an MCP server for files, registered with mcp-gateway as
server "fs" on the connecting user's home directory: reading, listing,
searching, writing and editing files, with the tool names of the
reference filesystem server. It stays inside its directories also
through symbolic links, replaces files atomically and bounds what one
call reads and writes. Also registers the server "gateway-docs": the
gateway's documentation, read-only, for agents to consult offline (role
gateway-docs-reader), and a definition of it on mcp-docs for the
administrator to enable.

%package exec-server
Summary:        Allowlisted command MCP server for mcp-gateway
Group:          System/Management
Requires:       %{name} = %{version}

%description exec-server
mcp-server-exec, an MCP server registered with mcp-gateway as server
"exec": each command an administrator puts into /etc/mcp-gateway/exec.d
is one tool, a fixed program whose arguments are checked against
patterns and passed without a shell, with a timeout and an output
limit, run as the calling user in its own SELinux domain. The shipped
role exec-operator runs the commands with approval.

%package restarts-server
Summary:        Pending-restarts MCP server for mcp-gateway
Group:          System/Management
Requires:       %{name} = %{version}
Requires:       rpm

%description restarts-server
mcp-server-restarts, an MCP server for mcp-gateway with one read-only
tool, pending_restarts: the services and processes that still use files
an update replaced or removed (as zypper ps -s lists them), with the
packages that own those files now; whether an update waits for a reboot
(/run/reboot-needed); and the running and installed kernels. It reads
other users' memory maps with CAP_SYS_PTRACE in its own SELinux domain,
so its definition is a profile the administrator links into
/etc/mcp-gateway/servers.d; the shipped role restarts-reader lets users
call the tool.

%package storage-server
Summary:        Storage health MCP server for mcp-gateway
Group:          System/Management
Requires:       %{name} = %{version}

%description storage-server
mcp-server-storage, an MCP server for mcp-gateway with four read-only
tools: the block devices, the SMART health of an NVMe or SATA disk, the
error counters of the mounted btrfs file systems and their last scrub.
Every call reads the devices itself (no smartd); it resets no counter,
starts no scrub or self-test and writes to no device. It needs
CAP_SYS_ADMIN, CAP_SYS_RAWIO and CAP_DAC_READ_SEARCH and read access to
the disks in its own SELinux domain, so its definition is a profile the
administrator links into /etc/mcp-gateway/servers.d; the shipped role
storage-reader lets users call the tools.

%package tools
Summary:        Commands to onboard MCP servers for mcp-gateway
Group:          System/Management
Requires:       %{name} = %{version}
# profile builds the policy module it drafts and reads the audit log on
# hosts with SELinux, and loads its temporary profile with
# apparmor_parser on hosts with the gateway's AppArmor profiles (SLE 15);
# inspect and review need neither. Unconditional, it pulled the policy
# toolchain onto hosts without the targeted policy.
Requires:       (selinux-policy-devel if selinux-policy-%{selinuxtype})
Requires:       (apparmor-parser if %{name}-apparmor)
Recommends:     audit

%description tools
The commands mcp-gateway-admin inspect, profile and review, which help
to add an MCP server to mcp-gateway: inspect starts a server, lists its
tools and drafts a definition and roles; profile runs a registered
server in a permissive SELinux domain (on SLE 15, an AppArmor profile in
complain mode) and drafts its policy module (profile);
review scans a server's source for what it does to the system.

%package tests
Summary:        Functional tests of mcp-gateway, for openQA
Group:          Development/Tools/Other
Requires:       %{name} = %{version}
Requires:       %{name}-exec-server = %{version}
Requires:       %{name}-fs-server = %{version}
Requires:       %{name}-restarts-server = %{version}
Requires:       %{name}-storage-server = %{version}
Requires:       %{name}-tools = %{version}
# What the tests run: jq and curl (the control API), polkit.
Requires:       curl
Requires:       gawk
Requires:       jq
Requires:       polkit
Requires:       util-linux
%if 0%{?sle15}
# On SLE 15, with AppArmor: the profiles and apparmor_parser; openssl
# for a sign-in's listener.
Requires:       %{name}-apparmor = %{version}
Requires:       apparmor-parser
Requires:       iproute2
Requires:       openssl
%else
Requires:       %{name}-selinux = %{version}
# The kernel audit log, SELinux tools and policy development files (a
# backend module of their own), rpm-build (a package of their own).
Requires:       audit
Requires:       make
Requires:       policycoreutils
Requires:       rpm-build
Requires:       selinux-policy-devel
Requires:       selinux-tools
%endif

%description tests
The functional tests of mcp-gateway on an installed system, for openQA
and other test systems. With SELinux enforcing: domains and MCS pairs of
the gateway and its servers, calls and refusals, approvals, credentials,
privileged servers, servers over HTTP and sign-ins, reloads, clients and
tasks, metrics, the self-check, kernel audit records and no SELinux
denials; the server setups too, when their packages are installed. On
SLE 15, with AppArmor: the profiles of the gateway, OPA and the servers,
Landlock, the file, command, restarts, storage and systemd servers,
servers over HTTP with their ports and proxies, a sign-in, what keeps
instances apart, profiling and no AppArmor denials.

/usr/libexec/mcp-gateway/tests/run-tests.sh --disposable --results DIR
runs them as root and writes TAP and JUnit results. They change the
system for good (users, role data, configuration, security policy):
install this package on test systems only.

%package profile-systemd
Summary:        systemd-mcp behind mcp-gateway
Group:          System/Management
BuildArch:      noarch
Requires:       %{name} = %{version}
Recommends:     mcp-server-systemd
# systemd-mcp offers get_man_page (in the roles) only if man is installed.
Recommends:     man
%sysusers_requires

%description profile-systemd
Sets up systemd-mcp (https://github.com/openSUSE/systemd-mcp) behind
mcp-gateway: the server definition, the account mcp-sysmgmt (a member
of systemd-journal), a polkit rule letting that account manage units,
and the roles systemd-reader and systemd-operator to bind users to.
Changes to units need an approval.

%if !0%{?sle15}
%package profile-firewalld
Summary:        firewalld-mcp behind mcp-gateway
Group:          System/Management
BuildArch:      noarch
Requires:       %{name} = %{version}
Recommends:     firewalld-mcp
%sysusers_requires

%description profile-firewalld
Sets up firewalld-mcp (https://github.com/janvhs/firewalld-mcp) behind
mcp-gateway: the server definition, the account mcp-sysmgmt, a polkit
rule letting it read the firewall configuration, and the role
firewalld-reader.

%package profile-zypp
Summary:        mcp-server-zypp behind mcp-gateway
Group:          System/Management
BuildArch:      noarch
Requires:       %{name} = %{version}
# The roles name the tools of 0.1.1 and later (0.1.0 had others).
Recommends:     mcp-server-zypp >= 0.1.1
%sysusers_requires

%description profile-zypp
Sets up mcp-server-zypp (https://github.com/openSUSE/mcp-server-zypp)
behind mcp-gateway: searching packages, dependencies and updates and
planning installations as the account mcp-sysmgmt, in the sandbox (role
zypp-reader). A definition as a privileged server, which can install and
remove packages with approval (role zypp-installer), is included for
the administrator to enable.

%package profile-snapper
Summary:        mcp-server-snapper behind mcp-gateway
Group:          System/Management
BuildArch:      noarch
Requires:       %{name} = %{version}
Recommends:     mcp-server-snapper
%sysusers_requires

%description profile-snapper
Sets up mcp-server-snapper (https://github.com/aschnell/mcp-server-snapper)
behind mcp-gateway: listing snapper configs and snapshots and creating
and deleting snapshots as the account mcp-snapper, in the sandbox (roles
snapper-reader and snapper-operator). snapperd allows the account only
the configs whose ALLOW_USERS name it. Two definitions are included for
the administrator to enable: as root in the sandbox, which can also
change configs, and as a privileged server, which can also roll back.

%package profile-suseconnect
Summary:        suseconnect-mcp behind mcp-gateway
Group:          System/Management
BuildArch:      noarch
Requires:       %{name} = %{version}
Recommends:     mcp-server-suseconnect

%description profile-suseconnect
Sets up suseconnect-mcp (package mcp-server-suseconnect) behind
mcp-gateway: the server definition (root, in the sandbox, with network
access and write access to the system credentials) and the roles
suseconnect-reader and suseconnect-admin. Changes to the registration
need an approval.

%package profile-podman
Summary:        podman-mcp-server behind mcp-gateway
Group:          System/Management
BuildArch:      noarch
Requires:       %{name} = %{version}
Recommends:     podman-mcp-server
# The users' rootless Podman, which the server talks to.
Recommends:     podman

%description profile-podman
Sets up podman-mcp-server (https://github.com/manusa/podman-mcp-server)
behind mcp-gateway: the server definition, which runs each user's
instance as that user against the user's rootless Podman service
(podman.socket of the user's systemd), and the roles podman-reader and
podman-operator. Running, stopping and removing containers and pulling,
building, pushing and removing images need an approval.
%endif

%prep
%autosetup -p1 -a1

%build
export GOFLAGS="-mod=vendor"
%make_build build build-tests bin/mcp-stdio-bridge VERSION=%{version} LIBEXECDIR=%{_libexecdir}
%if !0%{?sle15}
make selinux
%endif
%sysusers_generate_pre packaging/sysusers.d/mcp-gateway.conf %{name} %{name}.conf
%sysusers_generate_pre profiles/systemd/sysusers.conf %{name}-profile-systemd %{name}-profile-systemd.conf
%if !0%{?sle15}
%sysusers_generate_pre profiles/firewalld/sysusers.conf %{name}-profile-firewalld %{name}-profile-firewalld.conf
%sysusers_generate_pre profiles/zypp/sysusers.conf %{name}-profile-zypp %{name}-profile-zypp.conf
%sysusers_generate_pre profiles/snapper/sysusers.conf %{name}-profile-snapper %{name}-profile-snapper.conf
%endif

%install
%make_install install install-tools %{install_targets} install-desktop install-fs-server install-exec-server install-restarts-server install-storage-server install-profiles \
    PROFILES="%{setups}" PREFIX=%{_prefix} BINDIR=%{_bindir} SBINDIR=%{_sbindir} LIBEXECDIR=%{_libexecdir} \
    DATADIR=%{_datadir} SYSCONFDIR=%{_sysconfdir} DISTCONFDIR=%{_distconfdir} \
    UNITDIR=%{_unitdir} SYSUSERSDIR=%{_sysusersdir} TMPFILESDIR=%{_tmpfilesdir} \
    SELINUXDIR=%{_datadir}/selinux/packages/%{selinuxtype} EXEC_CONFINEMENT="%{exec_confinement}"
# The stdio bridge is for the container image only (mcp-gateway-container).
install -Dm0755 bin/mcp-stdio-bridge %{buildroot}%{_libexecdir}/mcp-gateway/mcp-stdio-bridge
%if 0%{?sle15}
# systemd 254 starts transient units without passing their name to polkit.
install -Dm0644 packaging/polkit/50-mcp-gateway-sle15.rules %{buildroot}%{_datadir}/polkit-1/rules.d/50-mcp-gateway-sle15.rules
%endif

%check
export GOFLAGS="-mod=vendor"
go test ./internal/... ./profiles/...

%pre -f %{name}.pre
%service_add_pre mcp-gateway.service mcp-opa.service mcp-policy-render.service

%post
%tmpfiles_create %{_tmpfilesdir}/%{name}.conf
%service_add_post mcp-gateway.service mcp-opa.service mcp-policy-render.service

%posttrans
# A data.json unchanged from the default an earlier package installed
# (before 1.5) goes: the shipped default is in force then, and follows
# updates. A changed one stays in force.
f=%{_sysconfdir}/mcp-gateway/policy/rbac/data.json
if [ -f "$f" ] && grep -qx "$(sha256sum <"$f" | cut -d' ' -f1)" %{_datadir}/mcp-gateway/rbac/previous-defaults.sha256; then
    rm -f "$f"
    echo "Removed $f, the default of an earlier package: the shipped default (%{_datadir}/mcp-gateway/rbac/data.yaml) is in force."
fi
# Configuration in JSON is no longer read since 1.7, and the gateway
# denies every request while some is left over. Nothing converts it here
# (it may belong to configuration management): the update names it.
p=%{_sysconfdir}/mcp-gateway/policy
for f in $(find "$p" -name '*.json' -type f 2>/dev/null | sort); do
    case $f in
    "$p"/rbac/*/data.json | "$p"/rbac/data.json) [ -f "${f%%.json}.yaml" ] && continue ;;
    "$p"/rbac/* | */rbac/*) continue ;;
    esac
    echo "$f: configuration in JSON is no longer read since 1.7, and the gateway denies every request until it is converted: mcp-gateway-admin policy convert $f"
done

%preun
%service_del_preun mcp-gateway.service mcp-opa.service mcp-policy-render.service

%postun
# The gateway is not restarted on update: an update made through a
# privileged MCP server (package installation) would wait for itself. It
# logs, and the Cockpit page shows, that a restart is pending.
%service_del_postun_without_restart mcp-gateway.service
%service_del_postun mcp-opa.service mcp-policy-render.service

%pre profile-systemd -f %{name}-profile-systemd.pre

%if 0%{?sle15}
%post apparmor
# One line: the macro takes no continued arguments.
%apparmor_reload %{_sysconfdir}/apparmor.d/mcp-gateway %{_sysconfdir}/apparmor.d/mcp-opa %{_sysconfdir}/apparmor.d/mcp-policy-render %{_sysconfdir}/apparmor.d/mcp-server-admin %{_sysconfdir}/apparmor.d/mcp-server-generic %{_sysconfdir}/apparmor.d/mcp-server-http %{_sysconfdir}/apparmor.d/mcp-server-oauth %{_sysconfdir}/apparmor.d/mcp-server-fs %{_sysconfdir}/apparmor.d/mcp-server-exec %{_sysconfdir}/apparmor.d/mcp-server-restarts %{_sysconfdir}/apparmor.d/mcp-server-storage %{_sysconfdir}/apparmor.d/mcp-server-systemd

%else
%pre profile-firewalld -f %{name}-profile-firewalld.pre

%pre profile-zypp -f %{name}-profile-zypp.pre

%pre profile-snapper -f %{name}-profile-snapper.pre

%pre selinux
%selinux_relabel_pre -s %{selinuxtype}

%post selinux
# One line: the macro takes no continued arguments. The setup modules
# (mcp-gateway-profile-*) come with this package.
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2 %{_datadir}/selinux/packages/%{selinuxtype}/mcp_systemd.pp.bz2 %{_datadir}/selinux/packages/%{selinuxtype}/mcp_firewalld.pp.bz2 %{_datadir}/selinux/packages/%{selinuxtype}/mcp_zypp.pp.bz2 %{_datadir}/selinux/packages/%{selinuxtype}/mcp_suseconnect.pp.bz2 %{_datadir}/selinux/packages/%{selinuxtype}/mcp_snapper.pp.bz2 %{_datadir}/selinux/packages/%{selinuxtype}/mcp_podman.pp.bz2

%postun selinux
if [ $1 -eq 0 ]; then
    %selinux_modules_uninstall -s %{selinuxtype} mcp_systemd mcp_firewalld mcp_zypp mcp_suseconnect mcp_snapper mcp_podman %{modulename}
fi

%posttrans selinux
%selinux_relabel_post -s %{selinuxtype}
%endif

%files
%license LICENSE
%doc README.md docs/architecture.md
%{_bindir}/mcp-gateway
%{_bindir}/mcp-gateway-admin
%{_bindir}/mcp-connect
%{libexecdir_owned}
%dir %{_libexecdir}/mcp-gateway
%{_libexecdir}/mcp-gateway/mcp-http-connector
%{_libexecdir}/mcp-gateway/mcp-oauth-helper
%{_libexecdir}/mcp-gateway/mcp-landlock
%{_libexecdir}/mcp-gateway/mcp-policy-render
%{_sbindir}/mcp-policy-bundle
%dir %{_sysconfdir}/mcp-gateway
%dir %{_sysconfdir}/mcp-gateway/servers.d
%dir %{_sysconfdir}/mcp-gateway/gateway.d
%dir %attr(0700,root,root) %{_sysconfdir}/mcp-gateway/credentials
%dir %{_sysconfdir}/mcp-gateway/bundle
%dir %{_sysconfdir}/mcp-gateway/policy
%dir %{_sysconfdir}/mcp-gateway/policy/rbac
%dir %{_sysconfdir}/mcp-gateway/policy/rbac.d
# The administrator's role data: no file is installed (the default is in
# %{_datadir}/mcp-gateway/rbac); owned, so that rpm neither replaces nor
# removes one, nor saves it as .rpmsave.
%ghost %config(noreplace) %{_sysconfdir}/mcp-gateway/policy/rbac/data.json
%ghost %config(noreplace) %{_sysconfdir}/mcp-gateway/policy/rbac/data.yaml
%{_datadir}/mcp-gateway/rbac
%if "%{_distconfdir}" == "%{_sysconfdir}"
%config(noreplace) %{_sysconfdir}/mcp-gateway/gateway.yaml
%else
%dir %{_distconfdir}/mcp-gateway
%{_distconfdir}/mcp-gateway/gateway.yaml
%endif
%dir %{_datadir}/mcp-gateway
%dir %{_datadir}/mcp-gateway/servers.d
%dir %{_datadir}/mcp-gateway/policy
%dir %{_datadir}/mcp-gateway/policy/mcp
%{_datadir}/mcp-gateway/policy/mcp/*.rego
%dir %{_datadir}/mcp-gateway/policy/mcp/profiles
%{_datadir}/mcp-gateway/opa
%{_datadir}/mcp-gateway/mcs
%{_datadir}/mcp-gateway/schema
%{_datadir}/mcp-gateway/docs
%dir %{_datadir}/mcp-docs
%dir %{_datadir}/mcp-docs/collections.d
%{_datadir}/mcp-docs/collections.d/mcp-gateway.yaml
%{_datadir}/mcp-gateway/servers.d/gateway-admin.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/gateway-admin
%{_unitdir}/mcp-gateway.service
%{_unitdir}/mcp-opa.service
%{_unitdir}/mcp-policy-render.service
%{_sysusersdir}/%{name}.conf
%{_tmpfilesdir}/%{name}.conf
%{_datadir}/polkit-1/rules.d/50-mcp-gateway.rules
%if 0%{?sle15}
%{_datadir}/polkit-1/rules.d/50-mcp-gateway-sle15.rules
%endif
%{_datadir}/polkit-1/actions/io.github.sdrahn.mcp-gateway.policy

# What make install-container stages for the image (the Makefile); the
# files but the bridge are mcp-gateway's too, the same ones.
%files container
%license LICENSE
%{_bindir}/mcp-gateway
%{_bindir}/mcp-gateway-admin
%{libexecdir_owned}
%dir %{_libexecdir}/mcp-gateway
%{_libexecdir}/mcp-gateway/mcp-gateway-tools
%{_libexecdir}/mcp-gateway/mcp-http-connector
%{_libexecdir}/mcp-gateway/mcp-oauth-helper
%{_libexecdir}/mcp-gateway/mcp-policy-render
%{_libexecdir}/mcp-gateway/mcp-stdio-bridge
%dir %{_datadir}/mcp-gateway
%dir %{_datadir}/mcp-gateway/servers.d
%dir %{_datadir}/mcp-gateway/policy
%dir %{_datadir}/mcp-gateway/policy/mcp
%{_datadir}/mcp-gateway/policy/mcp/*.rego
%dir %{_datadir}/mcp-gateway/schema
%{_datadir}/mcp-gateway/schema/rbac.schema.json
%dir %{_datadir}/mcp-gateway/rbac
%{_datadir}/mcp-gateway/rbac/data.yaml

%if 0%{?sle15}
%files apparmor
# Replaced on update (an administrator's change is saved as .rpmsave):
# additions go to local/, which the profiles include.
%config %{_sysconfdir}/apparmor.d/mcp-*
%config %{_sysconfdir}/apparmor.d/abstractions/mcp-server
%config %{_sysconfdir}/apparmor.d/abstractions/mcp-server-etc
%config %{_sysconfdir}/apparmor.d/abstractions/mcp-server-no-gateway-etc
%config(noreplace) %{_sysconfdir}/apparmor.d/local/mcp-server-exec

%else
%files selinux
%dir %{_datadir}/selinux/packages/%{selinuxtype}
%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
%{_datadir}/selinux/packages/%{selinuxtype}/mcp_systemd.pp.bz2
%{_datadir}/selinux/packages/%{selinuxtype}/mcp_firewalld.pp.bz2
%{_datadir}/selinux/packages/%{selinuxtype}/mcp_zypp.pp.bz2
%{_datadir}/selinux/packages/%{selinuxtype}/mcp_suseconnect.pp.bz2
%{_datadir}/selinux/packages/%{selinuxtype}/mcp_snapper.pp.bz2
%{_datadir}/selinux/packages/%{selinuxtype}/mcp_podman.pp.bz2
%{_datadir}/selinux/devel/include/services/%{modulename}.if

%files cockpit
%dir %{_datadir}/cockpit
%{_datadir}/cockpit/mcp-gateway
%endif

%files desktop
%{_bindir}/mcp-gateway-notify
%config %{_sysconfdir}/xdg/autostart/mcp-gateway-notify.desktop

%files fs-server
%{libexecdir_owned}
%dir %{_libexecdir}/mcp-servers
%{_libexecdir}/mcp-servers/mcp-server-fs
%{_datadir}/mcp-gateway/servers.d/fs-demo.yaml
%{_datadir}/mcp-gateway/servers.d/gateway-docs.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/gateway-docs
%dir %{_datadir}/mcp-gateway/profiles
%{_datadir}/mcp-gateway/profiles/gateway-docs-mcp-docs.yaml

%files exec-server
%{libexecdir_owned}
%dir %{_libexecdir}/mcp-servers
%{_libexecdir}/mcp-servers/mcp-server-exec
%{_datadir}/mcp-gateway/servers.d/exec.yaml
%{_datadir}/mcp-gateway/exec
%{_datadir}/mcp-gateway/policy/mcp/profiles/exec
%dir %{_sysconfdir}/mcp-gateway/exec.d

%files restarts-server
%{libexecdir_owned}
%dir %{_libexecdir}/mcp-servers
%{_libexecdir}/mcp-servers/mcp-server-restarts
%dir %{_datadir}/mcp-gateway/profiles
%{_datadir}/mcp-gateway/profiles/restarts.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/restarts

%files storage-server
%{libexecdir_owned}
%dir %{_libexecdir}/mcp-servers
%{_libexecdir}/mcp-servers/mcp-server-storage
%dir %{_datadir}/mcp-gateway/profiles
%{_datadir}/mcp-gateway/profiles/storage.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/storage

%files tools
%{libexecdir_owned}
%dir %{_libexecdir}/mcp-gateway
%{_libexecdir}/mcp-gateway/mcp-gateway-tools

%files tests
%{libexecdir_owned}
%dir %{_libexecdir}/mcp-gateway
%dir %{_libexecdir}/mcp-gateway/tests
%{_libexecdir}/mcp-gateway/tests/run-tests.sh
%{_libexecdir}/mcp-gateway/tests/mcpcall
%{_libexecdir}/mcp-gateway/tests/privsrv
%if 0%{?sle15}
%{_libexecdir}/mcp-gateway/tests/apparmor-local-mcp-server-exec
%else
%{_libexecdir}/mcp-gateway/tests/default-1.4.json
%endif

%files profile-systemd
%{_datadir}/mcp-gateway/servers.d/systemd.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/systemd
%{_datadir}/polkit-1/rules.d/60-mcp-gateway-systemd.rules
%{_sysusersdir}/%{name}-profile-systemd.conf

%if !0%{?sle15}
%files profile-firewalld
%{_datadir}/mcp-gateway/servers.d/firewalld.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/firewalld
%{_datadir}/polkit-1/rules.d/60-mcp-gateway-firewalld.rules
%{_sysusersdir}/%{name}-profile-firewalld.conf

%files profile-zypp
%{_datadir}/mcp-gateway/servers.d/zypp.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/zypp
%{_sysusersdir}/%{name}-profile-zypp.conf
%dir %{_datadir}/mcp-gateway/profiles
%{_datadir}/mcp-gateway/profiles/zypp-privileged.yaml

%files profile-snapper
%{_datadir}/mcp-gateway/servers.d/snapper.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/snapper
%{_sysusersdir}/%{name}-profile-snapper.conf
%dir %{_datadir}/mcp-gateway/profiles
%{_datadir}/mcp-gateway/profiles/snapper-privileged.yaml
%{_datadir}/mcp-gateway/profiles/snapper-root.yaml

%files profile-suseconnect
%{_datadir}/mcp-gateway/servers.d/suseconnect.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/suseconnect

%files profile-podman
%{_datadir}/mcp-gateway/servers.d/podman.yaml
%{_datadir}/mcp-gateway/policy/mcp/profiles/podman
%endif

%changelog
