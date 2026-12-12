#!/bin/bash
# apparmor-test.sh: the gateway on SLE 15 SP7 confined by AppArmor (D26),
# in the container of test/sle15/Containerfile booted with systemd, on a
# kernel with AppArmor and Landlock (the CI job sle15-apparmor). Loads the
# profiles of mcp-gateway-apparmor, starts the gateway, has a user call
# the file server and checks that the gateway, OPA and the server run in
# their profiles, enforcing, and that a server's profile keeps it from
# the gateway's socket, and the doctor's AppArmor checks. TAP output;
# exits 1 when a check fails.
set -u
failed=0
n=0
check() {
	local name=$1
	shift
	n=$((n + 1))
	if "$@"; then
		echo "ok $n - $name"
	else
		echo "not ok $n - $name"
		failed=1
	fi
}
eventually() {
	local tries=$1
	shift
	for _ in $(seq "$tries"); do
		"$@" && return 0
		sleep 1
	done
	return 1
}
# The AppArmor label of a process: "profile (mode)".
label() { cat "/proc/$1/attr/apparmor/current" 2>/dev/null || cat "/proc/$1/attr/current"; }
confined() { [ -n "$1" ] && [ "$(label "$1")" = "$2 (enforce)" ]; }
mainpid() { systemctl show -P MainPID "$1"; }

# systemd mounts no securityfs in a container; the gateway reads the
# loaded profiles there.
mountpoint -q /sys/kernel/security || mount -t securityfs securityfs /sys/kernel/security
check "the kernel has AppArmor enabled" grep -qx Y /sys/module/apparmor/parameters/enabled
check "the kernel has Landlock" grep -qw landlock /sys/kernel/security/lsm

# What the package's %post does where apparmor.service runs.
profiles="mcp-gateway mcp-opa mcp-policy-render mcp-server-generic mcp-server-http mcp-server-oauth mcp-server-fs mcp-server-exec mcp-server-systemd"
for p in $profiles; do
	check "profile $p loads" apparmor_parser -r -W "/etc/apparmor.d/$p"
	check "profile $p is loaded, enforcing" grep -qx "$p (enforce)" /sys/kernel/security/apparmor/profiles
done

useradd -m alice
usermod -aG mcp-users alice
echo hello >/home/alice/hello.txt
chown alice: /home/alice/hello.txt
mkdir -p /etc/mcp-gateway/policy/rbac
cat >/etc/mcp-gateway/policy/rbac/data.yaml <<'EOF'
version: 1
roles:
  tester:
    permissions:
      - {server: fs, tool: list_*}
      - {server: fs, tool: read_*}
bindings:
  users:
    alice: [tester]
EOF
check "the role data is valid" mcp-gateway --check-policy-data

systemctl start mcp-gateway.service
active() { systemctl is-active -q mcp-gateway.service && [ -S /run/mcp-gateway/mcp.sock ]; }
check "mcp-gateway.service starts" eventually 30 active
check "the gateway runs in profile mcp-gateway" confined "$(mainpid mcp-gateway.service)" mcp-gateway
check "OPA runs in profile mcp-opa" confined "$(mainpid mcp-opa.service)" mcp-opa
# Started before OPA, before the profiles were loaded: restarted in its.
systemctl restart mcp-policy-render.service
check "the renderer runs in profile mcp-policy-render" \
	eventually 10 bash -c 'p=$(systemctl show -P MainPID mcp-policy-render.service); [ "$(cat /proc/$p/attr/apparmor/current 2>/dev/null || cat /proc/$p/attr/current)" = "mcp-policy-render (enforce)" ]'
check "and renders the role data" \
	eventually 10 grep -q tester /run/mcp-opa/rbac/data.yaml
# 50-mcp-gateway-sle15.rules lets the gateway start its instances on
# systemd 254, which names no unit to polkit for that; a request for an
# existing unit names it, and the gateway may not stop OPA.
check "the gateway may not stop mcp-opa.service" \
	bash -c '! runuser -u mcp-gateway -- systemctl stop --no-ask-password mcp-opa.service 2>/dev/null'
check "mcp-opa.service still runs" systemctl is-active -q mcp-opa.service
check "the gateway confines its servers with AppArmor" \
	eventually 10 bash -c 'journalctl -b -u mcp-gateway.service | grep -q "security_module=apparmor"'
check "the gateway does not miss its profiles" \
	bash -c '! journalctl -b -u mcp-gateway.service | grep -q "install mcp-gateway-apparmor"'

# alice lists her home through the file server, the client held open
# while its instance is looked at.
req() { printf '%s\n' "$@"; }
{
	req '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"sle15-test","version":"1"}}}' \
		'{"jsonrpc":"2.0","method":"notifications/initialized"}' \
		'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_directory","arguments":{"path":"/home/alice"}}}'
	sleep 15
} | runuser -u alice -- mcp-connect --server fs >/tmp/fs.out 2>&1 &
client=$!
fs_pid() { pgrep -u alice -f /usr/libexec/mcp-servers/mcp-server-fs | head -1; }
check "alice's file server starts" eventually 15 bash -c '[ -n "$(pgrep -u alice -f /usr/libexec/mcp-servers/mcp-server-fs)" ]'
fs=$(fs_pid)
check "the file server runs in profile mcp-server-fs" confined "$fs" mcp-server-fs
check "the file server lists alice's home" eventually 15 grep -q 'hello.txt' /tmp/fs.out
wait "$client"

# A server's profile keeps it from the gateway's socket, which alice
# (group mcp-users) may connect to otherwise: curl fails to connect (7)
# in the profile, not without it.
sock() { systemd-run --wait --pipe -q -p User=alice "$@" /usr/bin/curl -s -m 5 -o /dev/null --unix-socket /run/mcp-gateway/mcp.sock http://gateway/; echo $?; }
check "without a profile alice connects to the gateway's socket" test "$(sock)" != 7
check "in profile mcp-server-generic she does not" test "$(sock -p AppArmorProfile=mcp-server-generic)" = 7
check "the kernel logs the denial" \
	bash -c 'dmesg | grep "apparmor=\"DENIED\"" | grep "profile=\"mcp-server-generic\"" | grep -q "/run/mcp-gateway/mcp.sock"'

# The doctor's AppArmor checks (#522): the profiles loaded and enforcing,
# and a command of exec without a child profile in local/mcp-server-exec.
cp /usr/share/mcp-gateway/exec/examples.yaml /etc/mcp-gateway/exec.d/
cat >/etc/mcp-gateway/exec.d/extra.yaml <<'YAML'
version: 1
commands:
  who:
    description: The caller's identity
    argv: [/usr/bin/id]
    read_only: true
YAML
mcp-gateway-admin doctor --no-start --json >/tmp/doctor.json 2>/tmp/doctor.err
status() { jq -r --arg id "$1" --arg s "$2" '[.[] | select(.id == $id and (.subject // "") == $s) | .status] | join(",")' /tmp/doctor.json; }
check "the doctor finds the profiles loaded and enforcing" test "$(status apparmor-profiles '')" = ok
check "the doctor warns about exec's command without a child profile" test "$(status exec-profiles exec)" = warn
check "and names that command only" \
	jq -e '[.[] | select(.id == "exec-profiles")][0].details[0] == "who (/usr/bin/id)"' /tmp/doctor.json
check "the doctor runs no SELinux checks" \
	jq -e '[.[] | select(.id | startswith("selinux"))] | length == 0' /tmp/doctor.json

# Profiling a new server with AppArmor (#524): a copy of the file server
# under another name, which has no profile of its own. The run uses a
# temporary profile in complain mode, removes it, and drafts a profile
# that compiles and a definition that names it. (What the draft holds
# depends on the kernel's audit records reaching the journal, which in a
# container they may not: the VM tests on SP7 check that, #526.)
install -m 0755 /usr/libexec/mcp-servers/mcp-server-fs /usr/libexec/mcpgw-fsprof
mkdir -p /srv/fsprof && echo hello >/srv/fsprof/hello.txt
cat >/etc/mcp-gateway/servers.d/fsprof.yaml <<'YAML'
name: fsprof
command: ["/usr/libexec/mcpgw-fsprof", "--root", "/srv/fsprof"]
run_as: dynamic
YAML
mcp-gateway-admin profile --server fsprof --out /tmp/fsprof >/tmp/fsprof.txt 2>&1
check "profile: the run completes" test "$?" = 0
check "profile: it ran in a temporary profile in complain mode" \
	grep -q 'AppArmor mcp-server-fsprof, new profile, complain mode (profiling, in mcp-server-prof-fsprof)' /tmp/fsprof.txt
check "profile: the temporary profile is removed" \
	bash -c '! grep -q "^mcp-server-prof-fsprof " /sys/kernel/security/apparmor/profiles'
check "profile: the drafted profile compiles" \
	apparmor_parser --quiet --skip-kernel-load --skip-cache /tmp/fsprof/mcp-server-fsprof
check "profile: the drafted definition names it" grep -q 'apparmor: mcp-server-fsprof' /tmp/fsprof/fsprof.yaml
cp /tmp/fsprof/fsprof.yaml /etc/mcp-gateway/servers.d/fsprof.yaml
check "profile: the drafted definition is valid" mcp-gateway --check --policy-data=

if [ "$failed" != 0 ]; then
	cat /tmp/fsprof.txt
	jq -c '.[] | select(.status != "ok")' /tmp/doctor.json
	cat /tmp/doctor.err
	journalctl -b -u mcp-gateway.service -u mcp-opa.service --no-pager | tail -50
	cat /tmp/fs.out
	dmesg | grep 'apparmor="DENIED"' | tail -30
fi
echo "1..$n"
exit "$failed"
