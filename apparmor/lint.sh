#!/bin/sh
# lint.sh: compile every AppArmor profile of mcp-gateway without loading
# it (apparmor_parser --skip-kernel-load), against this directory's
# abstractions and local/ includes, then the system's (/etc/apparmor.d).
# Needs apparmor_parser (package apparmor-parser on SUSE, apparmor on
# Debian and Ubuntu), not a kernel with AppArmor.
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
command -v apparmor_parser >/dev/null || { echo "lint.sh: no apparmor_parser" >&2; exit 2; }
failed=0
for p in "$dir"/mcp-*; do
	if ! apparmor_parser --quiet --skip-kernel-load --skip-cache --skip-read-cache -I "$dir" -I /etc/apparmor.d "$p"; then
		echo "lint.sh: $(basename "$p") does not compile" >&2
		failed=1
	fi
done
exit $failed
