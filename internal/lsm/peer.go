package lsm

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ProcessAppArmorLabel returns the AppArmor label of the live process pid
// ("profile (mode)", or "unconfined"), for a peer whose socket carries
// none: a kernel without AppArmor's af_unix mediation (SLES 15) has no
// SO_PEERSEC for it (#601). The process is held by a pidfd while its
// label is read and must still be alive afterwards, and its real uid must
// be uid (the SO_PEERCRED one), so that a pid reused by another account's
// process cannot lend its label.
func ProcessAppArmorLabel(pid int, uid uint32) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("no pid")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return "", fmt.Errorf("pidfd of %d: %w", pid, err)
	}
	defer func() { _ = unix.Close(fd) }()
	dir := "/proc/" + strconv.Itoa(pid)
	b, err := os.ReadFile(dir + "/attr/apparmor/current")
	if err != nil {
		// Kernels before 5.8 have the module's attributes in attr/ itself.
		if b, err = os.ReadFile(dir + "/attr/current"); err != nil {
			return "", err
		}
	}
	owner, err := realUID(dir + "/status")
	if err != nil {
		return "", err
	}
	// A pidfd turns readable when its process exits (no permission to
	// signal another account's process is needed, as with signal 0).
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if n, err := unix.Poll(pfd, 0); err != nil || n != 0 {
		return "", fmt.Errorf("process %d is gone", pid)
	}
	if owner != uid {
		return "", fmt.Errorf("process %d runs as uid %d, not the peer's %d", pid, owner, uid)
	}
	return strings.TrimRight(string(b), "\x00\n"), nil
}

// realUID reads the real uid from a /proc/<pid>/status file.
func realUID(path string) (uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "Uid:")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			break
		}
		u, err := strconv.ParseUint(fields[0], 10, 32)
		return uint32(u), err
	}
	return 0, errors.New(path + ": no Uid line")
}

// ServerAppArmorLabel reports whether an AppArmor label is that of a
// server instance or of OPA's or the renderer's, which may not connect to
// the gateway's sockets: any profile of the label (a stack, "a//&b") or
// its parent (a child, "a//b") named mcp-server-* (every server's profile
// is, config's apparmorProfile; profiling's temporary ones too),
// mcp-exec-learn-* (exec apparmor -learn), mcp-opa or mcp-policy-render.
func ServerAppArmorLabel(label string) bool {
	if i := strings.LastIndex(label, " ("); i > 0 && strings.HasSuffix(label, ")") {
		label = label[:i]
	}
	for p := range strings.SplitSeq(label, "//&") {
		// A namespace prefix (":ns:profile") does not change the name.
		if strings.HasPrefix(p, ":") {
			if i := strings.Index(p[1:], ":"); i >= 0 {
				p = p[i+2:]
			}
		}
		name, _, _ := strings.Cut(p, "//")
		switch {
		case strings.HasPrefix(name, "mcp-server-"), strings.HasPrefix(name, "mcp-exec-learn-"),
			name == "mcp-opa", name == "mcp-policy-render":
			return true
		}
	}
	return false
}
