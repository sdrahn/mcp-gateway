package authn

import (
	"errors"
	"testing"

	"github.com/sdrahn/mcp-gateway/internal/transport"
)

func TestRefuseServerPeers(t *testing.T) {
	labels := map[uint32]string{
		1: "unconfined",
		2: "mcp-server-generic (enforce)",
		3: "mcp-server-exec//&mcp-server-exec//rpm-query (enforce)",
		4: "mcp-opa (enforce)",
		5: "firefox (enforce)",
		6: "mcp-server-fsprof (complain)",
		7: "mcp-exec-learn-3f2a (complain)",
		8: "mcp-policy-render (enforce)",
		9: "mcp-gateway (enforce)",
	}
	check := RefuseServerPeers(func(pid int, uid uint32) (string, error) {
		if uint32(pid) != uid {
			t.Errorf("pid %d, uid %d", pid, uid)
		}
		l, ok := labels[uid]
		if !ok {
			return "", errors.New("gone")
		}
		return l, nil
	})
	for _, tc := range []struct {
		pid     uint32
		label   string
		refused bool
	}{
		{pid: 1}, {pid: 2, refused: true}, {pid: 3, refused: true}, {pid: 4, refused: true}, {pid: 5},
		{pid: 6, refused: true}, {pid: 7, refused: true}, {pid: 8, refused: true}, {pid: 9},
		{pid: 10, refused: true}, // no label: refused
		// The socket's label, where it carries one, is taken as it is.
		{pid: 1, label: "mcp-server-http (enforce)", refused: true},
		{pid: 2, label: "unconfined"},
	} {
		err := check(transport.PeerCred{PID: tc.pid, UID: tc.pid, Label: tc.label})
		if (err != nil) != tc.refused {
			t.Errorf("pid %d label %q: err = %v, want refused %v", tc.pid, tc.label, err, tc.refused)
		}
	}
}
