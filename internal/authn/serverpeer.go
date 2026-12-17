package authn

import (
	"fmt"

	"github.com/sdrahn/mcp-gateway/internal/lsm"
	"github.com/sdrahn/mcp-gateway/internal/transport"
)

// RefuseServerPeers returns the check of the gateway's local sockets
// where AppArmor confines the servers (D26): a client running in a
// server's profile, or OPA's or the renderer's, is refused (#601).
// SELinux refuses those connections in the kernel, and so does AppArmor
// where it mediates af_unix; SLES 15's kernel does not, and gives no
// SO_PEERSEC either: the label is then the peer process's own, through
// processLabel (lsm.ProcessAppArmorLabel). A peer whose label cannot be
// read is refused.
func RefuseServerPeers(processLabel func(pid int, uid uint32) (string, error)) func(transport.PeerCred) error {
	return func(p transport.PeerCred) error {
		label := p.Label
		if label == "" {
			var err error
			if label, err = processLabel(int(p.PID), p.UID); err != nil {
				return fmt.Errorf("the AppArmor label of the client: %w", err)
			}
		}
		if lsm.ServerAppArmorLabel(label) {
			return fmt.Errorf("the client runs in a server's AppArmor profile (%s): servers may not connect to the gateway", label)
		}
		return nil
	}
}
