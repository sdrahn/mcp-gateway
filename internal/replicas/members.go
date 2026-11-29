// Package replicas keeps track of the gateway's replicas
// (docs/architecture.md, section 5.12.5, D24): each holds a Lease of its
// own in the gateway's namespace, renewed every few seconds, with the
// address its peers reach it at; a replica whose Lease ran out is gone,
// and the others take over what it held.
package replicas

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/kube"
)

// Labels and annotations of the replicas' Leases.
const (
	ManagedByLabel    = "app.kubernetes.io/managed-by"
	ManagedBy         = "mcp-gateway"
	RoleLabel         = "mcp-gateway.io/role"
	RoleReplica       = "replica"
	AddressAnnotation = "mcp-gateway.io/address"
	// DrainingAnnotation marks the Lease of a replica that is stopping
	// ("true"): it takes no new principals (Owners).
	DrainingAnnotation = "mcp-gateway.io/draining"
	leasePrefix        = "mcp-gateway-replica-"
	// DefaultDuration is how long a replica's Lease lasts unrenewed.
	DefaultDuration = 15 * time.Second
	// goneAfter is how many Durations past its end a Lease of another
	// replica is deleted (refresh): its replica stopped without giving it
	// up (killed, its node lost) or failed to. By then it has long counted
	// as gone (IsLive); the margin covers clocks that differ.
	goneAfter = 4
)

// Member is a replica as its Lease says.
type Member struct {
	Name    string
	Address string
	Expires time.Time
	// Draining is set while the replica stops (DrainingAnnotation).
	Draining bool
}

// Members is this replica's Lease and its view of the others'.
type Members struct {
	Client    *kube.Client
	Namespace string
	// Name is this replica's (its pod's), Address where its peers reach
	// it.
	Name, Address string
	// Duration is how long a Lease lasts unrenewed (DefaultDuration); it
	// is renewed, and the others listed, every third of it.
	Duration time.Duration
	Log      *slog.Logger
	Now      func() time.Time
	// OnChange, if set, is called when a replica came or went (not with
	// the lock held).
	OnChange func()

	// renewing serializes renew: two at once (Run's and Drain's) could
	// store their versions in the wrong order, and leave would then
	// delete with a stale one (#478).
	renewing  sync.Mutex
	mu        sync.Mutex
	rechecked time.Time // recheck's last refresh
	members   map[string]Member
	version   string // of this replica's Lease
	// draining is set once this replica stops (Drain).
	draining bool
	// live are the live replicas' names at the last refresh, for
	// OnChange.
	live []string
}

func (m *Members) duration() time.Duration {
	if m.Duration > 0 {
		return m.Duration
	}
	return DefaultDuration
}

func (m *Members) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Members) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

func (m *Members) leasePath(name string) string {
	return kube.LeasesPath(m.Namespace) + "/" + leasePrefix + name
}

func (m *Members) lease(version string, acquired *kube.MicroTime) kube.Lease {
	now := kube.NewMicroTime(m.now())
	if acquired == nil {
		acquired = now
	}
	annotations := map[string]string{AddressAnnotation: m.Address}
	if m.Draining() {
		annotations[DrainingAnnotation] = "true"
	}
	return kube.Lease{APIVersion: "coordination.k8s.io/v1", Kind: "Lease",
		Metadata: kube.ObjectMeta{Name: leasePrefix + m.Name, Namespace: m.Namespace, ResourceVersion: version,
			Labels:      map[string]string{ManagedByLabel: ManagedBy, RoleLabel: RoleReplica},
			Annotations: annotations},
		Spec: kube.LeaseSpec{HolderIdentity: m.Name, LeaseDurationSeconds: int(m.duration() / time.Second),
			AcquireTime: acquired, RenewTime: now}}
}

// Join takes this replica's Lease and lists the others: at the start,
// before the replica serves.
func (m *Members) Join(ctx context.Context) error {
	if m.Name == "" {
		return fmt.Errorf("replicas: this replica has no name")
	}
	if err := m.renew(ctx); err != nil {
		return fmt.Errorf("replicas: the replica's Lease: %w", err)
	}
	return m.refresh(ctx)
}

// renew writes this replica's Lease: created, or renewed with its
// version (taken again if someone else wrote it meanwhile).
func (m *Members) renew(ctx context.Context) error {
	m.renewing.Lock()
	defer m.renewing.Unlock()
	m.mu.Lock()
	version := m.version
	m.mu.Unlock()
	var out kube.Lease
	if version != "" {
		err := m.Client.Update(ctx, m.leasePath(m.Name), m.lease(version, nil), &out)
		if err == nil {
			m.setVersion(out.Metadata.ResourceVersion)
			return nil
		}
		if !kube.IsConflict(err) && !kube.IsNotFound(err) {
			return err
		}
	}
	var cur kube.Lease
	switch err := m.Client.Get(ctx, m.leasePath(m.Name), &cur); {
	case kube.IsNotFound(err):
		if err := m.Client.Create(ctx, kube.LeasesPath(m.Namespace), m.lease("", nil), &out); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		// A Lease of this name from an earlier run, or written by someone
		// else meanwhile: this replica's now.
		if err := m.Client.Update(ctx, m.leasePath(m.Name), m.lease(cur.Metadata.ResourceVersion, nil), &out); err != nil {
			return err
		}
	}
	m.setVersion(out.Metadata.ResourceVersion)
	return nil
}

func (m *Members) setVersion(v string) {
	m.mu.Lock()
	m.version = v
	m.mu.Unlock()
}

// refresh lists the replicas' Leases.
func (m *Members) refresh(ctx context.Context) error {
	var list kube.LeaseList
	if err := m.Client.List(ctx, kube.LeasesPath(m.Namespace), ManagedByLabel+"="+ManagedBy+","+RoleLabel+"="+RoleReplica, &list); err != nil {
		return err
	}
	members := map[string]Member{}
	var gone []kube.Lease
	stale := m.now().Add(-goneAfter * m.duration())
	for _, l := range list.Items {
		if l.Spec.HolderIdentity == "" || l.Metadata.Name != leasePrefix+l.Spec.HolderIdentity {
			continue
		}
		members[l.Spec.HolderIdentity] = Member{Name: l.Spec.HolderIdentity, Address: l.Metadata.Annotations[AddressAnnotation],
			Expires: l.Spec.Expires(), Draining: l.Metadata.Annotations[DrainingAnnotation] == "true"}
		if l.Spec.HolderIdentity != m.Name && l.Spec.Expires().Before(stale) {
			gone = append(gone, l)
		}
	}
	m.deleteGone(ctx, gone)
	m.mu.Lock()
	m.members = members
	live := m.liveNames()
	changed := !slices.Equal(live, m.live)
	m.live = live
	m.mu.Unlock()
	if m.OnChange != nil && changed {
		m.OnChange()
	}
	return nil
}

// deleteGone deletes the Leases of replicas that are long gone, each with
// the version listed: one renewed meanwhile is kept, and of several
// replicas cleaning up at once, one deletes it.
func (m *Members) deleteGone(ctx context.Context, gone []kube.Lease) {
	for _, l := range gone {
		err := m.Client.DeleteVersion(ctx, m.leasePath(l.Spec.HolderIdentity), l.Metadata.ResourceVersion)
		switch {
		case err == nil:
			m.log().Info("replicas: deleted the Lease of a replica that is gone", "replica", l.Spec.HolderIdentity,
				"expired", l.Spec.Expires())
		case kube.IsNotFound(err), kube.IsConflict(err):
		default:
			m.log().Warn("replicas: deleting the Lease of a replica that is gone failed", "replica", l.Spec.HolderIdentity, "err", err)
		}
	}
}

// recheck lists the replicas' Leases again, unless it did within the last
// second: a peer did not answer as the list says it would (it went, or
// gave a principal up), before the next refresh would see it.
func (m *Members) recheck(ctx context.Context) {
	now := m.now()
	m.mu.Lock()
	recent := now.Sub(m.rechecked) < time.Second
	if !recent {
		m.rechecked = now
	}
	m.mu.Unlock()
	if recent {
		return
	}
	if err := m.refresh(ctx); err != nil && ctx.Err() == nil {
		m.log().Warn("replicas: listing the replicas failed", "err", err)
	}
}

// liveNames returns the live replicas' names, sorted. Caller holds m.mu.
func (m *Members) liveNames() []string {
	now := m.now()
	var out []string
	for name, mb := range m.members {
		if name == m.Name || mb.Expires.After(now) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Run renews this replica's Lease and lists the others until ctx ends,
// then gives the Lease up, so that the others take over at once.
func (m *Members) Run(ctx context.Context) {
	tick := time.NewTicker(m.duration() / 3)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			m.leave()
			return
		case <-tick.C:
		}
		rctx, cancel := context.WithTimeout(ctx, m.duration()/3)
		if err := m.renew(rctx); err != nil && ctx.Err() == nil {
			m.log().Warn("replicas: renewing this replica's Lease failed", "err", err)
		}
		if err := m.refresh(rctx); err != nil && ctx.Err() == nil {
			m.log().Warn("replicas: listing the replicas failed", "err", err)
		}
		cancel()
	}
}

// leave deletes this replica's Lease. If it was written since this
// replica last did (a conflict), it reads it again and deletes it with
// the current version, if it is still this replica's.
func (m *Members) leave() {
	m.renewing.Lock()
	defer m.renewing.Unlock()
	m.mu.Lock()
	version := m.version
	m.mu.Unlock()
	if version == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := m.Client.DeleteVersion(ctx, m.leasePath(m.Name), version)
	if kube.IsConflict(err) {
		var cur kube.Lease
		if err = m.Client.Get(ctx, m.leasePath(m.Name), &cur); err == nil {
			if cur.Spec.HolderIdentity != m.Name {
				return
			}
			err = m.Client.DeleteVersion(ctx, m.leasePath(m.Name), cur.Metadata.ResourceVersion)
		}
	}
	if err != nil && !kube.IsNotFound(err) {
		m.log().Warn("replicas: giving up this replica's Lease failed; the others take over when it runs out", "err", err)
	}
}

// Drain marks this replica's Lease as draining, at once: the others
// send it no new principals (Owners), and it takes none.
func (m *Members) Drain(ctx context.Context) error {
	m.mu.Lock()
	m.draining = true
	m.mu.Unlock()
	return m.renew(ctx)
}

// Draining reports whether this replica is draining.
func (m *Members) Draining() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.draining
}

// Takers returns the other live replicas that take new principals (not
// draining), by name, sorted.
func (m *Members) Takers() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, name := range m.liveNames() {
		if mb, ok := m.members[name]; name != m.Name && ok && !mb.Draining {
			out = append(out, name)
		}
	}
	return out
}

// Live returns the replicas whose Lease has not run out, this one among
// them, by name.
func (m *Members) Live() map[string]Member {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Member{}
	for _, name := range m.liveNames() {
		mb, ok := m.members[name]
		if !ok {
			mb = Member{Name: name, Address: m.Address}
		}
		out[name] = mb
	}
	return out
}

// known reports whether name is among the replicas of the last list,
// live or not (or is this replica).
func (m *Members) known(name string) bool {
	if name == m.Name {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.members[name]
	return ok
}

// IsLive reports whether the replica called name holds its Lease; this
// replica always does.
func (m *Members) IsLive(name string) bool {
	if name == m.Name {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mb, ok := m.members[name]
	return ok && mb.Expires.After(m.now())
}
