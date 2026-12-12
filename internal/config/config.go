// Package config loads the gateway configuration and the backend registry.
//
// See docs/architecture.md, sections 5.1, 5.5 and 5.7.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/sdrahn/mcp-gateway/internal/egress"
	"github.com/sdrahn/mcp-gateway/internal/landlock"
	"github.com/sdrahn/mcp-gateway/internal/version"
)

// Default paths. Vendor files live below /usr (read-only, owned by
// packages), administrator files below /etc; see Resolve and LoadBackends.
const (
	DefaultConfigPath       = "/etc/mcp-gateway/gateway.yaml"
	DefaultVendorConfigPath = "/usr/etc/mcp-gateway/gateway.yaml"
	DefaultServersDir       = "/etc/mcp-gateway/servers.d"
	DefaultVendorServersDir = "/usr/share/mcp-gateway/servers.d"
	DefaultSocket           = "/run/mcp-gateway/mcp.sock"
	DefaultOPASocket        = "/run/mcp-gateway/opa.sock"
	DefaultStateDir         = "/var/lib/mcp-gateway"
	DefaultControl          = "/run/mcp-gateway/control.sock"
	// DefaultCredentialsDir holds backend secrets named by bare credential
	// entries; readable by root only (systemd reads them, not the gateway).
	DefaultCredentialsDir = "/etc/mcp-gateway/credentials"
)

// Version is the version of the configuration formats this gateway reads:
// gateway.yaml and server definitions. A file without a version is read
// as this version; a file of another version is refused. Compatible
// changes (new keys) keep the version; a key that goes away is deprecated
// first (see deprecation) and removed a minor release later
// (docs/architecture.md, decision D10).
const Version = 1

// Gateway is the main configuration file.
type Gateway struct {
	// Version of the file's format (Version).
	Version int `yaml:"version"`
	// Deployment is "host" (the default: systemd, SELinux, local
	// clients) or "container" (in a container or a Kubernetes pod:
	// remote principals and servers that speak HTTP only; see
	// deployment.go and docs/architecture.md, section 5.12).
	Deployment string `yaml:"deployment"`
	// Socket is the unix socket local clients connect to (none in
	// container mode).
	Socket string `yaml:"socket"`
	// SocketGroup, if set, owns the socket (mode 0660).
	SocketGroup string `yaml:"socket_group"`
	// HTTP configures the remote Streamable HTTP transport. Disabled when
	// Listen is empty.
	HTTP HTTP `yaml:"http"`
	// ServersDir holds the administrator's backend definitions, one per
	// *.yaml file; VendorServersDir those installed by packages. A file in
	// ServersDir overrides the vendor file of the same name, and an empty
	// file (or a symlink to /dev/null) masks it.
	ServersDir       string `yaml:"servers_dir"`
	VendorServersDir string `yaml:"vendor_servers_dir"`
	StateDir         string `yaml:"state_dir"`
	Policy           Policy `yaml:"policy"`
	// Supervisor configures how backend instances are started.
	Supervisor Supervisor `yaml:"supervisor"`
	// ApprovalTimeout bounds how long a call waits for a human decision.
	ApprovalTimeout time.Duration `yaml:"approval_timeout"`
	// Approvals configures URL and out-of-band approvals.
	Approvals Approvals `yaml:"approvals"`
	// Audit configures the audit trail.
	Audit Audit `yaml:"audit"`
	// Notifications configures the push channels for approvals.
	Notifications Notifications `yaml:"notifications"`
	// Metrics configures the metrics listener.
	Metrics Metrics `yaml:"metrics"`
	// Limits bound sessions and instances (decision D14).
	Limits Limits `yaml:"limits"`
	// SignIn configures signing principals in to servers (sign_in).
	SignIn SignInSettings `yaml:"sign_in"`
	// Pseudonymize configures the pseudonym vaults.
	Pseudonymize Pseudonymize `yaml:"pseudonymize"`
	// Tasks configures the tasks the gateway offers agents (D20).
	Tasks Tasks `yaml:"tasks"`
	// Idempotency configures the keys that let a client send a
	// tools/call again without it running twice.
	Idempotency Idempotency `yaml:"idempotency"`
	// Replication configures the shared store of several replicas
	// (container mode; replication.go).
	Replication Replication `yaml:"replication"`
	// ServerDiscovery configures servers discovered from the cluster's
	// Services (container mode; discovery.go).
	ServerDiscovery ServerDiscovery `yaml:"server_discovery"`
	// Agents configures how the gateway speaks to agents.
	Agents Agents `yaml:"agents"`
	// Servers holds what applies to all servers (ports.go).
	Servers Servers `yaml:"servers"`

	// Warnings are the deprecated keys the file uses (see deprecation).
	Warnings []string `yaml:"-"`
	// DropIns are the drop-ins read over the file (DefaultDropInDir).
	DropIns []string `yaml:"-"`
}

// SignInSettings configure principals' sign-ins to servers defined with
// url and sign_in (docs/architecture.md, section 5.7.3).
type SignInSettings struct {
	// Timeout bounds how long a sign-in may take, from the link to the
	// callback (default 10 min).
	Timeout time.Duration `yaml:"timeout"`
}

// DefaultSignInTimeout is SignInSettings.Timeout's default.
const DefaultSignInTimeout = 10 * time.Minute

// Limits bound how many sessions and backend instances a principal, and
// the gateway as a whole, may have (docs/architecture.md, decision D14).
type Limits struct {
	// SessionsPerPrincipal limits a principal's open sessions (local and
	// HTTP together). At the limit, the principal's longest-idle HTTP
	// session makes room; without one, a new session is refused.
	SessionsPerPrincipal int `yaml:"sessions_per_principal"`
	// InstancesPerPrincipal limits a principal's running instances. At the
	// limit, the longest-idle instance no session uses makes room;
	// without one, the call needing a new instance fails.
	InstancesPerPrincipal int `yaml:"instances_per_principal"`
	// Instances limits the running instances of all principals; 0 (the
	// default) means no limit. Discovery instances do not count.
	Instances int `yaml:"instances"`
	// RequestsPerPrincipal limits the requests of agents of MCP
	// 2026-07-28 one principal has in flight (subscription streams
	// aside); more are refused.
	RequestsPerPrincipal int `yaml:"requests_per_principal"`
	// StreamsPerPrincipal limits the subscription streams
	// (subscriptions/listen) one principal has open; more are refused.
	StreamsPerPrincipal int `yaml:"streams_per_principal"`
	// TasksPerPrincipal limits the tasks (running, or done and kept)
	// one principal has; more are refused.
	TasksPerPrincipal int `yaml:"tasks_per_principal"`
	// ContextsPerPrincipal limits the contexts (servers with contexts,
	// D22) one principal has open; more are refused.
	ContextsPerPrincipal int `yaml:"contexts_per_principal"`
}

// Tasks configures the tasks the gateway offers agents for tools/call
// (docs/architecture.md, decision D20): the call runs whatever happens
// to the agent's connection and token, and the gateway keeps its result.
type Tasks struct {
	// Retention keeps a task's result this long after its call ended.
	Retention time.Duration `yaml:"retention"`
	// MaxResultBytes bounds a kept result; a larger one fails the task.
	MaxResultBytes int `yaml:"max_result_bytes"`
}

// Idempotency configures idempotency keys of tools/call (a client's key
// in the call's _meta): the outcome of a call with a key is kept this
// long, and the same call sent again with the key is answered from it.
type Idempotency struct {
	// Window keeps a call's outcome this long after it ended.
	Window time.Duration `yaml:"window"`
}

// Pseudonymize configures the pseudonym vaults (obligation
// "pseudonymize").
type Pseudonymize struct {
	// VaultIdle drops the vault of a principal and endpoint (agents of
	// MCP 2026-07-28, which have no session) this long after its last
	// request: its pseudonyms no longer resolve.
	VaultIdle time.Duration `yaml:"vault_idle"`
}

// Agents configures how the gateway speaks to agents (MCP clients).
type Agents struct {
	// MaxVersion maps a client name (clientInfo.name, case-insensitive)
	// to the newest MCP version the gateway speaks with it: a client
	// capped below 2026-07-28 is answered as by a gateway without it and
	// uses the initialize handshake. Unset, DefaultMaxVersion applies;
	// an empty map caps no client. The name is self-asserted: it chooses
	// the protocol, never what is allowed.
	MaxVersion map[string]string `yaml:"max_version"`
	// NoRequestTimeout names clients (clientInfo.name, case-insensitive)
	// that have no request timeout of their own: on MCP 2026-07-28 a
	// round of an approval or a sign-in waits for them until it is
	// decided (up to approval_timeout, sign_in.timeout) instead of
	// approvals.retry_wait, so that clients that give up after a few
	// rounds that ask for nothing (mcp-go 1.1) wait as long as with the
	// handshake. Unset, DefaultNoRequestTimeout applies; [] names none.
	NoRequestTimeout []string `yaml:"no_request_timeout"`
}

// DefaultNoRequestTimeout is Agents.NoRequestTimeout's default.
func DefaultNoRequestTimeout() []string { return []string{"kit"} }

// AgentVersions are the MCP versions the gateway speaks with agents,
// oldest first.
var AgentVersions = []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"}

// DefaultMaxVersion is Agents.MaxVersion's default: mcp-go 1.1 (Kit)
// gives up on a call after three answers in a row that ask for nothing,
// so approvals that take longer end for it on 2026-07-28; with the
// handshake, a call waits up to approval_timeout. It also uses tasks
// only at 2025-11-25 (mcp-go 1.1 lacks the tasks extension of
// 2026-07-28), so the cap stays until mcp-go implements it.
func DefaultMaxVersion() map[string]string {
	return map[string]string{"kit": "2025-11-25"}
}

// Metrics configures where the metrics (Prometheus text format) can be
// read besides the control socket (GET /v1/metrics, root only).
type Metrics struct {
	// Listen is a host:port for plain HTTP (GET /metrics), without
	// authentication: anyone who can reach it reads the counts. Empty
	// (the default) disables it; prefer a loopback address.
	Listen string `yaml:"listen"`
}

// Notifications configures how approvers learn about pending approvals
// besides the inbox (docs/architecture.md, section 5.6.3). Desktop
// notifications need no configuration: mcp-gateway-notify follows the
// control API.
type Notifications struct {
	Email Email `yaml:"email"`
}

// Email configures e-mail notifications; enabled when SMTP is set.
type Email struct {
	// SMTP is the mail server, host:port (e.g. localhost:25).
	SMTP string `yaml:"smtp"`
	From string `yaml:"from"`
	// To is the address template for an approver's local account name,
	// "{user}" (local delivery by the MTA) or e.g. "{user}@example.com".
	To string `yaml:"to"`
	// StartTLS is "auto" (use it if offered), "always" or "never". The
	// default is "always" for a mail server on another host, "auto" on
	// the local one: approval mail names calls and arguments.
	StartTLS string `yaml:"starttls"`
	// Username and PasswordFile authenticate (PLAIN, over TLS or to
	// localhost). The password file is read at start (e.g. from systemd's
	// $CREDENTIALS_DIRECTORY via LoadCredential=).
	Username     string `yaml:"username"`
	PasswordFile string `yaml:"password_file"`
	// IncludeArgs puts the call's arguments into the mail; off by
	// default, since mail may leave the host.
	IncludeArgs bool `yaml:"include_args"`
}

// Audit configures the audit trail (docs/architecture.md, section 5.9).
type Audit struct {
	// Kernel is "auto" (send security-relevant events to the kernel audit
	// subsystem if possible), "on" (fail to start if not possible) or
	// "off".
	Kernel string `yaml:"kernel"`
}

// Approvals configures the control API and approval channels
// (docs/architecture.md, section 5.6).
type Approvals struct {
	// ControlSocket serves the control API (approvals, grants) to local
	// users, identified by peer credentials; e.g. the Cockpit page. "-"
	// disables it, and with it the url and oob channels.
	ControlSocket string `yaml:"control_socket"`
	// URLTemplate is the approval page URL, with "{id}" for the approval
	// id, sent to clients in URL-mode elicitations. Empty disables the url
	// channel.
	URLTemplate string `yaml:"url_template"`
	// SelfNeedsPassword makes a decision over the control socket that
	// only the approver rule "self" allows ask for the user's password
	// (polkit): every process of the user, the user's agent too, may use
	// the socket (roadmap step 40). Default true; false decides as 1.10
	// did.
	SelfNeedsPassword *bool `yaml:"self_needs_password"`
	// ProgressInterval is how often a call waiting for approval reports
	// progress to the client, when the client asked for progress (MCP
	// clients may give up on requests that report nothing; the TypeScript
	// SDK does after 60 s).
	ProgressInterval time.Duration `yaml:"progress_interval"`
	// RetryWait is how long a retry of an agent of MCP 2026-07-28 waits
	// for an approval or a sign-in before it is answered to retry again
	// (below the clients' request timeouts).
	RetryWait time.Duration `yaml:"retry_wait"`
	// NoWait names clients (clientInfo.name, case-insensitive; "*" for
	// all) whose out-of-band approvals are not waited for: the call is
	// answered at once with a tool error naming the approval and how to
	// decide it, and the agent's next attempt finds the decision. For
	// agents that show nothing while a call waits. Unset,
	// DefaultNoWait applies; [] names none.
	NoWait []string `yaml:"no_wait"`
	// Page is the gateway's own approval page on its HTTP listener,
	// signed in with the identity provider (roadmap step 39 stage C).
	Page ApprovalPage `yaml:"page"`
	// Webhooks post each new pending approval to receivers (chat bots,
	// ticket systems, an inbox for many gateways) and take their
	// decisions on a signed callback (roadmap step 39 stage E).
	Webhooks []Webhook `yaml:"webhooks"`
}

// Webhook is a receiver of pending approvals. Posts and callbacks are
// signed with its secret (HMAC-SHA256 over a timestamp and the body);
// callbacks come to <origin of http.audience>/approvals/webhook/<name>.
type Webhook struct {
	// Name identifies the webhook in its callback URL and the audit.
	Name string `yaml:"name"`
	// URL is where the approvals are posted (https, or http to localhost).
	URL string `yaml:"url"`
	// SecretFile holds the shared secret (at least 32 characters), read at
	// start.
	SecretFile string `yaml:"secret_file"`
	// IncludeArgs puts the call's arguments into the posts; off by
	// default, since they leave the host.
	IncludeArgs bool `yaml:"include_args"`
	// Servers, if set, limits the posts to these servers' approvals.
	Servers []string `yaml:"servers"`
	// LocalAccounts lets callbacks name local accounts (user:<name>);
	// off, they name remote approvers only (remote-user:<subject>).
	LocalAccounts bool `yaml:"local_accounts"`
}

// ExposedSecret reports how a secret file (approvals.page's client
// secret, a webhook's) is exposed: "" when others may not read or change
// it, else its mode. The file is stat'ed, not read.
func ExposedSecret(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o006 != 0 {
		return fmt.Sprintf("%04o", fi.Mode().Perm()), nil
	}
	return "", nil
}

// MinWebhookSecret is the shortest secret a webhook takes.
const MinWebhookSecret = 32

var webhookName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ApprovalPage configures the gateway's approval page: approvers sign in
// with the identity provider of http.issuer (OpenID Connect,
// authorization code with PKCE) as a client registered there. Without
// ClientID there is no page.
type ApprovalPage struct {
	// ClientID is the gateway's client at the identity provider, with
	// <origin of http.audience>/approvals/callback as redirect URI.
	ClientID string `yaml:"client_id"`
	// ClientSecretFile holds the client's secret, for a confidential
	// client (client_secret_basic); empty: a public client (PKCE only).
	ClientSecretFile string `yaml:"client_secret_file"`
	// Scopes are asked for besides openid.
	Scopes []string `yaml:"scopes"`
	// DeviceClientID is the client the command line signs in as, on
	// another host, with the device flow (mcp-gateway-admin approvals
	// --gateway): a public client of the same identity provider with the
	// device authorization grant. Empty: no approval API for it.
	DeviceClientID string `yaml:"device_client_id"`
	// SessionTTL is how long a sign-in on the page lasts.
	SessionTTL time.Duration `yaml:"session_ttl"`
}

// DefaultPageSessionTTL is approvals.page.session_ttl's default.
const DefaultPageSessionTTL = time.Hour

// CockpitPage is where the gateway's Cockpit page is installed
// (mcp-gateway-cockpit). SLES 15 has no Cockpit: texts that point
// approvers at it do so only where it is there.
const CockpitPage = "/usr/share/cockpit/mcp-gateway"

// PageEnabled reports whether the gateway serves its approval page.
func (g *Gateway) PageEnabled() bool { return g.Approvals.Page.ClientID != "" }

// PageOrigin is the origin of the gateway's public MCP URL
// (http.audience), where the approval page is served; "" if unknown.
func (g *Gateway) PageOrigin() string {
	u, err := url.Parse(g.HTTP.Audience)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// ApprovalURLTemplate is the approval page URL in force: url_template,
// else the gateway's own page when it is set up
// (<origin>/approvals/{id}), else "".
func (g *Gateway) ApprovalURLTemplate() string {
	if g.Approvals.URLTemplate != "" || !g.PageEnabled() || g.PageOrigin() == "" {
		return g.Approvals.URLTemplate
	}
	return g.PageOrigin() + "/approvals/{id}"
}

// DefaultNoWait is Approvals.NoWait's default: Kit, which shows nothing
// while a call waits.
func DefaultNoWait() []string { return []string{"kit"} }

// Supervisor configures backend instance launching.
type Supervisor struct {
	// Mode is "systemd" (transient units, confined; the default) or "exec"
	// (plain child processes, unconfined; development only).
	Mode string `yaml:"mode"`
	// SELinux is "auto" (use SELinuxContext= when SELinux is enabled),
	// "on" or "off".
	SELinux string `yaml:"selinux"`
	// IdleTimeout stops an instance this long after its last session
	// ended.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// StartTimeout is how long a new instance may take to answer MCP's
	// initialize (or server/discover) before its start fails: raise it
	// on small hosts, where interpreters start slowly.
	StartTimeout time.Duration `yaml:"start_timeout"`
	// WarmUp starts the shared discovery instances at start (and those of
	// servers a reload adds or changes) and fills their lists, so that
	// the first listing does not wait for them: for small hosts.
	WarmUp bool `yaml:"warm_up"`
	// MCSRange is the category range ("cN.cM") backend instances get
	// their category pairs from. Keep it disjoint from libvirt's
	// (/usr/share/mcp-gateway/mcs drop-ins confine libvirt to c0.c767).
	MCSRange string `yaml:"mcs_range"`
	// MCSAvoid is "auto" (skip pairs held by running containers and
	// virtual machines, and replace an instance whose pair one of them
	// takes later) or "off".
	MCSAvoid string `yaml:"mcs_avoid"`
	// AllowUnconfinedPrivileged lets privileged servers start on a host
	// with AppArmor whose gateway profiles are not loaded
	// (mcp-gateway-apparmor not installed), where no security module
	// confines them: they run as root in systemd's sandbox only (D26,
	// #523). Hosts with SELinux, also turned off, are not affected.
	AllowUnconfinedPrivileged bool `yaml:"allow_unconfined_privileged"`
	// Kubernetes configures the Kubernetes launcher (mode: kubernetes,
	// container mode only; kubernetes.go).
	Kubernetes Kubernetes `yaml:"kubernetes"`
}

// MCSCategories returns the bounds of MCSRange.
func (s Supervisor) MCSCategories() (lo, hi int, err error) {
	if _, err := fmt.Sscanf(s.MCSRange, "c%d.c%d", &lo, &hi); err != nil ||
		fmt.Sprintf("c%d.c%d", lo, hi) != s.MCSRange {
		return 0, 0, fmt.Errorf("supervisor.mcs_range: want cN.cM, got %q", s.MCSRange)
	}
	if lo < 0 || hi > MaxCategory || hi-lo+1 < MinMCSCategories {
		return 0, 0, fmt.Errorf("supervisor.mcs_range: %q must lie within c0.c%d and span at least %d categories",
			s.MCSRange, MaxCategory, MinMCSCategories)
	}
	return lo, hi, nil
}

// HTTP configures the remote transport (MCP Streamable HTTP with OAuth
// bearer tokens; docs/architecture.md, sections 5.1, 5.2 and 7.2).
type HTTP struct {
	Listen   string `yaml:"listen"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// Issuer and Audience are used to validate bearer tokens. Audience is
	// the gateway's public MCP URL (RFC 8707 resource indicator), e.g.
	// https://gw.example.com:8443/mcp.
	Issuer   string `yaml:"issuer"`
	Audience string `yaml:"audience"`
	// JWKSURL overrides the key set URL found by OIDC discovery at
	// <issuer>/.well-known/openid-configuration.
	JWKSURL string `yaml:"jwks_url"`
	// GroupsClaim names the token claim holding the principal's groups.
	GroupsClaim string `yaml:"groups_claim"`
	// LocalUserClaim, if set, names a claim whose value is looked up as a
	// local account; if it exists, the principal runs as that account
	// (decision D1). Otherwise backends run as a dynamic user. A token
	// naming root or a system account (outside UID_MIN..UID_MAX of
	// login.defs) is refused.
	LocalUserClaim string `yaml:"local_user_claim"`
	// Scopes that every token must carry (space-separated "scope" claim).
	Scopes []string `yaml:"scopes"`
	// AllowedOrigins lists the Origin header values accepted from browser
	// clients; requests with any other Origin are refused (DNS rebinding
	// protection). Requests without Origin are accepted.
	AllowedOrigins []string `yaml:"allowed_origins"`
	// SessionIdleTimeout closes MCP sessions without traffic.
	SessionIdleTimeout time.Duration `yaml:"session_idle_timeout"`
	// MaxConnections bounds the listener's open connections; more wait
	// to be accepted.
	MaxConnections int `yaml:"max_connections"`
	// ListTTL is how long agents of MCP 2026-07-28 may consider a list
	// fresh (ttlMs), on every transport.
	ListTTL time.Duration `yaml:"list_ttl"`
	// ClientCAFile holds the CA certificates (PEM) that client
	// certificates must chain to (mTLS).
	ClientCAFile string `yaml:"client_ca_file"`
	// ClientAuth is "none", "optional" (verify a client certificate if
	// one is presented) or "required". Default: "optional" with a
	// client_ca_file, else "none".
	ClientAuth string `yaml:"client_auth"`
	// RequireBoundTokens refuses bearer tokens that are not bound to the
	// client certificate (RFC 8705 cnf/x5t#S256).
	RequireBoundTokens bool `yaml:"require_bound_tokens"`
	// Issuers are further identity providers whose access tokens the
	// listener accepts, besides Issuer (a cluster's ServiceAccount tokens
	// next to the organization's identity provider; issuers.go). Without
	// Issuer, the first of them is the one people sign in with.
	Issuers []Issuer `yaml:"issuers"`
}

// Policy configures the connection to the policy decision point.
type Policy struct {
	OPASocket string        `yaml:"opa_socket"`
	Timeout   time.Duration `yaml:"timeout"`
	// WatchInterval is how often the gateway checks whether OPA loaded a
	// changed policy, to tell clients to list tools etc. again.
	WatchInterval time.Duration `yaml:"watch_interval"`
	// StatusListen, if set, is a loopback host:port where the gateway
	// takes OPA's status reports (OPA's status plugin, POST /status):
	// OPA sends one whenever it activates a bundle from a bundle server,
	// and the gateway checks the policy at once instead of at the next
	// WatchInterval (docs/architecture.md, roadmap step 45).
	StatusListen string `yaml:"status_listen"`
}

// Backend is one MCP server definition from the registry.
type Backend struct {
	// Version of the file's format (Version).
	Version int      `yaml:"version"`
	Name    string   `yaml:"name"`
	Command []string `yaml:"command"`
	// URL is the endpoint of a server that speaks Streamable HTTP,
	// instead of Command: its instances run HTTPConnector, which the
	// defaults put in Command, with the server's address the only one
	// they may reach.
	URL string `yaml:"url"`
	// Headers are sent with each request to URL; ${CREDENTIAL:name} in a
	// value is the credential name (Credentials), which only the
	// connector reads.
	Headers map[string]string `yaml:"headers"`
	// Proxy is an HTTP proxy (http://host:port, or https://) for an
	// https URL: the connector tunnels through it (CONNECT; TLS still
	// ends at the server), and the instances may reach the proxy's
	// addresses only. No proxy is taken from the environment.
	Proxy string `yaml:"proxy"`
	// ProxyHeaders are sent to Proxy with each CONNECT (for example
	// Proxy-Authorization), with ${CREDENTIAL:name} as in Headers.
	ProxyHeaders map[string]string `yaml:"proxy_headers"`
	// Image, Resources, NodeSelector and Tolerations describe the pod an
	// instance runs in with the Kubernetes launcher (pod.go;
	// docs/architecture.md, section 5.12.3).
	Image        string            `yaml:"image"`
	Resources    *Resources        `yaml:"resources"`
	NodeSelector map[string]string `yaml:"node_selector"`
	Tolerations  []Toleration      `yaml:"tolerations"`
	// CAFile holds CA certificates (PEM) an https URL's certificate may
	// chain to besides the system's: a server whose certificate a
	// private CA signed (a cluster's or a mesh's).
	CAFile string `yaml:"ca_file"`
	// SignIn, with URL, has each principal sign in to the server with
	// their own account there (OAuth 2.1 with PKCE; docs/architecture.md,
	// section 5.7.3).
	SignIn *SignIn `yaml:"sign_in"`
	// Confinement names, per security module, what confines the server's
	// instances (D26): its SELinux domain and its AppArmor profile.
	Confinement Confinement `yaml:"confinement"`
	// SELinuxType is the SELinux domain in force: confinement.selinux,
	// or its default. As a key, selinux_type is deprecated since 2.2
	// (confinement.selinux); a definition may not set both.
	SELinuxType string    `yaml:"selinux_type,omitempty"`
	Isolation   Isolation `yaml:"isolation"`
	// Contexts, with isolation: session, offers modern agents contexts
	// of their own (docs/architecture.md, decision D22): the tools
	// gateway_new_context and gateway_end_context, and an argument
	// gateway_context on the server's tools that runs a call in the
	// context's own instance.
	Contexts bool `yaml:"contexts"`
	Network  bool `yaml:"network"`
	// NetworkView, without network, is what the instance sees of the
	// network: "none" (a private network namespace) or "host" (the
	// host's interfaces, routes and sockets, read through netlink, with
	// no IP traffic: AF_UNIX and AF_NETLINK only, IPAddressDeny=any).
	NetworkView string `yaml:"network_view"`
	// Requires are paths that must exist for a principal before the
	// server is offered to it (${HOME}, ${USER} and ${UID} are the
	// principal's), such as the user's Podman socket: where one does not
	// exist, the server is left out of the principal's lists and its
	// calls are refused, and no instance is started. The gateway looks as
	// its own account, which sees no home directory (so a path there is
	// refused) and /run/user read-only: a path below a directory it
	// cannot enter counts as present.
	Requires []string `yaml:"requires"`
	RunAs    string   `yaml:"run_as"`
	// Discovery is "shared" (tool, prompt and resource template lists
	// come from a gateway-owned instance without any user's identity and
	// are cached, so listing does not start instances for every user) or
	// "instance" (lists come from the principal's own instance, for
	// servers whose lists depend on the user).
	Discovery string            `yaml:"discovery"`
	Env       map[string]string `yaml:"env"`
	// Credentials are secrets handed to the backend by systemd
	// (LoadCredential=): "name" reads DefaultCredentialsDir/name,
	// "name:/path" reads /path. The backend finds each as
	// $CREDENTIALS_DIRECTORY/name; the gateway itself never reads them.
	Credentials []string `yaml:"credentials"`
	Sandbox     Sandbox  `yaml:"sandbox"`
	// Privileged runs the backend with the rights of a root system
	// service instead of the sandbox, for servers that change the system
	// as a whole (package installation). Only the administrator's
	// directory may define one, and only with run_as: root.
	Privileged bool `yaml:"privileged"`
	// ToolNotes are the administrator's notes on tools, by tool name,
	// appended to the tools' descriptions (what an upstream server's
	// schema does not say, such as an argument's format).
	ToolNotes map[string]string `yaml:"tool_notes"`
	// Landlock, if set, restricts each instance to these trees and ports
	// (and landlock.Base) with the Landlock LSM, a second wall behind the
	// domain and the sandbox: the instance starts through mcp-landlock
	// (roadmap step 30). ${HOME}, ${USER} and ${UID} are expanded per
	// instance.
	Landlock *landlock.Rules `yaml:"landlock"`

	// PublicOnly, set by the gateway for a sign-in helper bound for a host
	// from a server's metadata, refuses addresses of the local network
	// for URL (egress.Public).
	PublicOnly bool `yaml:"-"`

	// Discovered, set for a server discovered from a Service
	// (server_discovery; internal/discovery), names that Service; nil for
	// a server file's.
	Discovered *Discovered `yaml:"-"`

	// Warnings are the deprecated keys the file uses (see deprecation).
	Warnings []string `yaml:"-"`
}

// Discovered names the Service a discovered server comes from.
type Discovered struct {
	Namespace string `json:"namespace"`
	Service   string `json:"service"`
}

// SignIn configures how principals sign in to a server defined with url.
type SignIn struct {
	// Scopes to ask for; default: those the server's metadata lists.
	Scopes []string `yaml:"scopes"`
	// ClientID is the client registered with the authorization server
	// for the gateway's redirect URI; without it, the gateway uses a
	// client ID metadata document or registers dynamically.
	ClientID string `yaml:"client_id"`
	// ClientSecret names the credential (in credentials) holding the
	// client's secret, for a confidential client.
	ClientSecret string `yaml:"client_secret"`
	// PrivateHosts are hosts of the authorization server that may resolve
	// to addresses of the local network (private, loopback, link-local):
	// the sign-in helper reaches other hosts the server's metadata names
	// only at public addresses, so that a server cannot point it at the
	// gateway's network. The server's own host (url) is always allowed.
	PrivateHosts []string `yaml:"private_hosts"`
}

// SignInCredential is the credential name of a principal's access token
// in instances of a server with sign_in.
const SignInCredential = "sign-in"

// Credential is a parsed credentials entry.
type Credential struct {
	Name string
	Path string
}

var credentialName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

// ParseCredentials parses b.Credentials.
func (b *Backend) ParseCredentials() ([]Credential, error) {
	out := make([]Credential, 0, len(b.Credentials))
	seen := map[string]bool{}
	for _, e := range b.Credentials {
		name, path, hasPath := strings.Cut(e, ":")
		if !hasPath {
			path = filepath.Join(DefaultCredentialsDir, name)
		}
		if !credentialName.MatchString(name) {
			return nil, fmt.Errorf("credentials: invalid name %q", name)
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, fmt.Errorf("credentials: %s: path must be absolute and clean, got %q", name, path)
		}
		if seen[name] {
			return nil, fmt.Errorf("credentials: duplicate name %q", name)
		}
		seen[name] = true
		out = append(out, Credential{Name: name, Path: path})
	}
	return out, nil
}

// Isolation selects how backend instances are shared.
type Isolation string

const (
	// IsolationPrincipal runs one instance per (principal, backend).
	IsolationPrincipal Isolation = "principal"
	// IsolationSession runs one instance per client session.
	IsolationSession Isolation = "session"
	// IsolationContext is an instance of a modern agent's context
	// (Backend.Contexts, D22); not a value of the setting.
	IsolationContext Isolation = "context"
)

// Discovery modes (Backend.Discovery).
const (
	DiscoveryShared   = "shared"
	DiscoveryInstance = "instance"
)

// Network views (Backend.NetworkView).
const (
	NetworkViewNone = "none"
	NetworkViewHost = "host"
)

// Sandbox holds per-backend relaxations of the default systemd sandbox.
type Sandbox struct {
	// ProtectHome is "yes", "read-only" or "read-write" (i.e. no
	// protection); default "read-only".
	ProtectHome string `yaml:"protect_home"`
	// ReadWritePaths are existing absolute paths the instance may write
	// despite ProtectSystem=strict (systemd ReadWritePaths=).
	ReadWritePaths []string `yaml:"read_write_paths"`
	// StateDirectory is a directory below /var/lib that systemd creates
	// for the instance, owned by its user and writable (StateDirectory=).
	StateDirectory string `yaml:"state_directory"`
	// Capabilities are Linux capabilities (CAP_SYS_ADMIN, ...) the
	// instance keeps, in its bounding and ambient sets, for a server that
	// needs one right but no more: the rest of the sandbox stays.
	// Only the administrator's directory may define a server with
	// capabilities, as a privileged one.
	Capabilities []string `yaml:"capabilities"`
	// ReadDevices are device classes the instance may open for reading
	// only, as /proc/devices names them with their type ("block-sd",
	// "block-blkext" for NVMe namespaces): the instance gets the host's
	// /dev (no PrivateDevices=) with a device cgroup that allows those, read
	// only, and the standard pseudo devices (DevicePolicy=closed,
	// DeviceAllow=CLASS r). Only the administrator's directory may define
	// a server with it, as one with capabilities.
	ReadDevices []string `yaml:"read_devices"`
}

// deviceClass is a device class as systemd's DeviceAllow= names one:
// block- or char- and a driver name from /proc/devices.
var deviceClass = regexp.MustCompile(`^(block|char)-[a-z0-9][a-z0-9_-]{0,31}$`)

// stateDirectory is a relative path of plain names, as StateDirectory=
// takes it.
var stateDirectory = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)

// gatewayPaths may not be made writable for instances, nor any directory
// containing one of them: the gateway's configuration, policy, secrets,
// state and sockets.
var gatewayPaths = []string{
	"/etc/mcp-gateway", "/usr/etc/mcp-gateway", "/usr/share/mcp-gateway",
	DefaultStateDir, "/run/mcp-gateway",
}

// validate checks the sandbox relaxations.
func (s *Sandbox) validate() error {
	if err := s.validateCapabilities(); err != nil {
		return err
	}
	for i, d := range s.ReadDevices {
		if !deviceClass.MatchString(d) {
			return fmt.Errorf("sandbox.read_devices: %q is not a device class such as block-sd or block-blkext (/proc/devices)", d)
		}
		if slices.Contains(s.ReadDevices[:i], d) {
			return fmt.Errorf("sandbox.read_devices: %s is named twice", d)
		}
	}
	switch s.ProtectHome {
	case "yes", "read-only", "read-write":
	default:
		return fmt.Errorf("sandbox.protect_home: unknown value %q", s.ProtectHome)
	}
	for _, p := range s.ReadWritePaths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("sandbox.read_write_paths: %q must be absolute and clean", p)
		}
		for _, g := range gatewayPaths {
			if within(p, g) || within(g, p) {
				return fmt.Errorf("sandbox.read_write_paths: %q would make the gateway's %s writable", p, g)
			}
		}
	}
	if d := s.StateDirectory; d != "" {
		if !stateDirectory.MatchString(d) || strings.Contains(d, "..") {
			return fmt.Errorf("sandbox.state_directory: %q must be a relative path of plain names, e.g. %q", d, "my-server")
		}
		if within(filepath.Join("/var/lib", d), DefaultStateDir) {
			return fmt.Errorf("sandbox.state_directory: %q is the gateway's own state directory", d)
		}
	}
	return nil
}

// within reports whether path is dir or below it.
func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// Defaults applied to empty fields.
const (
	DefaultPolicyTimeout         = 250 * time.Millisecond
	DefaultApprovalTimeout       = 120 * time.Second
	DefaultProgressInterval      = 15 * time.Second
	DefaultRetryWait             = 25 * time.Second
	DefaultIdleTimeout           = 15 * time.Minute
	DefaultStartTimeout          = 30 * time.Second
	DefaultSessionsPerPrincipal  = 64
	DefaultInstancesPerPrincipal = 32
	DefaultRequestsPerPrincipal  = 64
	DefaultStreamsPerPrincipal   = 16
	DefaultVaultIdle             = time.Hour
	DefaultTasksPerPrincipal     = 32
	DefaultContextsPerPrincipal  = 8
	DefaultTaskRetention         = time.Hour
	DefaultTaskMaxResultBytes    = 4 << 20
	DefaultIdempotencyWindow     = 10 * time.Minute
	// DefaultMCSRange is the upper quarter of the targeted policy's
	// categories; libvirt is confined to the rest by the shipped drop-ins.
	DefaultMCSRange        = "c768.c1023"
	MaxCategory            = 1023
	MinMCSCategories       = 8
	DefaultWatchInterval   = 10 * time.Second
	DefaultHTTPSessionIdle = 30 * time.Minute
	// DefaultHTTPMaxConnections is http.max_connections' default.
	DefaultHTTPMaxConnections = 1024
	DefaultListTTL            = time.Minute
	DefaultGroupsClaim        = "groups"
	DefaultSELinuxType        = "mcpsrv_generic_t"
	// MaxToolNote bounds a tool note: it goes into every tools/list.
	MaxToolNote = 500
	// HTTPSELinuxType and HTTPRunAs are the defaults of a server defined
	// with url: the connector's domain, and a throwaway user (it needs
	// nobody's files).
	HTTPSELinuxType    = "mcpsrv_http_t"
	HTTPRunAs          = "dynamic"
	DefaultRunAs       = "principal"
	DefaultProtectHome = "read-only"
)

// Confinement is what confines a server's instances, per security
// module (docs/architecture.md, section 5.8; D26). A host uses the entry
// of the module it enforces and ignores the other.
type Confinement struct {
	// SELinux is the domain (DefaultSELinuxType; HTTPSELinuxType with url).
	SELinux string `yaml:"selinux,omitempty"`
	// AppArmor is the profile (DefaultAppArmorProfile; HTTPAppArmorProfile
	// with url).
	AppArmor string `yaml:"apparmor,omitempty"`
}

// The AppArmor profiles of a server by default, and of one defined with
// url (its connector), as DefaultSELinuxType and HTTPSELinuxType are the
// SELinux domains.
const (
	DefaultAppArmorProfile = "mcp-server-generic"
	HTTPAppArmorProfile    = "mcp-server-http"
)

var (
	backendName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	selinuxType = regexp.MustCompile(`^mcpsrv_[a-z0-9_]+_t$`)
	// apparmorProfile is what a server's profile may be called: a
	// server's profile (mcp-server-*), as selinuxType is a server's
	// domain, never the gateway's (mcp-gateway), OPA's, unconfined or
	// another of the host's (#502).
	apparmorProfile = regexp.MustCompile(`^mcp-server-[a-z0-9-]{1,52}$`)
)

// LoadGateway reads and validates the gateway configuration at path.
func LoadGateway(path string) (*Gateway, error) {
	g := &Gateway{}
	warnings, err := decodeFile(path, g, gatewayDeprecations)
	if err != nil {
		return nil, err
	}
	g.Warnings = warnings
	g.setDefaults()
	if err := g.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return g, nil
}

// Resolve loads the configuration: from explicit if given (it must
// exist; no drop-ins are read then), else from the first of
// DefaultConfigPath (administrator) and DefaultVendorConfigPath (package
// default) that exists, else the built-in defaults, with the drop-ins of
// DefaultDropInDir over it. It returns the path used ("" for built-in
// defaults). An error about one file is a *FileError.
func Resolve(explicit string) (*Gateway, string, error) {
	if explicit != "" {
		g, err := LoadGateway(explicit)
		if err != nil {
			err = &FileError{explicit, err}
		}
		return g, explicit, err
	}
	return ResolveWith([]string{DefaultConfigPath, DefaultVendorConfigPath}, DefaultDropInDir)
}

// ResolveWith is Resolve without an explicit file: from the first of
// bases that exists, else the built-in defaults, with the drop-ins of
// dropInDir over it.
func ResolveWith(bases []string, dropInDir string) (*Gateway, string, error) {
	used := ""
	for _, p := range bases {
		if _, err := os.Stat(p); err == nil {
			used = p
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, p, &FileError{p, err}
		}
	}
	dropIns, err := DropIns(dropInDir)
	if err != nil {
		return nil, used, err
	}
	if len(dropIns) > 0 {
		g, err := loadMerged(used, dropIns)
		return g, used, err
	}
	if used != "" {
		g, err := LoadGateway(used)
		if err != nil {
			err = &FileError{used, err}
		}
		return g, used, err
	}
	g := &Gateway{}
	g.setDefaults()
	return g, "", g.Validate()
}

func (g *Gateway) setDefaults() {
	if g.Version == 0 {
		g.Version = Version
	}
	if g.Deployment == "" {
		g.Deployment = DeploymentHost
	}
	container := g.Deployment == DeploymentContainer
	if g.Socket == "" && !container {
		g.Socket = DefaultSocket
	}
	if g.ServersDir == "" {
		g.ServersDir = DefaultServersDir
	}
	if g.VendorServersDir == "" {
		g.VendorServersDir = DefaultVendorServersDir
	}
	if g.StateDir == "" {
		g.StateDir = DefaultStateDir
	}
	if g.Policy.OPASocket == "" {
		g.Policy.OPASocket = DefaultOPASocket
	}
	if g.Policy.Timeout == 0 {
		g.Policy.Timeout = DefaultPolicyTimeout
	}
	if g.Policy.WatchInterval == 0 {
		g.Policy.WatchInterval = DefaultWatchInterval
	}
	if g.SignIn.Timeout == 0 {
		g.SignIn.Timeout = DefaultSignInTimeout
	}
	if g.Supervisor.Mode == "" {
		g.Supervisor.Mode = "systemd"
		if container {
			g.Supervisor.Mode = "exec"
		}
	}
	if g.Supervisor.SELinux == "" {
		g.Supervisor.SELinux = "auto"
	}
	if g.Supervisor.MCSRange == "" {
		g.Supervisor.MCSRange = DefaultMCSRange
	}
	if g.Supervisor.MCSAvoid == "" {
		g.Supervisor.MCSAvoid = "auto"
	}
	if g.Approvals.ProgressInterval == 0 {
		g.Approvals.ProgressInterval = DefaultProgressInterval
	}
	if g.Approvals.RetryWait == 0 {
		g.Approvals.RetryWait = DefaultRetryWait
	}
	if g.Approvals.NoWait == nil {
		g.Approvals.NoWait = DefaultNoWait()
	}
	if g.Approvals.Page.SessionTTL == 0 {
		g.Approvals.Page.SessionTTL = DefaultPageSessionTTL
	}
	if g.Agents.MaxVersion == nil {
		g.Agents.MaxVersion = DefaultMaxVersion()
	}
	if g.Agents.NoRequestTimeout == nil {
		g.Agents.NoRequestTimeout = DefaultNoRequestTimeout()
	}
	if g.ApprovalTimeout == 0 {
		g.ApprovalTimeout = DefaultApprovalTimeout
	}
	if g.Supervisor.IdleTimeout == 0 {
		g.Supervisor.IdleTimeout = DefaultIdleTimeout
	}
	if g.Supervisor.StartTimeout == 0 {
		g.Supervisor.StartTimeout = DefaultStartTimeout
	}
	if g.Limits.SessionsPerPrincipal == 0 {
		g.Limits.SessionsPerPrincipal = DefaultSessionsPerPrincipal
	}
	if g.Limits.InstancesPerPrincipal == 0 {
		g.Limits.InstancesPerPrincipal = DefaultInstancesPerPrincipal
	}
	if g.Limits.RequestsPerPrincipal == 0 {
		g.Limits.RequestsPerPrincipal = DefaultRequestsPerPrincipal
	}
	if g.Limits.StreamsPerPrincipal == 0 {
		g.Limits.StreamsPerPrincipal = DefaultStreamsPerPrincipal
	}
	if g.Limits.TasksPerPrincipal == 0 {
		g.Limits.TasksPerPrincipal = DefaultTasksPerPrincipal
	}
	if g.Limits.ContextsPerPrincipal == 0 {
		g.Limits.ContextsPerPrincipal = DefaultContextsPerPrincipal
	}
	if g.Pseudonymize.VaultIdle == 0 {
		g.Pseudonymize.VaultIdle = DefaultVaultIdle
	}
	if g.Tasks.Retention == 0 {
		g.Tasks.Retention = DefaultTaskRetention
	}
	if g.Tasks.MaxResultBytes == 0 {
		g.Tasks.MaxResultBytes = DefaultTaskMaxResultBytes
	}
	if g.Idempotency.Window == 0 {
		g.Idempotency.Window = DefaultIdempotencyWindow
	}
	if g.Approvals.ControlSocket == "" {
		g.Approvals.ControlSocket = DefaultControl
	}
	if g.Audit.Kernel == "" {
		g.Audit.Kernel = "auto"
		if container {
			g.Audit.Kernel = "off"
		}
	}
	if g.Notifications.Email.To == "" {
		g.Notifications.Email.To = "{user}"
	}
	if g.Notifications.Email.StartTLS == "" {
		g.Notifications.Email.StartTLS = "always"
		if host, _, err := net.SplitHostPort(g.Notifications.Email.SMTP); err != nil || IsLocalHost(host) {
			g.Notifications.Email.StartTLS = "auto"
		}
	}
	if g.HTTP.GroupsClaim == "" {
		g.HTTP.GroupsClaim = DefaultGroupsClaim
	}
	if g.HTTP.SessionIdleTimeout == 0 {
		g.HTTP.SessionIdleTimeout = DefaultHTTPSessionIdle
	}
	if g.HTTP.MaxConnections == 0 {
		g.HTTP.MaxConnections = DefaultHTTPMaxConnections
	}
	if g.HTTP.ListTTL == 0 {
		g.HTTP.ListTTL = DefaultListTTL
	}
	if g.HTTP.ClientAuth == "" {
		g.HTTP.ClientAuth = "none"
		if g.HTTP.ClientCAFile != "" {
			g.HTTP.ClientAuth = "optional"
		}
	}
}

// Validate checks the configuration for consistency.
func (g *Gateway) Validate() error {
	if err := checkVersion(g.Version); err != nil {
		return err
	}
	if err := g.validateDeployment(); err != nil {
		return err
	}
	if err := g.Servers.validate(); err != nil {
		return err
	}
	if g.Deployment == DeploymentHost && !filepath.IsAbs(g.Socket) {
		return fmt.Errorf("socket: must be an absolute path, got %q", g.Socket)
	}
	if g.Policy.Timeout < 0 {
		return errors.New("policy.timeout: must not be negative")
	}
	if g.Policy.WatchInterval < time.Second {
		return errors.New("policy.watch_interval: must be at least 1s")
	}
	if g.ApprovalTimeout < 0 {
		return errors.New("approval_timeout: must not be negative")
	}
	if g.Approvals.ProgressInterval < time.Second {
		return errors.New("approvals.progress_interval: must be at least 1s")
	}
	if g.Approvals.RetryWait < time.Second {
		return errors.New("approvals.retry_wait: must be at least 1s")
	}
	for name, v := range g.Agents.MaxVersion {
		if strings.TrimSpace(name) == "" {
			return errors.New("agents.max_version: empty client name")
		}
		if !slices.Contains(AgentVersions, v) {
			return fmt.Errorf("agents.max_version.%s: unknown MCP version %q (one of %s)", name, v, strings.Join(AgentVersions, ", "))
		}
	}
	for _, name := range g.Agents.NoRequestTimeout {
		if strings.TrimSpace(name) == "" {
			return errors.New("agents.no_request_timeout: empty client name")
		}
	}
	for _, name := range g.Approvals.NoWait {
		if strings.TrimSpace(name) == "" {
			return errors.New("approvals.no_wait: empty client name")
		}
	}
	if g.Approvals.ControlSocket != "-" && !filepath.IsAbs(g.Approvals.ControlSocket) {
		return fmt.Errorf("approvals.control_socket: must be an absolute path or \"-\", got %q", g.Approvals.ControlSocket)
	}
	if pg := g.Approvals.Page; pg.ClientID != "" {
		if g.HTTP.Listen == "" || g.HTTP.SignInIssuer() == "" || g.PageOrigin() == "" {
			return errors.New("approvals.page: needs the HTTP listener (http.listen, http.issuer and http.audience): approvers sign in with its identity provider and come back to <origin of http.audience>/approvals/callback")
		}
		if g.Approvals.ControlSocket == "-" {
			return errors.New("approvals.page: needs the control socket (approvals.control_socket is \"-\", which turns off the out-of-band and url channels)")
		}
		if pg.ClientSecretFile != "" && !filepath.IsAbs(pg.ClientSecretFile) {
			return fmt.Errorf("approvals.page.client_secret_file: must be an absolute path, got %q", pg.ClientSecretFile)
		}
		if pg.SessionTTL < time.Minute || pg.SessionTTL > 7*24*time.Hour {
			return errors.New("approvals.page.session_ttl: must be between 1m and 168h")
		}
		for _, sc := range pg.Scopes {
			if sc == "" || strings.ContainsAny(sc, " \t\"") {
				return fmt.Errorf("approvals.page.scopes: invalid scope %q", sc)
			}
		}
	} else if pg.ClientSecretFile != "" || pg.DeviceClientID != "" {
		return errors.New("approvals.page.client_secret_file and device_client_id: need approvals.page.client_id")
	}
	names := map[string]bool{}
	for i, w := range g.Approvals.Webhooks {
		key := fmt.Sprintf("approvals.webhooks[%d]", i)
		if !webhookName.MatchString(w.Name) {
			return fmt.Errorf("%s.name: %q must be lower-case letters, digits, - and _", key, w.Name)
		}
		if names[w.Name] {
			return fmt.Errorf("%s.name: %q is used twice", key, w.Name)
		}
		names[w.Name] = true
		if err := checkURL(w.URL); err != nil {
			return fmt.Errorf("%s.url: %w", key, err)
		}
		if !filepath.IsAbs(w.SecretFile) {
			return fmt.Errorf("%s.secret_file: must be an absolute path, got %q", key, w.SecretFile)
		}
		for _, srv := range w.Servers {
			if strings.TrimSpace(srv) == "" {
				return fmt.Errorf("%s.servers: empty server name", key)
			}
		}
	}
	if t := g.Approvals.URLTemplate; t != "" {
		if !strings.Contains(t, "{id}") {
			return errors.New("approvals.url_template: must contain {id}")
		}
		if err := checkURL(strings.ReplaceAll(t, "{id}", "x")); err != nil {
			return fmt.Errorf("approvals.url_template: %w", err)
		}
	}
	if g.Supervisor.IdleTimeout < 0 {
		return errors.New("supervisor.idle_timeout: must not be negative")
	}
	if g.Supervisor.StartTimeout < time.Second {
		return errors.New("supervisor.start_timeout: must be at least 1s")
	}
	switch g.Supervisor.Mode {
	case "systemd", "exec":
	case "kubernetes":
		if err := g.Supervisor.Kubernetes.validate(g.Container()); err != nil {
			return err
		}
	default:
		return fmt.Errorf("supervisor.mode: unknown value %q", g.Supervisor.Mode)
	}
	switch g.Supervisor.SELinux {
	case "auto", "on", "off":
	default:
		return fmt.Errorf("supervisor.selinux: unknown value %q", g.Supervisor.SELinux)
	}
	if err := g.Replication.validate(g.Container()); err != nil {
		return err
	}
	if err := g.ServerDiscovery.validate(g.Container()); err != nil {
		return err
	}
	if _, _, err := g.Supervisor.MCSCategories(); err != nil {
		return err
	}
	switch g.Supervisor.MCSAvoid {
	case "auto", "off":
	default:
		return fmt.Errorf("supervisor.mcs_avoid: unknown value %q", g.Supervisor.MCSAvoid)
	}
	switch g.Audit.Kernel {
	case "auto", "on", "off":
	default:
		return fmt.Errorf("audit.kernel: unknown value %q", g.Audit.Kernel)
	}
	if e := g.Notifications.Email; e.SMTP != "" {
		if _, _, err := net.SplitHostPort(e.SMTP); err != nil {
			return fmt.Errorf("notifications.email.smtp: want host:port, got %q", e.SMTP)
		}
		if e.From == "" {
			return errors.New("notifications.email.from: required with smtp")
		}
		switch e.StartTLS {
		case "auto", "always", "never":
		default:
			return fmt.Errorf("notifications.email.starttls: unknown value %q", e.StartTLS)
		}
		if (e.Username == "") != (e.PasswordFile == "") {
			return errors.New("notifications.email: username and password_file go together")
		}
	}
	if g.Limits.SessionsPerPrincipal < 0 || g.Limits.InstancesPerPrincipal < 0 || g.Limits.Instances < 0 ||
		g.Limits.RequestsPerPrincipal < 0 || g.Limits.StreamsPerPrincipal < 0 || g.Limits.TasksPerPrincipal < 0 ||
		g.Limits.ContextsPerPrincipal < 0 {
		return errors.New("limits: must not be negative")
	}
	if g.Pseudonymize.VaultIdle < time.Minute {
		return errors.New("pseudonymize.vault_idle: must be at least 1m")
	}
	if g.Tasks.Retention < time.Minute {
		return errors.New("tasks.retention: must be at least 1m")
	}
	if g.Tasks.MaxResultBytes < 1024 {
		return errors.New("tasks.max_result_bytes: must be at least 1024")
	}
	if g.Idempotency.Window < time.Minute || g.Idempotency.Window > 24*time.Hour {
		return errors.New("idempotency.window: must be between 1m and 24h")
	}
	if l := g.Policy.StatusListen; l != "" {
		host, port, err := net.SplitHostPort(l)
		if err != nil || port == "" {
			return fmt.Errorf("policy.status_listen: want host:port, got %q", l)
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("policy.status_listen: %q is not a loopback address (127.0.0.1, ::1, localhost)", host)
		}
		if l == g.HTTP.Listen || l == g.Metrics.Listen {
			return errors.New("policy.status_listen: must differ from http.listen and metrics.listen")
		}
	}
	if l := g.Metrics.Listen; l != "" {
		if _, port, err := net.SplitHostPort(l); err != nil || port == "" {
			return fmt.Errorf("metrics.listen: want host:port, got %q", l)
		}
		if l == g.HTTP.Listen {
			return errors.New("metrics.listen: must differ from http.listen")
		}
	}
	if g.HTTP.Listen != "" {
		if g.HTTP.CertFile == "" || g.HTTP.KeyFile == "" {
			return errors.New("http: cert_file and key_file are required when listen is set")
		}
		if (g.HTTP.Issuer == "" && len(g.HTTP.Issuers) == 0) || g.HTTP.Audience == "" {
			return errors.New("http: issuer (or issuers) and audience are required when listen is set")
		}
		switch g.HTTP.ClientAuth {
		case "none":
			if g.HTTP.RequireBoundTokens {
				return errors.New("http.require_bound_tokens: needs client certificates (client_auth)")
			}
		case "optional", "required":
			if g.HTTP.ClientCAFile == "" {
				return fmt.Errorf("http.client_auth %s: client_ca_file is required", g.HTTP.ClientAuth)
			}
		default:
			return fmt.Errorf("http.client_auth: unknown value %q", g.HTTP.ClientAuth)
		}
		for name, v := range map[string]string{"issuer": g.HTTP.Issuer, "audience": g.HTTP.Audience, "jwks_url": g.HTTP.JWKSURL} {
			if v == "" && (name == "jwks_url" || name == "issuer") {
				continue
			}
			if err := checkURL(v); err != nil {
				return fmt.Errorf("http.%s: %w", name, err)
			}
		}
		if err := g.HTTP.validateIssuers(); err != nil {
			return err
		}
		if g.HTTP.SessionIdleTimeout < 0 {
			return errors.New("http.session_idle_timeout: must not be negative")
		}
		if g.HTTP.MaxConnections < 0 {
			return errors.New("http.max_connections: must not be negative")
		}
		if g.HTTP.ListTTL < 0 {
			return errors.New("http.list_ttl: must not be negative")
		}
		if w := g.HTTP.signInIssuerWarning(); w != "" && !slices.Contains(g.Warnings, w) {
			g.Warnings = append(g.Warnings, w)
		}
	}
	return nil
}

// checkURL accepts https URLs, and http URLs on loopback hosts (for
// development and tests).
func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Host == "" {
		return fmt.Errorf("%q is not an absolute URL", s)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if h := u.Hostname(); h == "localhost" || net.ParseIP(h).IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("%q must be an https URL (http only on loopback)", s)
}

// LoadBackends reads the *.yaml files of dirs (missing dirs are skipped)
// and returns the validated backend definitions keyed by backend name. A
// file in a later dir overrides the file with the same name in an earlier
// one; an empty file, or a symlink to /dev/null, masks it (as with systemd
// units). Pass the vendor dir first, the administrator's last: only the
// last dir may define privileged backends and backends with capabilities.
func LoadBackends(dirs ...string) (map[string]*Backend, error) {
	byFile := map[string]string{}
	for _, dir := range dirs {
		paths, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			byFile[filepath.Base(p)] = p
		}
	}
	var paths []string
	for _, p := range byFile {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if fi.Size() == 0 { // masked (empty file or /dev/null)
			continue
		}
		paths = append(paths, p)
	}
	sort.Slice(paths, func(i, j int) bool { return filepath.Base(paths[i]) < filepath.Base(paths[j]) })
	backends := make(map[string]*Backend, len(paths))
	from := make(map[string]string, len(paths)) // backend name to file
	for _, p := range paths {
		b := &Backend{}
		warnings, err := decodeFile(p, b, backendDeprecations)
		if err != nil {
			return nil, err
		}
		if b.SELinuxType != "" && b.Confinement.SELinux != "" {
			return nil, fmt.Errorf("%s: selinux_type and confinement.selinux: set confinement.selinux only (selinux_type is deprecated)", p)
		}
		b.Warnings = append(warnings, b.removedProgram()...)
		b.setDefaults()
		if err := b.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if b.Elevated() && (len(dirs) == 0 || filepath.Dir(p) != filepath.Clean(dirs[len(dirs)-1])) {
			key := "privileged"
			switch {
			case b.Privileged:
			case len(b.Sandbox.Capabilities) > 0:
				key = "sandbox.capabilities"
			default:
				key = "sandbox.read_devices"
			}
			return nil, fmt.Errorf("%s: %s: only allowed in %s", p, key, dirs[len(dirs)-1])
		}
		if first, dup := from[b.Name]; dup {
			return nil, duplicateName(b.Name, first, p, dirs)
		}
		backends[b.Name] = b
		from[b.Name] = p
	}
	return backends, nil
}

// MaskedNames returns the names of the definition files in dirs, without
// .yaml, that are empty where LoadBackends reads them (a later
// directory's file replacing an earlier one's of the same name): an
// empty file masks a server of its name, a discovered one too.
func MaskedNames(dirs ...string) (map[string]bool, error) {
	byFile := map[string]string{}
	for _, dir := range dirs {
		paths, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			byFile[filepath.Base(p)] = p
		}
	}
	out := map[string]bool{}
	for base, p := range byFile {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if fi.Size() == 0 {
			out[strings.TrimSuffix(base, ".yaml")] = true
		}
	}
	return out, nil
}

// removedPrograms are programs, or a program with its first argument,
// that a release removed after a minor release of deprecation (D10), with
// what to start instead. Definitions starting one cannot start; they get
// a warning saying so (at start, with --check and from the doctor).
var removedPrograms = map[string]struct{ Since, Use string }{
	"mcp-gateway admin-server": {Since: "0.8", Use: "start mcp-gateway-admin serve, in the same directory"},
}

func (b *Backend) removedProgram() []string {
	if len(b.Command) == 0 {
		return nil
	}
	prog := filepath.Base(b.Command[0])
	key := prog
	if _, ok := removedPrograms[key]; !ok && len(b.Command) > 1 {
		key = prog + " " + b.Command[1]
	}
	r, ok := removedPrograms[key]
	if !ok {
		return nil
	}
	return []string{fmt.Sprintf("command: %s was removed in %s, so this server cannot start: %s", key, r.Since, r.Use)}
}

// duplicateName explains two files defining the same server. A file in
// the administrator's directory replaces a package's file only under the
// same file name, not the same server name: the usual cause is a
// hand-made definition from before a setup package shipped one.
func duplicateName(name, a, b string, dirs []string) error {
	admin := ""
	if len(dirs) > 1 {
		admin = filepath.Clean(dirs[len(dirs)-1])
	}
	mine, theirs := a, b
	if filepath.Dir(a) != admin {
		mine, theirs = b, a
	}
	if admin == "" || filepath.Dir(mine) != admin || filepath.Dir(theirs) == admin {
		return fmt.Errorf("server %q is defined twice, in %s and %s: remove or rename one", name, a, b)
	}
	return fmt.Errorf("server %q is defined twice, in %s and in %s (a package's); a file in %s replaces a package's file "+
		"only under the same file name: rename yours to %s to replace it, or remove it",
		name, mine, theirs, admin, filepath.Join(admin, filepath.Base(theirs)))
}

// PerPrincipal reports whether the backend's command or environment names
// the principal (${HOME}, ${USER}, ${UID}): its instances differ by principal,
// and so may what they say about themselves (their instructions).
func (b *Backend) PerPrincipal() bool {
	names := func(s string) bool {
		return strings.Contains(s, "${HOME}") || strings.Contains(s, "${USER}") || strings.Contains(s, "${UID}")
	}
	for _, a := range b.Command {
		if names(a) {
			return true
		}
	}
	for _, v := range b.Env {
		if names(v) {
			return true
		}
	}
	return false
}

// NeedsHome reports whether the backend's command, environment or
// Landlock trees name the principal's home (${HOME}). A principal without
// one (a remote principal without a local account) would get it empty,
// and a server taking it for a directory would use its working directory
// instead, "/" for a dynamic user: the gateway offers such a server only
// to principals with a home.
func (b *Backend) NeedsHome() bool {
	names := func(in []string) bool {
		return slices.ContainsFunc(in, func(s string) bool { return strings.Contains(s, "${HOME}") })
	}
	if names(b.Command) || names(slices.Collect(maps.Values(b.Env))) {
		return true
	}
	return b.Landlock != nil && (names(b.Landlock.Read) || names(b.Landlock.Write) || names(b.Landlock.Exec))
}

// maxRequires bounds requires (each is looked at for every listing).
const maxRequires = 8

// below reports whether path is dir or below it.
func below(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// validateRequires: absolute, clean paths, naming no variable but the
// principal's, outside the homes (which the gateway does not see).
func (b *Backend) validateRequires() error {
	if len(b.Requires) > maxRequires {
		return fmt.Errorf("requires: more than %d paths", maxRequires)
	}
	vars := strings.NewReplacer("${HOME}", "/home/x", "${USER}", "x", "${UID}", "1")
	for _, p := range b.Requires {
		plain := vars.Replace(p)
		switch {
		case strings.Contains(plain, "$"):
			return fmt.Errorf("requires: %q: only ${HOME}, ${USER} and ${UID} may be named", p)
		case !filepath.IsAbs(plain) || filepath.Clean(plain) != plain:
			return fmt.Errorf("requires: %q is not an absolute, clean path", p)
		case strings.Contains(p, "${HOME}") || below(plain, "/home") || below(plain, "/root"):
			// The gateway's unit gives it empty homes (ProtectHome=tmpfs).
			return fmt.Errorf("requires: %q: the gateway cannot see into home directories; name a path outside them, such as one below /run/user/${UID}", p)
		}
	}
	return nil
}

// ApplyDefaults fills in the defaults of a definition built in code (a
// file's are filled in by LoadBackends).
func (b *Backend) ApplyDefaults() { b.setDefaults() }

func (b *Backend) setDefaults() {
	if b.Version == 0 {
		b.Version = Version
	}
	if b.URL != "" && b.SignIn != nil && b.Discovery == "" {
		// What a server lists may depend on the account.
		b.Discovery = DiscoveryInstance
	}
	if b.Confinement.SELinux != "" {
		b.SELinuxType = b.Confinement.SELinux
	}
	if b.URL != "" && len(b.Command) == 0 {
		b.Command = b.connectorCommand()
		b.Network = true
		if b.SELinuxType == "" {
			b.SELinuxType = HTTPSELinuxType
		}
		if b.Confinement.AppArmor == "" {
			b.Confinement.AppArmor = HTTPAppArmorProfile
		}
		if b.RunAs == "" {
			b.RunAs = HTTPRunAs
		}
	}
	if b.SELinuxType == "" {
		b.SELinuxType = DefaultSELinuxType
	}
	b.Confinement.SELinux = b.SELinuxType
	if b.Confinement.AppArmor == "" {
		b.Confinement.AppArmor = DefaultAppArmorProfile
	}
	if b.Isolation == "" {
		b.Isolation = IsolationPrincipal
	}
	if b.RunAs == "" {
		b.RunAs = DefaultRunAs
	}
	if b.NetworkView == "" {
		b.NetworkView = NetworkViewNone
	}
	if b.Discovery == "" {
		b.Discovery = DiscoveryShared
	}
	if b.Sandbox.ProtectHome == "" {
		b.Sandbox.ProtectHome = DefaultProtectHome
	}
}

// ReservedEnvPrefix starts the environment variables the gateway sets
// for an instance (MCP_GATEWAY_PRINCIPAL); a definition's env may not name
// one.
const ReservedEnvPrefix = "MCP_GATEWAY_"

// Validate checks a backend definition.
func (b *Backend) Validate() error {
	if err := checkVersion(b.Version); err != nil {
		return err
	}
	if !backendName.MatchString(b.Name) {
		return fmt.Errorf("name: %q must match %s", b.Name, backendName)
	}
	for tool, note := range b.ToolNotes {
		switch {
		case tool == "":
			return errors.New("tool_notes: a note without a tool name")
		case strings.TrimSpace(note) == "":
			return fmt.Errorf("tool_notes: %s: empty note", tool)
		case utf8.RuneCountInString(note) > MaxToolNote:
			return fmt.Errorf("tool_notes: %s: longer than %d characters", tool, MaxToolNote)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(b.Env)) {
		if strings.HasPrefix(k, ReservedEnvPrefix) {
			return fmt.Errorf("env: %s: the prefix %s is the gateway's (it sets MCP_GATEWAY_PRINCIPAL, whom an instance serves, itself)", k, ReservedEnvPrefix)
		}
	}
	if b.Landlock != nil {
		if b.URL != "" {
			return errors.New("landlock: only for servers with a command (the connector of a url server is confined by its domain and IPAddressAllow)")
		}
		if err := b.Landlock.Validate(); err != nil {
			return err
		}
	}
	if b.URL != "" {
		if err := b.validateURL(); err != nil {
			return err
		}
	} else if len(b.Headers) > 0 {
		return errors.New("headers: only with url")
	} else if b.Proxy != "" || len(b.ProxyHeaders) > 0 {
		return errors.New("proxy: only with url")
	} else if b.SignIn != nil {
		return errors.New("sign_in: only with url")
	}
	if len(b.Command) == 0 || !filepath.IsAbs(b.Command[0]) {
		return errors.New("command: must be non-empty and start with an absolute path (or give url)")
	}
	if !selinuxType.MatchString(b.SELinuxType) {
		return fmt.Errorf("confinement.selinux: %q must match %s", b.SELinuxType, selinuxType)
	}
	if !apparmorProfile.MatchString(b.Confinement.AppArmor) {
		return fmt.Errorf("confinement.apparmor: %q must match %s", b.Confinement.AppArmor, apparmorProfile)
	}
	switch b.Isolation {
	case IsolationPrincipal, IsolationSession:
	default:
		return fmt.Errorf("isolation: unknown value %q", b.Isolation)
	}
	if b.Contexts && b.Isolation != IsolationSession {
		return errors.New("contexts: only with isolation: session")
	}
	switch b.Discovery {
	case DiscoveryShared, DiscoveryInstance:
	default:
		return fmt.Errorf("discovery: unknown value %q", b.Discovery)
	}
	if err := b.validateRequires(); err != nil {
		return err
	}
	switch b.NetworkView {
	case "", NetworkViewNone:
	case NetworkViewHost:
		if b.URL != "" {
			return errors.New("network_view: host is not for a url server (its connector has network access)")
		}
		if b.Network {
			return errors.New("network_view: host is only for a server without network (network: true sees the host's network already)")
		}
		if b.Privileged {
			return errors.New("network_view: host is not for a privileged backend")
		}
	default:
		return fmt.Errorf("network_view: unknown value %q (none or host)", b.NetworkView)
	}
	if err := b.validatePod(); err != nil {
		return err
	}
	if err := b.Sandbox.validate(); err != nil {
		return err
	}
	if b.Privileged {
		if b.RunAs != "root" {
			return fmt.Errorf("privileged: needs run_as: root, not %q", b.RunAs)
		}
		if len(b.Sandbox.ReadWritePaths) > 0 {
			return errors.New("sandbox.read_write_paths: has no effect on a privileged backend, which may write everywhere")
		}
		if len(b.Sandbox.Capabilities) > 0 {
			return errors.New("sandbox.capabilities: has no effect on a privileged backend, which has all of them")
		}
		if len(b.Sandbox.ReadDevices) > 0 {
			return errors.New("sandbox.read_devices: has no effect on a privileged backend, which sees every device")
		}
	}
	if len(b.Sandbox.Capabilities) > 0 && b.URL != "" {
		return errors.New("sandbox.capabilities: not for a url server (its connector needs none)")
	}
	if len(b.Sandbox.ReadDevices) > 0 && b.URL != "" {
		return errors.New("sandbox.read_devices: not for a url server (its connector needs none)")
	}
	if _, err := b.ParseCredentials(); err != nil {
		return err
	}
	return nil
}

// checkVersion accepts the format version this gateway reads.
func checkVersion(v int) error {
	switch {
	case v == Version:
		return nil
	case v > Version:
		return fmt.Errorf("version: %d is newer than this gateway reads (%d); update mcp-gateway", v, Version)
	}
	return fmt.Errorf("version: %d is not supported (this gateway reads %d)", v, Version)
}

// deprecation is a key that is still read, but goes away a minor release
// after the one that deprecated it (docs/architecture.md, decision D10).
// Its field stays in the struct until then, and setDefaults moves its
// value to the replacement.
type deprecation struct {
	Key   string // dotted path, e.g. "supervisor.mode"
	Since string // the release that deprecated it, e.g. "0.4"
	Use   string // what to write instead
}

// The deprecated keys of gateway.yaml and of server definitions.
var (
	gatewayDeprecations []deprecation
	backendDeprecations = []deprecation{
		{Key: "selinux_type", Since: "2.2", Use: "confinement.selinux (D26)"},
	}
)

func (d deprecation) warning() string {
	return fmt.Sprintf("%s is deprecated since %s and will be removed in the next minor release: %s", d.Key, d.Since, d.Use)
}

// decodeFile decodes the YAML file at path into v, refusing unknown keys,
// and returns a warning for each deprecated key the file uses.
func decodeFile(path string, v any, deprecated []deprecation) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(deprecated) == 0 {
		return nil, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var warnings []string
	for _, d := range deprecated {
		if hasKey(&doc, strings.Split(d.Key, ".")) {
			warnings = append(warnings, d.warning())
		}
	}
	return warnings, nil
}

// hasKey reports whether the mapping path exists in the YAML document n.
func hasKey(n *yaml.Node, path []string) bool {
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	if len(path) == 0 {
		return true
	}
	if n.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == path[0] {
			return hasKey(n.Content[i+1], path[1:])
		}
	}
	return false
}

// HTTPConnector is the program that runs each instance of a server
// defined with url (cmd/mcp-http-connector).
var HTTPConnector = filepath.Join(version.LibexecDir, "mcp-gateway", "mcp-http-connector")

// LandlockLauncher restricts an instance with Landlock and executes its
// command (cmd/mcp-landlock).
var LandlockLauncher = filepath.Join(version.LibexecDir, "mcp-gateway", "mcp-landlock")

// OAuthHelper is the program that makes the requests of principals'
// sign-ins (cmd/mcp-oauth-helper), and OAuthSELinuxType its domain.
var OAuthHelper = filepath.Join(version.LibexecDir, "mcp-gateway", "mcp-oauth-helper")

const OAuthSELinuxType = "mcpsrv_oauth_t"

// OAuthAppArmorProfile is the sign-in helper's AppArmor profile.
const OAuthAppArmorProfile = "mcp-server-oauth"

// RedirectURI is where authorization servers send principals back after
// they signed in to a server: /oauth/callback at the origin of the
// gateway's public MCP URL (http.audience).
func (g *Gateway) RedirectURI() string {
	u, err := url.Parse(g.HTTP.Audience)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/oauth/callback"
}

// CheckSignIn checks that servers with sign_in can be signed in to: the
// HTTP listener receives the callback.
func CheckSignIn(g *Gateway, backends map[string]*Backend) error {
	for _, name := range slices.Sorted(maps.Keys(backends)) {
		if backends[name].SignIn == nil {
			continue
		}
		if g.HTTP.Listen == "" || g.RedirectURI() == "" {
			return fmt.Errorf("server %s: sign_in needs the HTTP listener (http.listen and http.audience): the authorization server sends principals back to <origin of http.audience>/oauth/callback", name)
		}
	}
	return nil
}

var headerName = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]+$`)

// connectorCommand runs HTTPConnector for URL with the headers and the
// proxy, in a fixed order (the command identifies the definition).
func (b *Backend) connectorCommand() []string {
	cmd := []string{HTTPConnector, "-url", b.URL}
	if b.CAFile != "" {
		cmd = append(cmd, "-ca-file", b.CAFile)
	}
	for _, k := range slices.Sorted(maps.Keys(b.Headers)) {
		cmd = append(cmd, "-header", k+": "+b.Headers[k])
	}
	if b.SignIn != nil {
		cmd = append(cmd, "-sign-in", "-header", "Authorization: Bearer ${CREDENTIAL:"+SignInCredential+"}")
	}
	if b.Proxy != "" {
		cmd = append(cmd, "-proxy", b.Proxy)
		for _, k := range slices.Sorted(maps.Keys(b.ProxyHeaders)) {
			cmd = append(cmd, "-proxy-header", k+": "+b.ProxyHeaders[k])
		}
	}
	return cmd
}

// validateURL checks a definition with url: an https endpoint (http only
// to the local host), headers that make a request, no command of its own
// and no privileges.
func (b *Backend) validateURL() error {
	u, err := url.Parse(b.URL)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("url: %q is not an absolute URL without user information", b.URL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		// A cluster's Service names too, which container mode allows
		// (CheckDeployment refuses them on a host).
		host := u.Hostname()
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) && !egress.ClusterName(host) {
			return fmt.Errorf("url: http:// only to the local host (localhost, 127.0.0.1, ::1), or in container mode to a cluster's Service (name.namespace.svc); use https:// for %s", host)
		}
		if b.CAFile != "" {
			return errors.New("ca_file: only for an https:// url")
		}
	default:
		return fmt.Errorf("url: scheme must be https (or http to the local host), not %q", u.Scheme)
	}
	if b.CAFile != "" && !filepath.IsAbs(b.CAFile) {
		return fmt.Errorf("ca_file: must be an absolute path, got %q", b.CAFile)
	}
	if len(b.Command) > 0 && !slices.Equal(b.Command, b.connectorCommand()) {
		return errors.New("url and command: give one of them")
	}
	if b.Privileged {
		return errors.New("privileged: not with url (the server runs elsewhere)")
	}
	if b.Proxy != "" {
		if err := checkProxy(b.Proxy); err != nil {
			return err
		}
		if u.Scheme != "https" {
			return errors.New("proxy: only for an https:// url")
		}
	} else if len(b.ProxyHeaders) > 0 {
		return errors.New("proxy_headers: only with proxy")
	}
	creds, _ := b.ParseCredentials()
	if err := checkHeaders("headers", b.Headers, creds); err != nil {
		return err
	}
	if err := checkHeaders("proxy_headers", b.ProxyHeaders, creds); err != nil {
		return err
	}
	if b.SignIn != nil {
		return b.validateSignIn(creds)
	}
	return nil
}

var scopeToken = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]+$`)

// validateSignIn checks sign_in: no Authorization header of its own, a
// client secret only with a client id and from credentials, scopes as
// OAuth defines them, instance discovery.
func (b *Backend) validateSignIn(creds []Credential) error {
	for k := range b.Headers {
		if strings.EqualFold(k, "Authorization") {
			return errors.New("sign_in: the Authorization header is each principal's token; remove it from headers")
		}
	}
	if slices.ContainsFunc(creds, func(c Credential) bool { return c.Name == SignInCredential }) {
		return fmt.Errorf("credentials: %q is the principal's token with sign_in; use another name", SignInCredential)
	}
	si := b.SignIn
	if si.ClientSecret != "" {
		if si.ClientID == "" {
			return errors.New("sign_in: client_secret needs client_id")
		}
		if !slices.ContainsFunc(creds, func(c Credential) bool { return c.Name == si.ClientSecret }) {
			return fmt.Errorf("sign_in: client_secret names the credential %s, which credentials does not list", si.ClientSecret)
		}
	}
	if strings.ContainsAny(si.ClientID, "\r\n") {
		return errors.New("sign_in: client_id has a line break")
	}
	for _, sc := range si.Scopes {
		if !scopeToken.MatchString(sc) {
			return fmt.Errorf("sign_in: %q is not a scope", sc)
		}
	}
	for _, h := range si.PrivateHosts {
		if h == "" || strings.ContainsAny(h, "/:@ \t\r\n") {
			return fmt.Errorf("sign_in: private_hosts: %q is not a host name or IPv4 address", h)
		}
	}
	if b.Discovery != DiscoveryInstance {
		return errors.New("sign_in: discovery must be instance (what a server lists may depend on the account)")
	}
	return nil
}

// checkProxy accepts http:// and https:// proxies given as a host and a
// port, without user information (credentials go into proxy_headers).
func checkProxy(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("proxy: %q is not a proxy URL (http://host:port, without user information; send credentials with proxy_headers)", s)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("proxy: scheme must be http or https, not %q", u.Scheme)
	}
	return nil
}

// checkHeaders checks the headers of key (headers, proxy_headers): names,
// values without line breaks, and credentials that credentials lists.
func checkHeaders(key string, headers map[string]string, creds []Credential) error {
	for _, k := range slices.Sorted(maps.Keys(headers)) {
		v := headers[k]
		if !headerName.MatchString(k) {
			return fmt.Errorf("%s: %q is not a header name", key, k)
		}
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("%s: %s: the value has a line break", key, k)
		}
		for _, m := range credentialRef.FindAllStringSubmatch(v, -1) {
			if !slices.ContainsFunc(creds, func(c Credential) bool { return c.Name == m[1] }) {
				return fmt.Errorf("%s: %s names the credential %s, which credentials does not list", key, k, m[1])
			}
		}
	}
	return nil
}

var credentialRef = regexp.MustCompile(`\$\{CREDENTIAL:([A-Za-z0-9_][A-Za-z0-9_.-]{0,63})\}`)

// IsLocalHost reports whether host names this host: localhost or a
// loopback address.
func IsLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// secretWords are what the name of a key holding a secret contains;
// secretSuffix what it ends with (GITHUB_PAT, OPENAI_KEY, X-Auth).
var (
	secretWords  = regexp.MustCompile(`(?i)secret|token|passw|private|api[_-]?key|access[_-]?key|authorization|cookie|credential`)
	secretSuffix = regexp.MustCompile(`(?i)(^|[_.-])(pat|key|auth)$`)
)

// SecretName reports whether the name of a key, an environment variable
// or a header looks like it holds a secret. credentials (a list of names
// and paths) does not.
func SecretName(k string) bool {
	if strings.EqualFold(k, "credentials") {
		return false
	}
	return secretWords.MatchString(k) || secretSuffix.MatchString(k)
}

// OwnApprovalsNeedPassword reports approvals.self_needs_password (true
// unless set to false).
func (g *Gateway) OwnApprovalsNeedPassword() bool {
	return g.Approvals.SelfNeedsPassword == nil || *g.Approvals.SelfNeedsPassword
}
