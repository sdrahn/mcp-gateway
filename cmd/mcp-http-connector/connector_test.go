package main

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/jsonrpc"
)

// fakeServer is a Streamable HTTP MCP server for the tests.
type fakeServer struct {
	t       *testing.T
	mu      sync.Mutex
	headers []http.Header // of each POST after initialize
	deleted bool
	expired bool // answer 404 to the session
	get     chan string
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	expired := f.expired
	f.mu.Unlock()
	if r.Header.Get("Mcp-Session-Id") != "" && (expired || r.Header.Get("Mcp-Session-Id") != "s1") {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodDelete:
		f.mu.Lock()
		f.deleted = true
		f.mu.Unlock()
		return
	case http.MethodGet:
		w.Header().Set("Content-Type", "text/event-stream")
		if last := r.Header.Get("Last-Event-ID"); last == "c3-1" {
			// The rest of the dropped stream of request 3.
			_, _ = fmt.Fprint(w, "id: c3-2\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"resumed\":true}}\n\n")
			return
		}
		w.(http.Flusher).Flush()
		for {
			select {
			case msg := <-f.get:
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	}
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &m)
	if m.Method != "initialize" {
		f.mu.Lock()
		f.headers = append(f.headers, r.Header.Clone())
		f.mu.Unlock()
	}
	switch m.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "s1")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"fake","version":"1"}}}`, m.ID)
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/call":
		// Progress, then the answer, on the request's event stream.
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, ": comment\n\nid: c2-1\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\n")
		_, _ = fmt.Fprint(w, "data: \"params\":{\"progressToken\":\"p\",\"progress\":1}}\n\n")
		_, _ = fmt.Fprintf(w, "id: c2-2\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[]}}\n\n", m.ID)
	case "slow/dropped":
		// The stream breaks after the first event: resumed with GET.
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "id: c3-1\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n\n")
	case "broken":
		http.Error(w, "upstream trouble", http.StatusInternalServerError)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

// pipe runs a connector against srv and returns a writer for the
// gateway's side, a reader of the lines the connector writes, and a wait
// for its end.
func pipe(t *testing.T, srv *httptest.Server, headers []string, credDir string) (io.WriteCloser, *bufio.Scanner, func() error) {
	t.Helper()
	c, err := newConnector(srv.URL, options{headers: headers, credDir: credDir})
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := c.serve(context.Background(), inR, outW)
		_ = outW.Close()
		done <- err
	}()
	sc := bufio.NewScanner(outR)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	return inW, sc, func() error {
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("connector did not end")
			return nil
		}
	}
}

func next(t *testing.T, sc *bufio.Scanner) string {
	t.Helper()
	line := make(chan string, 1)
	go func() {
		if sc.Scan() {
			line <- sc.Text()
		} else {
			line <- "EOF " + fmt.Sprint(sc.Err())
		}
	}()
	select {
	case l := <-line:
		return l
	case <-time.After(5 * time.Second):
		t.Fatal("no line from the connector")
		return ""
	}
}

func send(t *testing.T, w io.Writer, msg string) {
	t.Helper()
	if _, err := io.WriteString(w, msg+"\n"); err != nil {
		t.Fatal(err)
	}
}

func TestConnector(t *testing.T) {
	f := &fakeServer{t: t, get: make(chan string, 1)}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cred := t.TempDir()
	if err := os.WriteFile(filepath.Join(cred, "token"), []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in, out, wait := pipe(t, srv, []string{"Authorization: Bearer ${CREDENTIAL:token}"}, cred)

	send(t, in, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if l := next(t, out); !strings.Contains(l, `"protocolVersion":"2025-06-18"`) || strings.Contains(l, "\n") {
		t.Fatalf("initialize: %s", l)
	}
	send(t, in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	// A request answered on an event stream: the progress, named as the
	// request's (jsonrpc.RelatedMeta), then the answer.
	send(t, in, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{}}`)
	if l := next(t, out); l != `{"jsonrpc":"2.0","method":"notifications/progress","params":{"_meta":{"`+jsonrpc.RelatedMeta+`":2},"progress":1,"progressToken":"p"}}` {
		t.Fatalf("progress: %s", l)
	}
	if l := next(t, out); l != `{"jsonrpc":"2.0","id":2,"result":{"content":[]}}` {
		t.Fatalf("answer: %s", l)
	}

	// What the server sends outside a request comes on the GET stream.
	f.get <- `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`
	if l := next(t, out); l != `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}` {
		t.Fatalf("GET stream: %s", l)
	}

	// A stream that breaks before the answer is resumed after its last event.
	send(t, in, `{"jsonrpc":"2.0","id":3,"method":"slow/dropped"}`)
	if l := next(t, out); !strings.Contains(l, "notifications/message") {
		t.Fatalf("before the break: %s", l)
	}
	if l := next(t, out); l != `{"jsonrpc":"2.0","id":3,"result":{"resumed":true}}` {
		t.Fatalf("resumed: %s", l)
	}

	// An HTTP error answers the call with a JSON-RPC error.
	send(t, in, `{"jsonrpc":"2.0","id":4,"method":"broken"}`)
	if l := next(t, out); !strings.Contains(l, `"id":4`) || !strings.Contains(l, "500") || !strings.Contains(l, "upstream trouble") {
		t.Fatalf("error: %s", l)
	}

	_ = in.Close()
	if err := wait(); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.deleted {
		t.Error("the session was not ended (DELETE)")
	}
	for _, h := range f.headers {
		if h.Get("Mcp-Session-Id") != "s1" || h.Get("MCP-Protocol-Version") != "2025-06-18" || h.Get("Authorization") != "Bearer s3cret" {
			t.Errorf("headers %v", h)
		}
	}
}

// When the server ends the session (404), the call fails and the
// connector ends, so that the gateway starts a new instance.
func TestConnectorSessionGone(t *testing.T) {
	f := &fakeServer{t: t, get: make(chan string)}
	srv := httptest.NewServer(f)
	defer srv.Close()
	in, out, wait := pipe(t, srv, nil, "")
	send(t, in, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	next(t, out)
	f.mu.Lock()
	f.expired = true
	f.mu.Unlock()
	send(t, in, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	// The POST or the GET stream notices first: the call fails, or the
	// connector ends before answering it (the gateway fails the call when
	// the instance ends).
	if l := next(t, out); !strings.HasPrefix(l, "EOF") && (!strings.Contains(l, `"id":2`) || !strings.Contains(l, "ended the session")) {
		t.Fatalf("got %s", l)
	}
	if err := wait(); err == nil || !strings.Contains(err.Error(), "ended the session") {
		t.Fatalf("connector ended with %v", err)
	}
}

func TestNewConnector(t *testing.T) {
	for _, c := range []struct {
		url     string
		headers []string
		resolve []string
		proxy   string
		// proxyHeaders are -proxy-header values.
		proxyHeaders []string
		err          string
	}{
		{url: "https://mcp.example.com/mcp"},
		{url: "http://127.0.0.1:8080/mcp"},
		{url: "http://localhost/mcp"},
		{url: "http://mcp.example.com/mcp", err: "only to a local address"},
		{url: "ftp://x/", err: "scheme"},
		{url: "/mcp", err: "absolute"},
		{url: "https://x/", headers: []string{"NoColon"}, err: "Name: value"},
		{url: "https://x/", headers: []string{"X-Key: ${CREDENTIAL:k}"}, err: "no $CREDENTIALS_DIRECTORY"},
		{url: "https://x/", resolve: []string{"x:443:192.0.2.1", "x:443:[2001:db8::1]"}},
		{url: "https://x/", resolve: []string{"x:443:not-an-ip"}, err: "host:port:address"},
		{url: "https://x/", proxy: "http://proxy:3128", proxyHeaders: []string{"Proxy-Authorization: Basic eDp5"}},
		{url: "https://x/", proxy: "https://proxy:3128"},
		{url: "http://127.0.0.1:8080/mcp", proxy: "http://proxy:3128", err: "only for an https:// -url"},
		{url: "https://x/", proxy: "socks5://proxy:1080", err: "-proxy: want"},
		{url: "https://x/", proxy: "http://u:p@proxy:3128", err: "-proxy: want"},
		{url: "https://x/", proxyHeaders: []string{"A: b"}, err: "only with -proxy"},
		{url: "https://x/", proxy: "http://proxy:3128", proxyHeaders: []string{"NoColon"}, err: "-proxy-header: want"},
	} {
		_, err := newConnector(c.url, options{headers: c.headers, resolve: c.resolve, proxy: c.proxy, proxyHeaders: c.proxyHeaders})
		if (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// -resolve sends the connection to the address given, whatever the name
// resolves to.
func TestResolve(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	c, err := newConnector("http://localhost:"+port+"/mcp", options{resolve: []string{"localhost:" + port + ":127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.client.Post(c.endpoint, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

// -proxy tunnels to the server with CONNECT, sending -proxy-header (with
// its credential) to the proxy only; -resolve applies to the proxy's
// name, and TLS ends at the server.
func TestProxy(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("the server got Proxy-Authorization")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer srv.Close()
	var connects []string
	var mu sync.Mutex
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Proxy-Authorization") != "Basic c2VjcmV0" {
			http.Error(w, "no", http.StatusProxyAuthRequired)
			return
		}
		mu.Lock()
		connects = append(connects, r.Host)
		mu.Unlock()
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		go func() { _, _ = io.Copy(up, rw); _ = up.Close() }()
		_, _ = io.Copy(conn, up)
		_ = conn.Close()
	}))
	defer proxy.Close()

	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, "proxy"), []byte("c2VjcmV0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	port := proxy.URL[strings.LastIndex(proxy.URL, ":")+1:]
	c, err := newConnector(srv.URL+"/mcp", options{
		proxy:        "http://proxy.invalid:" + port,
		proxyHeaders: []string{"Proxy-Authorization: Basic ${CREDENTIAL:proxy}"},
		resolve:      []string{"proxy.invalid:" + port + ":127.0.0.1"},
		credDir:      credDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	resp, err := c.client.Post(c.endpoint, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status %d", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(connects) != 1 || connects[0] != strings.TrimPrefix(srv.URL, "https://") {
		t.Errorf("CONNECTs %v", connects)
	}
}

func TestRunUsage(t *testing.T) {
	var out, errb strings.Builder
	if rc := run(context.Background(), []string{"-version"}, strings.NewReader(""), &out, &errb); rc != 0 || !strings.HasPrefix(out.String(), name) {
		t.Errorf("-version: %d %q", rc, out.String())
	}
	if rc := run(context.Background(), []string{"-url", "ftp://x"}, strings.NewReader(""), &out, &errb); rc != 2 {
		t.Errorf("bad url: %d", rc)
	}
}

// With -sign-in, a 401 makes the connector ask the gateway for a new
// token and send the request again; if the gateway has none, it ends with
// status 77. Without -sign-in, the call fails and the connector goes on.
func TestConnectorUnauthorized(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer new" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
	}))
	defer srv.Close()
	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n"

	// gateway runs the connector and answers its requests for a token
	// with answer (a JSON-RPC result or error member); it returns the
	// exit status and what the connector wrote, but the token requests.
	gateway := func(answer string) (int, string, []string) {
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		done := make(chan int, 1)
		var errb strings.Builder
		go func() {
			done <- run(context.Background(), []string{"-url", srv.URL, "-sign-in", "-header", "Authorization: Bearer old"}, inR, outW, &errb)
			_ = outW.Close()
		}()
		_, _ = io.WriteString(inW, initialize)
		var out strings.Builder
		var asked []string
		r := bufio.NewReader(outR)
		for {
			line, err := r.ReadString('\n')
			if strings.Contains(line, `"method":"mcp-gateway/token"`) {
				var m struct {
					ID     string            `json:"id"`
					Params map[string]string `json:"params"`
				}
				_ = json.Unmarshal([]byte(line), &m)
				asked = append(asked, m.Params["refused"])
				_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":"`+m.ID+`",`+answer+"}\n")
				continue
			}
			out.WriteString(line)
			if strings.Contains(line, `"id":1`) {
				_ = inW.Close() // answered: stdin ends
			}
			if err != nil {
				break
			}
		}
		return <-done, out.String(), asked
	}

	// A new token: the request goes through with it.
	rc, out, asked := gateway(`"result":{"access_token":"new","expires_at":"2026-10-04T18:00:00Z"}`)
	if rc != 0 || !strings.Contains(out, `"protocolVersion":"2025-06-18"`) || len(asked) != 1 || asked[0] != "old" {
		t.Errorf("new token: rc %d, out %q, asked %v", rc, out, asked)
	}
	mu.Lock()
	if len(seen) < 2 || seen[0] != "POST Bearer old" || seen[1] != "POST Bearer new" {
		t.Errorf("requests %v", seen)
	}
	mu.Unlock()

	// No token: status 77, the call fails naming the refusal.
	rc, out, _ = gateway(`"error":{"code":-32603,"message":"refused the access token: not signed in"}`)
	if rc != exitUnauthorized || !strings.Contains(out, "refused the access token") {
		t.Errorf("no token: rc %d, out %q", rc, out)
	}

	var plain, errb strings.Builder
	if rc := run(context.Background(), []string{"-url", srv.URL}, strings.NewReader(initialize), &plain, &errb); rc == exitUnauthorized || !strings.Contains(plain.String(), "401") {
		t.Errorf("without -sign-in: rc %d, %q", rc, plain.String())
	}
}

// -ca-file: a server whose certificate a private CA signed; plain http://
// to a cluster's Service.
func TestConnectorCAFileAndClusterHTTP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	for name, o := range map[string]options{"with the CA": {caPEM: ca}, "without": {}} {
		c, err := newConnector(srv.URL+"/mcp", o)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.client.Post(c.endpoint, "application/json", strings.NewReader("{}"))
		if err == nil {
			_ = resp.Body.Close()
		}
		if (err == nil) != (name == "with the CA") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := newConnector(srv.URL+"/mcp", options{caPEM: []byte("not a certificate")}); err == nil {
		t.Error("-ca-file without a certificate accepted")
	}
	if _, err := newConnector("http://echo.agents.svc:8080/mcp", options{}); err != nil {
		t.Errorf("http:// to a cluster's Service: %v", err)
	}
	if _, err := newConnector("http://echo.agents.svc:8080/mcp", options{caPEM: ca}); err == nil {
		t.Error("-ca-file with http:// accepted")
	}
	if _, err := newConnector("http://mcp.example.com/mcp", options{}); err == nil {
		t.Error("http:// to another host accepted")
	}
}

// The connector follows a redirect within the endpoint's origin only: a
// redirect to another port (or host) is refused, and the other server
// never gets the request (#505).
func TestConnectorRedirectsSameOriginOnly(t *testing.T) {
	var reached atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(true)
		_, _ = io.WriteString(w, "other")
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.URL+"/x", http.StatusTemporaryRedirect)
		case "/here":
			http.Redirect(w, r, "/mcp", http.StatusTemporaryRedirect)
		default:
			_, _ = io.WriteString(w, "mcp")
		}
	}))
	defer srv.Close()
	c, err := newConnector(srv.URL+"/mcp", options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.client.Get(srv.URL + "/away"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("redirect to another port: %v", err)
	}
	if reached.Load() {
		t.Error("the other server got the request")
	}
	resp, err := c.client.Get(srv.URL + "/here")
	if err != nil {
		t.Fatalf("redirect within the origin: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != "mcp" {
		t.Errorf("redirect within the origin: %q", b)
	}
	for _, tc := range []struct{ a, b string }{
		{"https://h/x", "https://H:443/y"},
		{"http://h/x", "http://h:80/y"},
	} {
		ua, _ := url.Parse(tc.a)
		ub, _ := url.Parse(tc.b)
		if origin(ua) != origin(ub) {
			t.Errorf("origin(%s) %s != origin(%s) %s", tc.a, origin(ua), tc.b, origin(ub))
		}
	}
}
