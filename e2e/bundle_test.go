package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dropInArgs returns the opa arguments of the ExecStart= line in a
// shipped mcp-opa.service drop-in, with paths replaced.
func dropInArgs(t *testing.T, file string, replace ...string) []string {
	t.Helper()
	return unitArgs(t, file, nil, replace...)
}

// unitArgs is dropInArgs with environment variables for the command line:
// like systemd, an unquoted $NAME becomes the words of its value (none if
// it is unset).
func unitArgs(t *testing.T, file string, env map[string]string, replace ...string) []string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(b), "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		cmd, ok := strings.CutPrefix(line, "ExecStart=/usr/bin/opa ")
		if !ok {
			continue
		}
		var args []string
		for _, f := range strings.Fields(strings.NewReplacer(replace...).Replace(cmd)) {
			if name, ok := strings.CutPrefix(f, "$"); ok {
				args = append(args, strings.Fields(env[name])...)
				continue
			}
			args = append(args, f)
		}
		return args
	}
	t.Fatalf("no opa ExecStart= in %s", file)
	return nil
}

// unitEnv returns the Environment= settings of a unit file or drop-in.
func unitEnv(t *testing.T, file string, replace ...string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if kv, ok := strings.CutPrefix(line, "Environment="); ok {
			k, v, _ := strings.Cut(kv, "=")
			env[k] = strings.NewReplacer(replace...).Replace(v)
		}
	}
	return env
}

func signingKey(t *testing.T, dir string) (key, pub string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	key, pub = filepath.Join(dir, "signing.pem"), filepath.Join(dir, "verify.pem")
	writeFile(t, key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	writeFile(t, pub, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})))
	return key, pub
}

// tamper rewrites the bundle with edit applied to its data.json, keeping
// the signature.
func tamper(t *testing.T, bundle string, edit func(string) string) {
	t.Helper()
	f, err := os.Open(bundle)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	tr := tar.NewReader(zr)
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimPrefix(h.Name, "/") == "data.json" {
			body = []byte(edit(string(body)))
			h.Size = int64(len(body))
			found = true
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()
	if !found {
		t.Fatal("no data.json in the bundle")
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// opaGet queries OPA's REST API on a unix socket.
func opaGet(t *testing.T, sock, path string, v any) {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	resp, err := c.Get("http://opa" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}

func TestSignedBundle(t *testing.T) {
	opa := opaBinary(t)
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "hello.txt"), "hello bundle")
	keys := t.TempDir()
	key, pub := signingKey(t, keys)

	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	rbac := `{"roles": {"reader": {"permissions": [{"server": "fs", "tool": "read_*"}]}},
	  "bindings": {"groups": {}, "users": {"` + me.Username + `": ["reader"]}}}`
	var bundle, sock string
	// Build the bundle with mcp-policy-bundle from the policy logic and
	// the role data, and start OPA as the shipped drop-in does.
	e := setupWith(t, rbac, map[string]string{"fs": home}, "", func(tmp, opaSock string) []string {
		bundleDir := filepath.Join(tmp, "bundle")
		bundle, sock = filepath.Join(bundleDir, "policy.tar.gz"), opaSock
		cmd := exec.Command("sh", filepath.Join("..", "tools", "mcp-policy-bundle"),
			"-k", key, "-r", "e2e-1", "-n", "-o", bundle,
			"-V", filepath.Join("..", "policy"), "-L", filepath.Join(tmp, "data"))
		cmd.Env = append(os.Environ(), "OPA="+opa)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mcp-policy-bundle: %v\n%s", err, out)
		}
		if err := os.Link(pub, filepath.Join(bundleDir, "verify.pem")); err != nil {
			t.Fatal(err)
		}
		return dropInArgs(t, filepath.Join("..", "packaging", "opa", "signed-bundle.conf"),
			"/run/mcp-gateway/opa.sock", opaSock, "/etc/mcp-gateway/bundle", bundleDir)
	})

	t.Run("revision active", func(t *testing.T) {
		var resp struct {
			Result map[string]struct {
				Manifest struct {
					Revision string   `json:"revision"`
					Roots    []string `json:"roots"`
				} `json:"manifest"`
			} `json:"result"`
		}
		opaGet(t, sock, "/v1/data/system/bundles", &resp)
		if len(resp.Result) != 1 {
			t.Fatalf("bundles: %+v", resp.Result)
		}
		for _, b := range resp.Result {
			if b.Manifest.Revision != "e2e-1" {
				t.Fatalf("revision %q", b.Manifest.Revision)
			}
			// Only data.mcp, so the bundle can share an OPA.
			if len(b.Manifest.Roots) != 1 || b.Manifest.Roots[0] != "mcp" {
				t.Fatalf("roots %q", b.Manifest.Roots)
			}
		}
	})

	t.Run("decisions from the bundle", func(t *testing.T) {
		c := newClient(t, e.connect, e.gwSock, "fs")
		c.initialize(nil)
		text, isErr := toolResult(t, c.call(2, "read_file", map[string]any{"path": filepath.Join(home, "hello.txt")}))
		if isErr || text != "hello bundle" {
			t.Fatalf("got %q %v", text, isErr)
		}
		text, isErr = toolResult(t, c.call(3, "write_file", map[string]any{"path": filepath.Join(home, "x"), "content": "x"}))
		if !isErr || !strings.Contains(text, "no matching permission") {
			t.Fatalf("got %q %v", text, isErr)
		}
	})

	t.Run("tampered bundle refused", func(t *testing.T) {
		tamper(t, bundle, func(s string) string {
			return strings.Replace(s, `"bindings":{`, `"bindings":{"extra":{},`, 1)
		})
		args := dropInArgs(t, filepath.Join("..", "packaging", "opa", "signed-bundle.conf"),
			"/run/mcp-gateway/opa.sock", filepath.Join(t.TempDir(), "opa.sock"), "/etc/mcp-gateway/bundle", filepath.Dir(bundle))
		cmd := exec.Command(opa, args...)
		done := make(chan error, 1)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(out.String(), "digest mismatch") {
				t.Fatalf("exit %v: %s", err, out.String())
			}
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatal("OPA started with a tampered bundle")
		}
	})
}

func TestPolicyBundleKeygen(t *testing.T) {
	opa := opaBinary(t)
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not found")
	}
	dir := t.TempDir()
	key, bundle := filepath.Join(dir, "keys", "signing.pem"), filepath.Join(dir, "bundle", "policy.tar.gz")
	writeFile(t, filepath.Join(dir, "data", "rbac", "data.yaml"), "roles: {}\nbindings: {}\n")
	run := func(args ...string) (string, error) {
		cmd := exec.Command("sh", append([]string{filepath.Join("..", "tools", "mcp-policy-bundle")}, args...)...)
		cmd.Env = append(os.Environ(), "OPA="+opa)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	build := func() (string, error) {
		return run("-k", key, "-o", bundle, "-n", "-V", filepath.Join("..", "policy"), "-L", filepath.Join(dir, "data"))
	}

	if out, err := build(); err == nil || !strings.Contains(out, "create one with -G") {
		t.Fatalf("build without a key: %v %s", err, out)
	}
	if out, err := run("-G", "-k", key, "-o", bundle); err != nil {
		t.Fatalf("-G: %v %s", err, out)
	}
	for file, mode := range map[string]os.FileMode{key: 0o600, filepath.Join(dir, "bundle", "verify.pem"): 0o644} {
		st, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != mode {
			t.Errorf("%s: mode %v, want %v", file, st.Mode().Perm(), mode)
		}
	}
	if out, err := run("-G", "-k", key, "-o", bundle); err == nil || !strings.Contains(out, "not replacing") {
		t.Fatalf("second -G: %v %s", err, out)
	}
	if out, err := build(); err != nil {
		t.Fatalf("build with the generated key: %v %s", err, out)
	}
	// Role data that fails its schema is not signed.
	gateway := buildBinary(t, filepath.Join(dir, "bin"), "./cmd/mcp-gateway")
	bad := filepath.Join(dir, "bad")
	writeFile(t, filepath.Join(bad, "rbac", "data.yaml"), `{"roles": {"r": {"permissions": [{"server": "fs", "tool": "x", "efect": "deny"}]}}}`)
	cmd := exec.Command("sh", filepath.Join("..", "tools", "mcp-policy-bundle"),
		"-k", key, "-o", filepath.Join(dir, "bad.tar.gz"), "-n", "-V", filepath.Join("..", "policy"), "-L", bad)
	cmd.Env = append(os.Environ(), "OPA="+opa, "MCP_GATEWAY="+gateway)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "'efect' not allowed") {
		t.Fatalf("invalid role data: %v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "bad.tar.gz")); err == nil {
		t.Fatal("bundle written for invalid role data")
	}
	// data.yaml next to data.json: the bundle carries the YAML's role
	// data only (data.mcp.rbac as mcp-opa.service has it), and no other
	// file of rbac/.
	yml := filepath.Join(dir, "yml")
	writeFile(t, filepath.Join(yml, "rbac", "data.json"), `{"roles": {"old": {"permissions": []}}}`)
	writeFile(t, filepath.Join(yml, "rbac", "data.yaml"), "# in force\nroles:\n  new: {permissions: []}\n")
	writeFile(t, filepath.Join(yml, "rbac", "managers", "data.yaml"), "alice: bob\n")
	writeFile(t, filepath.Join(yml, "rbac", "notes.json"), `{"x": 1}`)
	ymlBundle := filepath.Join(dir, "yml.tar.gz")
	cmd = exec.Command("sh", filepath.Join("..", "tools", "mcp-policy-bundle"),
		"-k", key, "-o", ymlBundle, "-n", "-V", filepath.Join("..", "policy"), "-L", yml)
	cmd.Env = append(os.Environ(), "OPA="+opa, "MCP_GATEWAY="+gateway)
	b, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(b), filepath.Join(yml, "rbac", "data.json")+" is ignored: "+filepath.Join(yml, "rbac", "data.yaml")+" is in force") ||
		!strings.Contains(string(b), filepath.Join(yml, "rbac", "notes.json")+" is not role data") {
		t.Fatalf("bundle from data.yaml: %v %s", err, b)
	}
	b, err = exec.Command(opa, "eval", "--format", "raw", "--bundle", ymlBundle, "json.marshal(data.mcp.rbac)").CombinedOutput()
	if err != nil || strings.TrimSpace(string(b)) != `{"managers":{"alice":"bob"},"roles":{"new":{"permissions":[]}}}` {
		t.Fatalf("the bundle's role data: %v %s", err, b)
	}
	// Configuration in JSON is no longer read (since 1.7): a data.json
	// without a data.yaml, or a custom data file in JSON, is named, and no
	// bundle is built.
	left := filepath.Join(dir, "left")
	writeFile(t, filepath.Join(left, "rbac", "data.json"), `{"roles": {}}`)
	writeFile(t, filepath.Join(left, "limits", "data.json"), `{"max": 1}`)
	leftBundle := filepath.Join(dir, "left.tar.gz")
	cmd = exec.Command("sh", filepath.Join("..", "tools", "mcp-policy-bundle"),
		"-k", key, "-o", leftBundle, "-n", "-V", filepath.Join("..", "policy"), "-L", left)
	cmd.Env = append(os.Environ(), "OPA="+opa, "MCP_GATEWAY="+gateway)
	b, err = cmd.CombinedOutput()
	for _, f := range []string{filepath.Join(left, "rbac", "data.json"), filepath.Join(left, "limits", "data.json")} {
		if err == nil || !strings.Contains(string(b), f+": configuration in JSON is no longer read since 1.7: convert it to YAML with mcp-gateway-admin policy convert "+f) {
			t.Errorf("JSON left over: %s: %v %s", f, err, b)
		}
	}
	if _, err := os.Stat(leftBundle); err == nil {
		t.Error("bundle written with configuration in JSON")
	}
	// With mcp-policy-render (as installed), the bundle carries the role
	// data as rendered for directory mode: YAML read as the gateway reads
	// it ("yes" a string; OPA's YAML parser would read true).
	render := buildBinary(t, filepath.Join(dir, "bin"), "./cmd/mcp-policy-render")
	writeFile(t, filepath.Join(yml, "rbac", "managers", "data.yaml"), "alice: yes\n")
	cmd = exec.Command("sh", filepath.Join("..", "tools", "mcp-policy-bundle"),
		"-k", key, "-o", ymlBundle, "-n", "-V", filepath.Join("..", "policy"), "-L", yml, "-D", "")
	cmd.Env = append(os.Environ(), "OPA="+opa, "MCP_GATEWAY="+gateway, "MCP_POLICY_RENDER="+render)
	if b, err = cmd.CombinedOutput(); err != nil {
		t.Fatalf("bundle with mcp-policy-render: %v %s", err, b)
	}
	b, err = exec.Command(opa, "eval", "--format", "raw", "--bundle", ymlBundle, "json.marshal(data.mcp.rbac)").CombinedOutput()
	if err != nil || strings.TrimSpace(string(b)) != `{"managers":{"alice":"yes"},"roles":{"new":{"permissions":[]}}}` {
		t.Fatalf("the rendered bundle's role data: %v %s", err, b)
	}
	// No role data of the administrator's: the shipped default, taken whole.
	none := filepath.Join(dir, "none")
	if err := os.MkdirAll(filepath.Join(none, "rbac"), 0o755); err != nil {
		t.Fatal(err)
	}
	def := filepath.Join(dir, "default.yaml")
	writeFile(t, def, "roles:\n  viewer: {permissions: []}\n")
	for _, env := range [][]string{nil, {"MCP_POLICY_RENDER=" + render}} {
		cmd = exec.Command("sh", filepath.Join("..", "tools", "mcp-policy-bundle"),
			"-k", key, "-o", ymlBundle, "-n", "-V", filepath.Join("..", "policy"), "-L", none, "-D", def)
		cmd.Env = append(append(os.Environ(), "OPA="+opa, "MCP_GATEWAY="+gateway), env...)
		if b, err = cmd.CombinedOutput(); err != nil {
			t.Fatalf("bundle from the default %v: %v %s", env, err, b)
		}
		b, err = exec.Command(opa, "eval", "--format", "raw", "--bundle", ymlBundle, "json.marshal(data.mcp.rbac)").CombinedOutput()
		if err != nil || strings.TrimSpace(string(b)) != `{"roles":{"viewer":{"permissions":[]}}}` {
			t.Fatalf("the default in the bundle %v: %v %s", env, err, b)
		}
	}
	// The bundle verifies with the generated verification key.
	cmd = exec.Command(opa, "run", "--server", "--addr", "unix://"+filepath.Join(dir, "opa.sock"), "--bundle",
		"--verification-key", filepath.Join(dir, "bundle", "verify.pem"), bundle)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	waitFor(t, filepath.Join(dir, "opa.sock"))
}

// buildBinary is build, for tests whose local build function shadows it.
var buildBinary = build

// A bundle built where mcp-policy-render is installed carries the role
// data with the drop-ins (rbac.d) merged in, as OPA has it in directory
// mode.
func TestPolicyBundleDropIns(t *testing.T) {
	opa := opaBinary(t)
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not found")
	}
	dir := t.TempDir()
	render := build(t, filepath.Join(dir, "bin"), "./cmd/mcp-policy-render")
	writeFile(t, filepath.Join(dir, "data", "rbac", "data.yaml"), "roles:\n  viewer: {permissions: []}\nbindings:\n  users: {alice: [viewer]}\n")
	writeFile(t, filepath.Join(dir, "data", "rbac.d", "50-local.yaml"), "bindings:\n  users: {schubi: [viewer]}\n")
	key, bundle := filepath.Join(dir, "keys", "signing.pem"), filepath.Join(dir, "bundle", "policy.tar.gz")
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("sh", append([]string{filepath.Join("..", "tools", "mcp-policy-bundle")}, args...)...)
		cmd.Env = append(os.Environ(), "OPA="+opa, "MCP_POLICY_RENDER="+render, "MCP_GATEWAY=/nonexistent")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	run("-G", "-k", key, "-o", bundle)
	run("-k", key, "-o", bundle, "-n", "-V", filepath.Join("..", "policy"), "-L", filepath.Join(dir, "data"), "-D", "")

	f, err := os.Open(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(h.Name, "data.json") {
			continue
		}
		b, _ := io.ReadAll(tr)
		if strings.Contains(string(b), "schubi") && strings.Contains(string(b), "alice") {
			found = true
		}
	}
	if !found {
		t.Error("the bundle's role data lacks the drop-in's binding")
	}
}
