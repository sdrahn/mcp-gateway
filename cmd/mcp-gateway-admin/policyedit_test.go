package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type policyOut struct {
	File     string          `json:"file"`
	Origin   string          `json:"origin"`
	Ignored  []string        `json:"ignored"`
	Data     json.RawMessage `json:"data"`
	YAML     string          `json:"yaml"`
	Error    string          `json:"error"`
	Mode     string          `json:"mode"`
	Target   string          `json:"target"`
	Merged   json.RawMessage `json:"merged"`
	Sources  json.RawMessage `json:"sources"`
	Written  bool            `json:"written"`
	Problems []string        `json:"problems"`
}

// policy show and write as Cockpit's role editor uses them: the file in
// force as JSON, and changes written to data.yaml with its comments.
func TestPolicyShowWrite(t *testing.T) {
	dir := t.TempDir()
	rbac := filepath.Join(dir, "rbac")
	if err := os.MkdirAll(rbac, 0o755); err != nil {
		t.Fatal(err)
	}
	def := filepath.Join(dir, "default.yaml")
	if err := os.WriteFile(def, []byte("# shipped\nroles:\n  viewer: {permissions: []}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := stdin
	t.Cleanup(func() { stdin = saved })
	run := func(input string, args ...string) (int, policyOut, string) {
		t.Helper()
		stdin = strings.NewReader(input)
		var out, errb bytes.Buffer
		rc := runPolicy(append(args, "-policy-data", filepath.Join(rbac, "data.json"), "-default-policy-data", def,
			"-shipped-policy", filepath.Join(dir, "none")), &out, &errb)
		var po policyOut
		if out.Len() > 0 {
			if err := json.Unmarshal(out.Bytes(), &po); err != nil {
				t.Fatalf("%v: %s", err, out.String())
			}
		}
		return rc, po, errb.String()
	}
	compact := func(b []byte) string { return strings.Join(strings.Fields(string(b)), "") }

	// The shipped default in force: the page edits the drop-in of its own
	// (TestPolicyDropIn); "data" is that file's, here none yet.
	rc, po, _ := run("", "show")
	if rc != 0 || po.Origin != "default" || po.File != def || po.Mode != "dropin" || compact(po.Data) != `{}` {
		t.Fatalf("show default: %d %+v", rc, po)
	}
	// The administrator's own data.yaml, as before: saved whole.
	yml := filepath.Join(rbac, "data.yaml")
	if err := os.WriteFile(yml, []byte("roles:\n  viewer: {permissions: []}\nbindings:\n  users:\n    alice: [viewer]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The administrator comments it; a change from the page keeps that.
	b, _ := os.ReadFile(yml)
	commented := strings.Replace(string(b), "  users:", "  # who is who: ticket 42\n  users:", 1)
	if err := os.WriteFile(yml, []byte(commented), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(yml, 0o640); err != nil {
		t.Fatal(err)
	}
	rc, po, _ = run("", "show")
	if rc != 0 || po.Origin != "yaml" || !strings.Contains(po.YAML, "ticket 42") {
		t.Fatalf("show yaml: %d %+v", rc, po)
	}
	rc, po, _ = run(`{"roles": {"viewer": {"permissions": []}}, "bindings": {"users": {"alice": ["viewer"], "bob": ["viewer"]}}}`, "write")
	b, _ = os.ReadFile(yml)
	if rc != 0 || !po.Written || !strings.Contains(string(b), "# who is who: ticket 42") || !strings.Contains(string(b), "bob: [viewer]") {
		t.Fatalf("write keeps comments: %d %+v\n%s", rc, po, b)
	}
	if fi, _ := os.Stat(yml); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode())
	}
	// Data the schema refuses is not written, and the problems are named.
	rc, po, _ = run(`{"roles": {}, "binding": {}}`, "write")
	b2, _ := os.ReadFile(yml)
	if rc != exitRefused || po.Written || len(po.Problems) == 0 || !strings.Contains(po.Problems[0], "'binding' not allowed") || string(b2) != string(b) {
		t.Errorf("refused: %d %+v", rc, po)
	}
	// Raw YAML from the raw editor: checked, then written as it is.
	raw := "# all mine\nroles:\n  viewer: {permissions: []}  # kept\n"
	rc, po, _ = run(raw, "write", "--yaml", "--dry-run")
	if b3, _ := os.ReadFile(yml); rc != 0 || po.Written || compact(po.Data) != `{"roles":{"viewer":{"permissions":[]}}}` || string(b3) != string(b) {
		t.Errorf("dry run: %d %+v", rc, po)
	}
	rc, po, _ = run(raw, "write", "--yaml")
	if b3, _ := os.ReadFile(yml); rc != 0 || !po.Written || string(b3) != raw {
		t.Errorf("raw YAML: %d %+v\n%s", rc, po, b3)
	}
	if rc, po, _ = run("roles: {}\nroles: {}\n", "write", "--yaml"); rc != exitRefused || !strings.Contains(strings.Join(po.Problems, " "), "already defined") {
		t.Errorf("broken YAML: %d %+v", rc, po)
	}
	// data.json next to it: still ignored, and named.
	if err := os.WriteFile(filepath.Join(rbac, "data.json"), []byte(`{"roles": {}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	rc, po, _ = run(`{"roles": {}}`, "write")
	if rc != 0 || len(po.Ignored) != 1 || !strings.HasSuffix(po.Ignored[0], "data.json") {
		t.Errorf("ignored: %d %+v", rc, po)
	}
	// data.json alone: shown converted, saving writes data.yaml beside it.
	if err := os.Remove(yml); err != nil {
		t.Fatal(err)
	}
	rc, po, _ = run("", "show")
	if rc != 0 || po.Origin != "json" || !strings.Contains(po.YAML, "roles: {}") {
		t.Errorf("show json: %d %+v", rc, po)
	}
	// A file in force that does not parse is shown as text, with the error.
	if err := os.WriteFile(yml, []byte("roles: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rc, po, _ = run("", "show")
	if rc != 0 || po.Error == "" || po.YAML != "roles: [\n" || string(po.Data) != "null" {
		t.Errorf("show broken: %d %+v", rc, po)
	}
}

// Where the shipped default is in force, "policy write" stores the
// difference in a drop-in of its own, and "policy show" tells the source
// of each entry.
func TestPolicyDropIn(t *testing.T) {
	dir := t.TempDir()
	rbac := filepath.Join(dir, "rbac")
	if err := os.MkdirAll(rbac, 0o755); err != nil {
		t.Fatal(err)
	}
	def := filepath.Join(dir, "default.yaml")
	if err := os.WriteFile(def, []byte("roles:\n  viewer: {permissions: []}\n  ops: {permissions: []}\nbindings:\n  groups: {wheel: [ops]}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "rbac.d", "10-site.yaml")
	if err := os.MkdirAll(filepath.Dir(other), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("bindings:\n  users: {carol: [viewer]}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	late := filepath.Join(dir, "rbac.d", "90-late.yaml")
	if err := os.WriteFile(late, []byte("bindings:\n  users: {dave: [viewer]}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := stdin
	t.Cleanup(func() { stdin = saved })
	run := func(input string, args ...string) (int, policyOut) {
		t.Helper()
		stdin = strings.NewReader(input)
		var out, errb bytes.Buffer
		rc := runPolicy(append(args, "-policy-data", filepath.Join(rbac, "data.json"), "-default-policy-data", def,
			"-shipped-policy", filepath.Join(dir, "none")), &out, &errb)
		var po policyOut
		if out.Len() > 0 {
			if err := json.Unmarshal(out.Bytes(), &po); err != nil {
				t.Fatalf("%v: %s", err, out.String())
			}
		}
		return rc, po
	}
	own := filepath.Join(dir, "rbac.d", "50-mcp-gateway-admin.yaml")

	rc, po := run("", "show")
	if rc != 0 || po.Mode != "dropin" || po.Target != own || !strings.Contains(string(po.Merged), `"carol"`) {
		t.Fatalf("show: %d %+v", rc, po)
	}
	var src struct {
		Bindings map[string]map[string]map[string]struct {
			File      string
			Layer     string
			Removable bool
		}
	}
	if err := json.Unmarshal(po.Sources, &src); err != nil {
		t.Fatal(err)
	}
	if s := src.Bindings["groups"]["wheel"]["ops"]; s.Layer != "base" || !s.Removable {
		t.Errorf("wheel: %+v", s)
	}
	if s := src.Bindings["users"]["carol"]["viewer"]; s.Layer != "dropin" || s.File != other || !s.Removable {
		t.Errorf("carol: %+v", s)
	}
	// A drop-in read after ours cannot be taken away by it.
	if s := src.Bindings["users"]["dave"]["viewer"]; s.Layer != "dropin" || s.Removable {
		t.Errorf("dave: %+v", s)
	}

	// A binding is written to the drop-in only; the default is as it was.
	rc, po = run(`{"bindings": {"users": {"alice": ["viewer"]}}}`, "write")
	if rc != 0 || !po.Written || po.File != own || po.Mode != "dropin" {
		t.Fatalf("write: %d %+v", rc, po)
	}
	b, err := os.ReadFile(own)
	if err != nil || !strings.Contains(string(b), "alice: [viewer]") || strings.Contains(string(b), "carol") {
		t.Errorf("drop-in: %v\n%s", err, b)
	}
	if _, err := os.Stat(filepath.Join(rbac, "data.yaml")); err == nil {
		t.Error("data.yaml written")
	}
	rc, po = run("", "show")
	if rc != 0 || !strings.Contains(string(po.Merged), `"alice"`) || !strings.Contains(string(po.Data), `"alice"`) || strings.Contains(string(po.Data), "carol") {
		t.Errorf("show after: %d %+v", rc, po)
	}

	// A removal of a shipped binding, checked on what the files make
	// together: a binding to a role that does not exist is refused.
	rc, po = run(`{"remove": {"bindings": {"groups": {"wheel": ["ops"]}}}, "bindings": {"users": {"alice": ["viewer"]}}}`, "write")
	if rc != 0 || !po.Written || strings.Contains(string(po.Merged), `"wheel"`) {
		t.Errorf("remove: %d %+v", rc, po)
	}
	rc, po = run(`{"bindings": {"users": {"alice": ["nope"]}}}`, "write")
	if rc != exitRefused || po.Written || !strings.Contains(strings.Join(po.Problems, " "), `unknown role "nope"`) {
		t.Errorf("unknown role: %d %+v", rc, po)
	}
	// Raw YAML for the drop-in: an unknown key is refused, naming the file.
	rc, po = run("rolez: {}\n", "write", "--yaml")
	if rc != exitRefused || !strings.Contains(strings.Join(po.Problems, " "), "50-mcp-gateway-admin.yaml") {
		t.Errorf("unknown key: %d %+v", rc, po)
	}
}
