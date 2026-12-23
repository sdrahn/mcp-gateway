package policydata

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func decodeObj(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return m
}

const dropBase = `{"roles":{"admin":{"permissions":[]},"ops":{"permissions":[]}},
"bindings":{"users":{"alice":["admin"]},"groups":{"wheel":["admin","ops"]}},
"approvers":{"fs":["self"],"default":["group:wheel"]}}`

func TestDropInDir(t *testing.T) {
	if got := DropInDir("/etc/mcp-gateway/policy/rbac"); got != "/etc/mcp-gateway/policy/rbac.d" {
		t.Errorf("got %q", got)
	}
	if got := DropInDir("/somewhere/else"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestDropInsList(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"50-b.yaml", "10-a.yml", ".hidden.yaml", "notes.txt", "x.json"} {
		writeFile(t, filepath.Join(dir, n), "{}")
	}
	if err := os.Mkdir(filepath.Join(dir, "sub.yaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := DropIns(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(dir, "10-a.yml"), filepath.Join(dir, "50-b.yaml")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	if got, err := DropIns(filepath.Join(dir, "missing")); err != nil || got != nil {
		t.Errorf("missing: %q %v", got, err)
	}
}

func TestMerge(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "10.yaml")
	b := filepath.Join(dir, "20.yaml")
	writeFile(t, a, `
roles:
  ops: {permissions: [{server: fs, tool: 'read_*'}]}
  newrole: {permissions: []}
bindings:
  users: {schubi: [ops], alice: [ops, admin]}
  groups: {dev: [ops]}
approvers:
  fs: ["role:admin"]
`)
	writeFile(t, b, `
remove:
  roles: [admin]
  bindings:
    groups: {wheel: [admin]}
    users: {alice: []}
  approvers: [default]
bindings:
  users: {schubi: [newrole]}
`)
	out, err := Merge([]byte(dropBase), []string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	m := decodeObj(t, out)
	want := map[string]any{
		"roles": map[string]any{
			"ops":     map[string]any{"permissions": []any{map[string]any{"server": "fs", "tool": "read_*"}}},
			"newrole": map[string]any{"permissions": []any{}},
		},
		"bindings": map[string]any{
			"users":  map[string]any{"schubi": []any{"ops", "newrole"}},
			"groups": map[string]any{"wheel": []any{"ops"}, "dev": []any{"ops"}},
		},
		"approvers": map[string]any{"fs": []any{"role:admin"}},
	}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("got %s", out)
	}
}

func TestMergeNone(t *testing.T) {
	out, err := Merge([]byte(dropBase), nil)
	if err != nil || string(out) != dropBase {
		t.Errorf("%q %v", out, err)
	}
}

func TestMergeKeepsNumbersAndAngles(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.yaml")
	writeFile(t, a, "version: 1\n")
	out, err := Merge([]byte(`{"version": 1, "x": 12345678901234567890, "p": "<a>"}`), []string{a})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"12345678901234567890", "<a>"} {
		if !strings.Contains(string(out), w) {
			t.Errorf("%s lost: %s", w, out)
		}
	}
}

func TestMergeErrorsNameTheFile(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"unknown.yaml": "rolez: {}\n",
		"shape.yaml":   "bindings: {users: {a: ops}}\n",
		"rm.yaml":      "remove: {servers: [x]}\n",
		"bad.yaml":     "roles: [\n",
		"list.yaml":    "- a\n",
	} {
		f := filepath.Join(dir, name)
		writeFile(t, f, content)
		_, err := Merge([]byte(dropBase), []string{f})
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReadOrDropIns(t *testing.T) {
	root := t.TempDir()
	rbac := filepath.Join(root, "policy", "rbac")
	def := filepath.Join(root, "shipped.yaml")
	writeFile(t, def, "roles:\n  admin: {permissions: []}\nbindings:\n  groups: {wheel: [admin]}\n")
	writeFile(t, filepath.Join(root, "policy", "rbac.d", "50.yaml"), "bindings:\n  users: {schubi: [admin]}\n")

	// The shipped default stays in force, the drop-in adds to it.
	file, data, _, err := ReadOr(filepath.Join(rbac, "data.yaml"), def)
	if err != nil || file != def {
		t.Fatal(file, err)
	}
	b := decodeObj(t, data)["bindings"].(map[string]any)
	if _, ok := b["groups"].(map[string]any)["wheel"]; !ok || b["users"].(map[string]any)["schubi"] == nil {
		t.Errorf("got %s", data)
	}

	// So does data.yaml of the administrator, when there is one.
	writeFile(t, filepath.Join(rbac, "data.yaml"), "roles:\n  admin: {permissions: []}\n")
	_, data, _, err = ReadOr(filepath.Join(rbac, "data.yaml"), def)
	if err != nil {
		t.Fatal(err)
	}
	if b := decodeObj(t, data)["bindings"].(map[string]any); b["groups"] != nil || b["users"] == nil {
		t.Errorf("got %s", data)
	}
}

func TestPlanRenderDropIns(t *testing.T) {
	root := t.TempDir()
	rbac := filepath.Join(root, "rbac")
	shipped := t.TempDir()
	def := filepath.Join(root, "shipped.yaml")
	writeFile(t, def, "roles:\n  admin: {permissions: []}\nbindings:\n  groups: {wheel: [admin]}\n")
	drop := filepath.Join(root, "rbac.d", "50.yaml")
	writeFile(t, drop, "bindings:\n  users: {schubi: [admin, nope]}\n")

	p, err := PlanRender(rbac, def, shipped)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Sources) != 1 || len(p.Sources[0].DropIns) != 1 || p.Sources[0].DropIns[0] != drop {
		t.Fatalf("sources %+v", p.Sources)
	}
	if !strings.Contains(string(p.Sources[0].JSON), `"schubi"`) {
		t.Errorf("not merged: %s", p.Sources[0].JSON)
	}
	// The schema checks the merged role data.
	if len(p.Problems) != 1 || !strings.Contains(p.Problems[0], `unknown role "nope"`) {
		t.Errorf("problems %q", p.Problems)
	}

	// A broken drop-in is an error naming it: the last rendering stays.
	writeFile(t, drop, "bogus: 1\n")
	if _, err := PlanRender(rbac, def, shipped); err == nil || !strings.Contains(err.Error(), drop) {
		t.Errorf("err %v", err)
	}
}

func TestProvenance(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "10.yaml")
	b := filepath.Join(dir, "20.yaml")
	writeFile(t, a, "roles:\n  ops: {permissions: []}\nbindings:\n  users: {schubi: [ops]}\napprovers:\n  fs: [self]\n")
	writeFile(t, b, "remove:\n  bindings:\n    groups: {wheel: [admin]}\nbindings:\n  users: {schubi: [admin]}\n")
	layers, err := ReadLayers([]string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergeLayers([]byte(dropBase), layers)
	if err != nil {
		t.Fatal(err)
	}
	o, err := Provenance("base.yaml", []byte(dropBase), layers, merged)
	if err != nil {
		t.Fatal(err)
	}
	if o.Roles["admin"] != "base.yaml" || o.Roles["ops"] != a || o.Approvers["fs"] != a || o.Approvers["default"] != "base.yaml" {
		t.Errorf("roles/approvers: %+v", o)
	}
	if o.Bindings["users"]["alice"]["admin"] != "base.yaml" || o.Bindings["users"]["schubi"]["ops"] != a || o.Bindings["users"]["schubi"]["admin"] != b {
		t.Errorf("users: %+v", o.Bindings)
	}
	// wheel lost admin, and ops stays (the base's, not removed).
	if _, ok := o.Bindings["groups"]["wheel"]["admin"]; ok || o.Bindings["groups"]["wheel"]["ops"] != "base.yaml" {
		t.Errorf("groups: %+v", o.Bindings)
	}
}
