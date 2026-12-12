package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sdrahn/mcp-gateway/internal/doctor"
)

// Every command of the shipped examples has a child profile in the
// shipped local additions of mcp-server-exec.
func TestShippedExecProfiles(t *testing.T) {
	progs := execPrograms([]string{filepath.Join("..", "..", "packaging", "exec-server", "examples.yaml")})
	if len(progs) < 7 {
		t.Fatalf("%d commands in the examples: %+v", len(progs), progs)
	}
	var rules []string
	for _, f := range []struct {
		path  string
		depth int
	}{{"mcp-server-exec", 1}, {filepath.Join("local", "mcp-server-exec"), 0}} {
		b, err := os.ReadFile(filepath.Join("..", "..", "apparmor", f.path))
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, doctor.ExecRules(string(b), f.depth)...)
	}
	// As the examples name them, whatever this host's links are.
	for i := range progs {
		progs[i].Resolved = progs[i].Program
	}
	if r := doctor.ExecProfiles("exec", "mcp-server-exec", progs, rules, nil); r.Status != doctor.OK {
		t.Errorf("%+v", r)
	}
}
