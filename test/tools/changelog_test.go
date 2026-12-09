// Package tools checks tools/changelog and the changelog part of
// tools/check-release against throwaway git repositories (#513).
package tools

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const released = "## v0.1.0 — 2026-11-04\n\nThe first.\n\n### Added\n\n- x\n"

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t",
		"GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// repo makes a repository with the tools and these files, committed.
func repo(t *testing.T, files map[string][]byte) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	d := t.TempDir()
	for _, tool := range []string{"changelog", "check-release", "check-tree"} {
		b, err := os.ReadFile(filepath.Join("../../tools", tool))
		if err != nil {
			t.Fatal(err)
		}
		files["tools/"+tool] = b
	}
	write(t, d, files)
	git(t, d, "init", "-q")
	git(t, d, "add", "-A")
	git(t, d, "commit", "-q", "-m", "x")
	return d
}

func write(t *testing.T, d string, files map[string][]byte) {
	t.Helper()
	for name, b := range files {
		p := filepath.Join(d, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func changelogRepo(t *testing.T, fragments map[string]string) string {
	t.Helper()
	files := map[string][]byte{
		"CHANGELOG.md":        []byte("# Changelog\n\nAll notable changes.\n\n" + released),
		"changes.d/README.md": []byte("# changes.d\n\n## A fragment\n\nnot a fragment itself\n"),
	}
	for name, s := range fragments {
		files["changes.d/"+name] = []byte(s)
	}
	return repo(t, files)
}

// The repository's own changes.d holds fragments only: make check and CI
// run this.
func TestChangelogOfThisRepository(t *testing.T) {
	if out, err := run(t, ".", "../../tools/changelog", "check"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestChangelogRelease(t *testing.T) {
	d := changelogRepo(t, map[string]string{
		"intro.md":                 "What 0.2.0 is about.\n\nUpgrading needs nothing.\n",
		"zz-compare.fixed.md":      "- compare exits with 1.\n",
		"b-second.added.md":        "- A second thing,\n  on two lines.\n",
		"a-first.added.md":         "- A first thing.\n- And another of it.\n",
		"old-option.removed.md":    "- `--old` is gone.\n",
		"old-key.deprecated.md":    "- `old_key` is deprecated.\n",
		"sign-in-port.security.md": "- A sign-in reaches 443 only.\n",
	})
	show, err := run(t, d, "tools/changelog", "show")
	if err != nil {
		t.Fatalf("show: %v: %s", err, show)
	}
	// Keep a Changelog's order of the headings.
	want := "What 0.2.0 is about.\n\nUpgrading needs nothing.\n\n" +
		"### Added\n\n- A first thing.\n- And another of it.\n- A second thing,\n  on two lines.\n\n" +
		"### Deprecated\n\n- `old_key` is deprecated.\n\n" +
		"### Removed\n\n- `--old` is gone.\n\n" +
		"### Fixed\n\n- compare exits with 1.\n\n" +
		"### Security\n\n- A sign-in reaches 443 only.\n\n"
	if show != want {
		t.Errorf("show:\n%q\nwant\n%q", show, want)
	}
	if out, err := run(t, d, "tools/changelog", "release", "v0.2.0", "2026-12-01"); err != nil {
		t.Fatalf("release: %v: %s", err, out)
	}
	b, _ := os.ReadFile(filepath.Join(d, "CHANGELOG.md"))
	if got, want := string(b), "# Changelog\n\nAll notable changes.\n\n## v0.2.0 — 2026-12-01\n\n"+want+released; got != want {
		t.Errorf("CHANGELOG.md:\n%q\nwant\n%q", got, want)
	}
	left, _ := filepath.Glob(filepath.Join(d, "changes.d", "*"))
	if len(left) != 1 || filepath.Base(left[0]) != "README.md" {
		t.Errorf("changes.d after the release: %v, want README.md alone", left)
	}
	// Nothing to release twice, and no second section of a tag.
	if out, err := run(t, d, "tools/changelog", "release", "v0.3.0", "2026-12-02"); err == nil || !strings.Contains(out, "no change to release") {
		t.Errorf("an empty release: %v: %s", err, out)
	}
	write(t, d, map[string][]byte{"changes.d/x.fixed.md": []byte("- x\n")})
	if out, err := run(t, d, "tools/changelog", "release", "v0.2.0"); err == nil || !strings.Contains(out, "already has a section for v0.2.0") {
		t.Errorf("the same tag again: %v: %s", err, out)
	}
	for _, args := range [][]string{{"release", "0.3.0"}, {"release", "v0.3.0", "tomorrow"}, {"release"}, {"adopt"}, {"frobnicate"}, {}} {
		if out, err := run(t, d, append([]string{"tools/changelog"}, args...)...); err == nil {
			t.Errorf("changelog %v: no error: %s", args, out)
		}
	}
	if b2, _ := os.ReadFile(filepath.Join(d, "CHANGELOG.md")); string(b2) != string(b) {
		t.Errorf("a refused release changed CHANGELOG.md")
	}
}

// A fix release of an older series goes below the newer releases: the
// newest version first.
func TestChangelogReleaseOfAnOlderSeries(t *testing.T) {
	d := repo(t, map[string][]byte{
		"CHANGELOG.md":           []byte("# Changelog\n\n## v0.2.0 — 2026-12-01\n\n- two\n\n" + released),
		"changes.d/fix.fixed.md": []byte("- A fix.\n"),
	})
	if out, err := run(t, d, "tools/changelog", "release", "v0.1.1", "2026-12-03"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b, _ := os.ReadFile(filepath.Join(d, "CHANGELOG.md"))
	want := "# Changelog\n\n## v0.2.0 — 2026-12-01\n\n- two\n\n## v0.1.1 — 2026-12-03\n\n### Fixed\n\n- A fix.\n\n" + released
	if string(b) != want {
		t.Errorf("%q, want %q", b, want)
	}
}

func TestChangelogCheckRefuses(t *testing.T) {
	for _, c := range []struct {
		name, content, says string
	}{
		{"Topic.fixed.md", "- x\n", "is not <topic>.<kind>.md"},
		{"topic.md", "- x\n", "is not <topic>.<kind>.md"},
		{"topic.improved.md", "- x\n", "is not <topic>.<kind>.md"},
		{"topic.fixed.txt", "- x\n", "is not <topic>.<kind>.md"},
		{"topic.fixed.md", "x is fixed\n", "does not start with a list item"},
		{"topic.fixed.md", "", "does not start with a list item"},
		{"topic.fixed.md", "- x", "does not end with a newline"},
		{"topic.fixed.md", "- x\nand more\n", "neither a list item"},
		{"topic.fixed.md", "- x\n\n### Fixed\n", "neither a list item"},
		{"topic.fixed.md", "- x\n\n", "ends with an empty line"},
		{"intro.md", "## v0.2.0\n\nAbout.\n", "intro.md has a heading"},
	} {
		d := changelogRepo(t, map[string]string{c.name: c.content, "fine.added.md": "- fine\n"})
		for _, cmd := range []string{"check", "show"} {
			if out, err := run(t, d, "tools/changelog", cmd); err == nil || !strings.Contains(out, c.says) {
				t.Errorf("%s %q, %s: %v, %q, want %q", c.name, c.content, cmd, err, out, c.says)
			}
		}
		before, _ := os.ReadFile(filepath.Join(d, "CHANGELOG.md"))
		if out, err := run(t, d, "tools/changelog", "release", "v0.2.0"); err == nil {
			t.Errorf("%s: released: %s", c.name, out)
		}
		if after, _ := os.ReadFile(filepath.Join(d, "CHANGELOG.md")); string(after) != string(before) {
			t.Errorf("%s: a refused release changed CHANGELOG.md", c.name)
		}
	}
	// What is fine: more items, continuation lines, an empty line between.
	d := changelogRepo(t, map[string]string{"a-b2.security.md": "- one\n  more\n\n- two\n", "intro.md": "About.\n"})
	if out, err := run(t, d, "tools/changelog", "check"); err != nil {
		t.Errorf("%v: %s", err, out)
	}
}

// After a release cut on a release branch, main takes the tag's section
// and drops the fragments it released; those of changes on main only
// stay for the next release.
func TestChangelogAdopt(t *testing.T) {
	d := changelogRepo(t, map[string]string{
		"fix.fixed.md": "- A fix,\n  on two lines.\n",
		"new.added.md": "- Something for the next release.\n",
	})
	// The release branch: the fix's fragment only, released.
	git(t, d, "checkout", "-q", "-b", "release-0.1")
	if err := os.Remove(filepath.Join(d, "changes.d", "new.added.md")); err != nil {
		t.Fatal(err)
	}
	if out, err := run(t, d, "tools/changelog", "release", "v0.1.1", "2026-12-03"); err != nil {
		t.Fatalf("release: %v: %s", err, out)
	}
	git(t, d, "add", "-A")
	git(t, d, "commit", "-q", "-m", "release 0.1.1")
	git(t, d, "tag", "v0.1.1")
	branch, _ := os.ReadFile(filepath.Join(d, "CHANGELOG.md"))
	git(t, d, "checkout", "-q", "-")
	if out, err := run(t, d, "tools/changelog", "adopt", "v0.1.1"); err != nil || !strings.Contains(out, "1 fragment(s)") {
		t.Fatalf("adopt: %v: %s", err, out)
	}
	b, _ := os.ReadFile(filepath.Join(d, "CHANGELOG.md"))
	if string(b) != string(branch) {
		t.Errorf("CHANGELOG.md on main:\n%q\nwant the branch's\n%q", b, branch)
	}
	left, _ := filepath.Glob(filepath.Join(d, "changes.d", "*.md"))
	var names []string
	for _, f := range left {
		names = append(names, filepath.Base(f))
	}
	if strings.Join(names, " ") != "README.md new.added.md" {
		t.Errorf("changes.d after adopt: %v, want README.md new.added.md", names)
	}
	if out, err := run(t, d, "tools/changelog", "adopt", "v0.1.1"); err == nil || !strings.Contains(out, "already has a section") {
		t.Errorf("adopt twice: %v: %s", err, out)
	}
	if out, err := run(t, d, "tools/changelog", "adopt", "v0.9.9"); err == nil || !strings.Contains(out, "no tag v0.9.9") {
		t.Errorf("adopt of no tag: %v: %s", err, out)
	}
}

// A release with a fragment left is not ready: its change would be
// missing from the release's section.
func TestCheckReleaseRefusesFragmentsLeft(t *testing.T) {
	files := map[string][]byte{
		"packaging/suse/mcp-gateway.spec": []byte("Name: mcp-gateway\nVersion:        0.1.1\n"),
		"packaging/suse/_service": []byte("<services>\n  <service name=\"tar_scm\" mode=\"manual\">\n" +
			"    <param name=\"revision\">release-0.1</param>\n    <param name=\"versionformat\">@PARENT_TAG@</param>\n" +
			"  </service>\n</services>\n"),
		"CHANGELOG.md":        []byte("# Changelog\n\n## v0.1.1 — 2026-12-03\n\n### Fixed\n\n- x\n"),
		"changes.d/README.md": []byte("# changes.d\n"),
	}
	d := repo(t, files)
	if out, err := run(t, d, "tools/check-release", "v0.1.1"); err != nil {
		t.Fatalf("with the README alone: %v: %s", err, out)
	}
	files["changes.d/late.fixed.md"] = []byte("- late\n")
	d = repo(t, files)
	out, err := run(t, d, "tools/check-release", "v0.1.1")
	if err == nil || !strings.Contains(out, "changes.d still has changes.d/late.fixed.md") || !strings.Contains(out, "tools/changelog release v0.1.1") {
		t.Errorf("%v: %s", err, out)
	}
}
