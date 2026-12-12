package profile

import (
	"fmt"
	"io"
	"strings"

	"github.com/sdrahn/mcp-gateway/internal/landlock"
)

// AAReport is the account of a profiling (or verification) run on a host
// with AppArmor.
type AAReport struct {
	Server  string
	Program string // server name and version as it reports them
	Profile AAProfile
	Verify  bool
	Calls   []Outcome
	Unknown []string
	// Records are the run's records of its profile: complain mode's
	// "ALLOWED" while profiling, "DENIED" in a verification.
	Records []AppArmorDenial
	Draft   AADraft
	Hints   []string
	Files   []string
	// SessionFailed: the server could not be started or exercised.
	SessionFailed bool
	Landlock      *landlock.Rules
	Samples       int
	HadLandlock   bool
}

// Write writes the report as text.
func (r *AAReport) Write(out io.Writer) error {
	w := &strings.Builder{}
	p := r.Profile
	mode, prof := "complain mode (profiling, in "+p.TempName()+")", p.Name
	if r.Verify {
		mode = "enforcing (verification)"
	}
	kind := "existing profile"
	if p.New {
		kind = "new profile"
	}
	fmt.Fprintf(w, "Server %s (%s): AppArmor %s, %s, %s\n", r.Server, orDash(r.Program), prof, kind, mode)
	writeCalls(w, r.Calls, r.Unknown)

	sum := AppArmorSummary(r.Records)
	what := "accesses beyond the profile"
	if r.Verify {
		what = "denials"
	}
	fmt.Fprintf(w, "\nAppArmor %s (%d distinct):\n", what, len(sum))
	for _, s := range sum {
		fmt.Fprintf(w, "  %s\n", s)
	}
	if len(sum) == 0 {
		w.WriteString("  none\n")
	}

	if !r.Verify {
		fmt.Fprintf(w, "\nDrafted rules (%d)", len(r.Draft.Rules))
		if len(r.Draft.Children) > 0 {
			names := make([]string, len(r.Draft.Children))
			for i, c := range r.Draft.Children {
				names[i] = c.Name + " (" + c.Program + ")"
			}
			fmt.Fprintf(w, " and child profiles for commands without one: %s", strings.Join(names, ", "))
		}
		w.WriteString("\n")
		writeLandlock(w, r.Landlock, r.Samples, r.HadLandlock)
	}
	if len(r.Hints) > 0 {
		w.WriteString("\nHints:\n")
		for _, h := range r.Hints {
			fmt.Fprintf(w, "  - %s\n", h)
		}
	}
	if !r.Verify {
		w.WriteString("\nWhat the run did not reach is not in the drafts: tools that were not\n")
		w.WriteString("called, branches the sample arguments did not take. Give real arguments\n")
		w.WriteString("with --calls to cover more.\n")
	}
	if len(r.Files) > 0 {
		fmt.Fprintf(w, "\nDrafts: %s\n", strings.Join(r.Files, ", "))
		w.WriteString("\nNext steps (as root, in the drafts directory):\n")
		if p.New {
			fmt.Fprintf(w, "  1. review %s, then: install -m 0644 %s /etc/apparmor.d/ && apparmor_parser -r /etc/apparmor.d/%s\n",
				p.DraftFile(), p.DraftFile(), p.Name)
		} else {
			fmt.Fprintf(w, "  1. review %s, add what you keep to /etc/apparmor.d/local/%s, then: apparmor_parser -r /etc/apparmor.d/%s\n",
				p.DraftFile(), p.Name, p.Name)
		}
		fmt.Fprintf(w, "  2. compare %s.yaml with the definition and install it in /etc/mcp-gateway/servers.d;\n", r.Server)
		w.WriteString("     mcp-gateway --check && systemctl restart mcp-gateway.service\n")
		fmt.Fprintf(w, "  3. mcp-gateway-admin profile --server %s --verify\n", r.Server)
	}
	_, err := io.WriteString(out, w.String())
	return err
}
