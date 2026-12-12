package profile

import (
	"bufio"
	"bytes"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AppArmorDenial is one AppArmor record of an access refused (apparmor=
// "DENIED") or, in complain mode, allowed and logged ("ALLOWED"). The
// kernel logs them as AVC records; D-Bus brokers as USER_AVC.
type AppArmorDenial struct {
	Time      time.Time `json:"time"`
	Profile   string    `json:"profile"` // the confined process's: "mcp-server-exec//uname" for a child
	Operation string    `json:"operation"`
	Class     string    `json:"class,omitempty"`
	Name      string    `json:"name,omitempty"` // the path, or the D-Bus member
	Requested string    `json:"requested,omitempty"`
	Denied    string    `json:"denied,omitempty"`
	Comm      string    `json:"comm,omitempty"`
	Peer      string    `json:"peer,omitempty"`
	Info      string    `json:"info,omitempty"`
	Complain  bool      `json:"complain,omitempty"` // "ALLOWED": logged, not refused
	// What a drafted rule needs beyond the above: the capability, the
	// socket's family and type, a signal, D-Bus's bus, object path,
	// interface, member and destination, and whether the file's owner
	// is the process's fsuid (an "owner" rule).
	Capability string `json:"capability,omitempty"`
	Family     string `json:"family,omitempty"`
	SockType   string `json:"sock_type,omitempty"`
	Signal     string `json:"signal,omitempty"`
	Bus        string `json:"bus,omitempty"`
	ObjectPath string `json:"object_path,omitempty"`
	Interface  string `json:"interface,omitempty"`
	Member     string `json:"member,omitempty"`
	Dest       string `json:"dest,omitempty"`
	Owner      bool   `json:"owner,omitempty"`
}

// TopProfile is the profile a denial is of without its child profile or
// hat: "mcp-server-exec" for "mcp-server-exec//uname".
func (d AppArmorDenial) TopProfile() string {
	p, _, _ := strings.Cut(d.Profile, "//")
	return p
}

var (
	apparmorVerdict = regexp.MustCompile(`\bapparmor="(DENIED|ALLOWED)"`)
	apparmorField   = regexp.MustCompile(`\b(operation|class|profile|label|name|requested_mask|denied_mask|requested|denied|mask|comm|peer|peer_label|info|member|interface|capname|family|sock_type|signal|bus|path|fsuid|ouid)=("[^"]*"|[^ ']+)`)
)

// ParseAppArmor reads audit records (raw lines, one record per line) and
// returns the AppArmor denials, and complain mode's allowed accesses, at
// or after since. Records of audit rules (apparmor="AUDIT") are not
// refusals and are left out.
func ParseAppArmor(data []byte, since time.Time) []AppArmorDenial {
	var out []AppArmorDenial
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		m := apparmorVerdict.FindStringSubmatchIndex(line)
		if m == nil {
			continue
		}
		t, ok := recordTime(line)
		if !ok || t.Before(since.Truncate(time.Second)) {
			continue
		}
		d := AppArmorDenial{Time: t, Complain: line[m[2]:m[3]] == "ALLOWED"}
		var fsuid, ouid string
		for _, f := range apparmorField.FindAllStringSubmatch(line[m[0]:], -1) {
			v := strings.Trim(f[2], `"`)
			switch f[1] {
			case "operation":
				d.Operation = v
			case "class":
				d.Class = v
			case "profile", "label":
				// The kernel's records say profile=, D-Bus brokers'
				// label= (the sender's).
				if d.Profile == "" {
					d.Profile = v
				}
			case "name":
				d.Name = v
			case "requested_mask", "requested", "mask":
				d.Requested = v
			case "denied_mask", "denied":
				d.Denied = v
			case "comm":
				d.Comm = v
			case "peer", "peer_label":
				if d.Peer == "" {
					d.Peer = v
				}
			case "info":
				d.Info = v
			case "member":
				d.Member = v
			case "interface":
				d.Interface = v
			case "capname":
				d.Capability = v
			case "family":
				d.Family = v
			case "sock_type":
				d.SockType = v
			case "signal":
				d.Signal = v
			case "bus":
				d.Bus = v
			case "path":
				d.ObjectPath = v
			case "fsuid":
				fsuid = v
			case "ouid":
				ouid = v
			}
		}
		// Root owns what it creates and the system's files alike: an
		// owner rule says something only for another account.
		d.Owner = fsuid != "" && fsuid != "0" && fsuid == ouid
		// A D-Bus record's name= is the destination; the method says more.
		if d.Member != "" {
			d.Dest = d.Name
			d.Name = strings.TrimPrefix(d.Interface+"."+d.Member, ".")
		}
		if d.Profile != "" && d.Operation != "" {
			out = append(out, d)
		}
	}
	return out
}

// AppArmorSummary is one line per distinct denial, most frequent first.
func AppArmorSummary(denials []AppArmorDenial) []string {
	count := map[string]int{}
	for _, d := range denials {
		k := d.Profile + " " + d.Operation
		if d.Class != "" {
			k += " " + d.Class
		}
		if mask := d.Denied; mask != "" || d.Requested != "" {
			if mask == "" {
				mask = d.Requested
			}
			k += " { " + mask + " }"
		}
		if d.Name != "" {
			k += " " + d.Name
		}
		if d.Peer != "" {
			k += " peer=" + d.Peer
		}
		if d.Info != "" {
			k += " (" + d.Info + ")"
		}
		if d.Comm != "" {
			k += " [" + d.Comm + "]"
		}
		if d.Complain {
			k += " complain"
		}
		count[k]++
	}
	keys := make([]string, 0, len(count))
	for k := range count {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if count[keys[i]] != count[keys[j]] {
			return count[keys[i]] > count[keys[j]]
		}
		return keys[i] < keys[j]
	})
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = strconv.Itoa(count[k]) + "  " + k
	}
	return out
}
