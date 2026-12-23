package policydata

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// DropInDirName is the directory of the administrator's additions to the
// role data in force. It is next to the role data's directory (rbac), not
// in it: the renderer walks rbac for the directories of other rule sets.
const DropInDirName = "rbac.d"

// DropInDir returns the directory of the drop-ins for the role data
// directory rbacDir: rbac.d next to a directory named rbac ("" for any
// other directory: only the policy's own tree has drop-ins).
func DropInDir(rbacDir string) string {
	if filepath.Base(rbacDir) != "rbac" {
		return ""
	}
	return filepath.Join(filepath.Dir(rbacDir), DropInDirName)
}

// DropIns returns the drop-in files in dir, sorted by name: the
// *.yaml and *.yml files that are not hidden (a symbolic link is
// followed). A directory that does not exist has none.
func DropIns(dir string) ([]string, error) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, ".") {
			continue
		}
		switch strings.ToLower(filepath.Ext(n)) {
		case ".yaml", ".yml":
		default:
			continue
		}
		p := filepath.Join(dir, n)
		if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		files = append(files, p)
	}
	sort.Strings(files)
	return files, nil
}

// dropInKeys are the top-level keys of a drop-in: those of the role data
// and "remove".
var dropInKeys = []string{"version", "roles", "bindings", "approvers", "remove"}

// Merge applies the drop-ins, in the order given, to base (role data as
// JSON) and returns the result as JSON. A drop-in has the keys of the role
// data and adds to it: roles replace a role of that name; bindings add the
// roles to those a user or group has; approvers replace the list of a key.
// What a drop-in's "remove" names is taken away first (before its own
// additions): roles (a list of names), bindings (users and groups: the
// roles to take off; an empty list takes the name away), approvers (a list
// of keys). An error names the file.
func Merge(base []byte, files []string) ([]byte, error) {
	if len(files) == 0 {
		return base, nil
	}
	layers, err := ReadLayers(files)
	if err != nil {
		return nil, err
	}
	return MergeLayers(base, layers)
}

// A Layer is a drop-in already read: its file and its content as JSON.
type Layer struct {
	File string
	Data []byte
}

// ReadLayers reads the drop-ins files.
func ReadLayers(files []string) ([]Layer, error) {
	var out []Layer
	for _, f := range files {
		_, data, _, err := Read(f)
		if err != nil {
			return nil, err
		}
		out = append(out, Layer{File: f, Data: data})
	}
	return out, nil
}

// MergeLayers is Merge for drop-ins that are read already (and so can be
// changed before they are merged, as "policy write" checks a file it has
// not written yet).
func MergeLayers(base []byte, layers []Layer) ([]byte, error) {
	if len(layers) == 0 {
		return base, nil
	}
	doc, err := object(base)
	if err != nil {
		return nil, err
	}
	for _, l := range layers {
		d, err := object(l.Data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", l.File, err)
		}
		if err := apply(doc, d); err != nil {
			return nil, fmt.Errorf("%s: %w", l.File, err)
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Origins say which file each entry of merged role data comes from (the
// last that names it): the file of each role and approver key, and of each
// role a user or group holds (Bindings: kind, name, role).
type Origins struct {
	Bindings  map[string]map[string]map[string]string `json:"bindings"`
	Roles     map[string]string                       `json:"roles"`
	Approvers map[string]string                       `json:"approvers"`
}

// Provenance works out the Origins of merged (Merge of base and layers);
// baseFile is the file base was read from.
func Provenance(baseFile string, base []byte, layers []Layer, merged []byte) (Origins, error) {
	o := Origins{
		Bindings:  map[string]map[string]map[string]string{"users": {}, "groups": {}},
		Roles:     map[string]string{},
		Approvers: map[string]string{},
	}
	all := append([]Layer{{File: baseFile, Data: base}}, layers...)
	for _, l := range all {
		d, err := object(l.Data)
		if err != nil {
			return o, fmt.Errorf("%s: %w", l.File, err)
		}
		roles, _ := d["roles"].(map[string]any)
		for n := range roles {
			o.Roles[n] = l.File
		}
		ap, _ := d["approvers"].(map[string]any)
		for k := range ap {
			o.Approvers[k] = l.File
		}
		b, _ := d["bindings"].(map[string]any)
		for kind, v := range b {
			names, _ := v.(map[string]any)
			if o.Bindings[kind] == nil {
				continue
			}
			for n, list := range names {
				l2, _ := list.([]any)
				for _, r := range l2 {
					if rs, ok := r.(string); ok {
						if o.Bindings[kind][n] == nil {
							o.Bindings[kind][n] = map[string]string{}
						}
						o.Bindings[kind][n][rs] = l.File
					}
				}
			}
		}
	}
	// Only what the merged data has.
	m, err := object(merged)
	if err != nil {
		return o, err
	}
	roles, _ := m["roles"].(map[string]any)
	for n := range o.Roles {
		if _, ok := roles[n]; !ok {
			delete(o.Roles, n)
		}
	}
	ap, _ := m["approvers"].(map[string]any)
	for k := range o.Approvers {
		if _, ok := ap[k]; !ok {
			delete(o.Approvers, k)
		}
	}
	mb, _ := m["bindings"].(map[string]any)
	for kind, names := range o.Bindings {
		have, _ := mb[kind].(map[string]any)
		for n, rs := range names {
			list, _ := have[n].([]any)
			for r := range rs {
				if !slices.Contains(list, any(r)) {
					delete(rs, r)
				}
			}
			if len(rs) == 0 {
				delete(names, n)
			}
		}
	}
	return o, nil
}

func object(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	return m, nil
}

// section returns doc[key] as an object, creating it where absent.
func section(doc map[string]any, key string) (map[string]any, error) {
	switch v := doc[key].(type) {
	case nil:
		m := map[string]any{}
		doc[key] = m
		return m, nil
	case map[string]any:
		return v, nil
	}
	return nil, fmt.Errorf("%s: not an object", key)
}

func strList(v any, what string) ([]string, error) {
	l, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: not a list", what)
	}
	out := make([]string, 0, len(l))
	for _, e := range l {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%s: not a list of strings", what)
		}
		out = append(out, s)
	}
	return out, nil
}

func apply(doc, d map[string]any) error {
	for k := range d {
		if !slices.Contains(dropInKeys, k) {
			return fmt.Errorf("unknown key %q (known: %s)", k, strings.Join(dropInKeys, ", "))
		}
	}
	if rm, ok := d["remove"]; ok && rm != nil {
		r, ok := rm.(map[string]any)
		if !ok {
			return errors.New("remove: not an object")
		}
		if err := remove(doc, r); err != nil {
			return err
		}
	}
	if v, ok := d["version"]; ok {
		doc["version"] = v
	}
	if v, ok := d["roles"]; ok && v != nil {
		add, ok := v.(map[string]any)
		if !ok {
			return errors.New("roles: not an object")
		}
		roles, err := section(doc, "roles")
		if err != nil {
			return err
		}
		for n, r := range add {
			roles[n] = r
		}
	}
	if v, ok := d["approvers"]; ok && v != nil {
		add, ok := v.(map[string]any)
		if !ok {
			return errors.New("approvers: not an object")
		}
		ap, err := section(doc, "approvers")
		if err != nil {
			return err
		}
		for k, l := range add {
			ap[k] = l
		}
	}
	if v, ok := d["bindings"]; ok && v != nil {
		add, ok := v.(map[string]any)
		if !ok {
			return errors.New("bindings: not an object")
		}
		b, err := section(doc, "bindings")
		if err != nil {
			return err
		}
		for _, kind := range objKeys(add) {
			names, ok := add[kind].(map[string]any)
			if !ok {
				return fmt.Errorf("bindings.%s: not an object", kind)
			}
			if kind != "users" && kind != "groups" {
				return fmt.Errorf("bindings: unknown key %q (known: users, groups)", kind)
			}
			dst, err := section(b, kind)
			if err != nil {
				return err
			}
			for _, n := range objKeys(names) {
				add, err := strList(names[n], "bindings."+kind+"."+n)
				if err != nil {
					return err
				}
				have := []string{}
				if old, ok := dst[n]; ok {
					if have, err = strList(old, "bindings."+kind+"."+n); err != nil {
						return err
					}
				}
				dst[n] = toAny(appendNew(have, add))
			}
		}
	}
	return nil
}

func remove(doc, r map[string]any) error {
	for k := range r {
		if k != "roles" && k != "bindings" && k != "approvers" {
			return fmt.Errorf("remove: unknown key %q (known: roles, bindings, approvers)", k)
		}
	}
	for _, key := range []string{"roles", "approvers"} {
		v, ok := r[key]
		if !ok || v == nil {
			continue
		}
		names, err := strList(v, "remove."+key)
		if err != nil {
			return err
		}
		sec, err := section(doc, key)
		if err != nil {
			return err
		}
		for _, n := range names {
			delete(sec, n)
		}
	}
	v, ok := r["bindings"]
	if !ok || v == nil {
		return nil
	}
	rb, ok := v.(map[string]any)
	if !ok {
		return errors.New("remove.bindings: not an object")
	}
	b, err := section(doc, "bindings")
	if err != nil {
		return err
	}
	for _, kind := range objKeys(rb) {
		if kind != "users" && kind != "groups" {
			return fmt.Errorf("remove.bindings: unknown key %q (known: users, groups)", kind)
		}
		names, ok := rb[kind].(map[string]any)
		if !ok {
			return fmt.Errorf("remove.bindings.%s: not an object", kind)
		}
		dst, err := section(b, kind)
		if err != nil {
			return err
		}
		for _, n := range objKeys(names) {
			take, err := strList(names[n], "remove.bindings."+kind+"."+n)
			if err != nil {
				return err
			}
			if len(take) == 0 {
				delete(dst, n)
				continue
			}
			old, ok := dst[n]
			if !ok {
				continue
			}
			have, err := strList(old, "bindings."+kind+"."+n)
			if err != nil {
				return err
			}
			keep := []string{}
			for _, h := range have {
				if !slices.Contains(take, h) {
					keep = append(keep, h)
				}
			}
			if len(keep) == 0 {
				delete(dst, n)
			} else {
				dst[n] = toAny(keep)
			}
		}
	}
	return nil
}

func objKeys(m map[string]any) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

// appendNew appends those of add that have is without, in order.
func appendNew(have, add []string) []string {
	for _, a := range add {
		if !slices.Contains(have, a) {
			have = append(have, a)
		}
	}
	return have
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, e := range s {
		out[i] = e
	}
	return out
}

// AdminDropIn is the drop-in mcp-gateway-admin policy write (and so
// Cockpit) writes, where the shipped default is in force: the pattern of
// gateway.d/50-mcp-gateway-admin.yaml.
const AdminDropIn = "50-mcp-gateway-admin.yaml"
