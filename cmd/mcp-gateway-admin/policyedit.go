package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sdrahn/mcp-gateway/internal/policydata"
)

// policyCmd is "policy show" and "policy write": the role data for
// Cockpit's role editor, which leaves YAML to this command
// (docs/architecture.md, roadmap step 37 B).
type policyCmd struct {
	stdout, stderr     io.Writer
	path, def, shipped string
}

// origin says where the role data in force comes from.
func (c policyCmd) origin(file string) string {
	switch {
	case file == c.def:
		return "default"
	case strings.EqualFold(filepath.Ext(file), ".yaml"):
		return "yaml"
	}
	return "json"
}

func (c policyCmd) emit(v any) {
	enc := json.NewEncoder(c.stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// edited says what "policy show" and "policy write" edit: the role data's
// own file (mode "file"), or, where the shipped default is in force, the
// drop-in of its own next to it (mode "dropin"): the default stays in
// force, and only the difference is stored.
func (c policyCmd) edited() (mode, target, base string, ignored []string) {
	file, ignored := policydata.InForceOr(c.path, c.def)
	if dir := policydata.DropInDir(filepath.Dir(c.path)); dir != "" && c.origin(file) == "default" {
		return "dropin", filepath.Join(dir, policydata.AdminDropIn), file, ignored
	}
	return "file", file, file, ignored
}

// show prints the role data in force. Data that does not parse is shown
// as its text, with the error, for the raw editor to fix. A data.json
// without a data.yaml, no longer read since 1.7, is shown converted
// (origin "json"): saving it writes data.yaml. Where the shipped default
// is in force, "data" and "yaml" are those of the drop-in the page edits
// (mode "dropin"); "merged" is the role data with the drop-ins merged in,
// and "sources" tell which file each entry of it comes from.
func (c policyCmd) show() int {
	mode, target, baseFile, ignored := c.edited()
	file := baseFile
	dropDir := policydata.DropInDir(filepath.Dir(c.path))
	dropins, derr := policydata.DropIns(dropDir)
	out := map[string]any{"file": file, "origin": c.origin(file), "ignored": nonNil(ignored),
		"mode": mode, "target": target, "dropins": nonNil(dropins)}
	text, err := os.ReadFile(target)
	if errors.Is(err, fs.ErrNotExist) && mode == "dropin" {
		text, err = nil, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		out["data"], out["yaml"] = map[string]any{}, ""
		c.emit(out)
		return 0
	}
	if err != nil {
		sayf(c.stderr, "mcp-gateway-admin: %v", err)
		return exitRefused
	}
	data := []byte("{}")
	if len(text) > 0 {
		_, data, _, err = policydata.Read(target)
	}
	if errors.Is(err, policydata.ErrJSON) {
		// No longer read (since 1.7), but shown, converted, for the editor
		// to save as data.yaml or to convert.
		data, err = text, policydata.CheckJSON(text)
		if err != nil {
			err = fmt.Errorf("%s: %w", target, err)
		}
	}
	if err == nil && derr != nil {
		err = derr
	}
	if err != nil {
		out["error"], out["data"] = err.Error(), nil
		if c.origin(target) != "json" {
			out["yaml"] = string(text)
		}
		c.emit(out)
		return 0
	}
	if mode == "dropin" || len(dropins) > 0 {
		if err := c.merged(out, mode, target, baseFile, data, dropins); err != nil {
			out["error"], out["data"], out["yaml"] = err.Error(), nil, string(text)
			c.emit(out)
			return 0
		}
	}
	out["data"] = json.RawMessage(data)
	y := text
	if c.origin(target) == "json" {
		if y, err = policydata.ToYAML(data, header(target)); err != nil {
			out["error"] = err.Error()
		}
	}
	out["yaml"] = string(y)
	c.emit(out)
	return 0
}

// merged adds the merged role data and its sources to out. data is the
// edited file's data; the base is the file in force (the default, in mode
// "dropin") or that same data.
func (c policyCmd) merged(out map[string]any, mode, target, baseFile string, data []byte, dropins []string) error {
	base := data
	if mode == "dropin" {
		var err error
		if _, base, _, err = policydata.Read(baseFile); err != nil {
			return err
		}
	}
	layers, err := policydata.ReadLayers(dropins)
	if err != nil {
		return err
	}
	merged, err := policydata.MergeLayers(base, layers)
	if err != nil {
		return err
	}
	o, err := policydata.Provenance(baseFile, base, layers, merged)
	if err != nil {
		return err
	}
	out["merged"] = json.RawMessage(merged)
	out["sources"] = c.sources(o, mode, target, baseFile)
	return nil
}

// A source is the file an entry of the role data comes from: its layer
// ("own": the file the page edits; "base": the shipped default; "dropin":
// another drop-in) and whether the page may take the entry away, by a
// removal in its own file: from the default and from drop-ins that are
// read before it.
type source struct {
	File      string `json:"file"`
	Layer     string `json:"layer"`
	Removable bool   `json:"removable"`
}

func (c policyCmd) sources(o policydata.Origins, mode, target, baseFile string) map[string]any {
	src := func(f string) source {
		switch {
		case f == target || (mode == "file" && f == baseFile):
			return source{File: f, Layer: "own"}
		case f == baseFile:
			return source{File: f, Layer: "base", Removable: mode == "dropin"}
		}
		return source{File: f, Layer: "dropin", Removable: mode == "dropin" && filepath.Base(f) < filepath.Base(target)}
	}
	bind := map[string]map[string]map[string]source{}
	for kind, names := range o.Bindings {
		bind[kind] = map[string]map[string]source{}
		for n, rs := range names {
			bind[kind][n] = map[string]source{}
			for r, f := range rs {
				bind[kind][n][r] = src(f)
			}
		}
	}
	roles := map[string]source{}
	for n, f := range o.Roles {
		roles[n] = src(f)
	}
	ap := map[string]source{}
	for k, f := range o.Approvers {
		ap[k] = src(f)
	}
	return map[string]any{"bindings": bind, "roles": roles, "approvers": ap}
}

// header is the comment of a data.yaml made from file (data.json or the
// shipped default).
func header(file string) string {
	return "Role data (docs/user-guide/06-policy.md), started from " + file + "."
}

// write checks the role data on in (JSON, or YAML if asYAML) and writes
// it: to data.yaml next to c.path, or, where the shipped default is in
// force, to the drop-in of its own (mode "dropin": the data is then the
// difference to the default and the other drop-ins, and the schema checks
// what the files make together). Nothing is written if dryRun.
func (c policyCmd) write(in io.Reader, asYAML, dryRun bool) int {
	mode, target, baseFile, _ := c.edited()
	if mode == "file" {
		target = filepath.Join(filepath.Dir(c.path), "data.yaml")
	}
	res := map[string]any{"file": target, "mode": mode, "written": false, "problems": []string{}}
	fail := func(problems ...string) int {
		res["problems"] = problems
		c.emit(res)
		return exitRefused
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		return fail(err.Error())
	}
	data, y := raw, raw
	if asYAML {
		if data, err = policydata.ToJSON(raw); err != nil {
			return fail("not valid YAML: " + err.Error())
		}
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return fail("not a JSON object: " + err.Error())
	}
	shipped, _, err := policydata.ShippedRoles(c.shipped)
	if err != nil {
		return fail(err.Error())
	}
	// What the schema checks: the data, or the data with the drop-ins.
	checked := data
	dropins, err := policydata.DropIns(policydata.DropInDir(filepath.Dir(c.path)))
	if err != nil {
		return fail(err.Error())
	}
	if mode == "dropin" || len(dropins) > 0 {
		base := data
		if mode == "dropin" {
			if _, base, _, err = policydata.Read(baseFile); err != nil {
				return fail(err.Error())
			}
		}
		layers, err := c.layersWith(dropins, target, data, mode)
		if err != nil {
			return fail(err.Error())
		}
		if checked, err = policydata.MergeLayers(base, layers); err != nil {
			return fail(err.Error())
		}
		res["merged"] = json.RawMessage(checked)
	}
	problems, err := policydata.CheckWith(checked, shipped)
	if err != nil {
		return fail(err.Error())
	}
	res["data"] = json.RawMessage(data)
	if len(problems) > 0 {
		return fail(problems...)
	}
	if !asYAML {
		// Into the file where it is; else a new one.
		if base, err := os.ReadFile(target); err == nil {
			if y, err = policydata.UpdateYAML(base, data); err != nil {
				return fail(err.Error())
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fail(err.Error())
		} else if mode == "dropin" {
			if y, err = policydata.ToYAML(data, "Changes to the role data made in Cockpit or with mcp-gateway-admin policy write, merged over "+baseFile+" (chapter 6, Drop-ins)."); err != nil {
				return fail(err.Error())
			}
		} else {
			file, _ := policydata.InForceOr(c.path, c.def)
			if y, err = policydata.ToYAML(data, header(file)); err != nil {
				return fail(err.Error())
			}
		}
	}
	res["yaml"] = string(y)
	if _, err := os.Stat(filepath.Join(filepath.Dir(c.path), "data.json")); err == nil {
		res["ignored"] = []string{filepath.Join(filepath.Dir(c.path), "data.json")}
	}
	if dryRun {
		c.emit(res)
		return 0
	}
	mode0 := fs.FileMode(0o644)
	if fi, err := os.Stat(target); err == nil {
		mode0 = fi.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fail(err.Error())
	}
	if err := writeFileAtomic(target, y, mode0); err != nil {
		return fail(err.Error())
	}
	res["written"] = true
	c.emit(res)
	return 0
}

// layersWith reads the drop-ins with data in place of target's (in mode
// "dropin"), which goes where its name sorts if it is not there yet.
func (c policyCmd) layersWith(dropins []string, target string, data []byte, mode string) ([]policydata.Layer, error) {
	files := dropins
	if mode == "dropin" {
		files = nil
		for _, f := range dropins {
			if f != target {
				files = append(files, f)
			}
		}
	}
	layers, err := policydata.ReadLayers(files)
	if err != nil {
		return nil, err
	}
	if mode == "dropin" {
		layers = append(layers, policydata.Layer{File: target, Data: data})
		slices.SortFunc(layers, func(a, b policydata.Layer) int { return strings.Compare(a.File, b.File) })
	}
	return layers, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
