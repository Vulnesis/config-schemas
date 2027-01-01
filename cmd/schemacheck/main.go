// Command schemacheck builds a release of the config schemas and checks that a
// release does not break documents the previous release accepted.
//
//	schemacheck release --version v1.2.0 --out dist
//	schemacheck compat --base old/schemas --version v1.2.0 --previous v1.1.0
//
// release writes every schema with its $id set to the URL it is published at,
// an index of kinds, one bundle schema for editors, and SHA256SUMS.
//
// compat compares the schemas in this tree against a previous release's and
// fails when a change could reject a document the previous release accepted,
// unless the new version is a major bump.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	configschemas "github.com/vulnetix/config-schemas"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "release":
		err = release(os.Args[2:])
	case "compat":
		err = compat(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "schemacheck:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: schemacheck release --version vX.Y.Z --out DIR | compat --base DIR --version vX.Y.Z --previous vA.B.C")
	os.Exit(2)
}

var semver = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

func major(v string) (int, error) {
	m := semver.FindStringSubmatch(v)
	if m == nil {
		return 0, fmt.Errorf("%q is not a release version (vMAJOR.MINOR.PATCH)", v)
	}
	return strconv.Atoi(m[1])
}

func release(args []string) error {
	fl := flag.NewFlagSet("release", flag.ExitOnError)
	version := fl.String("version", "", "release tag, vMAJOR.MINOR.PATCH")
	out := fl.String("out", "dist", "output directory")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if _, err := major(*version); err != nil {
		return err
	}
	// Prove the tree is valid before publishing any of it.
	if _, err := configschemas.NewValidator(); err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	dev := configschemas.BaseURL + "/" + configschemas.DevVersion + "/"
	rel := configschemas.BaseURL + "/" + *version + "/"
	entries, err := fs.ReadDir(configschemas.FS(), "schemas")
	if err != nil {
		return err
	}
	written := []string{}
	for _, e := range entries {
		b, err := fs.ReadFile(configschemas.FS(), "schemas/"+e.Name())
		if err != nil {
			return err
		}
		b = []byte(strings.ReplaceAll(string(b), dev, rel))
		if err := os.WriteFile(filepath.Join(*out, e.Name()), b, 0o644); err != nil {
			return err
		}
		written = append(written, e.Name())
	}

	type kindEntry struct {
		Kind   string `json:"kind"`
		File   string `json:"file"`
		Schema string `json:"schema"`
		// Meta is the kind's x-vulnetix annotation, so a consumer of the
		// release can read it without fetching every schema.
		Meta configschemas.Meta `json:"meta"`
	}
	idx := struct {
		Version    string      `json:"version"`
		APIVersion string      `json:"apiVersion"`
		Kinds      []kindEntry `json:"kinds"`
	}{Version: *version, APIVersion: configschemas.APIVersion}
	var oneOf []map[string]any
	for _, k := range configschemas.Kinds() {
		f := k + ".schema.json"
		meta, err := configschemas.KindMeta(k)
		if err != nil {
			return err
		}
		idx.Kinds = append(idx.Kinds, kindEntry{Kind: k, File: f, Schema: rel + f, Meta: meta})
		oneOf = append(oneOf, map[string]any{
			"if":   map[string]any{"properties": map[string]any{"kind": map[string]any{"const": k}}, "required": []string{"kind"}},
			"then": map[string]any{"$ref": rel + f},
		})
	}
	if err := writeJSON(filepath.Join(*out, "index.json"), idx); err != nil {
		return err
	}
	written = append(written, "index.json")

	// One schema an editor can bind to every file in .vulnetix/config/: it
	// dispatches on kind, so each document is checked against its own kind.
	bundle := map[string]any{
		"$schema":     "https://json-schema.org/draft/2020-12/schema",
		"$id":         rel + "vulnetix-config.schema.json",
		"title":       "Vulnetix config document",
		"description": "Any Vulnetix config document. Dispatches on kind to that kind's schema.",
		"type":        "object",
		"required":    []string{"apiVersion", "kind"},
		"properties":  map[string]any{"kind": map[string]any{"enum": configschemas.Kinds()}},
		"allOf":       oneOf,
	}
	if err := writeJSON(filepath.Join(*out, "vulnetix-config.schema.json"), bundle); err != nil {
		return err
	}
	written = append(written, "vulnetix-config.schema.json")

	sort.Strings(written)
	var sums strings.Builder
	outFS := os.DirFS(*out)
	for _, f := range written {
		b, err := fs.ReadFile(outFS, f)
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), f)
	}
	if err := os.WriteFile(filepath.Join(*out, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		return err
	}
	fmt.Printf("release %s: %d files in %s\n", *version, len(written)+1, *out)
	return nil
}

func writeJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(b, '\n'), 0o644)
}

func compat(args []string) error {
	fl := flag.NewFlagSet("compat", flag.ExitOnError)
	base := fl.String("base", "", "directory holding the previous release's *.schema.json")
	version := fl.String("version", "", "the version being released")
	previous := fl.String("previous", "", "the previous release's version")
	if err := fl.Parse(args); err != nil {
		return err
	}
	newMajor, err := major(*version)
	if err != nil {
		return err
	}
	oldMajor, err := major(*previous)
	if err != nil {
		return err
	}
	var breaks []string
	baseFS := os.DirFS(*base)
	oldFiles, err := fs.Glob(baseFS, "*.schema.json")
	if err != nil {
		return err
	}
	for _, of := range oldFiles {
		name := filepath.Base(of)
		if name == "vulnetix-config.schema.json" {
			continue // generated by release, not a source schema
		}
		ob, err := fs.ReadFile(baseFS, of)
		if err != nil {
			return err
		}
		nb, err := fs.ReadFile(configschemas.FS(), "schemas/"+name)
		if err != nil {
			breaks = append(breaks, name+": removed")
			continue
		}
		var o, n any
		if err := json.Unmarshal(ob, &o); err != nil {
			return fmt.Errorf("%s: %w", of, err)
		}
		if err := json.Unmarshal(nb, &n); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		breaks = append(breaks, Diff(name, o, n)...)
	}
	if len(breaks) == 0 {
		fmt.Printf("compat: %s accepts everything %s accepted\n", *version, *previous)
		return nil
	}
	for _, b := range breaks {
		fmt.Println("breaking:", b)
	}
	if newMajor > oldMajor {
		fmt.Printf("compat: %d breaking changes, allowed by the major bump %s -> %s\n", len(breaks), *previous, *version)
		return nil
	}
	return fmt.Errorf("%d breaking changes need a major version, not %s after %s", len(breaks), *version, *previous)
}

// Diff lists the changes from old to new that could make new reject a document
// old accepted. It is conservative where it is simple to be: a change it cannot
// classify in a keyword it checks counts as breaking.
func Diff(at string, old, cur any) []string {
	o, ok1 := old.(map[string]any)
	n, ok2 := cur.(map[string]any)
	if !ok1 || !ok2 {
		return nil
	}
	var out []string
	add := func(format string, a ...any) { out = append(out, at+": "+fmt.Sprintf(format, a...)) }

	if ot, nt := typeSet(o["type"]), typeSet(n["type"]); ot != nil {
		if nt == nil {
			// A type constraint removed only widens.
		} else {
			for t := range ot {
				if !nt[t] {
					add("type %s no longer allowed", t)
				}
			}
		}
	} else if nt := typeSet(n["type"]); nt != nil {
		add("type constraint added")
	}
	if oc, ok := o["const"]; ok {
		if nc, ok := n["const"]; ok && fmt.Sprint(oc) != fmt.Sprint(nc) {
			add("const %v became %v", oc, nc)
		}
	} else if _, ok := n["const"]; ok {
		add("const added")
	}
	if oe, ok := o["enum"].([]any); ok {
		ne, _ := n["enum"].([]any)
		have := map[string]bool{}
		for _, v := range ne {
			have[fmt.Sprint(v)] = true
		}
		if n["enum"] != nil {
			for _, v := range oe {
				if !have[fmt.Sprint(v)] {
					add("enum value %v removed", v)
				}
			}
		}
	} else if _, ok := n["enum"]; ok {
		add("enum added")
	}
	oreq, nreq := strSet(o["required"]), strSet(n["required"])
	for r := range nreq {
		if !oreq[r] {
			add("property %s became required", r)
		}
	}
	if ap, ok := n["additionalProperties"].(bool); ok && !ap {
		if oap, ok := o["additionalProperties"].(bool); !ok || oap {
			add("additionalProperties closed")
		}
	}
	for _, k := range []string{"minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties"} {
		if ov, nv := num(o[k]), num(n[k]); nv != nil && (ov == nil || *nv > *ov) {
			add("%s raised", k)
		}
	}
	for _, k := range []string{"maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties"} {
		if ov, nv := num(o[k]), num(n[k]); nv != nil && (ov == nil || *nv < *ov) {
			add("%s lowered", k)
		}
	}
	if op, np := o["pattern"], n["pattern"]; np != nil && fmt.Sprint(op) != fmt.Sprint(np) && !(op != nil && patternWidens(fmt.Sprint(op), fmt.Sprint(np))) {
		add("pattern changed")
	}
	if or, nr := o["$ref"], n["$ref"]; or != nil && fmt.Sprint(stripVersion(or)) != fmt.Sprint(stripVersion(nr)) {
		add("$ref changed from %v to %v", or, nr)
	}

	for _, kw := range []string{"properties", "$defs"} {
		op, _ := o[kw].(map[string]any)
		np, _ := n[kw].(map[string]any)
		for k, ov := range op {
			nv, ok := np[k]
			if !ok {
				if kw == "properties" && n["additionalProperties"] == false {
					add("property %s removed", k)
				} else if kw == "$defs" {
					add("definition %s removed", k)
				}
				continue
			}
			out = append(out, Diff(at+"/"+kw+"/"+k, ov, nv)...)
		}
	}
	for _, kw := range []string{"items", "additionalProperties"} {
		if ov, ok := o[kw].(map[string]any); ok {
			out = append(out, Diff(at+"/"+kw, ov, n[kw])...)
		}
	}
	for _, kw := range []string{"allOf", "anyOf", "oneOf"} {
		oa, _ := o[kw].([]any)
		na, _ := n[kw].([]any)
		if (kw == "anyOf" || kw == "oneOf") && oa != nil && na != nil {
			out = append(out, diffAlternatives(at, kw, oa, na)...)
			continue
		}
		if len(oa) != len(na) && na != nil {
			// An allOf condition gated on a value the old schema refused
			// constrains only documents the old schema refused, so it can be
			// added in a minor release. Matching is by content, so the new
			// conditions may go anywhere in the list.
			if kw == "allOf" && len(na) > len(oa) && onlyGatedAdditions(o, oa, na) {
				continue
			}
			add("%s changed length", kw)
			continue
		}
		for i := range oa {
			if i < len(na) {
				out = append(out, Diff(fmt.Sprintf("%s/%s/%d", at, kw, i), oa[i], na[i])...)
			}
		}
	}
	return out
}

// diffAlternatives compares the alternatives of an anyOf or oneOf. A document
// valid against an old alternative stays valid when the new schema still has an
// alternative at least as permissive, wherever it sits in the list, so adding
// an alternative widens what the schema accepts and is compatible. An old
// alternative with no compatible counterpart in the new list was removed or
// narrowed, which is breaking. (For oneOf, a document matching both an old and
// a new alternative is not covered; the new alternatives are expected to be
// distinct from the old ones.)
func diffAlternatives(at, kw string, oa, na []any) []string {
	used := make([]bool, len(na))
	matched := make([]bool, len(oa))
	key := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	// Pair identical alternatives first so a changed one cannot claim the
	// counterpart of an unchanged one.
	for i, ov := range oa {
		for j, nv := range na {
			if !used[j] && key(ov) == key(nv) {
				used[j], matched[i] = true, true
				break
			}
		}
	}
	for i, ov := range oa {
		if matched[i] {
			continue
		}
		for j, nv := range na {
			if !used[j] && len(Diff("", ov, nv)) == 0 {
				used[j], matched[i] = true, true
				break
			}
		}
	}
	var out []string
	for i, ov := range oa {
		if matched[i] {
			continue
		}
		// With the same number of alternatives, report what changed in the
		// one at the same position.
		if len(oa) == len(na) {
			if d := Diff(fmt.Sprintf("%s/%s/%d", at, kw, i), ov, na[i]); len(d) > 0 {
				out = append(out, d...)
				continue
			}
		}
		out = append(out, fmt.Sprintf("%s: %s alternative %d removed or narrowed", at, kw, i))
	}
	return out
}

var versionInURL = regexp.MustCompile(`/v\d+\.\d+\.\d+(-dev)?/`)

func stripVersion(v any) any {
	if s, ok := v.(string); ok {
		return versionInURL.ReplaceAllString(s, "/")
	}
	return v
}

func typeSet(v any) map[string]bool {
	switch t := v.(type) {
	case string:
		return map[string]bool{t: true}
	case []any:
		m := map[string]bool{}
		for _, x := range t {
			m[fmt.Sprint(x)] = true
		}
		return m
	}
	return nil
}

func strSet(v any) map[string]bool {
	m := map[string]bool{}
	if a, ok := v.([]any); ok {
		for _, x := range a {
			m[fmt.Sprint(x)] = true
		}
	}
	return m
}

func num(v any) *float64 {
	if f, ok := v.(float64); ok {
		return &f
	}
	return nil
}

// onlyGatedAdditions reports whether na is oa plus conditions that cannot
// refuse a document the old schema accepted. Each item is first reduced to what
// it means for those documents (fold). Every old item must still be present. An
// added condition is one of:
//
//   - one that then accepts every such document;
//   - {"if": {"properties": {"p": {"const": v}}}, "then": ...} where v is a
//     value the old schema's enum for p did not allow;
//   - one that is about a property the old schema refused (newPropertyOnly).
func onlyGatedAdditions(old map[string]any, oa, na []any) bool {
	key := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	oldProps, _ := old["properties"].(map[string]any)
	pruned := make([]any, len(na))
	have := map[string]int{}
	for i, v := range na {
		pruned[i] = fold(old, pruneNewEnumValues(oldProps, v))
		have[key(pruned[i])]++
	}
	for _, v := range oa {
		k := key(fold(old, v))
		if have[k] == 0 {
			return false
		}
		have[k]--
	}
	for i, v := range na {
		k := key(pruned[i])
		if pruned[i] == true || have[k] == 0 {
			continue
		}
		have[k]--
		m, _ := v.(map[string]any)
		if newPropertyOnly(old, m) {
			continue
		}
		if _, reaches := m["else"]; reaches {
			return false // It is for every document without the new value.
		}
		cond, _ := m["if"].(map[string]any)
		props, _ := cond["properties"].(map[string]any)
		if len(props) != 1 {
			return false
		}
		for p, c := range props {
			cm, _ := c.(map[string]any)
			val, ok := cm["const"]
			if !ok {
				return false
			}
			op, _ := oldProps[p].(map[string]any)
			enum, ok := op["enum"].([]any)
			if !ok {
				return false
			}
			for _, e := range enum {
				if fmt.Sprint(e) == fmt.Sprint(val) {
					return false
				}
			}
		}
	}
	return true
}

// newPropertyOnly reports whether the condition m can only refuse documents
// that carry a property the old schema refused: old is closed and does not list
// it, and m either applies only where that property is present ("if" requires
// it) or does nothing but forbid it ("then" is {"not": {"required": [p]}}).
func newPropertyOnly(old, m map[string]any) bool {
	if old["additionalProperties"] != false || old["patternProperties"] != nil {
		return false
	}
	for k := range m {
		if k != "if" && k != "then" {
			return false
		}
	}
	oldProps, _ := old["properties"].(map[string]any)
	cond, _ := m["if"].(map[string]any)
	for p := range strSet(cond["required"]) {
		if _, known := oldProps[p]; !known {
			return true
		}
	}
	then, _ := m["then"].(map[string]any)
	not, _ := then["not"].(map[string]any)
	req := strSet(not["required"])
	if len(then) != 1 || len(not) != 1 || len(req) != 1 {
		return false
	}
	for p := range req {
		if _, known := oldProps[p]; known {
			return false
		}
	}
	return true
}

// pruneNewEnumValues returns the condition v without the values in its
// "if"/"properties"/p/"enum" lists that the old schema's enum for p refused. No
// document the old schema accepted has such a value, so for those documents the
// result means the same as v.
func pruneNewEnumValues(oldProps map[string]any, v any) any {
	m, _ := v.(map[string]any)
	cond, _ := m["if"].(map[string]any)
	props, _ := cond["properties"].(map[string]any)
	if len(props) == 0 {
		return v
	}
	newProps := maps.Clone(props)
	for p, c := range props {
		cm, _ := c.(map[string]any)
		vals, ok := cm["enum"].([]any)
		op, _ := oldProps[p].(map[string]any)
		oldEnum, ok2 := op["enum"].([]any)
		if !ok || !ok2 {
			continue
		}
		allowed := map[string]bool{}
		for _, e := range oldEnum {
			allowed[fmt.Sprint(e)] = true
		}
		kept := []any{}
		for _, e := range vals {
			if allowed[fmt.Sprint(e)] {
				kept = append(kept, e)
			}
		}
		nc := maps.Clone(cm)
		nc["enum"] = kept
		newProps[p] = nc
	}
	newCond, out := maps.Clone(cond), maps.Clone(m)
	newCond["properties"] = newProps
	out["if"] = newCond
	return out
}
