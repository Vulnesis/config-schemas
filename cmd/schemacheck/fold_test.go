package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// The old schema of the cases below: closed, with a type, a list of things and two blocks.
const foldOld = `"type":"object","additionalProperties":false,"properties":{"t":{"type":"string","enum":["a","b"]},"a":{},"b":{},
	"list":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"enum":["x","y"]},"id":{}}}}}`

const foldNew = `"type":"object","additionalProperties":false,"properties":{"t":{"type":"string","enum":["a","b","c"]},"a":{},"b":{},"c":{},
	"list":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"enum":["x","y","z"]},"id":{},"all":{}}}}}`

const foldOldRule = `{"if":{"properties":{"t":{"const":"a"}},"required":["t"]},"then":{"required":["a"],"not":{"anyOf":[{"required":["b"]}]},"properties":{"list":{"items":{"properties":{"kind":{"enum":["x"]}}}}}}}`

func foldDiff(t *testing.T, added ...string) string {
	t.Helper()
	return strings.Join(diffJSON(t, `{`+foldOld+`,"allOf":[`+foldOldRule+`]}`, `{`+foldNew+`,"allOf":[`+strings.Join(added, ",")+`]}`), "\n")
}

// Conditions that say nothing about a document that the old schema accepted.
func TestDiffAllowsConditionsOnNewThings(t *testing.T) {
	// The old rule, which now also forbids the new block and lets the list have the new kind.
	wider := `{"if":{"properties":{"t":{"const":"a"}},"required":["t"]},"then":{"required":["a"],"not":{"anyOf":[{"required":["b"]},{"required":["c"]}]},"properties":{"list":{"items":{"properties":{"kind":{"enum":["x","z"]}}}}}}}`
	for name, c := range map[string]string{
		"a new type with its block":     `{"if":{"properties":{"t":{"const":"c"}},"required":["t"]},"then":{"required":["c"],"not":{"anyOf":[{"required":["a"]},{"required":["b"]}]}}}`,
		"an old block without new kind": `{"if":{"required":["a"]},"then":{"properties":{"list":{"items":{"properties":{"kind":{"not":{"enum":["z"]}}}}}}}}`,
		"a list with the new kind":      `{"if":{"properties":{"list":{"contains":{"properties":{"kind":{"const":"z"}},"required":["kind"]}}},"required":["list"]},"then":{"required":["c"]}}`,
		"an old type without new block": `{"if":{"properties":{"t":{"const":"b"}},"required":["t"]},"then":{"not":{"required":["c"]}}}`,
	} {
		if got := foldDiff(t, wider, c); got != "" {
			t.Errorf("%s: %s", name, got)
		}
		if got := foldDiff(t, c, wider); got != "" {
			t.Errorf("%s, first: %s", name, got)
		}
	}
}

// Conditions that look like those, and refuse a document that the old schema accepted.
func TestDiffFindsConditionsOnOldThings(t *testing.T) {
	for name, c := range map[string]string{
		"an old kind is forbidden":                  `{"if":{"required":["a"]},"then":{"properties":{"list":{"items":{"properties":{"kind":{"not":{"enum":["y","z"]}}}}}}}}`,
		"a list with an old kind":                   `{"if":{"properties":{"list":{"contains":{"properties":{"kind":{"const":"y"}},"required":["kind"]}}},"required":["list"]},"then":{"required":["a"]}}`,
		"no list at all is caught as well":          `{"if":{"properties":{"list":{"contains":{"properties":{"kind":{"const":"z"}},"required":["kind"]}}}},"then":{"required":["a"]}}`,
		"no type at all is caught as well":          `{"if":{"properties":{"t":{"const":"c"},"a":{"const":1}}},"then":{"required":["b"]}}`,
		"a kind that must be the new one":           `{"if":{"required":["a"]},"then":{"properties":{"list":{"items":{"properties":{"kind":{"enum":["z"]}}}}}}}`,
		"the new block is needed":                   `{"if":{"required":["a"]},"then":{"required":["c"]}}`,
		"what is not the new type needs an old one": `{"if":{"properties":{"t":{"const":"c"}},"required":["t"]},"then":{},"else":{"required":["b"]}}`,
		"one of two, both new":                      `{"if":{"required":["a"]},"then":{"anyOf":[{"required":["c"]},{"properties":{"t":{"const":"c"}},"required":["t"]}]}}`,
		"a keyword that is not known":               `{"if":{"required":["a"]},"then":{"maxProperties":1}}`,
	} {
		if got := foldDiff(t, foldOldRule, c); !strings.Contains(got, "allOf changed length") {
			t.Errorf("%s: got %q", name, got)
		}
	}
	// The old rule became narrower while a harmless one was added.
	narrower := strings.Replace(foldOldRule, `{"enum":["x"]}`, `{"enum":["z"]}`, 1)
	if got := foldDiff(t, narrower, `{"if":{"required":["c"]},"then":{}}`); !strings.Contains(got, "allOf changed length") {
		t.Errorf("a narrower old rule: got %q", got)
	}
}

// An open old schema says nothing about a property that it does not list.
func TestFoldNeedsAClosedSchema(t *testing.T) {
	var old, v map[string]any
	for s, to := range map[string]*map[string]any{`{"type":"object","properties":{"a":{}}}`: &old, `{"not":{"required":["c"]}}`: &v} {
		if err := json.Unmarshal([]byte(s), to); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok := fold(old, v).(map[string]any); !ok || got["not"] == nil {
		t.Errorf("got %v", fold(old, v))
	}
	old["additionalProperties"] = false
	if got := fold(old, v); got != true {
		t.Errorf("closed: got %v", got)
	}
}
