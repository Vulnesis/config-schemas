package configschemas

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func validator(t *testing.T) *Validator {
	t.Helper()
	v, err := NewValidator()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// repo reads fixtures relative to the package directory; an fs.FS rejects
// absolute and ..-escaping paths, so a test cannot read outside the tree.
var repo = os.DirFS(".")

func decodeFile(t *testing.T, p string) []Document {
	t.Helper()
	f, err := repo.Open(filepath.ToSlash(p))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	docs, err := Decode(f)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	if len(docs) == 0 {
		t.Fatalf("%s: no documents", p)
	}
	return docs
}

// Every schema carries the dev $id of its own file, so the release workflow's
// rewrite produces the URL the file is published at.
func TestSchemaIDsMatchFileNames(t *testing.T) {
	entries, err := fs.ReadDir(FS(), "schemas")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := files.ReadFile("schemas/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		var s struct {
			ID     string `json:"$id"`
			Schema string `json:"$schema"`
		}
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		want := BaseURL + "/" + DevVersion + "/" + e.Name()
		if s.ID != want {
			t.Errorf("%s: $id %q, want %q", e.Name(), s.ID, want)
		}
		if s.Schema != "https://json-schema.org/draft/2020-12/schema" {
			t.Errorf("%s: $schema %q, want draft 2020-12", e.Name(), s.Schema)
		}
	}
}

// Every kind has at least one valid example, and every example is valid.
func TestExamplesValidate(t *testing.T) {
	v := validator(t)
	for _, k := range Kinds() {
		matches, err := filepath.Glob(filepath.Join("examples", k, "*.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if len(matches) == 0 {
			t.Errorf("%s: no examples under examples/%s/", k, k)
		}
		for _, p := range matches {
			for _, d := range decodeFile(t, p) {
				if d.Kind != k {
					t.Errorf("%s: kind %q in the %s folder", p, d.Kind, k)
				}
				if err := v.Validate(d); err != nil {
					t.Errorf("%s: %v", p, err)
				}
			}
		}
	}
}

// Every file under testdata/invalid/<Kind>/ must be rejected. Each file's
// first line is a comment naming the rule it breaks.
func TestInvalidDocumentsAreRejected(t *testing.T) {
	v := validator(t)
	matches, err := filepath.Glob(filepath.Join("testdata", "invalid", "*", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("no invalid fixtures")
	}
	for _, p := range matches {
		for _, d := range decodeFile(t, p) {
			if err := v.Validate(d); err == nil {
				t.Errorf("%s: accepted, want rejected", p)
			}
		}
	}
}

func TestUnknownKindAndMissingKind(t *testing.T) {
	v := validator(t)
	docs, err := Decode(strings.NewReader("apiVersion: vulnetix.com/v1\nkind: NoSuchKind\nmetadata: {name: x}\n---\nfoo: bar\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Validate(docs[0]); err == nil || !strings.Contains(err.Error(), "unknown kind") {
		t.Errorf("unknown kind: %v", err)
	}
	if err := v.Validate(docs[1]); err != ErrNotADocument {
		t.Errorf("missing kind: %v", err)
	}
}

func TestDecodeSkipsEmptyDocuments(t *testing.T) {
	docs, err := Decode(strings.NewReader("# just a comment\n---\n---\napiVersion: vulnetix.com/v1\nkind: QualityGate\nmetadata: {name: default}\nspec: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 || docs[0].Kind != "QualityGate" || docs[0].Name != "default" {
		t.Fatalf("got %+v", docs)
	}
}

// The embedded examples are the files under examples/, so a consumer testing
// against Example reads exactly what the docs render.
func TestEmbeddedExamples(t *testing.T) {
	for _, k := range Kinds() {
		names := Examples(k)
		if len(names) < 2 {
			t.Errorf("%s: embedded examples %v", k, names)
		}
		for _, n := range []string{"minimal", "advanced"} {
			b, err := Example(k, n)
			if err != nil {
				t.Error(err)
				continue
			}
			disk, err := fs.ReadFile(repo, filepath.ToSlash(filepath.Join("examples", k, n+".yaml")))
			if err != nil {
				t.Error(err)
				continue
			}
			if string(b) != string(disk) {
				t.Errorf("%s/%s: embedded copy differs from the file", k, n)
			}
		}
	}
	if _, err := Example("NoSuchKind", "minimal"); err == nil {
		t.Error("an unknown kind's example was found")
	}
}

// The CLI was renamed from `vulnetix` to `vulnesis` (restarting at v0.0.1),
// with no `vulnetix` shim, so a schema description or example that tells a
// user to run `vulnetix <command>` names a command that no longer exists.
// Stored identifiers (x-vulnetix, vulnetix.com/v1, .vulnetix/ paths) keep the
// old name and do not match.
func TestDocsNameTheVulnesisCLI(t *testing.T) {
	old := regexp.MustCompile(`(^|[^-./_a-zA-Z])vulnetix (agent|ai-firewall|cbom|config|fix|jail|license|scan)\b`)
	for _, dir := range []string{"schemas", "examples"} {
		err := fs.WalkDir(repo, dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := fs.ReadFile(repo, p)
			if err != nil {
				return err
			}
			if m := old.Find(b); m != nil {
				t.Errorf("%s: %q names the old CLI; it is `vulnesis` now", p, strings.TrimSpace(string(m)))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
