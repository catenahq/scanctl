// SPDX-License-Identifier: Apache-2.0

package cra

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/catenahq/scanctl/internal/cra/cite"
)

var update = flag.Bool("update", false, "rewrite the files in testdata")

// langTable is one language of an item in testdata/checklist.json.
type langTable struct {
	Text     string `json:"text"`
	CiteText string `json:"cite_text"`
	CiteURL  string `json:"cite_url"`
}

// tableItem is one item of testdata/checklist.json. The file is a JSON array holding the items in the order of
// Checklist, indented with two spaces and ending with a newline; the field names are the ones below and stay as they
// are, because a test in another repository compares its own checklist with this file.
type tableItem struct {
	ID     string    `json:"id"`
	Source string    `json:"source"`
	EN     langTable `json:"en"`
	FR     langTable `json:"fr"`
}

func table() []byte {
	var items []tableItem
	for _, c := range Checklist {
		items = append(items, tableItem{
			ID:     c.ID,
			Source: c.Source,
			EN:     langTable{c.EN, cite.Text(c.Source, "en"), cite.Link(c.Source, "en")},
			FR:     langTable{c.FR, cite.Text(c.Source, "fr"), cite.Link(c.Source, "fr")},
		})
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(items); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// golden compares got with testdata/name, or rewrites the file under -update.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := "testdata/" + name
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from what the code produces: run go test ./internal/cra -update and review the change", path)
	}
}

func TestChecklistTable(t *testing.T) {
	golden(t, "checklist.json", table())
}

func TestChecklistItems(t *testing.T) {
	if len(Checklist) != 12 {
		t.Errorf("%d items, want 12", len(Checklist))
	}
	seen := map[string]bool{}
	for _, c := range Checklist {
		if seen[c.ID] {
			t.Errorf("duplicate id %q", c.ID)
		}
		seen[c.ID] = true
		if c.EN == "" || c.FR == "" || c.Source == "" {
			t.Errorf("checklist item %q has no text in a language or no source", c.ID)
		}
		for _, lang := range []string{"en", "fr"} {
			if u := cite.Link(c.Source, lang); !strings.HasPrefix(u, "https://eur-lex.europa.eu/") {
				t.Errorf("source of %q in %s links to %q, not to EUR-Lex", c.ID, lang, u)
			}
		}
	}
}

func TestChecklistIn(t *testing.T) {
	en, fr := ChecklistIn("en"), ChecklistIn("fr")
	if len(en) != len(Checklist) || len(fr) != len(Checklist) {
		t.Fatalf("lengths %d, %d", len(en), len(fr))
	}
	last := len(Checklist) - 1
	if en[last].Source != "Art. 14(8)" || fr[last].Source != "art. 14(8)" || en[last].Ref != "CRA Art 14(8)" {
		t.Errorf("sources = %q, %q, ref %q", en[last].Source, fr[last].Source, en[last].Ref)
	}
	if en[0].Text == fr[0].Text || fr[0].Text != Checklist[0].FR {
		t.Errorf("texts are not by language: %q", fr[0].Text)
	}
}
