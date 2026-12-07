// SPDX-License-Identifier: Apache-2.0

package sbom

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseDetectsFormat(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		format  string
		wantErr error
	}{
		{"cyclonedx", fixture(t, "cyclonedx-1.6.json"), FormatCycloneDX, nil},
		{"spdx", fixture(t, "spdx-2.3.json"), FormatSPDX, nil},
		{"malformed", fixture(t, "malformed.json"), "", ErrNotJSON},
		{"empty", []byte("  \n"), "", ErrEmpty},
		{"xml", []byte(`<?xml version="1.0"?><bom/>`), "", ErrXML},
		{"unknown json", []byte(`{"hello": "world"}`), "", ErrUnknownFormat},
		{"cyclonedx 1.7", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7"}`), FormatCycloneDX, nil},
		{"cyclonedx 1.3", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.3"}`), "", ErrUnsupportedVersion},
		{"cyclonedx 1.8", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.8"}`), "", ErrUnsupportedVersion},
		{"spdx 2.2", []byte(`{"spdxVersion":"SPDX-2.2"}`), "", ErrUnsupportedVersion},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Parse(tt.data)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err == nil && s.Format != tt.format {
				t.Fatalf("format = %q, want %q", s.Format, tt.format)
			}
		})
	}
}

func TestParseCycloneDX(t *testing.T) {
	s, err := Parse(fixture(t, "cyclonedx-1.6.json"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Product.Name != "acme-app" || s.Product.Version != "2.3.1" {
		t.Errorf("product = %+v", s.Product)
	}
	if s.Timestamp != "2026-11-30T10:00:00Z" || s.Tool != "syft 1.18.0" {
		t.Errorf("timestamp = %q, tool = %q", s.Timestamp, s.Tool)
	}
	want := []Component{
		{Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Supplier: "Lodash contributors", Licence: "MIT"},
		{Name: "nested-lib", Version: "1.0.0", PURL: "pkg:npm/nested-lib@1.0.0", Licence: "MIT OR Apache-2.0"},
		{Name: "no-version-lib", PURL: "pkg:npm/no-version-lib", Licence: "Custom EULA, ISC"},
		{Name: "plain-lib", Version: "0.1.0"},
	}
	if !reflect.DeepEqual(s.Components, want) {
		t.Errorf("components = %+v, want %+v", s.Components, want)
	}
}

// CycloneDX 1.7 lets a licence list mix licences and expressions, an expression carrying details beside its string.
func TestParseCycloneDX17Licences(t *testing.T) {
	s, err := Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"name":"a","version":"1",
		"licenses":[{"license":{"id":"MIT"}},{"expression":"Apache-2.0 OR BSD-3-Clause","expressionDetails":[{"licenseIdentifier":"Apache-2.0"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Components[0].Licence; got != "MIT, Apache-2.0 OR BSD-3-Clause" {
		t.Errorf("licence = %q", got)
	}
}

func TestParseCycloneDXToolList(t *testing.T) {
	s, err := Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"tools":[{"vendor":"x","name":"cdxgen","version":"10"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Tool != "cdxgen 10" {
		t.Errorf("tool = %q", s.Tool)
	}
}

func TestParseSPDX(t *testing.T) {
	s, err := Parse(fixture(t, "spdx-2.3.json"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Product.Name != "acme-app" || s.Product.Version != "2.3.1" {
		t.Errorf("product = %+v", s.Product)
	}
	if s.Timestamp != "2026-11-30T10:00:00Z" || s.Tool != "trivy-0.58.0" {
		t.Errorf("timestamp = %q, tool = %q", s.Timestamp, s.Tool)
	}
	want := []Component{
		{Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Supplier: "Lodash contributors", Licence: "MIT"},
		{Name: "other", Version: "1.0.0", Licence: "BSD-3-Clause"},
	}
	if !reflect.DeepEqual(s.Components, want) {
		t.Errorf("components = %+v, want %+v", s.Components, want)
	}
}

func TestParseSPDXDescribesRelationship(t *testing.T) {
	s, err := Parse([]byte(`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-A","name":"root"},{"SPDXID":"SPDXRef-B","name":"dep"}],
		"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-A"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Product.Name != "root" || len(s.Components) != 1 || s.Components[0].Name != "dep" {
		t.Errorf("product = %+v, components = %+v", s.Product, s.Components)
	}
}

func TestBasePURL(t *testing.T) {
	tests := []struct{ in, want string }{
		{"pkg:npm/lodash@4.17.20", "pkg:npm/lodash"},
		{"pkg:npm/lodash", "pkg:npm/lodash"},
		{"pkg:npm/%40angular/core@16.0.0", "pkg:npm/%40angular/core"},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar&classifier=sources#src/main", "pkg:maven/org.apache.logging.log4j/log4j-core"},
		{"pkg:golang/github.com/gin-gonic/gin@v1.9.0", "pkg:golang/github.com/gin-gonic/gin"},
		{"PKG:NPM/x@1", ""},
		{"pkg:NPM/x@1", "pkg:npm/x"},
		{"pkg:deb/debian/curl@7.88.1-10?arch=amd64&distro=debian-12", "pkg:deb/debian/curl"},
		{"  pkg:pypi/django@4.2 ", "pkg:pypi/django"},
		{"pkg:npm", ""},
		{"pkg:npm/", ""},
		{"cpe:2.3:a:x:y", ""},
		{"", ""},
	}
	for _, tt := range tests {
		if got := BasePURL(tt.in); got != tt.want {
			t.Errorf("BasePURL(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSPDXLicenceFallbacks(t *testing.T) {
	s, err := Parse([]byte(`{"spdxVersion":"SPDX-2.3","packages":[
		{"SPDXID":"SPDXRef-A","name":"a","licenseConcluded":"NOASSERTION","licenseDeclared":"NONE"},
		{"SPDXID":"SPDXRef-B","name":"b","licenseDeclared":" GPL-2.0-only "}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Components[0].Licence != "" || s.Components[1].Licence != "GPL-2.0-only" {
		t.Errorf("licences = %q, %q", s.Components[0].Licence, s.Components[1].Licence)
	}
}

func cdxWith(components string) []byte {
	return []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":` + components + `}`)
}

func repeat(item string, n int) string {
	return "[" + strings.TrimSuffix(strings.Repeat(item+",", n), ",") + "]"
}

func TestComponentLimit(t *testing.T) {
	s, err := Parse(cdxWith(repeat(`{"name":"a"}`, MaxComponents)))
	if err != nil || len(s.Components) != MaxComponents {
		t.Fatalf("exactly the limit: %v", err)
	}
	if _, err := Parse(cdxWith(repeat(`{}`, MaxComponents+1))); !errors.Is(err, ErrTooManyComponents) {
		t.Errorf("one over the limit: %v", err)
	}
	// the budget is shared by nested lists: 60000 top-level components with 60000 nested ones in the last
	nested := repeat(`{"name":"a"}`, 60000)
	doc := cdxWith(`[` + strings.TrimSuffix(strings.Repeat(`{"name":"a"},`, 59999), ",") + `,{"name":"b","components":` + nested + `}]`)
	if _, err := Parse(doc); !errors.Is(err, ErrTooManyComponents) {
		t.Errorf("nested components over the shared limit: %v", err)
	}
	spdx := []byte(`{"spdxVersion":"SPDX-2.3","packages":` + repeat(`{}`, MaxComponents+1) + `}`)
	if _, err := Parse(spdx); !errors.Is(err, ErrTooManyComponents) {
		t.Errorf("SPDX packages over the limit: %v", err)
	}
	if !IsInputError(ErrTooManyComponents) {
		t.Error("the limit is not an input error")
	}
}

func TestComponentNesting(t *testing.T) {
	deep := func(levels int) []byte {
		return cdxWith(strings.Repeat(`[{"name":"a","components":`, levels) + "[]" + strings.Repeat("}]", levels))
	}
	if s, err := Parse(deep(10)); err != nil || len(s.Components) != 10 {
		t.Errorf("10 levels: %v", err)
	}
	if _, err := Parse(deep(12)); !errors.Is(err, ErrTooManyComponents) {
		t.Errorf("12 levels: %v", err)
	}
}

func TestComponentListShapes(t *testing.T) {
	if s, err := Parse(cdxWith(`null`)); err != nil || len(s.Components) != 0 {
		t.Errorf("null components: %v", err)
	}
	if _, err := Parse(cdxWith(`{"name":"a"}`)); !errors.Is(err, ErrNotJSON) {
		t.Errorf("an object for components: %v", err)
	}
	if _, err := Parse(cdxWith(`[{"name":"a"},`)); !errors.Is(err, ErrNotJSON) {
		t.Errorf("a cut list: %v", err)
	}
}
