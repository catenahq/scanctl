// SPDX-License-Identifier: Apache-2.0

package sbom

import (
	"errors"
	"reflect"
	"testing"
)

func TestQualityCycloneDX(t *testing.T) {
	s, err := Parse(fixture(t, "cyclonedx-1.6.json"))
	if err != nil {
		t.Fatal(err)
	}
	// lodash, nested-lib (nested), no-version-lib, plain-lib
	want := Summary{NoVersion: 1, NoPURL: 1, NoSupplier: 3, Timestamp: "2026-11-30T10:00:00Z", Tool: "syft 1.18.0"}
	if got := Quality(s); got != want {
		t.Errorf("quality = %+v, want %+v", got, want)
	}
}

func TestQualitySPDX(t *testing.T) {
	s, err := Parse(fixture(t, "spdx-2.3.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := Summary{NoPURL: 1, NoSupplier: 1, Timestamp: "2026-11-30T10:00:00Z", Tool: "trivy-0.58.0"}
	if got := Quality(s); got != want {
		t.Errorf("quality = %+v, want %+v", got, want)
	}
}

func TestQualityNoRelationships(t *testing.T) {
	for name, data := range map[string][]byte{
		"cyclonedx": cdxWith(`[{"name":"a"}]`),
		"spdx":      []byte(`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-A","name":"a"}]}`),
	} {
		s, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if q := Quality(s); q.Relationships != 0 || s.Relationships != nil {
			t.Errorf("%s: relationships = %d, %v", name, q.Relationships, s.Relationships)
		}
	}
}

func TestQualityCycloneDXDependencies(t *testing.T) {
	s, err := Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",
		"components":[{"bom-ref":"a","name":"a","components":[{"bom-ref":"b","name":"b"}]},{"bom-ref":"c","name":"c"}],
		"dependencies":[{"ref":"a","dependsOn":["b","c"]},{"ref":"b","dependsOn":[]},{"ref":"c"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Relationship{{"a", "b", DependsOn}, {"a", "c", DependsOn}}
	if !reflect.DeepEqual(s.Relationships, want) {
		t.Errorf("relationships = %+v, want %+v", s.Relationships, want)
	}
	if q := Quality(s); q.Relationships != 2 || q.NoVersion != 3 {
		t.Errorf("quality = %+v", q)
	}
}

func TestQualitySPDXRelationships(t *testing.T) {
	s, err := Parse([]byte(`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-A","name":"a"},{"SPDXID":"SPDXRef-B","name":"b"}],
		"relationships":[
			{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-A"},
			{"spdxElementId":"SPDXRef-A","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-B"},
			{"spdxElementId":"SPDXRef-A","relationshipType":"CONTAINS","relatedSpdxElement":"SPDXRef-B"},
			{"spdxElementId":"SPDXRef-B","relationshipType":"OTHER","relatedSpdxElement":"SPDXRef-A"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Relationship{{"SPDXRef-A", "SPDXRef-B", DependsOn}, {"SPDXRef-A", "SPDXRef-B", Contains}}
	if !reflect.DeepEqual(s.Relationships, want) {
		t.Errorf("relationships = %+v, want %+v", s.Relationships, want)
	}
}

func TestRelationshipLimit(t *testing.T) {
	edges := `{"ref":"a","dependsOn":` + repeat(`"b"`, MaxComponents+1) + `}`
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","dependencies":[` + edges + `]}`)
	if _, err := Parse(doc); !errors.Is(err, ErrTooManyComponents) {
		t.Errorf("CycloneDX dependsOn over the limit: %v", err)
	}
	spdx := []byte(`{"spdxVersion":"SPDX-2.3","relationships":` + repeat(`{}`, MaxComponents+1) + `}`)
	if _, err := Parse(spdx); !errors.Is(err, ErrTooManyComponents) {
		t.Errorf("SPDX relationships over the limit: %v", err)
	}
	if _, err := Parse(cdxWith(`[]`)); err != nil {
		t.Fatal(err)
	}
}
