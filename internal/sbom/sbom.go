// SPDX-License-Identifier: Apache-2.0

// Package sbom reads CycloneDX 1.4-1.7 and SPDX 2.3 JSON documents into a flat component list.
package sbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

var (
	ErrEmpty              = errors.New("the file is empty")
	ErrXML                = errors.New("XML SBOMs are not supported: export the SBOM as JSON")
	ErrNotJSON            = errors.New("the file is not valid JSON")
	ErrUnknownFormat      = errors.New("the file is not a CycloneDX or SPDX JSON document")
	ErrUnsupportedVersion = errors.New("unsupported spec version: CycloneDX 1.4 to 1.7 and SPDX 2.3 are supported")
	ErrTooManyComponents  = errors.New("the SBOM has more than 100000 components, or components nested more than 10 levels deep")
)

const (
	// MaxComponents is the most components one document may hold, nested ones included.
	MaxComponents = 100000
	maxNesting    = 10
)

type budgeted interface{ adopt(budget *int, depth int) }

// limitedList reads a JSON array one element at a time and stops with ErrTooManyComponents as soon as the document
// holds more than MaxComponents elements in all, or nests deeper than maxNesting, so that a hostile document never
// becomes millions of structs. The budget is shared by the lists nested in its elements.
type limitedList[T any] struct {
	items  []T
	budget *int
	depth  int
}

func (l *limitedList[T]) UnmarshalJSON(data []byte) error {
	if l.budget == nil {
		n := MaxComponents
		l.budget = &n
	}
	if l.depth > maxNesting {
		return ErrTooManyComponents
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil {
		return err
	} else if d, ok := t.(json.Delim); !ok || d != '[' {
		if t == nil {
			return nil // null
		}
		return ErrNotJSON
	}
	for dec.More() {
		var c T
		if a, ok := any(&c).(budgeted); ok {
			a.adopt(l.budget, l.depth+1)
		}
		if err := dec.Decode(&c); err != nil {
			return err
		}
		if *l.budget--; *l.budget < 0 {
			return ErrTooManyComponents
		}
		l.items = append(l.items, c)
	}
	return nil
}

// IsInputError reports whether err says the document itself cannot be read, as opposed to a failure of ours.
func IsInputError(err error) bool {
	for _, e := range []error{ErrEmpty, ErrXML, ErrNotJSON, ErrUnknownFormat, ErrUnsupportedVersion, ErrTooManyComponents} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

const (
	FormatCycloneDX = "cyclonedx"
	FormatSPDX      = "spdx"
)

type Component struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	PURL     string `json:"purl"`
	Supplier string `json:"supplier"`
	// Licence is the SPDX expression, identifier or name the document gives; several are joined with ", ".
	Licence string `json:"licence"`
}

// Relationship kinds kept from a document.
const (
	DependsOn = "DEPENDS_ON"
	Contains  = "CONTAINS"
)

// Relationship says that From depends on, or contains, To; both are the document's own identifiers (CycloneDX
// bom-ref, SPDX SPDXID).
type Relationship struct {
	From string
	To   string
	Type string
}

type SBOM struct {
	Format        string
	SpecVersion   string
	Product       Component
	Timestamp     string
	Tool          string
	Components    []Component
	Relationships []Relationship
}

// Parse detects the format from the content and reads it.
func Parse(data []byte) (*SBOM, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, ErrEmpty
	}
	if data[0] == '<' {
		return nil, ErrXML
	}
	var probe struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, ErrNotJSON
	}
	switch {
	case probe.BomFormat == "CycloneDX":
		switch probe.SpecVersion {
		case "1.4", "1.5", "1.6", "1.7":
			return parseCycloneDX(data)
		}
		return nil, ErrUnsupportedVersion
	case probe.SPDXVersion != "":
		if probe.SPDXVersion == "SPDX-2.3" {
			return parseSPDX(data)
		}
		return nil, ErrUnsupportedVersion
	}
	return nil, ErrUnknownFormat
}

type cdxLicense struct {
	License *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type cdxComponent struct {
	Name       string                    `json:"name"`
	Version    string                    `json:"version"`
	PURL       string                    `json:"purl"`
	Supplier   struct{ Name string }     `json:"supplier"`
	Licenses   []cdxLicense              `json:"licenses"`
	Components limitedList[cdxComponent] `json:"components"`
}

func (c *cdxComponent) adopt(budget *int, depth int) {
	c.Components.budget, c.Components.depth = budget, depth
}

type cdxDependency struct {
	Ref       string              `json:"ref"`
	DependsOn limitedList[string] `json:"dependsOn"`
}

// adopt makes the dependsOn list draw on the budget of the dependencies list it sits in.
func (d *cdxDependency) adopt(budget *int, depth int) {
	d.DependsOn.budget, d.DependsOn.depth = budget, depth
}

func (c cdxComponent) flat() Component {
	return Component{Name: c.Name, Version: c.Version, PURL: c.PURL, Supplier: c.Supplier.Name, Licence: cdxLicence(c.Licenses)}
}

func cdxLicence(ls []cdxLicense) string {
	var out []string
	for _, l := range ls {
		v := strings.TrimSpace(l.Expression)
		if v == "" && l.License != nil {
			if v = strings.TrimSpace(l.License.ID); v == "" {
				v = strings.TrimSpace(l.License.Name)
			}
		}
		if v != "" {
			out = append(out, v)
		}
	}
	return strings.Join(out, ", ")
}

func parseCycloneDX(data []byte) (*SBOM, error) {
	var doc struct {
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Timestamp string          `json:"timestamp"`
			Tools     json.RawMessage `json:"tools"`
			Component *cdxComponent   `json:"component"`
		} `json:"metadata"`
		Components   limitedList[cdxComponent]  `json:"components"`
		Dependencies limitedList[cdxDependency] `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		if errors.Is(err, ErrTooManyComponents) {
			return nil, ErrTooManyComponents
		}
		return nil, ErrNotJSON
	}
	s := &SBOM{
		Format:      FormatCycloneDX,
		SpecVersion: doc.SpecVersion,
		Timestamp:   doc.Metadata.Timestamp,
		Tool:        cdxTool(doc.Metadata.Tools),
	}
	if doc.Metadata.Component != nil {
		s.Product = doc.Metadata.Component.flat()
	}
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			s.Components = append(s.Components, c.flat())
			walk(c.Components.items)
		}
	}
	walk(doc.Components.items)
	for _, d := range doc.Dependencies.items {
		for _, to := range d.DependsOn.items {
			s.Relationships = append(s.Relationships, Relationship{From: d.Ref, To: to, Type: DependsOn})
		}
	}
	return s, nil
}

// cdxTool reads both tool shapes: a list of tools (1.4, 1.5) or an object with
// components and services (1.5, 1.6).
func cdxTool(raw json.RawMessage) string {
	type tool struct{ Vendor, Name, Version string }
	var list []tool
	var obj struct{ Components []tool }
	if json.Unmarshal(raw, &list) != nil {
		if json.Unmarshal(raw, &obj) != nil {
			return ""
		}
		list = obj.Components
	}
	var names []string
	for _, t := range list {
		if n := strings.TrimSpace(t.Name + " " + t.Version); n != "" {
			names = append(names, n)
		}
	}
	return strings.Join(names, ", ")
}

type spdxPackage struct {
	SPDXID       string `json:"SPDXID"`
	Name         string `json:"name"`
	VersionInfo  string `json:"versionInfo"`
	Supplier     string `json:"supplier"`
	Concluded    string `json:"licenseConcluded"`
	Declared     string `json:"licenseDeclared"`
	ExternalRefs []struct {
		ReferenceType    string `json:"referenceType"`
		ReferenceLocator string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

// spdxLicence returns the concluded licence, else the declared one; NOASSERTION and NONE say nothing.
func spdxLicence(concluded, declared string) string {
	for _, v := range []string{concluded, declared} {
		if v = strings.TrimSpace(v); v != "" && v != "NOASSERTION" && v != "NONE" {
			return v
		}
	}
	return ""
}

func (p spdxPackage) flat() Component {
	c := Component{Name: p.Name, Version: p.VersionInfo, Licence: spdxLicence(p.Concluded, p.Declared)}
	for _, r := range p.ExternalRefs {
		if r.ReferenceType == "purl" {
			c.PURL = r.ReferenceLocator
			break
		}
	}
	if sup := strings.TrimSpace(p.Supplier); sup != "" && sup != "NOASSERTION" {
		if _, after, ok := strings.Cut(sup, ": "); ok {
			sup = after
		}
		c.Supplier = sup
	}
	return c
}

type spdxRelationship struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}

func parseSPDX(data []byte) (*SBOM, error) {
	var doc struct {
		SPDXVersion   string   `json:"spdxVersion"`
		DocumentDescr []string `json:"documentDescribes"`
		CreationInfo  struct {
			Created  string   `json:"created"`
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		Packages      limitedList[spdxPackage]      `json:"packages"`
		Relationships limitedList[spdxRelationship] `json:"relationships"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		if errors.Is(err, ErrTooManyComponents) {
			return nil, ErrTooManyComponents
		}
		return nil, ErrNotJSON
	}
	s := &SBOM{
		Format:      FormatSPDX,
		SpecVersion: strings.TrimPrefix(doc.SPDXVersion, "SPDX-"),
		Timestamp:   doc.CreationInfo.Created,
	}
	var tools []string
	for _, c := range doc.CreationInfo.Creators {
		if t, ok := strings.CutPrefix(c, "Tool: "); ok {
			tools = append(tools, t)
		}
	}
	s.Tool = strings.Join(tools, ", ")

	described := ""
	if len(doc.DocumentDescr) > 0 {
		described = doc.DocumentDescr[0]
	}
	for _, r := range doc.Relationships.items {
		if described == "" && r.Type == "DESCRIBES" && r.Element == "SPDXRef-DOCUMENT" {
			described = r.Related
		}
		if r.Type == DependsOn || r.Type == Contains {
			s.Relationships = append(s.Relationships, Relationship{From: r.Element, To: r.Related, Type: r.Type})
		}
	}
	for _, p := range doc.Packages.items {
		if described != "" && p.SPDXID == described {
			s.Product = p.flat()
			continue
		}
		s.Components = append(s.Components, p.flat())
	}
	return s, nil
}

// BasePURL returns the package URL without version, qualifiers and subpath: "pkg:<type>/<namespace>/<name>". It
// returns "" for text lacking the "pkg:" prefix, a type or a name.
func BasePURL(purl string) string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(purl), "pkg:")
	if !ok {
		return ""
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	if i := strings.LastIndex(rest, "@"); i > strings.LastIndex(rest, "/") {
		rest = rest[:i]
	}
	typ, name, ok := strings.Cut(strings.Trim(rest, "/"), "/")
	if !ok || typ == "" || name == "" {
		return ""
	}
	return "pkg:" + strings.ToLower(typ) + "/" + name
}
