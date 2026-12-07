// SPDX-License-Identifier: Apache-2.0

package sbom

// Summary is what a document says about its own completeness: components lacking a field, who made it and when, and
// how many dependency relationships it records.
type Summary struct {
	NoVersion     int    `json:"no_version"`
	NoPURL        int    `json:"no_purl"`
	NoSupplier    int    `json:"no_supplier"`
	Relationships int    `json:"relationships"`
	Timestamp     string `json:"timestamp"`
	Tool          string `json:"tool"`
}

// Quality counts the components of s that lack a version, a package URL or a supplier, and the DEPENDS_ON and
// CONTAINS relationships it holds.
func Quality(s *SBOM) Summary {
	q := Summary{Relationships: len(s.Relationships), Timestamp: s.Timestamp, Tool: s.Tool}
	for _, c := range s.Components {
		if c.Version == "" {
			q.NoVersion++
		}
		if c.PURL == "" {
			q.NoPURL++
		}
		if c.Supplier == "" {
			q.NoSupplier++
		}
	}
	return q
}
