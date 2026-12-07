package runner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"

	"gopkg.in/yaml.v3"
)

// expectedDigestKeys are the sha256 keys of tool's release files at version,
// one per platform in releasePlatforms order; a file shared by platforms is
// listed once.
func expectedDigestKeys(tool, version string) []string {
	var keys []string
	for _, p := range releasePlatforms {
		key := digestKey(version, releaseTools[tool].asset(version, p[0], p[1]))
		if !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// staleDigests names the release tools l pins whose sha256 map is not exactly
// the digest of each platform's file of their pinned version, or that pin no
// repo.
func staleDigests(l Lock) []string {
	var stale []string
	for tool := range releaseTools {
		e, ok := l.Tools[tool]
		if !ok {
			continue
		}
		keys := expectedDigestKeys(tool, e.Version)
		if e.Repo == "" || len(e.SHA256) != len(keys) ||
			slices.ContainsFunc(keys, func(k string) bool { return !sha256Rx.MatchString(e.SHA256[k]) }) {
			stale = append(stale, tool)
		}
	}
	sort.Strings(stale)
	return stale
}

// RefreshDigests rewrites the tools.lock at path so that every release tool it
// pins holds the sha256 of its release file at the pinned version. A tool whose
// map is already current is left as it is; for the others the file is
// downloaded, with no credential, and hashed as it streams. Nothing is written
// unless every download succeeds.
func RefreshDigests(ctx context.Context, path string, out io.Writer) error {
	data, err := os.ReadFile(path) // #nosec G304 -- path is the operator-provided tools.lock
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	lock, err := ParseLock(data)
	if err != nil {
		return err
	}
	stale := staleDigests(lock)
	if len(stale) == 0 {
		_, err := fmt.Fprintln(out, "every release file has its digest in", path)
		return err
	}
	sums := map[string]map[string]string{}
	for _, tool := range stale {
		e := lock.Tools[tool]
		if e.Repo == "" || e.Version == "" {
			return fmt.Errorf("%s: tools.lock pins no repo or no version", tool)
		}
		sums[tool] = map[string]string{}
		for _, key := range expectedDigestKeys(tool, e.Version) {
			sum, err := fetchHashed(ctx, releaseURL(e.Repo, key), io.Discard)
			if err != nil {
				return err
			}
			sums[tool][key] = sum
		}
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	tools := mappingValue(doc.Content[0], "tools")
	for _, tool := range stale {
		entry := mappingValue(tools, tool)
		e := lock.Tools[tool]
		setDigestMap(entry, expectedDigestKeys(tool, e.Version), sums[tool])
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	// #nosec G306 -- tools.lock is a committed, non-sensitive file
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		return err
	}
	for _, tool := range stale {
		fmt.Fprintf(out, "%s %s: %d file(s) pinned\n", tool, lock.Tools[tool].Version, len(sums[tool]))
	}
	return nil
}

// mappingValue returns the value node of key in the mapping node m.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// setDigestMap sets the sha256 map of the tool mapping entry to the sum of each
// key, in the order of keys, replacing the map it holds or adding it after the
// version line.
func setDigestMap(entry *yaml.Node, keys []string, sums map[string]string) {
	value := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, key := range keys {
		value.Content = append(value.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: sums[key]})
	}
	for i := 0; i+1 < len(entry.Content); i += 2 {
		if entry.Content[i].Value == "sha256" {
			entry.Content[i+1] = value
			return
		}
	}
	at := slices.IndexFunc(entry.Content, func(n *yaml.Node) bool { return n.Value == "version" }) + 2
	name := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "sha256"}
	entry.Content = slices.Insert(entry.Content, at, name, value)
}
