// Package sopsyaml reads the metadata of sops-encrypted YAML files and
// inspects the age envelopes stored in it.
//
// It looks at what is stored (the "enc" field of each age entry), never at
// .sops.yaml, which only governs future writes. Only files whose sole key
// backend is a flat age list are assessed: key groups, Shamir thresholds and
// other backends change what "legacy" means for the data key and are reported
// as unassessed.
//
// The metadata must be read the way sops reads it, or a file sops accepts
// could hide a legacy backend from the scan. sops (v3.13) resolves YAML
// aliases and decodes the metadata with mapstructure, whose field matching is
// case-insensitive (strings.EqualFold): "PGP" is the pgp backend.
package sopsyaml

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/AlbertoBarrago/agepq/internal/envelope"
)

const (
	// maxAgeEntries bounds the age-inspect runs per file. Real files have a
	// handful of recipients; YAML aliases make a huge list cheap to write.
	maxAgeEntries = 64
	// maxAliasDepth bounds alias-to-alias chains.
	maxAliasDepth = 16
)

// Analysis is the outcome for one YAML file.
type Analysis struct {
	// IsSops is false for ordinary YAML files, which the scan ignores.
	IsSops bool
	// Unassessed, when not empty, says why the file is out of scope.
	Unassessed string
	// Headers holds one age header per age entry that could be inspected.
	Headers []envelope.Header
	// Failures describes the age entries that could not be inspected.
	Failures []string
}

// topLevelSops matches a top-level "sops:" key, bare or quoted, to tell a
// broken sops file (worth reporting) from an unrelated YAML that does not
// parse, such as a Helm template.
var topLevelSops = regexp.MustCompile(`(?m)^(?:sops|"sops"|'sops')[ \t]*:`)

// Metadata field names, as in getsops/sops v3.13 stores/stores.go.
const (
	fieldMAC          = "mac"
	fieldLastModified = "lastmodified"
	fieldShamir       = "shamir_threshold"
	fieldKeyGroups    = "key_groups"
	fieldAge          = "age"
	fieldEnc          = "enc"
)

// otherBackends are the key backends besides age.
var otherBackends = []string{"kms", "gcp_kms", "hckms", "azure_kv", "hc_vault", "pgp"}

// knownFields are the metadata fields this package looks at.
var knownFields = append([]string{fieldMAC, fieldLastModified, fieldShamir, fieldKeyGroups, fieldAge}, otherBackends...)

// Analyze decides whether data is a sops YAML file and, if it is in scope,
// inspects each age envelope. An error means the file is a sops file whose
// status could not be established; the returned Analysis then has IsSops set.
func Analyze(ctx context.Context, data []byte, insp envelope.Inspector) (Analysis, error) {
	md, isSops, err := readMetadata(data)
	if err != nil {
		if isSops || topLevelSops.Match(data) {
			return Analysis{IsSops: true}, err
		}
		return Analysis{}, nil
	}
	if !isSops {
		return Analysis{}, nil
	}

	a := Analysis{IsSops: true}
	if !isEmpty(md[fieldKeyGroups]) || !isZero(md[fieldShamir]) {
		a.Unassessed = "sops key groups are not supported yet"
		return a, nil
	}
	for _, backend := range otherBackends {
		if !isEmpty(md[backend]) {
			a.Unassessed = "sops file uses key backends other than age"
			return a, nil
		}
	}
	ages := md[fieldAge]
	if isEmpty(ages) {
		a.Unassessed = "sops file has no age recipients"
		return a, nil
	}
	if ages.Kind != yaml.SequenceNode {
		return a, errors.New("unexpected sops metadata layout: age is not a list")
	}
	if len(ages.Content) > maxAgeEntries {
		a.Unassessed = fmt.Sprintf("sops file has more than %d age recipients", maxAgeEntries)
		return a, nil
	}

	for i, entry := range ages.Content {
		enc, err := encField(entry)
		if err == nil {
			var h envelope.Header
			if h, err = insp.Inspect(ctx, strings.NewReader(enc)); err == nil {
				a.Headers = append(a.Headers, h)
				continue
			}
		}
		a.Failures = append(a.Failures, fmt.Sprintf("age entry %d: %v", i+1, err))
	}
	return a, nil
}

// readMetadata returns the fields of the top-level "sops" mapping of the
// first YAML document, keyed by their canonical name. sops reads metadata
// only from the first document and matches the "sops" key exactly. isSops is
// false when there is no such mapping, or when it lacks both "mac" and
// "lastmodified", which every sops file has: an ordinary config file may well
// have a "sops" key of its own.
func readMetadata(data []byte) (fields map[string]*yaml.Node, isSops bool, err error) {
	var doc yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("cannot parse YAML: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, false, nil
	}
	root, err := resolve(doc.Content[0])
	if err != nil || root.Kind != yaml.MappingNode {
		return nil, false, nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "sops" {
			continue
		}
		block, err := resolve(root.Content[i+1])
		if err != nil {
			return nil, true, err
		}
		if block.Kind != yaml.MappingNode {
			return nil, false, nil
		}
		fields, err := canonicalFields(block)
		if err != nil {
			return nil, true, err
		}
		if fields[fieldMAC] == nil && fields[fieldLastModified] == nil {
			return nil, false, nil
		}
		return fields, true, nil
	}
	return nil, false, nil
}

// canonicalFields maps the known fields of a mapping by canonical name,
// matching keys with strings.EqualFold like mapstructure does. Two keys
// matching the same field make the metadata ambiguous.
func canonicalFields(m *yaml.Node) (map[string]*yaml.Node, error) {
	fields := map[string]*yaml.Node{}
	for i := 0; i+1 < len(m.Content); i += 2 {
		name, ok := canonical(m.Content[i].Value)
		if !ok {
			continue
		}
		if fields[name] != nil {
			return nil, fmt.Errorf("ambiguous sops metadata: field %q appears twice", name)
		}
		value, err := resolve(m.Content[i+1])
		if err != nil {
			return nil, err
		}
		fields[name] = value
	}
	return fields, nil
}

func canonical(key string) (string, bool) {
	for _, f := range knownFields {
		if strings.EqualFold(key, f) {
			return f, true
		}
	}
	return "", false
}

// encField returns the "enc" value of one age entry.
func encField(entry *yaml.Node) (string, error) {
	entry, err := resolve(entry)
	if err != nil {
		return "", err
	}
	if entry.Kind != yaml.MappingNode {
		return "", errors.New("not a mapping")
	}
	for i := 0; i+1 < len(entry.Content); i += 2 {
		if !strings.EqualFold(entry.Content[i].Value, fieldEnc) {
			continue
		}
		v, err := resolve(entry.Content[i+1])
		if err != nil {
			return "", err
		}
		if v.Kind != yaml.ScalarNode || strings.TrimSpace(v.Value) == "" {
			break
		}
		return v.Value, nil
	}
	return "", errors.New("no enc field")
}

// resolve follows YAML aliases, as sops does.
func resolve(n *yaml.Node) (*yaml.Node, error) {
	for depth := 0; n != nil && n.Kind == yaml.AliasNode; depth++ {
		if depth == maxAliasDepth {
			return nil, errors.New("YAML alias chain too deep")
		}
		n = n.Alias
	}
	if n == nil {
		return nil, errors.New("dangling YAML alias")
	}
	return n, nil
}

// isEmpty reports whether a metadata field is absent, null or an empty list
// or mapping. Anything else counts as present.
func isEmpty(n *yaml.Node) bool {
	if n == nil {
		return true
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return n.ShortTag() == "!!null"
	case yaml.SequenceNode, yaml.MappingNode:
		return len(n.Content) == 0
	}
	return false
}

// isZero reports whether shamir_threshold is absent, null or zero. sops
// decodes it with weak typing, so "0" counts as zero too.
func isZero(n *yaml.Node) bool {
	return isEmpty(n) || (n.Kind == yaml.ScalarNode && n.Value == "0")
}
