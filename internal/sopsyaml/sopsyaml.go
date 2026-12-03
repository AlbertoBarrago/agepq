// Package sopsyaml reads the metadata of sops-encrypted YAML files and
// inspects the age envelopes stored in it.
//
// It looks at what is stored (the "enc" field of each age entry), never at
// .sops.yaml, which only governs future writes. Only files whose sole key
// backend is a flat age list are assessed: key groups, Shamir thresholds and
// other backends change what "legacy" means for the data key and are reported
// as unassessed.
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

// Analysis is the outcome for one YAML file.
type Analysis struct {
	// IsSops is false for ordinary YAML files, which the scan ignores.
	IsSops bool
	// Unassessed, when not empty, says why the file is out of scope.
	Unassessed string
	// Headers holds one age header per age recipient.
	Headers []envelope.Header
}

// topLevelSops matches a top-level "sops:" key, to tell a broken sops file
// (worth reporting) from an unrelated YAML that does not parse, such as a
// Helm template.
var topLevelSops = regexp.MustCompile(`(?m)^sops[ \t]*:`)

// metadata is the subset of the sops metadata block that matters here. Field
// names follow getsops/sops v3.13 stores/stores.go.
type metadata struct {
	ShamirThreshold int         `yaml:"shamir_threshold"`
	KeyGroups       []yaml.Node `yaml:"key_groups"`
	KMS             []yaml.Node `yaml:"kms"`
	GCPKMS          []yaml.Node `yaml:"gcp_kms"`
	HCKMS           []yaml.Node `yaml:"hckms"`
	AzureKV         []yaml.Node `yaml:"azure_kv"`
	HCVault         []yaml.Node `yaml:"hc_vault"`
	PGP             []yaml.Node `yaml:"pgp"`
	Age             []struct {
		Enc string `yaml:"enc"`
	} `yaml:"age"`
}

// Analyze decides whether data is a sops YAML file and, if it is in scope,
// inspects each age envelope. An error means the file is a sops file whose
// status could not be established; the returned Analysis then has IsSops set.
func Analyze(ctx context.Context, data []byte, insp envelope.Inspector) (Analysis, error) {
	block, err := sopsBlock(data)
	if err != nil {
		if topLevelSops.Match(data) {
			return Analysis{IsSops: true}, fmt.Errorf("cannot parse YAML: %w", err)
		}
		return Analysis{}, nil
	}
	if block == nil {
		return Analysis{}, nil
	}

	a := Analysis{IsSops: true}
	var md metadata
	if err := block.Decode(&md); err != nil {
		return a, fmt.Errorf("unexpected sops metadata layout: %w", err)
	}
	switch {
	case len(md.KeyGroups) > 0 || md.ShamirThreshold > 0:
		a.Unassessed = "sops key groups are not supported yet"
		return a, nil
	case len(md.KMS)+len(md.GCPKMS)+len(md.HCKMS)+len(md.AzureKV)+len(md.HCVault)+len(md.PGP) > 0:
		a.Unassessed = "sops file uses key backends other than age"
		return a, nil
	case len(md.Age) == 0:
		a.Unassessed = "sops file has no age recipients"
		return a, nil
	}

	for i, key := range md.Age {
		if strings.TrimSpace(key.Enc) == "" {
			return a, fmt.Errorf("age entry %d has no enc field", i+1)
		}
		h, err := insp.Inspect(ctx, strings.NewReader(key.Enc))
		if err != nil {
			return a, fmt.Errorf("age entry %d: %w", i+1, err)
		}
		a.Headers = append(a.Headers, h)
	}
	return a, nil
}

// sopsBlock returns the value of the top-level "sops" key of the first YAML
// document, as sops itself does (stores.ExtractMetadata only reads metadata
// from the first document). It returns nil when there is no such key, or
// when the mapping lacks both "mac" and "lastmodified", which every sops
// file has: an ordinary config file may well have a "sops" key of its own.
func sopsBlock(data []byte) (*yaml.Node, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "sops" {
			continue
		}
		block := root.Content[i+1]
		if block.Kind != yaml.MappingNode {
			return nil, nil
		}
		for j := 0; j+1 < len(block.Content); j += 2 {
			switch block.Content[j].Value {
			case "mac", "lastmodified":
				return block, nil
			}
		}
		return nil, nil
	}
	return nil, nil
}
