package sopsyaml

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/AlbertoBarrago/agepq/internal/envelope"
)

// fakeInspector answers by the first line of the envelope: "PQ" is
// post-quantum, "CLASSIC" is legacy, anything else fails.
type fakeInspector struct{ calls int }

func (f *fakeInspector) Inspect(_ context.Context, r io.Reader) (envelope.Header, error) {
	f.calls++
	b, err := io.ReadAll(r)
	if err != nil {
		return envelope.Header{}, err
	}
	switch strings.TrimSpace(string(b)) {
	case "PQ":
		return envelope.Header{Postquantum: "yes", StanzaTypes: []string{"mlkem768x25519"}}, nil
	case "CLASSIC":
		return envelope.Header{Postquantum: "no", StanzaTypes: []string{"X25519"}}, nil
	}
	return envelope.Header{}, errors.New("bad envelope")
}

const twoAgeKeys = `password: ENC[AES256_GCM,data:xxxx,type:str]
sops:
    age:
        - recipient: age1pq1aaaa
          enc: |
            PQ
        - recipient: age1bbbb
          enc: |
            CLASSIC
    lastmodified: "2026-12-03T10:00:00Z"
    mac: ENC[AES256_GCM,data:yyyy,type:str]
    version: 3.13.3
`

func TestAnalyze(t *testing.T) {
	tests := []struct {
		name           string
		yaml           string
		wantSops       bool
		wantUnassessed string
		wantStatus     envelope.Status
		wantErr        string
		wantFailures   []string
	}{
		{
			name:       "flat age list",
			yaml:       twoAgeKeys,
			wantSops:   true,
			wantStatus: envelope.Mixed,
		},
		{
			name:       "older sops writes empty backend lists",
			yaml:       "a: ENC[x]\nsops:\n    kms: []\n    gcp_kms: []\n    azure_kv: []\n    hc_vault: []\n    age:\n        - recipient: age1x\n          enc: PQ\n    lastmodified: x\n    mac: x\n    pgp: []\n    version: 3.7.3\n",
			wantSops:   true,
			wantStatus: envelope.PostQuantum,
		},
		{
			name:     "plain yaml",
			yaml:     "name: app\nreplicas: 3\n",
			wantSops: false,
		},
		{
			name:     "unrelated sops key",
			yaml:     "sops:\n    enabled: true\n",
			wantSops: false,
		},
		{
			name:     "empty file",
			yaml:     "",
			wantSops: false,
		},
		{
			name:     "unparseable template without sops",
			yaml:     "replicas: {{ .Values.replicas }\n  bad: [\n",
			wantSops: false,
		},
		{
			name:     "unparseable sops file",
			yaml:     "sops:\n  age: [\n",
			wantSops: true,
			wantErr:  "cannot parse YAML",
		},
		{
			name:           "key groups",
			yaml:           "sops:\n    key_groups:\n        - age:\n            - recipient: age1x\n              enc: CLASSIC\n    shamir_threshold: 1\n    mac: x\n",
			wantSops:       true,
			wantUnassessed: "key groups",
		},
		{
			name:           "other backend",
			yaml:           "sops:\n    kms:\n        - arn: arn:aws:kms:x\n          enc: x\n    age:\n        - recipient: age1x\n          enc: PQ\n    mac: x\n",
			wantSops:       true,
			wantUnassessed: "other than age",
		},
		{
			name:           "no recipients",
			yaml:           "sops:\n    mac: x\n",
			wantSops:       true,
			wantUnassessed: "no age recipients",
		},
		{
			name:         "missing enc",
			yaml:         "sops:\n    age:\n        - recipient: age1x\n    mac: x\n",
			wantSops:     true,
			wantFailures: []string{"age entry 1: no enc field"},
		},
		{
			name:         "inspector failure",
			yaml:         "sops:\n    age:\n        - recipient: age1x\n          enc: BROKEN\n    mac: x\n",
			wantSops:     true,
			wantFailures: []string{"age entry 1: bad envelope"},
		},
		{
			name:     "age is not a list",
			yaml:     "sops:\n    age: nope\n    mac: x\n",
			wantSops: true,
			wantErr:  "unexpected sops metadata layout",
		},
		{
			name:         "a broken entry does not hide a legacy one",
			yaml:         "sops:\n    age:\n        - enc: CLASSIC\n        - enc: BROKEN\n    mac: x\n",
			wantSops:     true,
			wantStatus:   envelope.Legacy,
			wantFailures: []string{"age entry 2: bad envelope"},
		},
		{
			name:         "entries after a broken one are still inspected",
			yaml:         "sops:\n    age:\n        - enc: BROKEN\n        - enc: PQ\n    mac: x\n",
			wantSops:     true,
			wantStatus:   envelope.PostQuantum,
			wantFailures: []string{"age entry 1: bad envelope"},
		},
		{
			name:           "backend names match case-insensitively, like sops",
			yaml:           "sops:\n    PGP:\n        - fp: ABCD\n          enc: x\n    age:\n        - enc: PQ\n    mac: x\n",
			wantSops:       true,
			wantUnassessed: "other than age",
		},
		{
			name:           "case folding beyond ASCII lowercase, like strings.EqualFold",
			yaml:           "sops:\n    \u212Ams:\n        - arn: x\n          enc: x\n    age:\n        - enc: PQ\n    mac: x\n",
			wantSops:       true,
			wantUnassessed: "other than age",
		},
		{
			name:       "age and enc keys in another case",
			yaml:       "sops:\n    Age:\n        - ENC: CLASSIC\n    MAC: x\n",
			wantSops:   true,
			wantStatus: envelope.Legacy,
		},
		{
			name:     "two keys for one field are ambiguous",
			yaml:     "sops:\n    pgp: []\n    Pgp:\n        - enc: x\n    mac: x\n",
			wantSops: true,
			wantErr:  "ambiguous sops metadata",
		},
		{
			name:       "aliased metadata block, resolved like sops does",
			yaml:       "meta: &m\n    age:\n        - enc: CLASSIC\n    mac: x\nsops: *m\n",
			wantSops:   true,
			wantStatus: envelope.Legacy,
		},
		{
			name:       "aliased age entry",
			yaml:       "e: &e\n    enc: CLASSIC\nsops:\n    age:\n        - *e\n    mac: x\n",
			wantSops:   true,
			wantStatus: envelope.Legacy,
		},
		{
			name:     "unparseable sops file with a quoted key",
			yaml:     "\"sops\":\n  age: [\n",
			wantSops: true,
			wantErr:  "cannot parse YAML",
		},
		{
			name:       "shamir threshold zero as a string",
			yaml:       "sops:\n    shamir_threshold: \"0\"\n    age:\n        - enc: PQ\n    mac: x\n",
			wantSops:   true,
			wantStatus: envelope.PostQuantum,
		},
		{
			name:       "metadata in a later document is ignored, like sops does",
			yaml:       "a: 1\n---\nsops:\n    age:\n        - enc: CLASSIC\n    mac: x\n",
			wantSops:   false,
			wantStatus: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Analyze(context.Background(), []byte(tt.yaml), &fakeInspector{})
			if got.IsSops != tt.wantSops {
				t.Fatalf("IsSops = %v, want %v (err %v)", got.IsSops, tt.wantSops, err)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(got.Failures, "|") != strings.Join(tt.wantFailures, "|") {
				t.Fatalf("Failures = %q, want %q", got.Failures, tt.wantFailures)
			}
			if !strings.Contains(got.Unassessed, tt.wantUnassessed) || (tt.wantUnassessed == "" && got.Unassessed != "") {
				t.Fatalf("Unassessed = %q, want %q", got.Unassessed, tt.wantUnassessed)
			}
			if tt.wantStatus != "" {
				if s := envelope.Assess(got.Headers); s != tt.wantStatus {
					t.Errorf("status = %q, want %q", s, tt.wantStatus)
				}
			}
		})
	}
}

func TestAnalyzeDoesNotInspectUnassessedFiles(t *testing.T) {
	insp := &fakeInspector{}
	yaml := "sops:\n    key_groups:\n        - age:\n            - enc: CLASSIC\n    mac: x\n"
	if _, err := Analyze(context.Background(), []byte(yaml), insp); err != nil {
		t.Fatal(err)
	}
	if insp.calls != 0 {
		t.Errorf("inspector called %d times for an unassessed file", insp.calls)
	}
}

func TestAnalyzeBoundsAgeEntries(t *testing.T) {
	var b strings.Builder
	b.WriteString("e: &e\n    enc: PQ\nsops:\n    age:\n")
	for i := 0; i < maxAgeEntries+1; i++ {
		b.WriteString("        - *e\n")
	}
	b.WriteString("    mac: x\n")
	insp := &fakeInspector{}
	got, err := Analyze(context.Background(), []byte(b.String()), insp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Unassessed, "more than") || insp.calls != 0 {
		t.Fatalf("Unassessed = %q after %d inspections, want unassessed without inspecting", got.Unassessed, insp.calls)
	}
}
