package scan

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlbertoBarrago/agepq/internal/envelope"
)

// fakeInspector answers by content: "PQ" is post-quantum, "CLASSIC" is
// legacy, "ODD" is unknown, anything else fails.
type fakeInspector struct{}

func (fakeInspector) Inspect(_ context.Context, r io.Reader) (envelope.Header, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return envelope.Header{}, err
	}
	switch strings.TrimSpace(string(b)) {
	case "PQ":
		return envelope.Header{Postquantum: "yes", StanzaTypes: []string{"mlkem768x25519"}}, nil
	case "CLASSIC":
		return envelope.Header{Postquantum: "no", StanzaTypes: []string{"X25519"}}, nil
	case "ODD":
		return envelope.Header{Postquantum: "unknown", StanzaTypes: []string{"odd-plugin"}}, nil
	}
	return envelope.Header{}, errors.New("failed to read header")
}

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRun(t *testing.T) {
	root := t.TempDir()
	write(t, root, "secrets/pq.age", "PQ")
	write(t, root, "secrets/old.age", "CLASSIC")
	write(t, root, "secrets/odd.age", "ODD")
	write(t, root, "secrets/broken.age", "garbage")
	write(t, root, "secrets/BIG.AGE", strings.Repeat("x", 2000))
	write(t, root, ".git/objects/hidden.age", "CLASSIC")
	write(t, root, "values.yaml", "replicas: 3\n")
	write(t, root, "app/secrets.yml", "a: ENC[x]\nsops:\n    age:\n        - recipient: age1x\n          enc: CLASSIC\n        - recipient: age1pq1y\n          enc: PQ\n    mac: x\n")
	write(t, root, "app/groups.yaml", "sops:\n    key_groups:\n        - age: []\n    mac: x\n")
	if err := os.Symlink(filepath.Join(root, "secrets/pq.age"), filepath.Join(root, "link.age")); err != nil {
		t.Fatal(err)
	}

	got, err := Run(context.Background(), root, fakeInspector{}, Options{MaxSize: 1000})
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]Status{
		"app/groups.yaml":    Unassessed,
		"app/secrets.yml":    Mixed,
		"link.age":           Skipped,
		"secrets/BIG.AGE":    Skipped,
		"secrets/broken.age": Indeterminate,
		"secrets/odd.age":    Indeterminate,
		"secrets/old.age":    Legacy,
		"secrets/pq.age":     PostQuantum,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d results, want %d: %+v", len(got), len(want), got)
	}
	for _, r := range got {
		w, ok := want[r.Path]
		if !ok {
			t.Errorf("unexpected result %+v", r)
			continue
		}
		if r.Status != w {
			t.Errorf("%s: status %q, want %q (reason %q)", r.Path, r.Status, w, r.Reason)
		}
		hasEnvelope := r.Status == PostQuantum || r.Status == Legacy || r.Status == Mixed || r.Status == Indeterminate
		if hasEnvelope && r.Exposure != ExposureUnknown {
			t.Errorf("%s: exposure %q, want %q", r.Path, r.Exposure, ExposureUnknown)
		}
		if !hasEnvelope && r.Exposure != "" {
			t.Errorf("%s: exposure %q on a file without envelope status", r.Path, r.Exposure)
		}
		if r.Status != PostQuantum && r.Status != Legacy && r.Status != Mixed && r.Reason == "" {
			t.Errorf("%s: status %q without a reason", r.Path, r.Status)
		}
	}
}

func TestRunSingleFile(t *testing.T) {
	root := t.TempDir()
	write(t, root, "one.age", "CLASSIC")
	got, err := Run(context.Background(), filepath.Join(root, "one.age"), fakeInspector{}, Options{MaxSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "one.age" || got[0].Status != Legacy {
		t.Fatalf("got %+v", got)
	}
}

func TestRunUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root := t.TempDir()
	write(t, root, "locked/x.age", "PQ")
	locked := filepath.Join(root, "locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })

	got, err := Run(context.Background(), root, fakeInspector{}, Options{MaxSize: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "locked" || got[0].Status != Skipped {
		t.Fatalf("got %+v, want one skipped entry for the locked directory", got)
	}
}

func TestRunMissingRoot(t *testing.T) {
	if _, err := Run(context.Background(), filepath.Join(t.TempDir(), "nope"), fakeInspector{}, Options{MaxSize: 50}); err == nil {
		t.Fatal("Run() on a missing root returned no error")
	}
}

func TestRunPartialSopsFailures(t *testing.T) {
	root := t.TempDir()
	write(t, root, "legacy.yaml", "sops:\n    age:\n        - enc: garbage\n        - enc: CLASSIC\n    mac: x\n")
	write(t, root, "pq.yaml", "sops:\n    age:\n        - enc: PQ\n        - enc: garbage\n    mac: x\n")
	got, err := Run(context.Background(), root, fakeInspector{}, Options{MaxSize: 1000})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Status{"legacy.yaml": Legacy, "pq.yaml": Indeterminate}
	for _, r := range got {
		if r.Status != want[r.Path] {
			t.Errorf("%s: status %q, want %q", r.Path, r.Status, want[r.Path])
		}
		if !strings.Contains(r.Reason, "failed to read header") {
			t.Errorf("%s: reason %q does not report the unreadable entry", r.Path, r.Reason)
		}
	}
}

func TestRunFollowsSymlinkedRoot(t *testing.T) {
	target := t.TempDir()
	write(t, target, "secrets/old.age", "CLASSIC")
	link := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	got, err := Run(context.Background(), link, fakeInspector{}, Options{MaxSize: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "secrets/old.age" || got[0].Status != Legacy {
		t.Fatalf("got %+v, want the legacy file behind the symlinked root", got)
	}
}
