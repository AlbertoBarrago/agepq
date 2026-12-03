package ageinspect

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlbertoBarrago/agepq/internal/envelope"
)

// writeFake writes a shell script standing in for age-inspect. The script
// answers --version with version and runs body for --json.
func writeFake(t *testing.T, version, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "age-inspect")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ]; then echo '" + version + "'; exit 0; fi\n" +
		body + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckVersion(t *testing.T) {
	ok := []string{"v1.4.0", "1.4.0", "v1.4.1", "v1.5.0-rc.1", "v2.0.0", "v1.10.0"}
	bad := []string{"v1.3.1", "v0.9.0", "(devel)", "", "garbage", "v1"}
	for _, v := range ok {
		if err := checkVersion(v); err != nil {
			t.Errorf("checkVersion(%q) = %v, want nil", v, err)
		}
	}
	for _, v := range bad {
		if err := checkVersion(v); err == nil {
			t.Errorf("checkVersion(%q) = nil, want error", v)
		}
	}
}

func TestNewRefusesOldVersion(t *testing.T) {
	fake := writeFake(t, "v1.3.1", "exit 1")
	if _, err := New(context.Background(), fake, time.Second); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("New() error = %v, want too old", err)
	}
}

func TestLocate(t *testing.T) {
	if _, err := Locate(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("Locate() of a missing binary returned no error")
	}
	fake := writeFake(t, "v1.4.0", "exit 0")
	link := filepath.Join(t.TempDir(), "age-inspect")
	if err := os.Symlink(fake, link); err != nil {
		t.Fatal(err)
	}
	got, err := Locate(link)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(fake)
	if got != want {
		t.Errorf("Locate() = %q, want the symlink target %q", got, want)
	}
}

func TestInspect(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    envelope.Header
		wantErr string
	}{
		{
			name: "legacy",
			body: `cat >/dev/null; echo '{"version":"age-encryption.org/v1","postquantum":"no","armor":false,"stanza_types":["X25519"]}'`,
			want: envelope.Header{Postquantum: "no", StanzaTypes: []string{"X25519"}},
		},
		{
			name: "stdin is forwarded",
			body: `read line; if [ "$line" = "hello" ]; then echo '{"postquantum":"yes","stanza_types":["mlkem768x25519"]}'; else exit 3; fi`,
			want: envelope.Header{Postquantum: "yes", StanzaTypes: []string{"mlkem768x25519"}},
		},
		{
			name:    "failure keeps first stderr line",
			body:    `echo 'age-inspect: error: inspection failed: bad header' >&2; echo 'age-inspect: report at ...' >&2; exit 1`,
			wantErr: "age-inspect failed: age-inspect: error: inspection failed: bad header",
		},
		{
			name:    "invalid json",
			body:    `echo 'not json'`,
			wantErr: "unexpected age-inspect output",
		},
		{
			name:    "unexpected verdict",
			body:    `echo '{"postquantum":"perhaps","stanza_types":[]}'`,
			wantErr: "unexpected age-inspect postquantum value",
		},
		{
			name:    "oversized output",
			body:    `head -c 2000000 /dev/zero`,
			wantErr: "exceeds the size limit",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tool, err := New(context.Background(), writeFake(t, "v1.4.0", tt.body), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			got, err := tool.Inspect(context.Background(), strings.NewReader("hello\n"))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Inspect() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Postquantum != tt.want.Postquantum || strings.Join(got.StanzaTypes, ",") != strings.Join(tt.want.StanzaTypes, ",") {
				t.Errorf("Inspect() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestInspectTimeout(t *testing.T) {
	tool, err := New(context.Background(), writeFake(t, "v1.4.0", "exec sleep 10"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tool.timeout = 200 * time.Millisecond
	start := time.Now()
	_, err = tool.Inspect(context.Background(), strings.NewReader(""))
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("Inspect() error = %v, want timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("Inspect() took %s after the timeout", elapsed)
	}
}
