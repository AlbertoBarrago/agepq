# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

agepq finds what in a repository is still encrypted with pre-quantum (legacy) age keys and helps migrate it. Context: age v1.4.0 warns on legacy keys and future versions will refuse to encrypt to them; tools that embed age as a library (sops, sops-nix, chezmoi) print no warning.

Read `docs/research.md` before any design or implementation work: it records the ecosystem facts (with sources) and the scope decisions from the plan review, and those decisions are binding unless explicitly revisited.

## Planned scope

Two parallel tracks:

- **A. Migration guide** (`docs/`) for sops, sops-nix and agenix: per-host post-quantum identities instead of SSH host keys, `sops rotate` instead of `sops updatekeys` alone, when to rotate the underlying secrets, verification with `age-inspect` and `AGE_PQC_REQUIRED=YES`.
- **B. `agepq scan`** (Go, read-only): `.age` files in the working tree plus sops YAML files whose only key backend is age. Files with key groups or mixed backends are reported as `unassessed`. Human-readable and `--json` output.

Explicitly deferred: git history scanning, `doctor`, sops formats other than YAML, `secrets.nix` parsing, pre-commit hook, GitHub Action, Homebrew tap, `migrate`. Do not pull these in without discussing scope first.

## Design constraints for `agepq scan`

These come from `docs/research.md` ("Findings from the plan review") and shape the architecture:

- **Never decrypt.** The scanner only reads envelopes/metadata.
- **Two independent axes, no single verdict.** Envelope status (`post-quantum`, `legacy`, `mixed`, `indeterminate`) and exposure (`unknown` by default, `confirmed` only when the user declares it). A scan cannot prove where else a ciphertext went.
- **age header parsing goes through `age-inspect`.** The parser in `filippo.io/age` v1.4.0 is internal (`internal/format`, `internal/inspect`). Call a trusted `age-inspect` >= 1.4 (`age-inspect --json <file>`, fields `postquantum` and `stanza_types`) with bounded input and a timeout; do not vendor or reimplement internal packages.
- **Ciphertext over config.** `.sops.yaml` governs future writes; the stored sops metadata shows what is actually there. Scan agenix ciphertext, never parse `secrets.nix` (Nix cannot be parsed with regex).
- **No false confidence, no leaks.** Report skipped, unassessed and incomplete scans explicitly; separate exit codes for "findings" and "incomplete scan"; counts-only output by default in CI (recipient inventories reveal infrastructure); escape diagnostics; bound file sizes.

## Key classification

- Post-quantum: `age1pq1`, `AGE-SECRET-KEY-PQ-1`, `age1tagpq1`.
- Legacy: `age1` (X25519), `AGE-SECRET-KEY-1`, `ssh-ed25519`, `ssh-rsa`, `age1tag1`, `age1yubikey1`, `age1se1`, `age1tpm1`.
- Passphrase (scrypt) files are not affected.

Note that `age1pq1...` also starts with `age1`: match the post-quantum prefixes first.

## Commands

```sh
go build ./cmd/agepq
go vet ./... && go vet -tags integration ./...
go test ./...                                     # unit tests (use a fake age-inspect shell script)
go test ./internal/sopsyaml -run TestAnalyze/key_groups
AGEPQ_AGE_INSPECT=/path/to/age-inspect go test -tags integration ./cmd/agepq
```

The integration test runs a real `age-inspect` (age >= 1.4) on `cmd/agepq/testdata/real`: ciphertext made by age v1.4.0 and sops v3.13.3 with throwaway keys whose identities were never kept. Homebrew ships age 1.3.x without `age-inspect`; build it with `GOBIN=<dir> go install filippo.io/age/cmd/...@v1.4.0` (a `go install` at a tagged version stamps the version that `ageinspect` checks; a local build reports `(devel)` and is refused). age >= 1.4 refuses to encrypt one file to classic and post-quantum recipients together, so a mixed `.age` fixture cannot be produced with the current CLI; sops mixes them freely (one envelope per recipient).

## Architecture

`cmd/agepq` (flags, exit code) -> `internal/scan` (walk, dispatch by extension, one `FileResult` per candidate) -> `internal/sopsyaml` (first YAML document's top-level `sops` block, inspects each `age[].enc`) and `internal/ageinspect` (runs the binary) -> `internal/envelope` (`Assess`: headers to status) -> `internal/report` (text/JSON, counts, exit code).

- `envelope.Inspector` is the seam between scanning and `age-inspect`; tests fake it. When `age-inspect` is unusable the CLI keeps scanning with a failing inspector, so every envelope comes out `indeterminate` and the exit code is 2.
- The yes/no/unknown verdict always comes from `age-inspect`. `envelope` keeps a copy of age's post-quantum stanza table only to tell `mixed` from `legacy` in a header judged "no"; keep it in sync with `internal/inspect/inspect.go` of the age release in use.
- File statuses: the four envelope statuses plus `unassessed` (out of scope: key groups, Shamir, non-age backends) and `skipped` (symlink, oversized, unreadable). Exposure is `unknown` on every assessed file. Exit code: findings (legacy/mixed) win over incompleteness.
- YAML candidates that are not sops files (no top-level `sops` mapping with `mac` or `lastmodified`) are dropped silently; one that fails to parse is reported only if it has a top-level `sops:` line, so Helm templates do not make every scan incomplete.
- Text output quotes any untrusted value (path, reason, stanza type, version) with non-printable characters, and colors only text already quoted (`internal/report/style.go`). Colors and banner need an interactive terminal (`cmd/agepq`: character device, no `CI`, `TERM` not `dumb`); `NO_COLOR` turns colors off; `--color always` forces colors but never the banner.
