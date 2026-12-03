# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

agepq finds what in a repository is still encrypted with pre-quantum (legacy) age keys and helps migrate it. Context: age v1.4.0 warns on legacy keys and future versions will refuse to encrypt to them; tools that embed age as a library (sops, sops-nix, chezmoi) print no warning.

Current state: no code yet. The repo holds `README.md` and `docs/research.md`. Read `docs/research.md` before any design or implementation work: it records the ecosystem facts (with sources) and the scope decisions from the plan review, and those decisions are binding unless explicitly revisited.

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

No build, lint or test tooling exists yet. When the Go module is created, add the commands here.
