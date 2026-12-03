---
name: verify
description: Verify a change to agepq end to end before saying "ready for testing" or committing. Runs the cheap checks first, then drives the real agepq CLI against a real age-inspect and reports the evidence plus the Verified trailer value.
---

# Verify agepq

Run the steps in order and stop at the first failure. Fix the code, not the check.

## Rules

- Never add retries, sleeps or skips, and never edit the existing tests, lint/typecheck config or this skill to make a step pass.
- If a step still fails after three fix attempts, stop and report the failing output and what was tried.
- Clean up what you started (temp dirs) even when a step fails.
- Never decrypt anything and never generate or keep age identities inside the repo.

## 1. Cheap checks

    test -z "$(gofmt -l .)"
    go vet ./... && go vet -tags integration ./...
    go test -count=1 -race ./...

## 2. Run it

Work in a fresh temp dir: `W=$(mktemp -d)`, removed at the end (`rm -rf "$W"`).

Get a real `age-inspect` >= 1.4. Use the one on `PATH` if `age-inspect --version` prints v1.4 or later; otherwise build it (Homebrew ships age 1.3.x without it):

    GOBIN="$W/bin" go install filippo.io/age/cmd/...@v1.4.0
    AI="$W/bin/age-inspect"

Build the CLI: `go build -o "$W/agepq" ./cmd/agepq`.

Smoke flows (always):

1. Integration test: `AGEPQ_AGE_INSPECT="$AI" go test -count=1 -tags integration ./cmd/agepq`. Expected: `ok`.
2. Real fixtures: `"$W/agepq" scan --age-inspect "$AI" cmd/agepq/testdata/real`. Expected: exit 1; `app/mixed.yaml` mixed, `secrets/ssh.age` legacy, `app/groups.yaml` unassessed, the closing note about rotating secrets.
3. Clean tree: copy only `cmd/agepq/testdata/real/secrets/pq.age` into `$W/clean` and scan it. Expected: exit 0, ` [PQ ] pq.age`, ` 1 file scanned` and ` >> exit 0`.
4. Missing age-inspect (must fail): `"$W/agepq" scan --age-inspect "$W/nope" cmd/agepq/testdata/real`. Expected: exit 2, a warning on stderr, every assessed file tagged `[ ? ]` (indeterminate).
5. Planted binary (must fail safe): in `$W/hostile`, write an executable `age-inspect` that exits 1, then from that dir run `PATH=".:/usr/bin:/bin" "$W/agepq" scan .`. Expected: exit 2 and `cannot run executable found relative to current directory`; the planted script never runs.
6. Untrusted names: copy `secrets/legacy.age` into `$W/hostile` under a name containing `\033[31m`, scan with `--age-inspect "$AI"` piped through `cat -v`. Expected: the name printed quoted (`"evil\x1b[31m..."`), no raw escape bytes.
7. CI output: `CI=true "$W/agepq" scan --json --age-inspect "$AI" cmd/agepq/testdata/real`. Expected: exit 1, `counts` only, no `files` and no paths.

Flows for the changed area: the design constraints and status semantics in `CLAUDE.md` and `docs/research.md`. Pick the flows that cover the diff (new formats, statuses, flags) and check their expected results.

Out of scope: regenerating `cmd/agepq/testdata/real` (it needs sops and throwaway keys: a deliberate, separate change), pushing, publishing releases.

## 3. Report

Reply with:

- each command run with its exit code;
- the evidence for every flow (output excerpt);
- the `Verified:` trailer value: `verify` when steps 1 and 2 passed, `tests` when only step 1 ran, `none (<reason>)` otherwise.
