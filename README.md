# agepq

[![CI](https://github.com/AlbertoBarrago/agepq/actions/workflows/ci.yml/badge.svg)](https://github.com/AlbertoBarrago/agepq/actions/workflows/ci.yml)
[![macOS: tested locally](https://img.shields.io/badge/macOS-tested%20locally-0f766e)](.claude/skills/verify/SKILL.md)

Find what in your repositories is still encrypted with pre-quantum age keys, and
migrate it.

age v1.4.0 warns about legacy (non post-quantum) keys and future versions will
refuse to encrypt to them ([age and post-quantum cryptography](https://age-encryption.org/pq-warning)).
Files encrypted to X25519 or SSH keys may become decryptable by a future quantum
computer. Tools that use age as a library (sops, sops-nix, chezmoi) print no
warning at all, so most affected users do not know they are affected.

## Status

First release: v0.1.0. See [CHANGELOG.md](CHANGELOG.md).

- **[Migration guide](https://albz.it/agepq/)** ([source](docs/index.html)): moving sops, sops-nix and agenix setups to
  post-quantum age keys, including when re-encrypting is not enough and the
  underlying secrets must be rotated.
- **`agepq scan`**: a read-only inventory of `.age` files and sops-encrypted
  files in a working tree, reporting which envelopes are post-quantum, legacy,
  mixed or not assessable. It never decrypts anything.

## Install

Prebuilt binaries for macOS and Linux (amd64, arm64) are attached to each
[release](https://github.com/AlbertoBarrago/agepq/releases), with a
`checksums.txt`:

```sh
VERSION=v0.1.0
OS=darwin      # or linux
ARCH=arm64     # or amd64
NAME="agepq_${VERSION}_${OS}_${ARCH}"
BASE="https://github.com/AlbertoBarrago/agepq/releases/download/${VERSION}"
curl -fsSLO "${BASE}/${NAME}.tar.gz"
curl -fsSLO "${BASE}/checksums.txt"
grep " ${NAME}.tar.gz\$" checksums.txt | shasum -a 256 -c -
tar -xzf "${NAME}.tar.gz"
mkdir -p ~/.local/bin && install -m 755 "${NAME}/agepq" ~/.local/bin/agepq
~/.local/bin/agepq version   # prints: agepq v0.1.0
```

The macOS binaries are not signed: downloaded with `curl` they run as is, but
a copy downloaded through a browser is blocked by Gatekeeper.

With Go 1.24 or later you can build it instead:

```sh
go install github.com/AlbertoBarrago/agepq/cmd/agepq@v0.1.0
```

agepq reads age headers through `age-inspect` from age v1.4.0 or later, found
on `PATH` or given with `--age-inspect`. Package managers may still ship an
older age (Homebrew has 1.3.2): take `age-inspect` from the
[age v1.4.0 release](https://github.com/FiloSottile/age/releases/tag/v1.4.0)
archives, or build it with
`go install filippo.io/age/cmd/age-inspect@v1.4.0`.

## Usage

```sh
agepq scan [--json] [--detail auto|counts|files] [--color auto|always|never] [PATH]
agepq version
```

```text
 [-- ] app/groups.yaml         sops key groups are not supported yet
 [!! ] app/legacy.yaml         X25519
 [!? ] app/mixed.yaml          mlkem768x25519, X25519
 [PQ ] app/pq.yaml             mlkem768x25519
 [!! ] secrets/ssh.age         ssh-ed25519

 5 files scanned
 legacy        ####...... 2
 mixed         ##........ 1
 unassessed    ##........ 1
 post-quantum  ##........ 1

 >> Scan incomplete: 1 file could not be assessed.
 >> Harvest now, decrypt later: legacy and mixed files open with a pre-quantum key.
 >> Exposure unknown: if a copy ever left your control, re-encrypting is not enough
 >> and the secrets inside must be rotated.
 >> exit 1: pre-quantum envelopes found
```

On an interactive terminal the report also gets a banner and colors;
`NO_COLOR`, `CI` or redirected output turn them off.

Each `.age` file and each sops YAML file whose only key backend is age gets
an envelope status: `post-quantum`, `legacy`, `mixed` (as weak as legacy) or
`indeterminate`. Files out of scope are `unassessed`, files not read are
`skipped`; both are always listed. Exposure is reported as `unknown`: a scan
cannot know whether a copy of a ciphertext was ever public.

Exit status: `0` all post-quantum, `1` legacy or mixed files found, `2` scan
incomplete or error. When the `CI` environment variable is set, output shows
counts only, since file paths reveal where secrets live; `--detail files`
overrides it.

## License

BSD 3-Clause, see [LICENSE](LICENSE).
