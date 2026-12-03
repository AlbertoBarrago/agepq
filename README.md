# agepq

Find what in your repositories is still encrypted with pre-quantum age keys, and
migrate it.

age v1.4.0 warns about legacy (non post-quantum) keys and future versions will
refuse to encrypt to them ([age and post-quantum cryptography](https://age-encryption.org/pq-warning)).
Files encrypted to X25519 or SSH keys may become decryptable by a future quantum
computer. Tools that use age as a library (sops, sops-nix, chezmoi) print no
warning at all, so most affected users do not know they are affected.

## Status

Early work, no release yet.

- **Migration guide** (`docs/`): moving sops, sops-nix and agenix setups to
  post-quantum age keys, including when re-encrypting is not enough and the
  underlying secrets must be rotated.
- **`agepq scan`**: a read-only inventory of `.age` files and sops-encrypted
  files in a working tree, reporting which envelopes are post-quantum, legacy,
  mixed or not assessable. It never decrypts anything.

## Usage

Requires Go and `age-inspect` from age >= 1.4 on `PATH` (or `--age-inspect`).

```sh
go install github.com/AlbertoBarrago/agepq/cmd/agepq@latest
agepq scan [--json] [--detail auto|counts|files] [PATH]
```

Each `.age` file and each sops YAML file whose only key backend is age gets
an envelope status: `post-quantum`, `legacy`, `mixed` (as weak as legacy) or
`indeterminate`. Files out of scope are `unassessed`, files not read are
`skipped`; both are always listed. Exposure is reported as `unknown`: a scan
cannot know whether a copy of a ciphertext was ever public.

Exit status: `0` all post-quantum, `1` legacy or mixed files found, `2` scan
incomplete or error. When the `CI` environment variable is set, output shows
counts only, since file paths reveal where secrets live; `--detail files`
overrides it.

## Background

See [docs/research.md](docs/research.md) for the state of the ecosystem and the
design decisions behind the scope.

## License

To be decided.
