# Changelog

## [0.1.0] - unreleased

First release.

- `agepq scan`: read-only inventory of `.age` files and sops YAML files whose
  only key backend is age. Each envelope is reported as `post-quantum`,
  `legacy`, `mixed` or `indeterminate`; key groups and other backends are
  `unassessed`, unreadable or oversized files `skipped`. Nothing is decrypted.
- Text and `--json` output; counts only by default in CI.
- Exit status: `0` all post-quantum, `1` legacy or mixed found, `2` scan
  incomplete or error.
- `agepq version` (or `--version`) prints the release version.
- Requires `age-inspect` from age v1.4.0 or later.
- [Migration guide](https://albz.it/agepq/) for sops, sops-nix and agenix.
