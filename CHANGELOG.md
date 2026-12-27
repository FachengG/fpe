# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-27

### Added

- Go module `github.com/FachengG/fpe` providing package `fpe`
  (`github.com/FachengG/fpe/fpe`): a pure-Go FF1 format-preserving encryption
  implementation with the public `Cipher`, `StringCipher`, and `ByteCipher`
  types, their constructors and `Encrypt`/`Decrypt` methods, and 11 wrapped
  sentinel errors consistent across the strict validation order.
- Strict v1 FF1 profile following NIST SP 800-38G Rev.1 Second Public Draft
  (February 2025): forward AES only, exact integer arithmetic (no floating
  point), the strict domain floor `radix^n >= 1,000,000`, alphabet/string
  and byte/numeral APIs, and deterministic, allocation-conscious core
  operations. No FF3/FF3-1/FF2 modes and no legacy 2016 small-domain mode.
- Optional `fpe` CLI in `cmd/fpe/` (implementation in `internal/cli/`) built
  only on the public library API: `encrypt`, `decrypt`, `keygen`, `version`,
  and `help`; keys and plaintext are accepted only via files or stdin, never
  as command-line arguments or environment variables; documented exit codes
  (`0`, `1`, `2`, `130`); keys are generated with `crypto/rand` and written
  with restrictive permissions; output files are replaced atomically and
  refuse overwrite unless `--force`.
- Test suites and vector corpus covering NIST sample vectors, ACVP AES-FF1,
  Wycheproof, third-party, and differential vectors, plus round-trip,
  validation, property, and fuzz tests under `fpe/` and `internal/cli/`.
- Public documentation: `README.md` and the `docs/` guides covering the v1
  API, CLI usage and design, architecture, specification compliance,
  compatibility and versioning, test-vector inventory, release engineering,
  upgrade guidance, security model, contribution rules, and third-party
  notices.
- CI workflow (`.github/workflows/ci.yml`) with a Go 1.26.x/1.27.x matrix on
  Linux, macOS, and Windows; race tests; `gofmt`, `go vet`, build, and
  dependency/`go.mod` policy checks; fuzz smoke tests; offline relative
  Markdown link checks; and whitespace checks on the change set.
- Tag-triggered release workflow (`.github/workflows/release.yml`) that gates
  publishing on pre-release tests for Go 1.26.x and 1.27.x, requires approval
  through the `release` GitHub environment, builds six static pure-Go CLI
  targets (`linux`, `darwin`, `windows` × `amd64`, `arm64`; `CGO_ENABLED=0`,
  `GOAMD64=v1`, `GOARM64=v8.0`), packages archives with the binary,
  `LICENSE`, `README.md`, `docs/CLI.md`, and `VERSION`, runs a host smoke
  test, and publishes SHA-256 checksums, a CycloneDX SBOM, build provenance
  attestations, and the GitHub Release.
- Repository support files: Apache License 2.0 (`LICENSE`), changelog,
  Dependabot configuration for monthly Go module and GitHub Actions checks,
  and issue/pull-request templates.

### Changed

- CI and release workflows hardened for supply-chain safety: all third-party
  actions are pinned to full commit SHAs with version comments, top-level
  permissions are `contents: read`, checkout steps use
  `persist-credentials: false`, write permissions are scoped to the release
  job only, and the release job runs only after the full pre-release test
  matrix succeeds.

### Security

- Strict validation rejects legacy SP 800-38G (2016) small domains that are
  below the Rev.1 2PD floor (`radix^n < 1,000,000`) with `ErrDomainTooSmall`;
  there is no fallback or weakened mode.
- Runtime dependencies are the Go standard library only (no third-party
  modules, CGO, assembly, or build tags).
- CLI handling avoids exposing keys, plaintext, tweaks, or decrypted output
  in arguments, environment variables, or logs, and error messages never
  include secret material.
- Release artifacts are covered by SHA-256 checksums and GitHub build
  provenance attestations (using GitHub artifact attestations with the SLSA
  provenance predicate); release publishing is gated by pre-release tests and
  the protected `release` environment. No secrets or signing keys are stored
  in the repository.

### Notes

- First tagged public release: **v1.0.0** (2026-12-27), covering the Go module
  `github.com/FachengG/fpe` and the `fpe` CLI binaries.
- The v1 compatibility contract covers the Go module and the CLI separately;
  see [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) and
  [docs/RELEASE.md](docs/RELEASE.md). The strict profile is tied to the
  SP 800-38G Rev.1 Second Public Draft; a final Rev.1 will be re-evaluated
  carefully.
- **Future compatibility guidance:** any change to the FF1 algorithm,
  ciphertext outputs, accepted inputs, or strict validation behavior must be
  highlighted prominently in future changelog entries (and treated as a
  compatibility/breaking change under the published versioning policy).
- Security issues should be reported privately as described in
  [SECURITY.md](SECURITY.md) and the repository `SECURITY.md`;
  upgrade guidance for 2016 small-domain users is in
  [docs/UPGRADE.md](docs/UPGRADE.md).
