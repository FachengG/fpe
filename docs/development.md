# Developer Guide

This guide covers the repository layout, local build and test commands, and
the coding and contribution standards for `fpe`. The full contribution rules
are in [CONTRIBUTING.md](../CONTRIBUTING.md); testing is described in
[testing.md](testing.md); test data is described in
[test-assets.md](test-assets.md); and licensing is in
[licensing.md](licensing.md).

## Prerequisites

- **Go 1.26.0 or newer.** `go.mod` declares `go 1.26.0` and has no `toolchain`
  directive. Primary development uses the latest Go 1.27 patch release. CI
  tests the latest Go 1.26 and Go 1.27 patch releases on Linux, macOS, and
  Windows, with the race detector on Linux and macOS.
- **Git** and a GitHub account for pull requests and issues.
- **No third-party build tools are required.** `gofmt`, `go vet`, `go test`,
  and the Go toolchain's fuzz support are sufficient.
- **No CGO, assembly, build tags, or platform-specific files.** The library
  and CLI are pure Go and must build and pass tests on Linux, macOS, and
  Windows. Length logic must be correct on 32-bit platforms.
- **No third-party Go module dependencies.** Standard library only; `go.mod`
  has no `require` lines and there is no `go.sum`. `go mod tidy` must leave
  `go.mod` unchanged.
- **Test-data tooling** (`tools/testdata/fetch.sh` and `verify.sh`) additionally
  needs `bash`, `curl`, `python3`, and coreutils (`shasum`/`sha256sum`); `git`
  is optional for the ACVP blob check. These scripts never run during
  `go test`.

## Repository layout

| Path | Contents |
|---|---|
| `fpe/` | Library package `fpe` (`github.com/FachengG/fpe/fpe`), unit and vector tests, fuzz targets, examples, and inline NIST samples |
| `fpe/testdata/` | Vendored FF1 test vectors (`acvp/`, `wycheproof/`, `thirdparty/`, `differential/`), provenance READMEs, `manifest.json`, and `SHA256SUMS` |
| `cmd/fpe/` | `main` package for the optional `fpe` CLI; the only place that maps errors to process exit codes |
| `internal/cli/` | CLI implementation and tests; calls only the public `fpe` package API |
| `tools/testdata/` | Optional maintenance scripts: `fetch.sh` (network re-fetch), `verify.sh` (offline integrity check), and `README.md` |
| `docs/` | Public documentation: user guides (`overview.md`, `installation.md`, `usage.md`, `faq.md`), reference (`API.md`, `CLI.md`, `CLI_DESIGN.md`, `ARCHITECTURE.md`, `SPEC_COMPLIANCE.md`, `COMPATIBILITY.md`, `UPGRADE.md`, `RELEASE.md`, `TEST_INVENTORY.md`, `THIRD_PARTY_NOTICES.md`), and project guides (`testing.md`, `test-assets.md`, `development.md`, `licensing.md`) |
| Root | `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `CHANGELOG.md`, `LICENSE`, `go.mod`, and `.github/` workflows and templates |

## Getting started

```sh
git clone https://github.com/FachengG/fpe
cd fpe
go build ./...
```

Run the same checks as CI before opening a pull request:

```sh
# Formatting: must print nothing
gofmt -l .
gofmt -w .   # apply formatting fixes if needed

# Static checks and build
go vet ./...
go build ./...

# Full test suite (do not rely on -short for release-relevant changes)
go test -count=1 ./...

# Library package only
go test -count=1 ./fpe/...

# Race detector
go test -race -count=1 ./...

# Offline verification of vendored test data
./tools/testdata/verify.sh
```

### Fuzz smoke testing

The fuzz targets in `fpe/fuzz_test.go` are:

- `FuzzV3CipherRoundTrip`
- `FuzzV3StringCipher`
- `FuzzV3ByteCipher`

Run a short smoke test for one target from the repository root:

```sh
go test -run='^$' -fuzz='^FuzzV3CipherRoundTrip$' -fuzztime=10s ./fpe
go test -run='^$' -fuzz='^FuzzV3StringCipher$' -fuzztime=10s ./fpe
go test -run='^$' -fuzz='^FuzzV3ByteCipher$' -fuzztime=10s ./fpe
```

Fuzz targets must assert no panics, round-trip correctness where valid,
exactly-one-sentinel errors, and fresh non-aliasing outputs. Add a regression
seed for any bug fixed through fuzzing.

### Optional test-data tools

Plain `go test` never downloads or modifies test data. Refresh and offline
verification are separate, explicit steps:

```sh
./tools/testdata/verify.sh                      # read-only, offline
./tools/testdata/fetch.sh --out ./refetch-preview  # network re-fetch after review
```

See [test-assets.md](test-assets.md) and
[`tools/testdata/README.md`](../tools/testdata/README.md) for options,
pinning, and verification details. New or changed vectors follow the
provenance rules in [CONTRIBUTING.md](../CONTRIBUTING.md) and
[test-assets.md](test-assets.md).

Existing benchmarks in `fpe/benchmark_test.go` are informational only; they
are not an acceptance gate and are not required for documentation, test, or
most bug-fix changes.

## Coding and GoDoc standards

These rules are part of the v1 contract. See
[CONTRIBUTING.md](../CONTRIBUTING.md) for the complete rationale and review
expectations.

### Go style and documentation

- Use `gofmt`; match standard idiomatic Go style. Keep changes focused and
  avoid unrelated formatting churn.
- Every exported identifier must have a Go doc comment starting with its
  name. Document preconditions, error behavior, mutation/aliasing behavior,
  and concurrency safety. Package documentation lives in `fpe/doc.go`.
- Keep error messages and logs free of secrets: never include keys, tweaks,
  plaintext, ciphertext, alphabet bytes, or symbol values. Report lengths,
  indices, radix values, and limits only.
- Avoid adding public API surface. The v1 library intentionally exports only
  `Cipher`, `StringCipher`, `ByteCipher`, their constructors and
  `Encrypt`/`Decrypt` methods, and 11 sentinel errors. Do not add public
  interfaces, options/configuration structs, accessors, exported constants,
  or helper packages. Keep interfaces small and consumer-side if any are ever
  needed internally; do not pre-build abstractions. Any exported API change
  requires maintainer agreement, an update to [API.md](API.md), and related
  docs and review.
- Preserve existing v1 identifiers, signatures, sentinel identities, and
  documented behavior within v1. Breaking changes require a new major
  version.

### Algorithm and specification profile

- Implement FF1 per NIST SP 800-38G (2016) with the stricter parameter
  profile aligned with SP 800-38G Rev.1 Second Public Draft (February 2025):
  every call must satisfy `radix^n >= 1,000,000`. Do not add a legacy
  small-domain option, flag, environment variable, or fallback.
- **Forward AES only** (`aes.Block.Encrypt` via `crypto/cipher.Block`). Do not
  add inverse-AES paths, injectable block ciphers, or custom cryptographic
  primitives.
- **Exact integer arithmetic only** (`math/big` and integer logic). Do not use
  floating-point types or functions (`float32`/`float64`, `math.Log`,
  `math.Ceil`, `math.Pow`, etc.) anywhere in library code or validation.
- Use the Go standard library only. Do not add CGO, assembly, build tags,
  platform-specific files, or third-party runtime dependencies; avoid
  language and standard-library features newer than Go 1.26.
- v1 implements FF1 only. Do not add FF3, FF3-1, or FF2. Do not add Unicode
  normalization, case folding, grapheme-cluster handling, or predefined
  alphabets to the library. Alphabet order defines numeral values;
  `StringCipher` preserves rune count, not UTF-8 byte length.

### Validation, errors, ownership, and concurrency

- Keep constructor validation key-first (`ErrInvalidKeySize`, then
  `ErrInvalidRadix` or `ErrInvalidAlphabet`). Keep the fixed per-call
  validation order for `Encrypt` and `Decrypt`:
  1. receiver initialized (`ErrUninitializedCipher`);
  2. input length `n < 2` (`ErrInputTooShort`) or `n > 2^32-1`
     (`ErrInputTooLong`);
  3. tweak length `> 2^32-1` (`ErrTweakTooLong`);
  4. symbol validity: `Cipher` numeral range (`ErrSymbolOutOfRange`);
     `StringCipher` UTF-8 validity (`ErrInvalidUTF8`) before alphabet
     membership (`ErrSymbolNotInAlphabet`);
  5. domain `radix^n < 1,000,000` (`ErrDomainTooSmall`);
  6. compute.
- Every error returned by the public API must wrap **exactly one** sentinel
  from `fpe/errors.go` using `fmt.Errorf("%w: ...", sentinel)`. Do not use
  `errors.Join` or multiple `%w` verbs. `errors.Is` is the matching contract.
  Preserve the fixed `fpe:` message prefix and sentinel texts.
- Never panic on caller input. Nil and zero-value receivers return
  `ErrUninitializedCipher`. On error, return the zero result (`nil` slice or
  `""`), never partial output. Defensive `panic("fpe: internal error: ...")`
  guards are allowed only in unexported helpers for programmer-contract
  violations and must be unreachable from validated public inputs.
- Inputs (plaintext, ciphertext, tweak, key, alphabet) must never be mutated
  or retained by reference. Outputs must be freshly allocated and must not
  alias inputs, tweaks, keys, or cipher state. Lengths and leading zero
  symbols must be preserved.
- Ciphers must remain immutable and safe for concurrent use, with no shared
  mutable state, lazy initialization, or `sync.Pool`; per-call workspace is
  local to the call.

### Security and honest documentation

- Do not add features or documentation making security claims beyond the
  documented properties: no timing or side-channel hardening, no
  certification or regulatory validation status, no formal proof, and no
  independent audit claims. Describe limitations plainly, including that FF1
  is deterministic and unauthenticated and that the strict domain floor
  follows a public draft. See [SECURITY.md](../SECURITY.md).
- The CLI is an optional wrapper over the public library API. It must not
  duplicate FF1 arithmetic, validation order, or error mapping and must not
  add cryptographic primitives. Never accept keys or plaintext as
  command-line arguments or environment variables. Preserve exact input
  bytes, stdout-only results, stderr diagnostics, atomic output files, and
  the documented exit codes (0, 1, 2, 130). Keep [CLI.md](CLI.md) and
  [CLI_DESIGN.md](CLI_DESIGN.md) synchronized with flag or behavior changes.
- Update documentation with any behavior change and keep Markdown links
  valid. Do not add personal contact information beyond the existing name
  and LinkedIn link, and never put real keys, plaintext, or customer data in
  tests, docs, issues, or commits.

### Test and vector rules

- Tests must be deterministic: fixed seeds, no network access, and no
  dependence on wall-clock time or machine speed.
- Never weaken, delete, or skip an existing test to make a change pass, and
  never modify expected outputs. Use `errors.Is` for sentinel assertions and
  verify that errors wrap exactly one sentinel. Add regression and boundary
  tests for bug fixes.
- Every imported vector must be asserted; do not use `t.Skip` for an
  inconvenient vector. Count and classify policy rejections explicitly rather
  than dropping cases.
- New vector data must be genuinely useful, legally redistributable, and
  fully attributed: verify the license from upstream `LICENSE`/`NOTICE`
  files, pin the full 40-hex commit or publication identifier, record byte
  size and SHA-256, keep files byte-identical where possible, add or update
  the provenance README, `manifest.json`, `TEST_INVENTORY.md`,
  `THIRD_PARTY_NOTICES.md`, and integrity tests, and record known quirks of
  producing implementations. Do not copy third-party implementation or test
  code. The project's test harness is original.
- Do not import data under GPL-3.0 or unclear/incompatible terms. See
  [test-assets.md](test-assets.md) and
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

### Dependencies

- The library and CLI use only the Go standard library. Do not add
  third-party runtime dependencies; CI verifies that `go.mod` has no
  `require` lines and that `go list -m all` lists only the main module.
- Any change that would require a new tool or dependency must be justified
  in the pull request, discussed with maintainers in advance, and reflected
  in documentation, licensing, and CI policy.

## Pre-PR checklist

- [ ] Change is focused on one logical purpose and branches from `main`.
- [ ] `gofmt -l .` prints nothing.
- [ ] `go vet ./...` and `go build ./...` pass.
- [ ] `go test -count=1 ./...` passes (add `go test -race -count=1 ./...` for
      concurrency-relevant changes; run both for release-relevant work).
- [ ] Fuzz smoke tests were run for changes to parsing, validation, or cipher
      code, and regression seeds were added for any fixed issue.
- [ ] `./tools/testdata/verify.sh` passes if test data, hashes, or the manifest
      changed.
- [ ] New or changed behavior is documented; affected docs and Markdown links
      are updated; [API.md](API.md), [CLI.md](CLI.md), and
      [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md) are synchronized when relevant.
- [ ] Test-vector provenance, notices, and `manifest.json` are updated for
      any data change.
- [ ] Tests were not weakened, skipped, or modified to pass; expected outputs
      are unchanged.
- [ ] No keys, secrets, production data, build artifacts, or ignored files are
      included; no new dependencies were added without prior agreement.
- [ ] Security-sensitive changes explain the reasoning and include a test
      that fails without the fix where applicable.
- [ ] Pull request description states what changed, why, tests run, doc
      impact, and any security or compatibility considerations.

## Related documents

- [CONTRIBUTING.md](../CONTRIBUTING.md) — complete contribution, review, and licensing rules
- [testing.md](testing.md) — test layers, commands, and what tests do not establish
- [test-assets.md](test-assets.md) — test data sources, pins, hashes, and verification tools
- [licensing.md](licensing.md) — project license, dependencies, and third-party test data
- [ARCHITECTURE.md](ARCHITECTURE.md) — architecture and algorithm core
- [API.md](API.md) — normative public API contract
- [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md) — specification profile
- [SECURITY.md](../SECURITY.md) — security policy and threat model
