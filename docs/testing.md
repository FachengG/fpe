# Testing

This page summarizes how the project is tested, where the test data comes
from, and what the tests do not establish. Detailed test data provenance and
counts live in [TEST_INVENTORY.md](TEST_INVENTORY.md),
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), and
[fpe/testdata/manifest.json](../fpe/testdata/manifest.json).

## Running the tests

Run from the repository root:

```bash
gofmt -l .                      # must print nothing
go vet ./...
go test -count=1 ./...          # all packages (library + CLI)
go test -race -count=1 ./...    # race detector
```

Useful subsets:

```bash
go test -count=1 -run TestV1 ./fpe        # NIST, ACVP, third-party, differential
go test -count=1 -run Wycheproof ./fpe    # Wycheproof suite (57,246 cases accounted)
go test -count=1 -run TestV3 ./fpe        # property, exhaustive, and static-scan tests
go test -count=1 ./cmd/fpe ./internal/cli # CLI tests (no subprocesses)
go test -count=1 -short ./...             # skips the 10^6-input exhaustive test
go test -run=^$ -bench=. -benchmem ./fpe  # existing benchmarks (informational)
```

Fuzz targets: `FuzzV3CipherRoundTrip`, `FuzzV3StringCipher`,
`FuzzV3ByteCipher` (`fpe/fuzz_test.go`). Run one for a short smoke test:

```bash
go test -run=^$ -fuzz=FuzzV3ByteCipher -fuzztime=5s ./fpe
```

Offline verification of vendored test data:

```bash
./tools/testdata/verify.sh
```

## Test layers

| Layer | Where | What it checks |
|---|---|---|
| Known-answer vectors | `fpe/kat_test.go` (9 NIST samples), `fpe/acvp_test.go` (750 ACVP cases), `fpe/wycheproof_test.go` (22 files, 57,246 cases), `fpe/thirdparty_test.go` (69 cross-implementation vectors), `fpe/differential_test.go` (1,480 differential vectors) | Exact FF1 outputs and required rejections against independent expected values |
| Core/intermediate units | `fpe/core_test.go`, `fpe/arithmetic_test.go`, `fpe/codec_test.go`, `fpe/validate_test.go` | P/Q/PRF/S expansion, exact `b`/`d`, NUM/STR conversions, validation precedence |
| Independent reference oracle | `fpe/reference_test.go` | A literal transcription of the spec algorithms cross-checks the public API across radices, lengths, tweaks, and key sizes |
| Property / exhaustive | `fpe/property_test.go` | Round-trips, format preservation, domain boundaries, concurrency, full permutation of radix 10 length 6 (1,000,000 inputs) |
| API contract | `fpe/api_test.go`, `internal/cli/cli_test.go`, `cmd/fpe/main_test.go` | Ownership, aliasing, error identities, Unicode rules, CLI flags/exit codes/atomic output |
| Static internal scans | `fpe/internal_scan_test.go` | No floating point, forward AES only, exact exported API surface, stdlib-only imports |
| Fuzzing | `fpe/fuzz_test.go` | No panics, no invalid outputs, round-trips on arbitrary inputs |

## Test data and provenance

Vendored data lives in `fpe/testdata/` with a machine-readable manifest
(`fpe/testdata/manifest.json`), per-directory provenance READMEs, pinned
upstream commits, SHA-256 hashes, and license/attribution information in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Plain `go test` never
downloads data. `tools/testdata/fetch.sh` rebuilds the pinned data from
upstream for review; `tools/testdata/verify.sh` verifies hashes and counts
offline.

| Dataset | Upstream pin | Local cases | Notes |
|---|---|---:|---|
| NIST FF1 samples | NIST SP 800-38G / `FF1samples.pdf` | 9 | Inline KATs; exact encrypt and decrypt |
| NIST ACVP-AES-FF1 | ACVP-Server `975de31e…` (tag `v1.1.0.43`) | 750 (30 groups × 25) | Local conformance tests using ACVP test data — not NIST validation |
| Project Wycheproof | C2SP/wycheproof `3fa63dd0…` | 57,246 across 22 files | 55,059 executed + 2,187 digits unrepresentable in `[]uint16`; 138 `SmallMessageSize` cases rejected with `ErrDomainTooSmall` under the strict profile |
| Third-party vectors | scrambler extraction; BC, str4d/fpe, Capital One, Ubiq sources | 69 | 60 match, 3 round-trip, 6 expected rejections |
| Differential vectors | scrambler generators (Rust `fpe` 0.6.1, Bouncy Castle 1.86) | 1,480 | 846 + 634; documented Bouncy Castle radix-65536 exclusion |

## What passing tests do not prove

Passing vectors and fuzz seeds is necessary but not sufficient. In
particular, tests do not prove absence of unknown cryptanalytic weaknesses,
constant-time execution, side-channel resistance, or that FF1 authenticates
ciphertext (it does not). See [SECURITY.md](../SECURITY.md). Running ACVP
test data locally is not NIST validation or certification. The strict domain
floor (`radix^n >= 1,000,000`) follows the SP 800-38G Rev.1 Second Public
Draft (February 2025), which is a draft, not a final standard; see
[SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md).
