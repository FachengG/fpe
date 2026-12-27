# Contributing to `fpe`

Thank you for your interest in contributing to `fpe`, the pure-Go
format-preserving encryption library (v1 implements FF1). This document
explains the development setup, the design rules that keep the library correct
and auditable, the test and test-vector rules, the CLI and release rules, and
the review expectations.

By participating, you agree to follow these guidelines and to keep
discussions respectful and focused on the technical work.

## 1. Repository layout

- `fpe/` — the primary deliverable: library package `fpe` (import path
  `github.com/FachengG/fpe/fpe`), tests (`fpe/*_test.go`), and vendored test
  data (`fpe/testdata/`).
- `cmd/fpe/` and `internal/cli/` — the optional `fpe` command-line tool, a
  thin wrapper that must call only the public library API.
- `docs/` — developer and reference documentation (`API.md`,
  `ARCHITECTURE.md`, `COMPATIBILITY.md`, `RELEASE.md`, `CLI.md`,
  `CLI_DESIGN.md`, `THIRD_PARTY_NOTICES.md`, `UPGRADE.md`, `overview.md`,
  `installation.md`, `usage.md`, `faq.md`, `testing.md`, `test-assets.md`,
  `development.md`, and `licensing.md`).
- Root project files: `README.md`, `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `CHANGELOG.md`, `LICENSE`, `go.mod`,
  `.github/` (workflows, issue templates, PR template), and
  `tools/testdata/` (pinned test-data fetch/verify scripts).

The Go module is the primary product. The CLI is an optional distribution
interface; it must not be required by library users and must not duplicate
FF1 cryptographic logic.

## 2. Prerequisites

- **Go 1.26.0 or later.** `go.mod` declares `go 1.26.0` with no `toolchain`
  directive. Primary development uses the latest Go 1.27 patch release.
- Git and a GitHub account for pull requests and issues.
- No third-party tools are required: `gofmt`, `go vet`, `go test`, and
  `go test -bench`/`-fuzz` from the Go toolchain are sufficient.
- No CGO, assembly, build tags, or platform-specific files are used in the
  library. Code must build and pass on Linux, macOS, and Windows, and length
  logic must be correct on 32-bit platforms.
- The CLI is built with `CGO_ENABLED=0` pure Go; release binaries are
  cross-compiled for the documented platform matrix (see section 8).

## 3. Getting started

```sh
git clone https://github.com/FachengG/fpe
cd fpe
go build ./...
```

Run the same checks as CI before opening a pull request:

```sh
# Formatting must produce no output
gofmt -l .
gofmt -w .   # apply fixes if needed

# Static checks
go vet ./...

# Build library, CLI, and all packages
go build ./...

# Full test suite (do not use -short for release-relevant changes)
go test -count=1 ./...

# Library package only
go test -count=1 ./fpe/...

# Race detector (Linux/macOS; works on many Windows setups too)
go test -race ./...

# Benchmarks (informational)
go test -run='^$' -bench=. -benchmem ./...

# Fuzz smoke: list targets, then run one briefly
grep -rhoE --include='*_test.go' '^func (Fuzz[A-Za-z0-9_]+)' . | awk '{print $2}' | sort -u
go test -run='^$' -fuzz='^FuzzV3CipherRoundTrip$' -fuzztime=10s ./fpe

# Useful extra checks
GOARCH=386 go test ./fpe/...
CGO_ENABLED=0 go test ./...
```

If you change imports or module metadata, `go mod tidy` should leave `go.mod`
unchanged: it must remain `go 1.26.0`, with no `toolchain` directive, no
`require` lines, and no third-party modules. CI verifies this, allows only
packages inside the module (`github.com/FachengG/fpe/...`) as non-stdlib
dependencies, and checks that `go list -m all` lists only the main module.

## 4. Design rules

These rules are part of the v1 contract. Changes that violate them will not
be accepted without a prior design discussion and documentation update.

### 4.1 Library package and API shape

- Package `fpe` lives in directory `fpe/` (module `github.com/FachengG/fpe`,
  import path `github.com/FachengG/fpe/fpe`). It is the umbrella FPE library;
  **v1 implements FF1 only**. Future FPE implementations may be added later
  as new concrete types and files in the same package.
- Keep the v1 API minimal and concrete: `Cipher`, `StringCipher`,
  `ByteCipher`, and their constructors/methods. Do not add public interfaces,
  options/configuration structs, accessors, exported constants, predefined
  alphabets, exported codec types, or exported PRF/S/P/Q helpers.
- Do not add `SetTweak`, stored tweaks, streaming/`io.Reader` APIs,
  `context.Context` parameters, in-place APIs, or `Destroy`/`Close`/key
  erasure APIs.
- **Do not add exported identifiers without a strong need and maintainer
  agreement.** Any exported API change requires updating
  [API.md](docs/API.md) (normative) and the affected documentation,
  plus design review. Removing or changing existing v1 exported identifiers,
  signatures, sentinel identities, or documented behavior requires a new
  major version.
- Every exported identifier must have a Go doc comment beginning with its
  name, describing preconditions, error behavior, mutation/aliasing, and
  concurrency safety.

### 4.2 Specification profile

- FF1 transform: SP 800-38G (2016) final algorithm, identical to Rev.1 2PD.
- **Strict domain floor only:** every call must satisfy
  `radix^n >= 1,000,000` (SP 800-38G Rev.1 Second Public Draft, February
  2025). There is no legacy 2016 (`radix^n >= 100`) option, flag, environment
  variable, magic value, auto-detection, or silent fallback.
- `maxlen` and `maxTlen` are fixed at `2^32 - 1`; do not add configurable
  limits or hidden caps.
- **Forward AES only.** Use `aes.Block.Encrypt` from `crypto/aes` via
  `crypto/cipher.Block`. Do not add inverse-AES paths, injectable block
  ciphers, or custom cryptographic primitives.
- **Exact integer arithmetic only.** Use `math/big` and integer logic. No
  `float32`/`float64`, `math.Log`, `math.Ceil`, `math.Pow`, or any
  floating-point type anywhere in library code or validation. The `b`
  parameter uses the integer `BITLEN(radix^v - 1)` form.
- **Standard library only** for runtime code. No third-party modules, no
  CGO, no assembly, no build tags, no platform-specific files. Avoid language
  and standard-library features introduced after Go 1.26.
- No FF3, FF3-1, FF2, or other modes in v1. Future modes may be added later
  as separate concrete types/files only after design review.
- No Unicode normalization, case folding, grapheme-cluster handling, or
  predefined alphabets in the library. Alphabet order defines numeral values;
  `StringCipher` preserves rune count (not UTF-8 byte length).

### 4.3 Validation, errors, and safety

- Preserve the fixed validation order:
  - **Constructors (key first everywhere):** `NewCipher` validates key length
    (`ErrInvalidKeySize`) then radix (`ErrInvalidRadix`); `NewStringCipher`
    validates key length then alphabet (`ErrInvalidAlphabet`); `NewByteCipher`
    validates key length.
  - **Per-call methods (`Encrypt` and `Decrypt`, same order):**
    1. receiver initialized (`ErrUninitializedCipher`);
    2. input length: `n < 2` (`ErrInputTooShort`), `n > 2^32-1`
       (`ErrInputTooLong`);
    3. tweak length `> 2^32-1` (`ErrTweakTooLong`);
    4. symbol validity: `Cipher` (`ErrSymbolOutOfRange`); `StringCipher`
       invalid UTF-8 (`ErrInvalidUTF8`) **before** alphabet membership
       (`ErrSymbolNotInAlphabet`); `ByteCipher` has no symbol error;
    5. domain `radix^n < 1,000,000` (`ErrDomainTooSmall`);
    6. compute.
- Preserve the 11 sentinels in `fpe/errors.go`: identities, names, fixed
  `fpe:` message prefix, and exact sentinel texts. Every error returned from
  the public API must wrap **exactly one** sentinel via
  `fmt.Errorf("%w: ...", sentinel)`. `errors.Is` is the matching contract;
  never use `errors.Join` or multiple `%w` verbs in one error.
- Error messages may include lengths, indices, radix values, and limits only.
  **Never include key, tweak, plaintext, ciphertext, symbol, or alphabet
  material** in an error message or log.
- Never panic on caller input. Nil or zero-value receivers return
  `ErrUninitializedCipher`. On error, return the zero result (`nil` slice or
  `""`), never partial output. Defensive `panic("fpe: internal error: ...")`
  guards in unexported helpers are for programmer-contract violations only and
  must remain unreachable from validated public API inputs; no exported
  function may contain a direct `panic` statement.
- Callers must be able to rely on:
  - inputs (plaintext, ciphertext, tweak, key, alphabet) never being mutated
    and never being retained by reference;
  - outputs being freshly allocated and never aliasing inputs, tweaks, keys,
    or internal cipher state;
  - length being preserved (symbols, runes, or bytes) and leading zero
    symbols preserved;
  - immutable ciphers safe for concurrent use with no mutable shared state,
    no lazy initialization, and no `sync.Pool`;
  - all per-call workspace being local to the call.

### 4.4 CLI rules (`cmd/fpe`, `internal/cli`)

- The CLI is an **optional** distribution wrapper. It must call only the public
  `github.com/FachengG/fpe/fpe` API; it must not reimplement FF1 arithmetic,
  PRF/S/P/Q logic, validation order, or error mapping, and must not add
  cryptographic primitives. All library validation errors map consistently to
  CLI exit codes.
- The CLI contract and security model are documented in `docs/CLI.md` and
  `docs/CLI_DESIGN.md` (maintained by the CLI owner) and summarized in the
  README. Key points:
  - Commands: `encrypt`, `decrypt`, `keygen`, `version`, `help` only. The CLI
    operates on strings/alphabet via `StringCipher`; there are no byte or
    numeral modes.
  - **Never accept keys or plaintext as command-line arguments or via
    environment variables.** Keys come from a hex key file (`--key-file`) or
    are generated by `fpe keygen`; plaintext comes from stdin or
    `--input-file`; output goes to stdout or `--output-file`.
  - Key files contain exactly one hex-encoded AES key (32/48/64 hex chars for
    AES-128/192/256), at most one trailing line terminator, no embedded
    whitespace; reject invalid or ambiguous files.
  - `fpe keygen --bits 128|192|256 --output-file PATH [--force]` uses
    `crypto/rand`, writes with mode 0600 atomically, refuses to overwrite
    without `--force`, and never prints key material.
  - Output files are written via temp file + rename with restrictive
    permissions and refuse to overwrite existing files unless `--force`.
  - No trimming, newline, case, or Unicode normalization of input; stdout
    carries only the successful result; diagnostics go to stderr; no secrets
    in errors or logs; documented practical input-size limit.
  - Exit codes: `0` success, `1` runtime/cryptographic/IO/validation error,
    `2` invalid command/usage, `130` interrupted; `main` is the only place
    that maps errors to exit codes (`cli.Run(ctx, args, stdin, stdout,
    stderr) error`, `IsUsageError(err)`); no panic traces.
  - Context is accepted at the CLI boundary only (`signal.NotifyContext` in
    `main`); the library API remains context-free.
- Keep `fpe version` (and `--version`) printing version, commit, build
  metadata, and Go runtime information from ldflags-injected values
  (`main.version`, `main.commit`, `main.built`), tolerating the development
  defaults (`dev`/`unknown`).
- Add CLI tests for flag validation, key-file parsing/permissions, atomic
  output/`--force` behavior, exit codes, no-secret errors, and round-trips via
  the public library; keep docs/CLI.md in sync with flags and exit codes.

### 4.5 Performance changes

Correctness and constant behavior come first. Optimizations must:

- produce bit-identical outputs for all valid inputs and identical sentinel
  errors for invalid inputs;
- not introduce floating point, inverse AES, unsafe code, third-party
  dependencies, or shared mutable state;
- include benchmarks showing the change is worthwhile without regressing
  allocations unexpectedly, and must pass the full test suite and race
  detector.

## 5. Test and test-vector rules

### 5.1 Test expectations

- Library tests live in `fpe/` (`fpe/*_test.go`). Public API tests use external
  package `fpe_test`; white-box tests use package `fpe`. CLI tests live with
  the CLI code (`cmd/fpe`, `internal/cli`).
- Tests must be deterministic: fixed seeds, no network access, no dependence
  on wall-clock time, and portable across Linux, macOS, Windows, and 32-bit
  platforms.
- Never weaken or delete an existing test to make a change pass. Add
  regression tests for every bug fix.
- Use `errors.Is` for sentinel assertions and verify that errors wrap exactly
  one sentinel. Do not match error strings.
- Cover boundary and negative cases: validation order and precedence, all 11
  sentinels, nil/zero receivers, Unicode/byte/rune-length semantics, leading
  zeros, aliasing/immutability, concurrency, and large/odd tweak lengths.
- Fuzz targets (`fpe/fuzz_test.go`; currently `FuzzV3CipherRoundTrip`,
  `FuzzV3StringCipher`, `FuzzV3ByteCipher`) must assert no panics, round-trip
  correctness where valid, exactly-one-sentinel errors, fresh non-aliasing
  outputs, and no partial results on error. Add a deterministic seed for any
  regression found by fuzzing.

### 5.2 Vector integrity

- **Never modify expected outputs** in test vectors or KAT tables.
- **Never silently skip vectors.** Every imported case must be asserted,
  either as an output/round-trip check or as a documented expected rejection.
  Do not use `t.Skip` for a failing or inconvenient vector; do not drop
  cases. If a case cannot be represented by the API type (for example,
  Wycheproof digits `-1` or `65536` for `[]uint16`), count it explicitly and
  assert it at the type/parse boundary.
- Unknown result values, unrecognized flags, or malformed vector files must
  fail the test, not be ignored.
- Legacy 2016 small-domain vectors (`100 <= radix^n < 1,000,000`) are **not**
  run in any legacy mode. Under the strict public API they must return
  `ErrDomainTooSmall` (or `ErrInputTooShort` when `n < 2`, per validation
  order) from both `Encrypt` and `Decrypt`. Do not add a legacy helper or
  mode.
- Keep the per-file/per-class tallies asserted in tests and documented in
  [TEST_INVENTORY.md](docs/TEST_INVENTORY.md). Update counts and the traceability
  matrix whenever vector data changes.
- Preserve testdata integrity checks (SHA-256 sums, git blob or byte counts,
  provenance fields) and ensure they fail if a vendored file changes.

### 5.3 Adding new test vectors or test data

Only add vector data that is genuinely useful, legally redistributable, and
fully attributable. For every new data source:

1. **Verify the license** from the upstream `LICENSE`/`NOTICE` files
   themselves, not from README claims. Do not import data under
   GPL-3.0 or unclear/incompatible terms, and do not import code from reference
   implementations.
2. **Pin the source:** record upstream repository URL, full 40-hex commit SHA
   (or publication identifier), file path, retrieval date, byte size, and
   SHA-256 hash. Keep the imported file byte-identical to upstream whenever
   possible; if normalization is unavoidable, record exactly what changed and
   why.
3. **Update all notices and indexes:**
   - add a provenance README in the relevant `fpe/testdata/<suite>/` directory;
   - update [../fpe/testdata/README.md](fpe/testdata/README.md);
   - update [TEST_INVENTORY.md](docs/TEST_INVENTORY.md) with counts, provenance,
     license, and exclusions;
   - update [THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md) with attribution,
     copyright line, modifications, and full license text;
   - add or update integrity/count assertions in the corresponding test file.
4. **Record any library quirks** discovered when generating or importing
   vectors (for example, known bugs in the producing implementation) in the
   provenance README and `TEST_INVENTORY.md`.
5. **Do not copy third-party implementation or test code.** The library is an
   independent implementation written from the public specification; test
   harness code must be original. If you adapt test parameters, benchmark
   structure, or ideas from another project, limit it to what is necessary,
   retain the copyright/license notice, and record the adaptation in
   `THIRD_PARTY_NOTICES.md` and `TEST_INVENTORY.md`.

### 5.4 Fuzzing and race testing

- Run `go test -race ./...` for any change touching shared state, validation,
  codecs, API methods, or the CLI.
- Keep CI's dynamic fuzz-target discovery working: every fuzz target must be
  a top-level `func FuzzXxx(f *testing.F)` in a `*_test.go` file under `fpe/`.
- CI runs only a short smoke pass per fuzz target; run longer fuzzing locally
  for changes to parsing, validation, or core arithmetic. The release workflow
  also runs fuzz smoke tests before publishing binaries.

## 6. Documentation and notices

- Keep documentation synchronized with behavior. Depending on the change,
  update:
  - [../README.md](README.md) (user-facing behavior, CLI, releases,
    supported parameters);
  - [API.md](docs/API.md) (normative v1 API, validation order,
    errors, contracts);
  - [ARCHITECTURE.md](docs/ARCHITECTURE.md) (architecture and algorithm core);
  - [SPEC_COMPLIANCE.md](docs/SPEC_COMPLIANCE.md) (specification profile and
    requirements mapping);
  - [COMPATIBILITY.md](docs/COMPATIBILITY.md) (2016 comparison, interoperability,
    migration, and separate Go-module vs CLI compatibility policies);
  - [SECURITY.md](SECURITY.md) (threat model, non-claims, reporting);
  - [RELEASE.md](docs/RELEASE.md) (release engineering, binary distribution,
    artifacts, verification, binary compatibility);
  - `CLI.md` and `CLI_DESIGN.md` (CLI contract and security model, maintained
    with the CLI);
  - [TEST_INVENTORY.md](docs/TEST_INVENTORY.md) and
    [../fpe/testdata/README.md](fpe/testdata/README.md) (vector data);
  - [THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md) (any third-party
    material).
- Use relative Markdown links and verify that linked files exist.
- Do not include personal information beyond the names the project already
  uses ("Facheng Guo") and its LinkedIn link
  (<https://www.linkedin.com/in/fachengguo/>). Do not add email addresses,
  phone numbers, or other personal identifiers. Do not put real secrets,
  production keys, or customer data in tests, docs, issues, or commits; use
  synthetic test keys.
- Do not commit `PLAN.md`, agent/tool configuration files, local environment
  files, build outputs, coverage files, or binaries; follow `.gitignore`.

## 7. Licensing and third-party material

- The project is licensed under the Apache License, Version 2.0 — see
  [../LICENSE](LICENSE). Do not add separate license files, change license
  headers, or relicense project files without maintainer agreement.
- Only contribute code and documentation you have the right to submit under
  the project's license.
- Third-party material (test vector data and provenance) remains under its
  own license. Any new or modified third-party material must keep its
  attribution, copyright notice, license text, and modification record in
  [THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).
- Do not add third-party runtime dependencies. The library and CLI are
  standard library only.

## 8. Releases and binaries

The project has two deliverables with separate compatibility policies (see
[COMPATIBILITY.md](docs/COMPATIBILITY.md) §8 and [RELEASE.md](docs/RELEASE.md)):

- **Go module (primary):** `github.com/FachengG/fpe`, package `fpe` at
  `github.com/FachengG/fpe/fpe`. Semantic versioning `v1.x.y`; stable v1 API
  surface; additive exports are minor; breaking changes require a new major
  version; minimum Go version 1.26.0 raised only in a minor release with
  justification; deprecation announced at least one minor before removal.
- **CLI binary (optional):** `cmd/fpe` → `fpe` executable, versioned together
  with repository tags `vX.Y.Z`; subcommands/flags/stdin-stdout formats/exit
  codes stable within a major version; additive flags are minor; warnings at
  least one minor before flag removal; patch releases may ship CLI fixes
  without changing the library API.

Release process (documented in [RELEASE.md](docs/RELEASE.md)):

- Pushing a tag `vMAJOR.MINOR.PATCH` (optional suffix) triggers
  `.github/workflows/release.yml`; the workflow validates the tag format and
  requires the `test` job to succeed first. That job runs on Go 1.26.x and
  1.27.x: `gofmt` check, `go vet`, `go.mod`/zero-dependency checks, `go test
  ./...`, `go test -race ./...`, and fuzz smoke tests. Any failure blocks the
  release. The release job uses a `release` environment; maintainers should
  protect and sign release tags and require reviewers on that environment (the
  workflow alone does not enforce tag signatures or protection).
- Actions are pinned to full commit SHAs and checkouts set
  `persist-credentials: false`.
- The release job cross-builds the 6 supported targets (`linux/amd64`,
  `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`,
  `windows/arm64`) with `CGO_ENABLED=0`, `GOAMD64=v1` for amd64,
  `GOARM64=v8.0` for arm64, `-trimpath`, `-buildvcs=true`, and ldflags
  embedding `main.version`, `main.commit`, and (optionally) `main.built`.
- Artifacts are named `fpe_<version>_<os>_<arch>.tar.gz` (Linux/macOS) and
  `.zip` (Windows), where `<version>` is the tag without the leading `v`.
  Each archive contains the `fpe` executable (`fpe.exe` on Windows),
  `LICENSE`, `README.md`, `docs/CLI.md` as usage documentation, and a
  `VERSION` file; no unrelated development files.
- After a host smoke test of the Linux amd64 binary (`fpe version` plus a
  small encrypt/decrypt round-trip), the workflow writes
  `fpe_<version>_checksums.txt` (SHA-256 of every release artifact), generates
  a minimal CycloneDX SBOM `fpe_<version>_sbom.cdx.json` (module
  `github.com/FachengG/fpe`, tag version, Apache-2.0, zero third-party
  dependencies), creates build provenance attestations with
  `actions/attest-build-provenance`, and publishes a GitHub Release with all
  artifacts and generated notes.
- Release notes state the minimum Go version for library consumers (1.26.0
  for v1), supported CLI platforms, and that CLI binaries are static pure-Go
  builds requiring no Go runtime on the target machine. Do not advertise Go
  source compatibility older than the module's `go` directive based on a
  binary build.
- Container images are not required for the first release; consider them only
  after the CLI interface stabilizes.
- Never weaken tests, skip cryptographic checks, or publish unsigned or
  unverifiable artifacts as trusted production binaries. Update
  [RELEASE.md](docs/RELEASE.md) and [COMPATIBILITY.md](docs/COMPATIBILITY.md) when the
  matrix, artifact names, flags, or policies change.

## 9. Security reports

**Do not report security vulnerabilities in public issues, discussions, or
pull requests.** Use GitHub's private vulnerability reporting at
<https://github.com/FachengG/fpe/security/advisories/new> (repository
**Security** tab). See [SECURITY.md](SECURITY.md) for what to include and how
reports are handled. No personal email address is published for security
reports.

When contributing a fix for a security issue, coordinate with the maintainer
through the private advisory before opening a public pull request so users
are not exposed before a fix and release are available.

## 10. Commits and pull requests

- Branch from `main` and keep each pull request focused on one logical change.
  Avoid unrelated formatting churn.
- Write concise commit messages: an imperative subject line (optionally with
  a scope such as `feat:`, `fix:`, `test:`, `docs:`, `chore:`), and a body
  explaining *why* the change is needed and anything reviewers should know.
- Do not commit secrets, generated artifacts, or files covered by
  `.gitignore`.
- A pull request description should cover:
  - what changed and why;
  - behavior/API/CLI impact (and whether docs were updated);
  - tests run (including `go test -count=1 ./...`, race, vet, benchmarks or
    fuzz smoke when relevant);
  - for new vector data: provenance, license, SHA-256, and notice updates;
  - security considerations, if any;
  - any breaking change (which requires a major-version discussion and
    updated compatibility policy).
- Make sure all CI jobs pass: formatting, vet, build, tests across the
  supported Go versions and operating systems, race detector, dependency
  checks, benchmarks, and fuzz smoke.

## 11. Code review expectations

Every change is reviewed before merge (at least one maintainer approval,
and CI green). Reviewers check, as applicable:

- **Correctness and spec conformance:** FF1 transform, exact integer
  arithmetic, no floating point, forward AES only, fixed limits, strict
  domain floor, no legacy path.
- **API and error contract:** exported surface unchanged or documented in
  `API.md`; validation order preserved; exactly-one-sentinel wrapping;
  `errors.Is` compatibility; no secret material in errors; no panics on user
  input; zero result on error; defensive internal panics only in unexported
  helpers and unreachable from the public API.
- **Memory and concurrency:** ciphers remain immutable and concurrency-safe;
  no shared mutable state or `sync.Pool`; inputs not mutated or retained;
  outputs fresh and non-aliasing; leading zeros and lengths preserved.
- **Go policy:** works on Go 1.26.0+ (no post-1.26 language/stdlib APIs),
  standard library only, no CGO/assembly/build tags, 32-bit-safe length
  logic.
- **CLI:** only calls the public library API (no duplicated crypto or
  validation); no keys/plaintext in argv or environment; key/output file
  handling, permissions, atomic writes, and `--force` behavior; exit codes and
  no-secret errors; CLI.md/CLI_DESIGN.md kept in sync.
- **Tests:** regression and boundary coverage; no weakened, skipped, or
  modified expected outputs; deterministic and race-clean; vector counts and
  integrity assertions updated; fuzz seeds added for fixed bugs.
- **Documentation, release, and notices:** README/docs updated; Markdown
  links valid; provenance and `THIRD_PARTY_NOTICES.md` complete for any new
  data; no copied third-party implementation code; release workflow matches
  `RELEASE.md`; no personal contact information added.

Authors should respond to review comments and push follow-up commits to the
same branch. Security-sensitive changes (algorithm core, validation, API,
error handling, CLI key handling) receive extra scrutiny; be prepared to
explain the reasoning and provide test evidence (including a test that fails
without the fix for bug fixes).

## 12. Communication

- Use GitHub issues for bug reports and feature proposals.
- Use GitHub's private vulnerability reporting for security issues (section
  9).
- Provide a minimal, deterministic reproducer when reporting a bug, and
  state the Go version, platform, and commit or release.
- Do not use the issue tracker for sensitive data or secrets.

We appreciate careful, well-tested, well-documented contributions.
