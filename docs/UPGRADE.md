# Upgrade, Maintenance, and Long-Term Support Policy

Status: v1, 2026-12-27. Applies to the Go module `github.com/FachengG/fpe`
(package `fpe` in directory `fpe/`, import path `github.com/FachengG/fpe/fpe`)
and the optional `fpe` CLI (`cmd/fpe/`, `internal/cli/`), v1 FF1
implementation. License: Apache License 2.0 (see `LICENSE`).

This document defines how the project evolves over time: how the Go minimum
version is raised, how dependencies are reviewed and upgraded, how the public
API and CLI contracts are versioned and deprecated, how NIST specification and
security developments are tracked, and how decisions are recorded. It
complements [COMPATIBILITY.md](COMPATIBILITY.md) (specification compatibility,
interoperability, migration, and versioning) and [RELEASE.md](RELEASE.md)
(release engineering, artifacts, and verification).

## 1. Current baseline

| Item | Current v1 baseline |
|---|---|
| Module | `github.com/FachengG/fpe` |
| Library package | `fpe` in `fpe/`, import path `github.com/FachengG/fpe/fpe` |
| CLI | `cmd/fpe` (entry point) + `internal/cli` (implementation); binary `fpe` |
| Versioning | Semantic versioning at repository tags `vX.Y.Z`; module starts at `v1.x.y` |
| Public library API | `Cipher`, `StringCipher`, `ByteCipher`, three constructors, six methods, eleven sentinel errors; normative in [API.md](API.md) |
| Minimum Go version | **Go 1.26.0** (`go 1.26.0` in `go.mod`, no `toolchain` directive) |
| CI Go versions | Latest Go 1.26 patch and latest Go 1.27 patch (`1.26.x`, `1.27.x`) |
| Runtime dependencies | Go standard library only; no third-party modules, no CGO, no assembly, no build tags |
| Specification | FF1 transform from NIST SP 800-38G (2016), identical to SP 800-38G Rev.1 2PD; stricter Rev.1 2PD parameter profile (strict domain floor, forward AES only, exact integer arithmetic) |
| Specification status | SP 800-38G (2016) is final; SP 800-38G Rev.1 Second Public Draft (February 2025) is a draft, not final as of 2026-12-27 |
| Deliverables | Go module (primary) and CLI binary (optional), versioned together, separate compatibility policies ([COMPATIBILITY.md](COMPATIBILITY.md) §8) |

## 2. Compatibility matrix: module vs CLI

The repository is versioned together with shared tags `vX.Y.Z`, but the two
deliverables have separate compatibility contracts. Full wording is in
[COMPATIBILITY.md](COMPATIBILITY.md) §7–§8 and [RELEASE.md](RELEASE.md) §8.

| Dimension | Go module (primary) | CLI binary (optional) |
|---|---|---|
| Artifact | `github.com/FachengG/fpe` → `github.com/FachengG/fpe/fpe` | `fpe` executable from `cmd/fpe` (plus release archives) |
| Versioning | SemVer `v1.x.y` for the module | Versioned with the repository tag `vX.Y.Z`; build metadata embedded with ldflags |
| Stability surface | Exported identifiers, signatures, sentinel identities and fixed texts, `errors.Is` behavior, ciphertext outputs, validation order, Go version policy | Subcommands (`encrypt`, `decrypt`, `keygen`, `version`, `help`), flag names and semantics, defaults, stdin/stdout formats, exit codes (`0`, `1`, `2`, `130`), key file format, release asset naming and platform matrix |
| Patch release | No breaking or semantic changes; bug fixes must preserve valid outputs and documented errors | CLI fixes allowed while the library API stays unchanged; no contract changes |
| Minor release | Additive exports only; behavior and outputs for existing calls unchanged | Additive flags/subcommands only; no change to flag meaning, default I/O format, or exit-code meanings |
| Major release | Breaking changes require a new major version, `/vN` module path, and migration guide | Breaking CLI contract changes require a major version; old flags warn for at least one minor before removal |
| Minimum Go version | Go 1.26.0 for v1; raised only in a minor release with justification and documented impact | Same build toolchain; release binaries are static pure-Go and do not require Go at runtime |
| Dependencies | Go standard library only | Go standard library + the public library API only; no third-party modules |
| Spec/security changes | Re-evaluated before each minor release; never silent | Propagated from the library; CLI flags/exit codes re-checked for impact |
| Documentation | [API.md](API.md), [ARCHITECTURE.md](ARCHITECTURE.md), [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md), [COMPATIBILITY.md](COMPATIBILITY.md), [SECURITY.md](../SECURITY.md), this file | [CLI.md](CLI.md), [CLI_DESIGN.md](CLI_DESIGN.md), [RELEASE.md](RELEASE.md), plus release notes |

Principle: **the Go module is the primary product; the CLI is an optional
distribution interface.** A CLI release does not by itself change the
library's Go source compatibility, minimum Go version, or API surface.

## 3. Go version policy

### 3.1 Current policy and CI matrix

- **Minimum supported Go version:** Go 1.26.0. `go.mod` declares
  `go 1.26.0` with no `toolchain` directive and no `require` lines.
- **Primary development toolchain:** latest Go 1.27 patch release.
- **CI matrix:** latest Go 1.26 patch and latest Go 1.27 patch
  (`1.26.x`, `1.27.x`) on Linux, macOS, and Windows; race detector on Linux
  and macOS for both lines. See `.github/workflows/ci.yml`.
- **Language/stdlib horizon:** library and CLI code avoid language features
  and standard-library APIs introduced after Go 1.26. Tests do not rely on
  post-1.26 APIs either, so the suite is meaningful on the minimum toolchain.
- **No dependency on a newer toolchain:** do not add a `toolchain` directive,
  do not use `//go:build go1.27`, and do not require a newer Go merely because
  it is the current release.
- **Source compatibility is governed by the module's `go` directive.** A
  binary built with a newer Go does **not** make the module importable from an
  older Go toolchain. Release binaries are static pure-Go binaries that need
  no Go at runtime; that is unrelated to source compatibility.

### 3.2 Procedure before raising the minimum Go version

Raising the minimum is allowed only when a concrete security, maintenance, or
technical need justifies it (for example, a Go security release no longer
patched on the old line, or a standard-library fix the library must rely on).
Before proposing a change:

1. **Check the official Go release and support policy.** Confirm which Go
   minor lines are currently supported, which are receiving security patches,
   and the upstream supported-version policy. Record the source and date of
   the check in the decision record (§8).
2. **Inspect language and standard-library dependencies.** Run the build and
   tests against the proposed new minimum toolchain with `GOTOOLCHAIN=local`
   (or an explicit installation) and identify every language feature or
   standard-library API introduced after the current minimum. List them in the
   decision record; do not rely on "it compiles on my machine".
3. **Assess consumer source-compatibility impact.** State which consumers are
   affected (those building with toolchains older than the new minimum),
   whether the change is build-time only or also changes behavior, and note
   that the Go module remains importable from the new minimum onward. Update
   the compatibility matrix in [COMPATIBILITY.md](COMPATIBILITY.md) and the
   Go version sections in `README.md` if the policy text changes.
4. **Choose the release type.** A minimum-version increase lands **only in a
   minor release** (for example `v1.3.0` → `v1.4.0`), never in a patch
   release. If the change cannot be made compatibly within the current major
   version, treat it as a major-version change instead.
5. **Update version declarations and CI.**
   - `go.mod`: update the `go` directive (keep the three-part form, for
     example `go 1.27.0`) and keep it free of `toolchain`/`require` lines.
   - `.github/workflows/ci.yml`: replace the retired Go line in the test and
     race matrices with the new supported pair (minimum + latest).
   - `.github/workflows/release.yml`: update the release build toolchain if
     needed.
6. **Update user-facing documentation.** `README.md`, `docs/API.md`,
   `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY.md`, `docs/RELEASE.md`,
   `../CONTRIBUTING.md`, `docs/CLI.md` (if it mentions Go), and the release
   notes must state the new minimum and the compatibility impact.
7. **Document the compatibility impact and fallback.** Release notes must say:
   - the previous minimum and the new minimum;
   - why the increase is needed;
   - which consumers are affected;
   - that the **last release compatible with the previous minimum Go version
     remains available and supported for fixes** within its own policy
     (name the exact version, for example "the last release supporting Go
     1.26.0 is v1.3.x"); consumers who cannot move toolchains can stay on that
     line.
8. **Verify.** Run the full suite (tests, race, vet, gofmt, fuzz smoke,
   dependency checks) on both CI Go lines; confirm `go.mod` remains free of
   `toolchain`/`require`; update the decision record.

Do not raise the minimum merely to use a convenience feature, to silence a
toolchain warning, or because the development machine has a newer Go
installed. Do not lower the minimum without re-running the full test matrix on
the lower toolchain.

## 4. Dependency policy

### 4.1 Current state

- **Zero third-party runtime dependencies.** The library imports only the Go
  standard library: `crypto/aes`, `crypto/cipher`, `encoding/binary`,
  `errors`, `fmt`, `math/big`, `strings`, `unicode/utf8`. The CLI adds only
  standard-library packages plus the public `fpe` API. `go.mod` has no
  `require` lines and there is no `go.sum`.
- **CI enforcement.** The CI dependency job checks that `go.mod` is exactly
  `module github.com/FachengG/fpe` plus `go 1.26.0` with no `toolchain`,
  `require`, or other directives, that `go list -deps` contains only
  standard-library packages plus packages inside `github.com/FachengG/fpe/...`,
  and that `go list -m all` lists only the main module.
- **Related constraints.** No CGO, no assembly, no build tags, and no
  platform-specific files. Vendored test vectors under `fpe/testdata/` are
  data (with their own licenses and provenance in
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
  [TEST_INVENTORY.md](TEST_INVENTORY.md)); they are not runtime dependencies.

### 4.2 Default stance

Adding a third-party module to the library is a last resort. Prefer the
standard library, a smaller self-contained implementation, or a test-only
helper. In particular:

- **No large CLI frameworks or option libraries** (for example Cobra, pflag,
  Viper, or similar) for the CLI. The standard-library `flag` package and a
  few small custom `flag.Value` types are sufficient for five commands; see
  [CLI_DESIGN.md](CLI_DESIGN.md) §13.
- **No third-party cryptography** in the library. `crypto/aes` and
  `crypto/cipher.Block` are the only block-cipher dependencies, and forward
  AES (`Encrypt`) is the only operation used.
- **No third-party modules in `go.mod`** without a minor-version design
  review, a recorded decision (§8), and updated documentation. A new runtime
  dependency is a compatibility and security event, not a routine change.

### 4.3 Checklist for adding or upgrading any dependency

If a dependency is proposed (library or CLI) or an already-approved one is
upgraded, complete every item and record the result in the decision record:

1. **Reason.** State the concrete problem the dependency solves, why the
   standard library or existing code is insufficient, and what happens if the
   dependency is removed later.
2. **Changelog, CVE, license, maintenance.** Review the changelog and release
   notes between the old and new versions; check for known CVEs or advisories;
   verify the license is compatible with Apache-2.0 and record it in
   [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); assess maintenance
   activity, ownership, and bus factor. Reject abandoned or unmaintained
   modules.
3. **One logical group at a time.** Upgrade or add one module (or one tightly
   coupled group, such as a module and its required companion) per change;
   do not mix dependency changes with unrelated refactors or feature work.
   This keeps bisection and rollback simple.
4. **`go mod tidy` diff review.** Run `go mod tidy` and review the complete
   `go.mod` / `go.sum` diff. Confirm no unexpected transitive modules,
   `toolchain` directives, or indirect requirements were introduced.
5. **Full verification.** Run the full test suite (`go test -count=1 ./...`),
   the race detector (`go test -race ./...`), static checks (`gofmt -l .`,
   `go vet ./...`), static analysis, and a vulnerability scan (for example
   `govulncheck ./...`) over the module graph. Any failure blocks the change.
   For cryptographic code, also re-run the vector suites, reference-oracle
   differential tests, and fuzz smoke.
6. **Module graph and binary check.** Verify `go list -m all` and
   `go list -deps ./...` show only what was intended; build the CLI for the
   release targets and check binary size and behavior are acceptable. Keep
   `CGO_ENABLED=0` pure-Go builds.
7. **SBOM and release updates.** Update the release SBOM/SBOM generation in
   `.github/workflows/release.yml` (which currently states zero third-party
   dependencies), the notices, and the affected documentation/release notes.
   If the dependency is runtime code, update the dependency sections of
   `README.md`, [SECURITY.md](../SECURITY.md), [COMPATIBILITY.md](COMPATIBILITY.md),
   and this file.
8. **Rollback plan.** Note how to revert the change and whether outputs or
   formats changed. Adding a dependency must not change FF1 outputs, error
   sentinels, CLI exit codes, or the key file format.

Test-only tooling (linters, vulnerability scanners) is not a module
dependency, but the same review applies to introducing it in CI.

## 5. Public API, versioning, and deprecation

### 5.1 v1 compatibility promise

The v1 library API is frozen as specified in [API.md](API.md) §2 and §12:
`Cipher`, `StringCipher`, `ByteCipher`; `NewCipher`, `NewStringCipher`,
`NewByteCipher`; `Encrypt`/`Decrypt` on each type; the eleven sentinel errors
with their identities and fixed `fpe:` texts; the validation order; the
strict domain profile; and the documented immutability, concurrency, aliasing,
length-preservation, Unicode/rune, and byte contracts. For a fixed key,
radix/alphabet, tweak, and input, ciphertext and plaintext outputs are fixed
by SP 800-38G and must remain identical across v1 releases. The strict
validation rules and domain floor must never be silently weakened.

### 5.2 Semantic versioning rules

| Release type | Allowed changes | Examples |
|---|---|---|
| **Patch** `v1.x.y` → `v1.x.(y+1)` | Backward-compatible bug fixes, documentation/CI fixes, CLI fixes | Fix a diagnostic message detail that contains no secret; fix an output-file edge case; performance work that is output-identical |
| **Minor** `v1.x.0` → `v1.(x+1).0` | Additive exported identifiers, new concrete types/files for future FPE implementations, additive CLI flags/subcommands, additive sentinel errors, minimum-Go-version increase per §3 | Add FF3-1 later as new concrete types in package `fpe`; add a new CLI flag |
| **Major** `v1.x.y` → `v2.0.0` | Breaking changes only, with a new module path `github.com/FachengG/fpe/v2` (per Go module rules) and a migration guide | Rename/remove an exported identifier, change a signature, change sentinel identity or fixed text, change documented validation semantics |

Rules that apply to every release:

- **No breaking changes in patch or minor releases.** This includes exported
  identifiers, signatures, struct behavior, sentinel identities, fixed
  sentinel texts, `errors.Is` matching, and the observable contracts below.
- **Observable contracts are not limited to Go identifiers.** The following
  are part of the public contract even though they are not exported Go
  symbols:
  - the eleven sentinel error values, their fixed `fpe:` message texts, and
    their `errors.Is` behaviour (wrapped detail text is not frozen, but must
    never include key, tweak, plaintext, ciphertext, symbol, or alphabet
    bytes);
  - ciphertext/plaintext outputs for fixed key, radix/alphabet, tweak, and
    input;
  - the strict domain policy, validation order, and zero-result-on-error
    behaviour;
  - CLI subcommand names, flag names/semantics/defaults, stdin/stdout data
    formats, exit-code meanings (`0`, `1`, `2`, `130`), the key file format,
    and raw (untrimmed) alphabet-file/input semantics;
  - release archive naming and checksum/SBOM/attestation presence.
- **Internal refactors are not an excuse.** Reorganizing unexported files,
  changing helper names, replacing `math/big` internals, or optimizing the
  core must not change outputs, sentinel behaviour, validation order, or
  documented aliasing/concurrency properties. The reference oracle, vector
  suites, API contract tests, and race tests must stay green.
- **Ciphertext and error stability bind optimizations.** Performance changes
  must be bit-identical on valid inputs and return the same sentinel for
  invalid inputs (see `docs/ARCHITECTURE.md` §5.5 and §11).
- **Spec changes follow §6**, not silent code edits: a final NIST SP 800-38G
  Rev.1 or a security finding that would change accepted inputs or sentinel
  behavior is a compatibility event and must be handled through the
  compatibility policy and, if breaking, a new major version.

### 5.3 API review procedure

Every change that touches exported Go identifiers, sentinel values, CLI
flags/exit codes, or documented behavior requires:

1. **API surface inspection.** Capture `go doc -all ./fpe` (and compare it with
   the previous release) to confirm the exported surface is exactly the
   approved set plus intended additions. The structural test
   `TestV3ExportedSurface` in `fpe/internal_scan_test.go` pins the surface in
   CI.
2. **Compile-tested examples.** Update or add `Example*` functions in
   `fpe/example_test.go` (input/output checked by `go test`) and CLI tests in
   `internal/cli/cli_test.go` / `cmd/fpe/main_test.go` for new or changed
   behavior.
3. **API diff review.** Produce a diff of the exported API against the last
   release (for example by diffing `go doc -all ./fpe` output or using an API
   diff tool) and attach it to the pull request or decision record. Any
   removal or signature change is a major-version event; stop and escalate.
4. **Documentation update.** Update [API.md](API.md) (normative), the affected
   sections of [ARCHITECTURE.md](ARCHITECTURE.md),
   [COMPATIBILITY.md](COMPATIBILITY.md), [CLI.md](CLI.md) for CLI changes,
   and the release notes. Do not add exported identifiers without maintainer
   agreement and a strong need.
5. **Future implementations.** Adding a future FPE mode is additive: new
   concrete types/files in package `fpe` (for example FF3-1 types) with new
   sentinels if required, in a minor release after design and security review.
   It must not add public interfaces, options, or abstractions to the v1 FF1
   types, and it must not alter v1 FF1 behavior. Existing v1 types are not
   extended by new methods.

### 5.4 Deprecation policy

- **Module:** deprecations are announced in Go doc comments ("Deprecated:"),
  `README.md` or `docs/API.md`, and the release notes, at least one minor
  release before removal. Removal happens only in a major release. During v1,
  nothing in the frozen v1 surface is deprecated for removal.
- **CLI:** a flag or subcommand may be deprecated with a warning printed to
  stderr for at least one minor release before removal; removal occurs only in
  a major release. Old flag spellings remain accepted during the deprecation
  window.
- **What still works:** deprecated items must keep their behavior and data
  formats until removal; a deprecation notice is not permission to change
  semantics early.

## 6. NIST specification and security tracking

FF1 and its parameter policy are tied to external standards and to Go's
cryptographic implementation. Before **every minor release** (and whenever a
security advisory or NIST publication appears), the maintainer performs the
following review and records the outcome as a decision record (§8):

### 6.1 What to check

1. **SP 800-38G status.** Check the NIST CSRC page and announcements for a
   final SP 800-38G Rev.1 (or later revision) superseding the February 2025
   Second Public Draft; note whether FF1, FF3/FF3-1, the domain floor,
   forward-AES requirement, length bounds, or validation language changed.
   Also check for errata or updated test vectors (ACVP).
2. **Other NIST drafts and guidance.** Check for new drafts, public comments
   or NIST responses affecting format-preserving encryption, and any related
   special publications or migration guidance.
3. **FF1 cryptanalysis and security research.** Check for published attacks or
   practical weaknesses affecting FF1 (including small-domain, tweak-reuse,
   or implementation issues), and whether they change the library's security
   assumptions or the strict `radix^n >= 1,000,000` floor. Record relevant
   papers/advisories and whether they apply to the implemented profile.
4. **Go cryptography and standard-library updates.** Check Go release notes
   and security releases for changes to `crypto/aes`, `crypto/cipher`, the
   `crypto/internal/fips140` implementation, `math/big`, and relevant
   compilers/runtime behavior, especially changes in constant-time properties,
   minimum Go versions, or platform support.
5. **Advisories and vulnerability databases.** Check the Go vulnerability
   database, NIST NVD/CVE entries, and the repository's private security
   reports for anything affecting the library, its standard-library
   dependencies, or the CLI (including file handling and key-file parsing).
6. **Repository health.** Re-run the dependency and test hygiene checks from
   §4.3 as applicable, and confirm the Go support matrix in §3 still holds.

### 6.2 What to do with findings

- **Impact analysis first.** Determine whether the finding affects accepted
  inputs, outputs, error behavior, security properties, or only
  documentation. Write it down, including what is unaffected.
- **Independent review for behavior changes.** Any proposed change to the
  algorithm, parameters, validation rules, sentinel behavior, or security
  claims requires an independent review (separate from the author) and a
  decision record. Do not change the algorithm or parameter policy directly
  in a pull request without that analysis.
- **Do not silently change algorithm or parameters.** In particular, do not
  change the domain floor, CIPH_K direction, length bounds, validation order,
  or outputs in a patch or minor release based on a draft. If a final Rev.1
  or a security finding requires different accepted inputs or sentinel
  behavior, treat it as a compatibility event:
  - within v1, the strict default, existing outputs, and sentinel contracts
    stay as documented;
  - a stricter/looser or legacy mode, if ever added, must be separately
    designed, security-reviewed, documented as non-conformant/weaker where
    applicable, opt-in, additive, and must not weaken the default;
  - a breaking change requires a major version and migration guide.
- **Update records.** Update [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md),
  [COMPATIBILITY.md](COMPATIBILITY.md), [SECURITY.md](../SECURITY.md),
  [TEST_INVENTORY.md](TEST_INVENTORY.md) (vector provenance if vectors
  change), and the release notes. Test vectors are never modified or skipped
  silently; see [CONTRIBUTING.md](../CONTRIBUTING.md) §5.
- **Security reports** follow the private process in
  [SECURITY.md](../SECURITY.md) §15; do not open public issues for suspected
  vulnerabilities.

## 7. CLI behavior upgrades

The CLI is an optional distribution wrapper over the public library; its
contract and security model are in [CLI.md](CLI.md) and
[CLI_DESIGN.md](CLI_DESIGN.md).

### 7.1 Stable contract within a major version

- **Commands:** `encrypt`, `decrypt`, `keygen`, `version`, `help` (and root
  `--help`/`-h`, `--version`). No hidden commands.
- **Flags and defaults:** `--key-file`, `--alphabet`/`--alphabet-file`,
  `--tweak-hex` (default empty), `--input-file` (default stdin),
  `--output-file` (default stdout), `--force` (default off); `keygen --bits`
  and `--output-file`. Adding a flag is additive; changing a flag's meaning,
  required/optional status, or default is breaking.
- **Data formats:** input and alphabet files are raw bytes with no trimming,
  newline conversion, case folding, or Unicode normalization; stdout carries
  only the successful result with no added newline; diagnostics go to stderr.
- **Exit codes:** `0` success; `1` runtime/cryptographic/validation/I/O error;
  `2` invalid command/usage; `130` interrupted.
- **Key file format:** one hex-encoded AES key of 32, 48, or 64 hex digits
  (AES-128/192/256), optionally followed by at most one `\n` or `\r\n`, no
  other whitespace or prefixes. Files written by `fpe keygen` are lowercase
  hex plus one `\n` with mode 0600. Existing key files must remain readable
  across v1 releases.
- **Safety behaviors:** keys and plaintext are never accepted as command-line
  arguments or environment variables; output files are written atomically
  (temp file + rename, mode 0600) and refuse overwrite without `--force`;
  practical size limits (64 MiB input, 1 MiB alphabet file, 4 KiB key file)
  stay documented in [CLI.md](CLI.md) §10; errors never contain key, plaintext,
  ciphertext, or tweak material.

### 7.2 Upgrade procedure

1. **Design and review.** Classify the change (patch / minor additive /
   major breaking) using §5.2 and §7.1. Update [CLI.md](CLI.md) (the user
   contract) and [CLI_DESIGN.md](CLI_DESIGN.md) (design and test strategy)
   together with the code.
2. **Additive changes only in minor releases.** New flags or subcommands are
   additive and must not change existing behavior or stdout formats. A new
   flag must be rejected when combined ambiguously with existing flags.
3. **Keep the CLI a thin wrapper.** It must call only the public
   `github.com/FachengG/fpe/fpe` API, must not duplicate FF1 arithmetic,
   PRF/S/P/Q logic, validation order, or error mapping, and must not add
   cryptographic primitives. `cmd/fpe/main.go` remains process entry and
   exit-code mapping only.
4. **Tests and golden behavior.** Add tests for flag parsing, defaults, error
   classes and exit codes, key-file format/permissions, atomic output, and
   round-trips through the real library. For user-visible outputs that must
   not drift (version format, keygen message, stdout byte-for-byte behavior,
   exit codes), keep exact expected values in tests; extend the in-process
   CLI suite rather than adding subprocess-only checks. Run `go test -race
   ./cmd/... ./internal/...`.
5. **Release notes and docs.** State user-visible CLI changes and any new or
   deprecated flags in the release notes; update [CLI.md](CLI.md) in the same
   change. Release artifact naming, platform matrix, and CPU baseline are
   documented in [RELEASE.md](RELEASE.md) and must not change within a major
   version.
6. **Transition care.** Do not remove or repurpose an existing flag without a
   deprecation period (§5.4). Keep reading old key files and old flags. If a
   change could alter output bytes, default behavior, or exit codes, treat it
   as breaking and defer it to a major release. Patch releases may ship CLI
   fixes while the library API and outputs remain unchanged.
7. **Propagate library changes deliberately.** When the library adds
   functionality (for example a future FPE implementation), the CLI does not
   expose it automatically; a separate CLI design decision is required.

## 8. Decision-record template

Record every non-trivial maintenance decision (minimum-Go-version increase,
dependency addition/upgrade, spec/security response, API/CLI deprecation or
breaking change, or exception to policy) in the pull request description, the
release notes, or a dedicated Markdown file if the project later introduces a
decision-log directory. Use this template:

```markdown
# Decision: <short title>

- **ID / date:** <e.g. DR-2026-001> / <YYYY-MM-DD>
- **Status:** proposed | accepted | superseded | rejected
- **Owners / reviewers:** <names or roles; at least one independent reviewer for behavior changes>
- **Affected deliverables:** Go module | CLI | both | test-data only
- **Related issues / links:** <issues, advisories, NIST URLs, PRs, prior records>

## Context
<What changed or needs to change? What problem or trigger (NIST revision,
Go release, advisory, CI failure, user request) prompted this? Include dates
and source links for external facts.>

## Decision
<What is being done, precisely. Name versions, flags, sentinels, module paths,
Go minimum, dependency versions, and affected files/docs.>

## Alternatives considered
<Other options and why they were rejected (including "do nothing").>

## Compatibility and upgrade impact
<Breaking/non-breaking; SemVer release type (patch/minor/major); affected
consumers; migration steps; last release compatible with the prior minimum
Go version if applicable; CLI contract impact. Link updated COMPATIBILITY.md /
API.md / CLI.md text.>

## Security and specification impact
<NIST/FF1 status, advisory references, security properties affected or
explicitly unaffected, validation/output changes, independent review
outcome. State "none" if none.>

## Verification
<Commands and results: go test -count=1 ./..., go test -race ./..., go vet
./..., gofmt -l ., fuzz smoke, dependency/API-surface checks, API diff,
vulnerability scan, CI run links.>

## Rollback
<How to revert or disable, and any data/format consequences.>

## Follow-ups / open items
<Documentation/CI/SBOM/release-note updates still to do; review date for the
next scheduled check.>
```

Decisions that change the public API, validation, outputs, or security
claims must be reviewed independently and linked from the release notes.
Routine status checks ("no change needed") may be recorded concisely in the
release checklist or release notes, but must still state what was checked and
when.

## 9. Release checklists (summary)

### 9.1 Patch release

1. Confirm the change is backward-compatible (no API/semantic/output/CLI
   contract changes); add a regression test.
2. Full tests, race, vet, gofmt, benchmarks/fuzz smoke as appropriate; CI
   green on the Go 1.26/1.27 matrix.
3. Update affected docs and release notes; no minimum-Go or dependency changes.
4. Follow the release steps in [RELEASE.md](RELEASE.md) §9.

### 9.2 Minor release

1. Complete the NIST/security check (§6) and record the decision (§8);
   update [COMPATIBILITY.md](COMPATIBILITY.md) / [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md)
   if the status changed.
2. Review exported API surface (`go doc -all ./fpe` diff,
   `TestV3ExportedSurface`, examples); confirm additions only.
3. If raising the minimum Go version, complete §3.2 including the
   prior-minimum last-compatible-release note.
4. If any dependency is involved, complete §4.3 and update the SBOM/release
   workflow.
5. Update [API.md](API.md), [ARCHITECTURE.md](ARCHITECTURE.md),
   [COMPATIBILITY.md](COMPATIBILITY.md), [CLI.md](CLI.md) (if changed),
   [TEST_INVENTORY.md](TEST_INVENTORY.md) (if vectors changed), notices, and
   release notes.
6. Run the full matrix, then release per [RELEASE.md](RELEASE.md) §9, stating
   the minimum Go version, supported platforms, and compatibility notes.

### 9.3 Major release

1. Define the breaking changes, the new `/vN` module path, and the migration
   guide; update all normative docs and the compatibility matrix.
2. Provide a deprecation bridge in the prior major line (at least one minor
   release where feasible).
3. Record the decision (§8), complete the security/spec review (§6), and
   release the new major version separately from the old line.

## 10. Related documents

- [COMPATIBILITY.md](COMPATIBILITY.md) — specification compatibility, 2016 vs
  Rev.1 comparison, interoperability, migration, and full versioning policy
- [RELEASE.md](RELEASE.md) — release engineering, artifacts, verification, and
  binary compatibility
- [API.md](API.md) — normative v1 public API, validation order, and contracts
- [ARCHITECTURE.md](ARCHITECTURE.md) — architecture, algorithm core, and test
  design
- [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md) — SP 800-38G (2016) vs Rev.1 2PD
  compliance profile
- [SECURITY.md](../SECURITY.md) — threat model, security properties, and private
  vulnerability reporting
- [CLI.md](CLI.md) and [CLI_DESIGN.md](CLI_DESIGN.md) — CLI contract and design
- [CONTRIBUTING.md](../CONTRIBUTING.md) — contribution, test, and review rules
- [TEST_INVENTORY.md](TEST_INVENTORY.md) and
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — vector provenance,
  licenses, and notices
