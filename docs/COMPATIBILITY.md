# Compatibility, Interoperability, and Versioning

Status: v1, 2026-12-27. Applies to the Go module `github.com/FachengG/fpe`
(package `fpe` in directory `fpe/`, import path
`github.com/FachengG/fpe/fpe`), the `cmd/fpe` CLI, v1 FF1 implementation.
License: Apache License 2.0 (see `LICENSE`).

This document compares the two relevant NIST documents—SP 800-38G (2016)
and SP 800-38G Rev.1 Second Public Draft (February 2025)—describes what the
strict `fpe` v1 profile accepts and rejects, records interoperability notes
for other FF1 implementations, gives migration guidance for 2016-small-domain
data, and states the versioning policy. Normative API details are in
[API.md](API.md); the full compliance matrix is in
[SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md).

## 1. Specification status and differences

| Document | Date | Status |
|---|---|---|
| [NIST SP 800-38G](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38G.pdf) | March 2016 (updated 2016-08-04, page i) | Final |
| NIST SP 800-38G Rev.1 Initial Public Draft | 2019 | Obsoleted on 2025-02-03 by the Second Public Draft; not used |
| [NIST SP 800-38G Rev.1 Second Public Draft](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38Gr1.2pd.pdf) | February 2025 | Public draft (**not final**; no final Rev.1 was published on the NIST CSRC site as of 2026-12-27) |

The FF1 encryption and decryption **transform is unchanged** between SP
800-38G (2016) (Algorithms 7–8) and the Rev.1 2PD (Algorithms 5–6). Parameters
and validation requirements differ:

| Topic | SP 800-38G (2016) | Rev.1 2PD (February 2025) | `fpe` v1 |
|---|---|---|---|
| Modes specified | FF1 and FF3 | FF1 only (FF3 removed; FF3-1 existed only in the 2019 IPD) | FF1 only; no FF3/FF3-1/FF2 |
| Domain floor | `radix^minlen >= 100` required; `>= 1,000,000` suggested (App. A) | `radix^minlen >= 1,000,000` required (App. A.2, App. G) | **Strict floor only:** `radix^n >= 1,000,000` on every call; no legacy switch |
| `CIPH_K` direction | Forward **or** inverse AES as the designated block cipher (§4.3) | Forward AES only (§3.2, App. G) | Forward AES only (`aes.Block.Encrypt`); no inverse AES, no injectable cipher |
| Floating point | Not prohibited; `LOG` formula for `b` | Prohibited: no floating-point representations or arithmetic (§5) | No floating point anywhere; exact integer `BITLEN(radix^v - 1)` form |
| Invalid input handling | "Outside the scope of this Recommendation" (§5) | "Shall only accept inputs that are formatted correctly" (§4) | Strict validation, 11 wrapped sentinels, fixed validation order, no panics |
| Radix | `2..65536` | `2..65536` | `2..65536` |
| Key | AES-128/192/256 | AES-128/192/256 | 16, 24, or 32 bytes |
| Length bounds | `2 <= minlen <= maxlen < 2^32` | Same | `2 <= n <= 2^32 - 1` (fixed) |
| Tweak | `0 <= t <= maxTlen`, optional/empty allowed | Same | `0 <= t <= 2^32 - 1` bytes, per call; `nil` == empty |
| Rounds, split, `P`, `Q`, PRF, `S` expansion | 10 rounds; same definitions | Same definitions | Same |
| Output for identical valid input | FF1 result | Identical FF1 result | Identical FF1 result |

**Draft caveat.** Rev.1 2PD is a draft. If the final Rev.1 changes the domain
floor, key/AES requirements, or validation wording, this document and
[SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md) must be re-checked and re-diffed, and
any behavioral change handled under the versioning policy in section 7.

## 2. Output equivalence for identical valid inputs

For the same:

- AES key bytes (16, 24, or 32),
- radix (or alphabet in the same order) and input numerals/runes/bytes,
- tweak bytes,
- input that satisfies the strict floor `radix^n >= 1,000,000`,

the ciphertext produced by `fpe` is **identical** to the 2016 FF1 transform
and to any conforming 2016 or Rev.1 implementation that uses forward AES and
exact integer arithmetic. There is no output-level conflict between 2016 and
Rev.1 FF1 for accepted inputs.

The only source-level differences are policy and representation choices:

- inputs in `[100, 1,000,000)` domains are accepted by 2016 and rejected by
  `fpe` (`ErrDomainTooSmall`);
- implementations that designated inverse AES as `CIPH_K` in 2016 mode
  produce different outputs and are not interoperable;
- floating-point `b` computations are mathematically equivalent to the exact
  integer form but may round differently at some boundaries in a buggy or
  edge-case implementation; `fpe` always uses the exact integer form;
- numeral/tweak encoding must match exactly: most-significant symbol first,
  big-endian value encoding, raw tweak bytes, alphabet order defining symbol
  values.

## 3. Strict profile: what is accepted and what is rejected

`fpe` v1 implements only the stricter Rev.1 2PD parameter policy. It accepts
every input that satisfies the strict floor and rejects legacy 2016-only
small domains.

### 3.1 Minimum message lengths

Smallest `n` such that `radix^n >= 1,000,000` (with `n >= 2`):

| Radix | 2 | 3 | 8 | 10 | 16 | 26 | 36 | 62 | 256 | 1000 | 65536 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Strict minimum `n` | 20 | 13 | 7 | 6 | 5 | 5 | 4 | 4 | 3 | 2 | 2 |
| 2016 minimum `n` (floor 100) | 7 | 5 | 3 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |

### 3.2 Examples of rejected 2016-valid parameters

All of the following pass the 2016 floor (`radix^n >= 100`) but fail the
strict floor. With valid symbols, length and tweak checks pass, so both
`Encrypt` and `Decrypt` return `ErrDomainTooSmall`:

- radix 10, `n = 2..5` (`10^5 = 100,000 < 1,000,000`); `n = 6` accepted;
- radix 2, `n = 7..19`; `n = 20` accepted;
- radix 16, `n = 2..4`; radix 26, `n = 2..4`; `n = 5` accepted;
- radix 36/62, `n = 2..3`; `n = 4` accepted;
- radix 256 (`ByteCipher`), `n = 2` (`256^2 = 65,536`); `n = 3` accepted;
- radix 9, `n = 3` (`9^3 = 729`);
- radix 2, `n = 8` (`2^8 = 256`).

(Inputs below the 2016 floor as well—for example radix 4 with `n = 3`
(`4^3 = 64`), or radix 2 with `n = 1`—are rejected by `fpe` with
`ErrDomainTooSmall` or `ErrInputTooShort` as appropriate, following the same
strict validation order.)

`n = 0` and `n = 1` are not valid under either document's FF1 length bounds
(`n >= 2` is required). Under v1's fixed validation order, they return
`ErrInputTooShort` before any domain check, never `ErrDomainTooSmall`.

Other rejection behavior:

- radix outside `[2, 65536]` → `ErrInvalidRadix` at `NewCipher`;
- key length other than 16/24/32 bytes → `ErrInvalidKeySize`;
- invalid alphabet (bad UTF-8, duplicate runes, rune count outside
  `[2, 65536]`) → `ErrInvalidAlphabet`;
- invalid UTF-8 input → `ErrInvalidUTF8` (checked after length/tweak and
  before alphabet membership);
- symbol outside `[0, radix-1]` (`Cipher`) or not in alphabet (`StringCipher`)
  → `ErrSymbolOutOfRange` / `ErrSymbolNotInAlphabet`;
- tweak length above `2^32 - 1` → `ErrTweakTooLong`;
- input length above `2^32 - 1` → `ErrInputTooLong`;
- nil or zero-value receiver → `ErrUninitializedCipher`.

There is no silent fallback or retry under the 2016 floor, and error returns
never include a partial result.

### 3.3 How the vendored vectors behave under the strict profile

The test-vector suites contain cases that are valid only under 2016 rules.
They are executed through the strict public API as expected rejections; none
is silently skipped or run in a legacy mode.

| Vector group | Count | Behavior under `fpe` v1 |
|---|---:|---|
| Wycheproof `valid` with `radix^n >= 1,000,000` | 49,102 | Ciphertext/plaintext verified in both directions |
| Wycheproof `valid`, `SmallMessageSize` (2016-valid, strict-invalid; all `n >= 2`) | 138 | Both `Encrypt` and `Decrypt` return `ErrDomainTooSmall`; recorded `ct`/message are not used as KAT outputs |
| Wycheproof `invalid` representable cases | 5,819 | 110 `InvalidKeySize` → `ErrInvalidKeySize`; 132 `InvalidMessageSize` (n=0/1) → `ErrInputTooShort`; 5,577 `InvalidPlaintext` → `ErrSymbolNotInAlphabet` (string files, 3,510) or `ErrSymbolOutOfRange` (list files, 2,067) |
| Wycheproof `invalid` digits `-1` or `65536` | 2,187 | Not representable in `[]uint16`; rejected and tallied at the JSON/type boundary (never passed to the cipher, never silently dropped) |
| Third-party `match`/`roundtrip` | 63 | Outputs verified / round-trip verified |
| Third-party error vectors with `n >= 2`: `bc/testFF1Bounds/ABCDEFGHI`, `bc/testFF1Bounds/ABCD`, `capitalone/TestIssue14` | 3 | `ErrDomainTooSmall` |
| Third-party `bc/testFF1/too-short` (`n = 1`) | 1 | `ErrInputTooShort` (length precedes domain) |
| Third-party out-of-radix vectors (`bc/testFF1w/out-of-radix`, `bc/testFF1/outside-radix`) | 2 | `ErrSymbolOutOfRange` |
| ACVP AES-FF1 | 750 | All satisfy the strict floor; both directions verified |
| NIST sample vectors | 9 | All satisfy the strict floor; encrypt and decrypt verified |
| Differential vectors (Rust `fpe` 0.6.1, Bouncy Castle 1.86) | 1,480 | All satisfy the strict floor; outputs verified |

The 138 Wycheproof `SmallMessageSize` cases are valid under 2016 because
`radix^n >= 100`, but below the Rev.1 2PD floor: radix 10 `n = 2..5` (12 cases),
radix 16 and 26 `n = 2..4` (9 each), radix 32/36/45/62/64/85 `n = 2..3`
(6 each), radix 255 and 256 `n = 2` (3 each). See [TEST_INVENTORY.md](TEST_INVENTORY.md)
for the per-file breakdown.

The 2,187 unrepresentable Wycheproof cases contain digit values `-1` or
`65536`, outside the `uint16` numeral type and outside their stated radix;
they are counted separately and checked at the type boundary rather than
being dropped.

## 4. Forward-AES requirement

- SP 800-38G (2016) allowed an implementation to designate either forward AES
  encryption or inverse AES decryption as `CIPH_K`.
- Rev.1 2PD requires forward AES only for FF1.
- `fpe` uses only `crypto/aes` forward encryption (`aes.Block.Encrypt`) for
  every FF1 block operation (CBC-MAC PRF and `S` expansion). There is no
  inverse-AES code path and no way to inject a different block cipher.
- Consequence for interoperability: an implementation configured with inverse
  AES as `CIPH_K` is **not** interoperable with `fpe` and no longer conforms
  to Rev.1. `fpe` has no option to switch directions.

## 5. Interoperability with other implementations

The FF1 transform is standardized and deterministic, so implementations that
follow the transform with the same key, radix/alphabet, tweak, and input
encoding produce identical outputs for parameters that pass their respective
validation rules. The notes below record known behavioral and API
differences observed during research (as of 2026-12-27); they are not
endorsements and `fpe` contains no implementation code from these projects.

| Implementation | Language | Radix / API | Domain policy | Concurrency | Interoperability notes |
|---|---|---|---|---|---|
| `capitalone/fpe` (archived) | Go | `Cipher` with `[]uint16` and radix up to `big.MaxBase` (62) | 2016 floor `feistelMin = 100` | Shared mutable CBC state; not safe for concurrent use | Implements the same FF1 transform for radix `2..62`; cannot represent radix `> 62`; accepts legacy small domains that `fpe` rejects; FF3 also implemented upstream |
| `Tensai75/go-fpe-bytes` (fork lineage) | Go | Byte-only API over an ordered `[]byte` alphabet, radix `2..256` | Inherits legacy floor; missing `n >= 2` check lets radix `>= 100` accept 1-byte messages | Shared mutable CBC state; not safe for concurrent use | Byte-oriented API with implicit identity byte mapping; **do not** rely on it for validation or concurrency; `fpe` enforces `n >= 2` and the strict floor |
| `joshuajorel/scrambler` | Go | `[]uint16` and alphabet/string APIs | Strict `radix^n >= 1,000,000` only | Not a runtime dependency here; source of derived vector data | Same strict policy; outputs match the strict profile; `fpe` used its Apache-2.0 derived test vectors only (no Go code) |
| Bouncy Castle (`bcprov-jdk18on` 1.86) | Java | FF1/FF3 API, radix up to 65536 nominally | 2016-era rules | Independent | **Radix-65536 bug:** `calculateP_FF1` hardcodes `P[3] = 0`, encoding radix 65536 as `00 00 00`; differential vectors exclude radix 65536 (recorded case: BC output `[6653, 42184]` vs correct `[18476, 48157]`). Matches `fpe` for strict-valid radices `2..65535` |
| Rust `fpe` 0.6.1 (`str4d/fpe`) | Rust | `[]u16` numerals, radix `2..65536` | Its own validation; differential inputs satisfy strict floor | Independent (stateless API) | **Floating-point `b` risk:** computes `b` with a floating-point `LOG` formula; mathematically equal to the integer `BITLEN` form but rounding can differ at boundaries. The 846 differential vectors recorded `skipped_float_b_mismatch: 0`; `fpe` uses exact integer arithmetic |
| `ubiqsecurity/ubiq-fpe-go` | Go | Radix/alphabet API | Source of 23 third-party vectors | n/a | Its 23 known-answer vectors match `fpe` and are vendored in `fpe/testdata/thirdparty/` |

### 5.1 Practical interop checklist

When exchanging ciphertexts with another implementation:

1. Use the same AES key bytes (16, 24, or 32 bytes), not a hex/Base64 string
   unless both sides decode identically.
2. Use the same radix, and for string APIs the **exact same alphabet in the
   same order**. Alphabet index defines symbol value; case, Unicode
   normalization, and symbol ordering are not implied.
3. Use the same tweak bytes. `nil` and empty are equivalent (zero-length
   tweak); there is no padding or alignment. Do not compare a hex-encoded
   tweak with its raw bytes.
4. Use the same numeral encoding: most-significant symbol first, big-endian
   value encoding, leading zeros significant and preserved.
5. Ensure all inputs satisfy the strict floor `radix^n >= 1,000,000`; the
   other implementation may accept smaller domains that `fpe` rejects.
6. Ensure the other implementation uses forward AES only and exact integer
   arithmetic; check for known implementation bugs (for example, radix-65536
   P-block encoding in Bouncy Castle 1.86 or floating-point rounding in
   Rust `fpe`).
7. For `StringCipher`, remember output preserves rune count, not UTF-8 byte
   length; byte-oriented implementations may differ in character encoding.

The vendored differential and third-party vectors (1,480 + 69 cases) provide
ready-made cross-checks for valid strict inputs.

## 6. Migration guidance from 2016 small domains

There is no way in v1 to encrypt or decrypt inputs whose domain satisfies
only the 2016 floor (`100 <= radix^n < 1,000,000`). `fpe` rejects them with
`ErrDomainTooSmall` and never falls back to a weaker mode.

If you are migrating from a 2016 implementation or have existing ciphertexts:

1. **Inventory domains.** For every format you encrypt, compute `radix^n`:
   radix 10 with 2–5 digits, radix 36 with 2–3 characters, radix 256 with 2
   bytes, binary identifiers shorter than 20 bits, etc., are all below the
   strict floor.
2. **Inputs with `radix^n >= 1,000,000`** are fully interoperable: `fpe` can
   decrypt ciphertexts produced by a conforming 2016 open-AES implementation
   and produce identical ciphertexts, provided key, radix/alphabet order,
   tweak bytes, and encoding match. Test with a sample before switching.
3. **Inputs with `100 <= radix^n < 1,000,000` cannot be migrated in place at
   the same format.** Options:
   - **Change the format to a strict-valid one** (for example, radix 10 with at
     least 6 digits, radix 36 with at least 4 characters, radix 256 with at
     least 3 bytes). This requires a data-model change and re-encryption of
     existing data; the new ciphertexts are not interchangeable with legacy
     ciphertexts.
   - **Keep the legacy system isolated** for old values while using `fpe` for
     new values that satisfy the strict floor, with a clear migration plan.
     Do not route small-domain inputs to `fpe` expecting success.
   - **If legacy decryption is unavoidable**, retain a separately reviewed,
     explicitly isolated legacy component or consult NIST guidance on small
     domains (Rev.1 App. A.2). `fpe` v1 is not that component.
4. **Do not add hidden fallbacks.** Any future legacy mode in `fpe` would
   require a separate design and security review, would be explicitly
   documented as non-conformant to Rev.1 2PD and security-weaker, and would
   not change the strict default (see sections 7 and
   [SECURITY.md](../SECURITY.md)).
5. **Pitfalls when switching implementations:** alphabet ordering and case,
   Unicode normalization/folding (the library applies none), tweak encoding
   (raw bytes vs hex/string), byte order of numerals, leading-zero handling,
   and any implicit padding. Differentially test before migrating data.

For data already encrypted under a legacy 2016 small domain, re-encrypting
requires a format that can accommodate at least 1,000,000 values; if the
business format cannot expand, FPE under the strict floor cannot represent
that data.

## 7. Versioning and breaking-change policy

### 7.1 API stability (v1)

- The exported identifiers in [API.md](API.md) §2 — `Cipher`,
  `StringCipher`, `ByteCipher`, the three constructors, the six methods, and
  the 11 sentinel errors — their signatures, sentinel identities, fixed
  sentinel message texts, and documented behavior are **frozen for v1**.
- Backward-compatible bug fixes are allowed only when they preserve outputs
  for valid SP 800-38G inputs and all documented error outcomes.
- There are no silent output changes: for a fixed key, radix/alphabet, tweak,
  and input, output is fixed by SP 800-38G and must remain identical across
  v1 releases. Optimizations must be output-identical.
- The 11 sentinels remain matchable with `errors.Is` throughout v1. Wrapped
  detail text is not frozen, but never includes key, tweak, plaintext,
  ciphertext, symbol, or alphabet material.
- Removing or changing any existing exported identifier, signature, sentinel
  identity, or documented contract requires a new major version.

### 7.2 Additive changes and future implementations

- `fpe` is an umbrella FPE library. Future FPE implementations (for example,
  other modes) may be added later as **new concrete types and files** in
  package `fpe`, in a minor release, after design review.
- Additions must not alter the v1 FF1 types, methods, sentinels, or behavior,
  and v1 pre-builds no interfaces or abstraction points for them.
- Any legacy 2016 compatibility mode would require separate design and
  security review, must be documented as non-conformant to Rev.1 2PD and
  security-weaker, must be opt-in and additive, and must not weaken the strict
  default.
- New sentinel errors, if needed for future implementations, would be
  additive; existing sentinels are not redefined.

### 7.3 Go version policy

- Minimum supported Go version: **Go 1.26.0**. `go.mod` declares
  `go 1.26.0` and no `toolchain` directive.
- Primary development uses the latest Go 1.27 patch release. CI tests the
  latest patch release of Go 1.26 and the latest patch release of Go 1.27 on
  Linux, macOS, and Windows. Before publishing, the release workflow re-runs
  the pre-release gate on Go 1.26.x and 1.27.x (formatting, vet, go.mod/zero-
  dependency policy, unit tests, race tests, and fuzz smoke).
- Library code avoids language and standard-library features introduced after
  Go 1.26.
- A future increase in the minimum Go version requires a security or
  maintenance justification, a check of the Go release/support policy, and
  documented compatibility impact. It lands only in a **minor** release,
  never a patch release.

### 7.4 Dependencies and specification changes

- Runtime dependencies are the Go standard library only; no third-party
  modules, no CGO, no assembly, no build tags. CI verifies this.
- If NIST publishes a final Rev.1 with different requirements, the strict
  profile and vector expectations are re-reviewed. Any resulting behavior
  change follows this versioning policy (and cannot silently change v1
  outputs).

### 7.5 Security patch handling

- Security fixes are released as patch releases (`v1.x.y`) when they can be
  made without breaking the v1 API, documented error behavior, or ciphertext
  outputs for valid inputs. They do not wait for a feature release.
- A fix that would change ciphertext outputs, accepted inputs, sentinel
  behavior, or the public API is a compatibility-breaking event: it follows
  the major-version policy above and must be called out prominently in
  [CHANGELOG.md](../CHANGELOG.md), in release notes, and in advisory text,
  with migration guidance in [UPGRADE.md](UPGRADE.md). Outputs for valid
  inputs are never changed silently in a patch release.
- Report suspected vulnerabilities privately as described in
  [SECURITY.md](../SECURITY.md); do not open a public issue, pull request, or
  discussion for a security vulnerability.
- Security-patch releases use the same release workflow gate, checksums,
  SBOM, and build provenance attestations as any other release (see
  [RELEASE.md](RELEASE.md)).
- The zero third-party dependency policy is part of the security posture. Go
  toolchain patch updates are exercised by the `1.26.x`/`1.27.x` CI matrix
  and the release build; pinned GitHub Actions are updated only after review
  (see [RELEASE.md](RELEASE.md) §4).

## 8. Two deliverables with separate compatibility policies

The project is released as **two deliverables** with separate compatibility
policies, versioned together at repository tags `vX.Y.Z`. The **Go module is
the primary product**; the CLI binary is an optional distribution interface.
Engineering details and verification commands are in [RELEASE.md](RELEASE.md);
the CLI contract is in [CLI.md](CLI.md) and [CLI_DESIGN.md](CLI_DESIGN.md).

No tagged release has been published as of 2026-12-27; the version number for
the first release is a maintainer decision. User-visible changes are recorded
in [CHANGELOG.md](../CHANGELOG.md). Releases are published by the
tag-triggered GitHub Actions workflow in `.github/workflows/release.yml`,
gated on the pre-release test matrix and, when configured, approval of the
`release` GitHub environment. Tag signing and tag protection are
repository/maintainer settings that the workflow does not verify; the
workflow validates the tag name format only (see [RELEASE.md](RELEASE.md) §4
and §9).

### 8.1 Go module (primary): `github.com/FachengG/fpe/fpe`

- **Semantic versioning for the module.** Releases follow `v1.x.y`. Any
  breaking API change requires a new major version under Go module rules
  (including a new major module path such as `.../v2`).
- **Stable public API surface within v1:** `Cipher`, `StringCipher`,
  `ByteCipher`, their constructors and `Encrypt`/`Decrypt` method signatures,
  the 11 sentinel identities and fixed `fpe:` texts, and `errors.Is` behavior.
- **Additions vs. breaking changes:** adding exported identifiers is a minor
  change; removing or changing an exported identifier, a signature, or
  sentinel semantics is breaking and requires a major version.
- **Algorithm and ciphertext compatibility:** FF1 outputs for identical key,
  radix/alphabet, tweak, and input remain stable across v1. The strict
  validation profile is tied to SP 800-38G Rev.1 Second Public Draft
  (February 2025): it will be re-evaluated carefully if NIST publishes a
  final Rev.1, and any change in accepted inputs or sentinel behavior is
  treated as a breaking/compatibility event.
- **Minimum Go version:** Go 1.26.0 for v1. The minimum is raised only in a
  minor release, with a documented security/maintenance justification and
  compatibility impact (consumers using older Go can stay on the prior
  minor). Never raised in a patch release. CI tests the latest Go 1.26 and
  Go 1.27 patch releases.
- **Deprecation policy:** deprecations are announced at least one minor
  release before removal; removal occurs only in a major release.
- **Never silently weaken validation:** the strict domain floor and
  validation rules are never relaxed or bypassed in a patch or minor release.
- **Dependencies:** Go standard library only; no CGO, assembly, or build tags.
- **Changelog and compatibility disclosure:** user-visible changes are
  recorded in [CHANGELOG.md](../CHANGELOG.md). Algorithm, ciphertext, or
  validation-profile changes must be highlighted prominently and are handled
  under the breaking-change policy above.
- **Security patches:** handled as described in §7.5.

### 8.2 CLI binary (optional): `cmd/fpe` → `fpe`

- **Versioned with the repository tag** `vX.Y.Z`. The release build injects
  `main.version` (tag), `main.commit` (commit SHA), and `main.built` (UTC
  build timestamp) via ldflags; `fpe version` prints version, commit, build
  timestamp, Go runtime, OS, and architecture. Development builds tolerate
  the defaults (`version = "dev"`, `commit = "unknown"`, `built = "unknown"`).
- **Stable CLI contract within a major version:** subcommand names
  (`encrypt`, `decrypt`, `keygen`, `version`, `help`), flag names and
  semantics, stdin/stdout data formats, and exit-code meanings (`0` success,
  `1` runtime/cryptographic/IO/validation error, `2` invalid command/usage,
  `130` interrupted).
- **Additions vs. breaking changes:** additive flags/subcommands are minor.
  Changing a flag's meaning, the default I/O format, or exit-code meanings is
  breaking. Human-readable stderr messages may change; machine-consumable
  stdout and raw binary output must remain stable.
- **Release assets and platforms:** the artifact naming matrix
  (`fpe_<version>_<os>_<arch>.tar.gz`/`.zip`,
  `fpe_<version>_checksums.txt`, `fpe_<version>_sbom.cdx.json`) and the
  documented platform/CPU set are stable. Supported targets: Linux
  amd64/arm64, macOS (darwin) amd64/arm64, Windows amd64/arm64, built pure Go
  with `CGO_ENABLED=0`, `GOAMD64=v1` (amd64), and `GOARM64=v8.0` (arm64).
- **Deprecation:** old flags may be deprecated with a warning for at least
  one minor release before removal.
- **Release notes:** state supported platforms and that binaries are static
  pure-Go builds requiring no Go runtime on the target machine. The Go
  version used to build a binary is not the minimum Go version required on
  the target.
- **Release process and verification:** releases are published by the
  tag-triggered workflow gated on the pre-release test matrix and `release`
  environment approval. Published artifacts are covered by SHA-256 checksums
  and GitHub build provenance attestations (SLSA provenance predicate via
  GitHub artifact attestations; this is not a claim of a certified SLSA
  level). Tag signing and tag protection are repository settings not
  verified by the workflow; see [RELEASE.md](RELEASE.md) §4–§6.
- **Independent patch releases:** patch tags may ship CLI fixes while the
  library API stays unchanged. The CLI depends only on the public library API
  and must not duplicate FF1 cryptographic logic.

### 8.3 Binary compatibility caveats

- Release binaries do **not** require Go to be installed.
- Users must select the archive matching their OS and architecture.
- No per-Go-version binaries are published; one binary is provided per
  OS/architecture, and the Go toolchain used to build it is shown
  informationally in `fpe version`.
- Binary releases do **not** make the Go library importable from older Go
  toolchains; source compatibility is governed by the module's `go`
  directive and Go version policy (Go 1.26.0 for v1).
- Runtime compatibility depends on the target operating system and ABI, not
  on the Go version installed on the target machine.
- Do not advertise Go 1.20 (or any older) source compatibility merely because
  a binary builds or runs on an older system.
- Container images are not mandatory for the first release; they may be
  considered after the CLI interface stabilizes.

## 9. Related documents

- [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md) — compliance matrix and selected
  validation rules
- [API.md](API.md) — normative v1 API, validation order, and
  contracts
- [SECURITY.md](../SECURITY.md) — threat model, domain-size rationale, and
  security properties
- [RELEASE.md](RELEASE.md) — release engineering, artifact naming, binary
  distribution, verification, and binary compatibility
- [CHANGELOG.md](../CHANGELOG.md) — release notes and compatibility highlights
- [UPGRADE.md](UPGRADE.md) — migration and upgrade guidance (including 2016
  small-domain migration)
- [CLI.md](CLI.md) and [CLI_DESIGN.md](CLI_DESIGN.md) — CLI usage, flags,
  formats, exit codes, and design
- [TEST_INVENTORY.md](TEST_INVENTORY.md) — vendor provenance, counts, and
  exclusions
- [ARCHITECTURE.md](ARCHITECTURE.md) — architecture and algorithm core
- [CONTRIBUTING.md](../CONTRIBUTING.md) — contribution and review rules
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — third-party notices
  and licenses
