# Specification Compliance

The `fpe` package (module `github.com/FachengG/fpe`, package directory `fpe/`,
import path `github.com/FachengG/fpe/fpe`) is
the umbrella Go format-preserving-encryption library. **v1 implements FF1**
as specified in NIST SP 800-38G; FF1 is the current and primary implementation.
Future FPE implementations (for example, other modes) may be added later to
package `fpe` as new concrete types/files. Two documents are relevant:

| Document | Date | Status |
|---|---|---|
| [NIST SP 800-38G](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38G.pdf) | March 2016 (updated 2016-08-04, page i) | Final |
| [NIST SP 800-38G Rev.1 Second Public Draft](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38Gr1.2pd.pdf) | February 2025 | Public draft (not final) |

The Rev.1 Initial Public Draft (2019) specified FF1 and FF3-1 and was
obsoleted on 2025-02-03 by the Second Public Draft (2PD). As of 2026-12-27 no
final Rev.1 publication exists on the NIST CSRC site. If NIST publishes a
final revision, this document must be re-checked and re-diffed before any
conformance claim is updated.

The FF1 encryption/decryption transform is **unchanged** between the two
documents: for identical valid parameters and inputs both produce the same
output. The differences are parameter and implementation requirements, listed
below.

The v1 public API (see `docs/API.md`) implements the stricter Rev.1 2PD
validation policy only. There is no legacy 2016 mode, option, or compatibility
switch in v1.

## Compliance matrix

Legend: **Same** = identical requirement; **Stricter subset** = Rev.1 restricts
what 2016 allowed, without contradiction; **Different choice** = 2016 offered
an option Rev.1 removes; **2016-only** = removed in Rev.1.

| Topic | SP 800-38G (2016) | Rev.1 2PD (2025) | Relation | Selected behavior (v1) |
|---|---|---|---|---|
| Modes | FF1 (Alg 7–8) and FF3 (Alg 9–10), §5.1–5.2 | FF1 only (Alg 5–6), §4; §1, App. G | 2016-only FF3 | v1 implements FF1 only; no FF3/FF3-1/FF2 code or API now. |
| Radix | `radix ∈ [2 .. 2^16]`, §5.1 | Same, §4 | Same | Accept 2..65536 inclusive. No FF2/FF3. |
| Minimum domain | `radix^minlen ≥ 100` required, §5.1; `≥ 1,000,000` only "suggested rather than required", App. A | `radix^minlen ≥ 1,000,000` required, §4; App. A.2, App. G | Stricter subset | Strict only: `radix^n ≥ 1,000,000` for every call. No legacy/2016 option in v1. |
| Length bounds | `2 ≤ minlen ≤ maxlen < 2^32`, §5.1 | Same, §4 | Same | Enforce `2 ≤ n < 2^32` (fixed `maxLen = 2^32 − 1`); no configurable minlen/maxlen (the effective minimum per radix is the strict domain minimum). Callers impose practical resource limits. |
| Upper bound on `radix^maxlen` | None for FF1 (only FF3 had a `2^96` limit) | None | Same | No `radix^maxlen` cap. |
| Tweak | Optional, may be empty (`t = 0`); `t ∈ [0 .. maxTlen]` (§5.1) | Same (§4) | Same | Empty allowed; any length `0 ≤ t ≤ 2^32 − 1` (fixed `maxTlen = 2^32 − 1`); `nil` and empty tweak equivalent; no 16-byte alignment requirement. |
| Invalid input handling | "outside the scope of this Recommendation", §5 | "shall only accept inputs that are formatted correctly", §4 | Stricter subset | Strict validation, 11 sentinel errors (`errors.Is`), no panics on caller input (unexported defensive invariant guards are unreachable), no silent truncation, no legacy fallback. |
| Block cipher / keys | AES-128/192/256 only, §4.3 | Same, §3.2 | Same | Accept 16, 24, or 32-byte keys. AES-192 is **not** excluded. |
| `CIPH_K` direction | Forward **or** inverse AES as designated function, §4.3 | Forward AES only, §3.2, App. G | Different choice | Forward AES only (`aes.Block.Encrypt`). No inverse AES path and no injectable block cipher. |
| Rounds / split | 10 rounds; `u = ⌊n/2⌋`, `v = n − u`; `A = X[1..u]`, `B = X[u+1..n]`, §4.5, Alg 7–8 | Same, §3.4, Alg 5–6 | Same | 10 rounds, i = 0..9 encrypt / 9..0 decrypt. |
| P block | `[1]1 ‖ [2]1 ‖ [1]1 ‖ [radix]3 ‖ [10]1 ‖ [u mod 256]1 ‖ [n]4 ‖ [t]4`, Alg 7 | Same, Alg 5 | Same | 16 bytes; `[10]1 = 0x0A`, big-endian; full 3-byte radix field. |
| Q block | `T ‖ [0]^((−t−b−1) mod 16) ‖ [i]1 ‖ [NUM_radix(B)]b` (encrypt; A for decrypt) | Same | Same | Zero bytes in padding; big-endian value encoding. |
| `b`, `d` | `b = ⌈⌈v·LOG(radix)⌉/8⌉`, `d = 4⌈b/4⌉ + 4` | `b = ⌈BITLEN(radix^v − 1)/8⌉`, same `d` | Same value; integer form | `b = (bitlen(radix^v − 1) + 7) / 8`, `d = 4·((b+3)/4) + 4`, exact integers only. |
| PRF | AES CBC-MAC, zero IV, forward blocks, Alg 6 | Same, Alg 4 | Same | `Y = 0^16; Y = AES(Y ⊕ Xj)` per 16-byte block. |
| S expansion | First `d` bytes of `R ‖ AES(R⊕[1]16) ‖ AES(R⊕[2]16) ‖ …`, Alg 7 | Same | Same | Forward AES only; 16-byte big-endian block counters. |
| Round combine | `y = NUM(S)`, `m = u` (even i) / `v` (odd i), modular add/sub mod `radix^m`, `STR` | Same | Same | Big integers; nonnegative remainder. |
| Numeral/byte order | Most-significant numeral first; `[x]s` big-endian, §4.1–4.2 | Same, §3.5 | Same | Big-endian everywhere; no reversal; leading zeros preserved. |
| Floating point | Not prohibited; uses real `LOG` | Prohibited: "shall not be implemented with floating-point representations nor floating-point arithmetic", §5 | Stricter subset | No floating point anywhere in the library, including validation and domain checks. |
| Component functions | PRF etc. not approved independently, §6 | Same, §5 | Same | PRF/S/P/Q helpers are unexported; no exported component API or constants. |

### Mathematical equivalence of the `b` formulas

`⌈⌈v·log2(radix)⌉/8⌉` and `⌈BITLEN(radix^v − 1)/8⌉` are equal for every
integer `radix ≥ 2` and `v ≥ 1`, because `⌈v·log2(r)⌉ = BITLEN(r^v − 1)`
(including when `r^v` is a power of two). The integer form is used everywhere.

## Incompatible requirements

There is no output conflict for FF1. Three policy conflicts exist:

1. **Domain floor.** Parameter sets with `100 ≤ radix^minlen < 1,000,000`
   (e.g. radix 10 with `minlen` 2..5, radix 2 with `minlen` 7..19) are valid
   under 2016 but invalid under Rev.1. A single validator cannot both accept
   them and conform to Rev.1.
2. **`CIPH_K` direction.** An inverse-AES implementation is 2016-conforming but
   Rev.1-nonconforming and not interoperable. This library never supports it.
3. **FF3.** 2016 specifies FF3; Rev.1 removes it. Not implemented in v1.
   FF3-1 appeared only in the 2019 IPD and was also removed. Future FPE
   implementations may add other modes to package `fpe` as new concrete
   types/files.

Resolution: v1 implements the stricter Rev.1 2PD validation policy, which also
satisfies every 2016 requirement for accepted inputs. The laxer 2016 domain
floor is **not exposed** in v1 (no option, flag, or legacy mode). Inputs in
`[100, 1,000,000)` are rejected with `ErrDomainTooSmall`; inputs with `n < 2`
are rejected earlier with `ErrInputTooShort`. If a legacy 2016 compatibility
mode is ever considered, it must be separately designed and security-reviewed
and must not weaken the strict default.

## Selected validation rules

The public API (three concrete types, 11 sentinel errors) enforces the
following rules. `Encrypt` and `Decrypt` apply the same rules in the same
order.

| Rule | Requirement | Error |
|---|---|---|
| V1 Radix | `NewCipher`: integer `2 ≤ radix ≤ 65536`. Every numeral in `[0, radix−1]`. `StringCipher` alphabet rune count is `2..65536`; `ByteCipher` radix is fixed 256. | `ErrInvalidRadix` (constructor), `ErrSymbolOutOfRange` (call) |
| V2 Key | Length exactly 16, 24, or 32 bytes (AES-128/192/256). | `ErrInvalidKeySize` |
| V3 Length | `n ≥ 2` and `n < 2^32` (`n ≤ 2^32 − 1`). Fixed bounds; not configurable. | `ErrInputTooShort`, `ErrInputTooLong` |
| V4 Domain | `radix^n ≥ 1,000,000` (Rev.1 2PD), checked with exact integer arithmetic after symbol validity. Equivalently `n ≥ minLen(radix)` for `n ≥ 2`. | `ErrDomainTooSmall` |
| V5 Tweak | Any bytes including empty; `0 ≤ t ≤ 2^32 − 1` (fixed); `nil` and empty equivalent; per call only. | `ErrTweakTooLong` |
| V6 Constructors/config | No options or config struct. Constructor validation is key-first everywhere: `NewCipher` validates key then radix; `NewStringCipher` validates key then alphabet; `NewByteCipher` validates key. `StringCipher` alphabet must be valid UTF-8, have distinct runes, and contain `2..65536` runes. | `ErrInvalidKeySize`, `ErrInvalidRadix`, `ErrInvalidAlphabet` |
| V7 Symbols/Unicode | `Cipher`: numerals in `[0, radix)`. `StringCipher`: input valid UTF-8, every rune in alphabet; no normalization or case folding; rune count preserved. `ByteCipher`: every byte valid; byte length preserved. | `ErrSymbolOutOfRange`, `ErrInvalidUTF8`, `ErrSymbolNotInAlphabet` |
| V8 Operations/precedence | Receiver initialized → input length and tweak → symbol validity → exact domain → compute. Same order for encrypt and decrypt; output symbol/rune/byte count equals input count; leading zeros preserved; inputs not mutated; nil/zero receiver never panics. | `ErrUninitializedCipher` + errors above |

`minLen(radix)` — smallest `n ≥ 2` with `radix^n ≥ 1,000,000`:

| radix | 2 | 3 | 8 | 10 | 16 | 26 | 36 | 62 | 256 | 1000 | 65536 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| strict minLen | 20 | 13 | 7 | 6 | 5 | 5 | 4 | 4 | 3 | 2 | 2 |

### Validation order (explicit)

Constructors (key-first everywhere):

1. `NewCipher`: key length (16/24/32) → `ErrInvalidKeySize`; then radix in
   `[2, 65536]` → `ErrInvalidRadix`.
2. `NewStringCipher`: key length (16/24/32) → `ErrInvalidKeySize`; then
   alphabet valid UTF-8, distinct runes, rune count `2..65536` →
   `ErrInvalidAlphabet`.
3. `NewByteCipher`: key length (16/24/32) → `ErrInvalidKeySize`.

Per-call methods (all three types, `Encrypt` and `Decrypt`):

1. receiver/cipher initialized (nil or zero value) → `ErrUninitializedCipher`;
2. input length and tweak limits:
   - `n < 2` → `ErrInputTooShort`;
   - `n > 2^32 − 1` → `ErrInputTooLong`;
   - `len(tweak) > 2^32 − 1` → `ErrTweakTooLong`;
3. symbol validity:
   - `Cipher`: symbol `≥ radix` → `ErrSymbolOutOfRange`;
   - `StringCipher`: invalid UTF-8 → `ErrInvalidUTF8`; else rune not in
     alphabet → `ErrSymbolNotInAlphabet`;
   - `ByteCipher`: all bytes valid (no symbol error);
4. exact domain `radix^n >= 1,000,000` → `ErrDomainTooSmall`;
5. compute.

**Domain is checked after symbol validity**.
Consequences:

- `n = 0` and `n = 1` return `ErrInputTooShort` (step 2), never
  `ErrDomainTooSmall`.
- `ByteCipher` with `n = 2` passes length (`n ≥ 2`) and returns
  `ErrDomainTooSmall` (`256^2 = 65,536 < 1,000,000`); the strict minimum
  accepted `ByteCipher` length is 3 bytes (`256^3 = 16,777,216`).
- Radix-10 length 5 with symbol `10` returns `ErrSymbolOutOfRange`; valid
  symbols with length 5 return `ErrDomainTooSmall`.
- `StringCipher` invalid UTF-8 returns `ErrInvalidUTF8` before alphabet
  membership; length/tweak errors precede UTF-8 validity.
- A nil or zero receiver returns `ErrUninitializedCipher` before any other
  check.

### Boundary examples

- Radix 10: `n = 2..5` valid symbols → `ErrDomainTooSmall`; `n = 6` (`10^6
  exactly`) accepted; `n = 1` → `ErrInputTooShort`.
- Radix 2: `n = 19` valid symbols → `ErrDomainTooSmall`; `n = 20` accepted;
  `n = 0`/`n = 1` → `ErrInputTooShort`.
- Radix ≥ 1000: `n = 2` accepted (e.g. `1000^2 = 1,000,000`), except
  `ByteCipher` radix 256 which needs `n = 3`.
- `ByteCipher`: `n = 2` → `ErrDomainTooSmall`; `n = 3` accepted; any byte
  values including `0x00` and `0xFF` are valid symbols.
- `StringCipher`: alphabet `"0123456789"` (10 runes) needs at least 6 runes;
  string `"01234"` → `ErrDomainTooSmall`; an invalid-UTF-8 input that counts
  as 2 runes (for example the two bytes `0xFF 0xFF`) → `ErrInvalidUTF8`; rune
  outside alphabet → `ErrSymbolNotInAlphabet`.

## Legacy 2016 compatibility

**No public legacy mode exists in v1.** The strict domain floor
`radix^n ≥ 1,000,000` is the only accepted policy:

- No option, flag, constructor variant, environment variable, magic value, or
  automatic fallback enables the 2016 floor `radix^n ≥ 100`.
- Legacy-only parameter sets (`100 ≤ radix^n < 1,000,000`, or any input below
  the strict floor) are rejected through the public API:
  - with `n ≥ 2`, valid symbols, and valid length/tweak: `ErrDomainTooSmall`;
  - with `n < 2`: `ErrInputTooShort` (length precedes domain).
- The 2016 floor and any legacy behavior are not exposed for verification.
  Vectors below the strict floor are run as expected-rejection tests through
  the public strict API (see "Test-vector policy" and `docs/TEST_INVENTORY.md`):
  - all 138 Wycheproof `SmallMessageSize` cases (`n ≥ 2`) expect
    `ErrDomainTooSmall` from both `Encrypt` and `Decrypt`;
  - 4 third-party small-domain error vectors: 3 with `n ≥ 2` expect
    `ErrDomainTooSmall`; `bc/testFF1/too-short` (`n = 1`) expects
    `ErrInputTooShort`;
  - the 2 third-party out-of-radix error vectors expect
    `ErrSymbolOutOfRange`.
- There is no silent fallback: strict mode always returns the sentinel above
  and never retries under a laxer floor.
- A future legacy 2016 compatibility mode, if ever added, must be separately
  designed and security-reviewed, documented as **not conformant to Rev.1
  2PD** and security-weaker (see Rev.1 App. A.2), and must not alter the
  strict default or v1 API surface silently.

## Test-vector policy

- Official NIST FF1 sample vectors (9), ACVP (750), Wycheproof strict-valid
  (49,102), Wycheproof `InvalidPlaintext` representable (5,577), third-party
  `match`/`roundtrip` (63), and differential vectors (1,480) all satisfy the
  strict domain floor and run under the public strict API.
- Vectors below the strict domain floor are **not** run in any legacy mode.
  They are executed through the public strict API and must return
  `ErrDomainTooSmall` (or `ErrInputTooShort` for `n < 2`, per the validation
  order). The 138 Wycheproof `SmallMessageSize` cases are valid under 2016
  (`100 ≤ radix^n < 1,000,000`, all `n ≥ 2`). Of the 4 third-party
  small-domain error vectors, 3 have `n ≥ 2`: `bc/testFF1Bounds/ABCDEFGHI`
  (9^3 = 729) and `capitalone/TestIssue14` (2^8 = 256) lie in the 2016-valid
  band, while `bc/testFF1Bounds/ABCD` (4^3 = 64) is below even the 2016 floor;
  `bc/testFF1/too-short` has `n = 1` (24^1 = 24) and is rejected by the length
  check first. No legacy test helper exists; no case is silently skipped.
- Wycheproof `InvalidMessageSize` cases (`n = 0` or `1`, 132 cases) expect
  `ErrInputTooShort`; Wycheproof `InvalidKeySize` (110) expects
  `ErrInvalidKeySize` at construction; representable `InvalidPlaintext` cases
  expect `ErrSymbolNotInAlphabet` (string files, 3,510) or
  `ErrSymbolOutOfRange` (list files, 2,067).
- The 2,187 Wycheproof list cases with digits `-1` or `65536` are not
  representable as `[]uint16`; they are counted as type-boundary rejections
  (never passed to the API, never silently dropped).
- No vector expects inverse AES as `CIPH_K`; such cases are out of scope and
  documented rather than silently skipped.
- Expected outputs are never modified. JSON files are byte-identical to
  upstream sources.

## Code and test traceability

Traceability baseline: initial-release tree (2026-12-27)
(2026-12-27). Page numbers are the printed page numbers of the NIST documents;
superscripts/subscripts in quotes are rendered with `^`/`_`. Line numbers
refer to that commit; test names are in `fpe/` (`fpe_test` black-box or
`fpe` white-box). Every row below was checked against the production code and
tests; all are **PASS**.

| # | Requirement | Spec source (short quote) | Code (file:line) | Test evidence (file:TestName) | Status |
|---:|---|---|---|---|---|
| 1 | Radix `2..65536` inclusive | SP 800-38G §5.1 p.14 `radix ∈ [2 .. 2^16]`; 2PD §4 p.11 same | `fpe/validate.go:20-22,44-49`; `fpe/codec.go:9-12,34-57`; `fpe/byte.go:21` | `validate_test.go:TestValidateRadix,TestValidateConstants`; `api_test.go:TestAPINewCipher,TestAPINewStringCipher,TestAPINewByteCipher`; `codec_test.go:TestStringCodec_ConstructValid,TestStringCodec_ConstructErrors` | PASS |
| 2 | AES keys 128/192/256 only | 2016 §4.3 p.8 `AES block cipher ... key lengths of 128, 192, or 256 bits`; 2PD §3.2 p.5 same | `fpe/validate.go:54-60`; `fpe/cipher.go:27-38` | `validate_test.go:TestValidateKey`; `api_test.go:TestAPINewCipher,TestAPINewStringCipher,TestAPINewByteCipher`; `kat_test.go:TestV1NISTFF1Samples`; `acvp_test.go:TestV1ACVPFF1Vectors` | PASS |
| 3 | Symbols `0..radix-1` | 2016 §4.1 p.6 `{0, 1, …, radix-1}`; 2PD §3.1 p.4 same | `fpe/validate.go:116-124`; `fpe/codec.go:80-103`; `fpe/byte.go:56-59` | `validate_test.go:TestValidateNumerals,TestValidateNumeralsRadixSweep`; `api_test.go:TestAPICipherValidationOrder,TestAPIStringCipherValidationOrder`; `wycheproof_test.go:TestWycheproofV2` | PASS |
| 4 | Length `2 ≤ n < 2^32` (`maxLen` fixed) | 2016 §5.1 p.14 `2 ≤ minlen ≤ maxlen < 2^32`; 2PD §4 p.11 same | `fpe/validate.go:27-30,71-79`; `fpe/cipher.go:62-68,95-101`; `fpe/string.go:66-72,104-110`; `fpe/byte.go:46-52,84-90` | `validate_test.go:TestValidateInputLength`; `api_test.go:TestAPICipherValidationOrder,TestAPIStringCipherValidationOrder,TestAPIByteCipherValidationOrder`; `wycheproof_test.go:TestWycheproofV2` | PASS |
| 5 | Strict domain `radix^n ≥ 1,000,000` (2016 floor 100 not exposed) | 2016 §5.1 p.14 `radix minlen ≥ 100`, App. A p.20 `suggested rather than required`; 2PD §4 p.11 `radix minlen ≥ 1 000 000`, App. G p.26 `strengthened to a requirement` | `fpe/validate.go:37-39,99-106`; `fpe/arithmetic.go:20-39`; `fpe/cipher.go:72-74`; `fpe/string.go:77-79`; `fpe/byte.go:53-55` | `validate_test.go:TestValidateDomainMinLenTable,TestValidateDomainExhaustive,TestValidateDomain`; `api_test.go:TestAPICipherDomainBoundaries`; `property_test.go:TestV3DomainBoundaries`; `wycheproof_test.go:TestWycheproofV2`; `thirdparty_test.go:TestV1ThirdPartyFF1Vectors`; `reference_test.go:TestRefDomainBoundarySweep` | PASS |
| 6 | Tweak optional/empty; `t ≤ maxTlen`; `t < 2^32` field | 2016 §5.1 p.14 `The tweak, T, is optional, in that it may be the empty string, with byte length t = 0`; `t ∈ [0 .. maxTlen]`; 2PD §4 p.11 same | `fpe/validate.go:32-35,84-89`; `fpe/cipher.go:66,99`; `fpe/string.go:70,108`; `fpe/byte.go:50,88`; `fpe/prf.go:38-39,50-53,67-81` | `validate_test.go:TestValidateTweakLength`; `api_test.go:TestAPITweakSemantics,TestAPICipherValidationOrder,TestAPIStringCipherValidationOrder,TestAPIByteCipherValidationOrder,TestAPITweakNotRetained`; `core_test.go:TestCoreQPad,TestCoreBuildQ`; `kat_test.go:TestV1NISTFF1Samples`; `acvp_test.go:TestV1ACVPFF1Vectors` | PASS |
| 7 | `b = ⌈BITLEN(radix^v − 1)/8⌉` exact integer | 2PD §4 p.12 `Let b = ⌈BITLEN(radix^v - 1)/8⌉`; 2016 §5.1 p.15 `Let b = ⌈⌈v ⋅ LOG(radix)⌉/8⌉` | `fpe/arithmetic.go:47-51`; `fpe/ff1.go:31,65` | `arithmetic_test.go:TestArithBBytes`; `reference_test.go:TestRefCipherCrossCheck,TestRefLongInputsAndWideS` | PASS |
| 8 | `d = 4⌈b/4⌉ + 4` | 2016 §5.1 p.15 and 2PD §4 p.12 `Let d = 4⌈b/4⌉ + 4` | `fpe/arithmetic.go:57-59`; `fpe/ff1.go:32,66` | `arithmetic_test.go:TestArithDbytes`; `core_test.go:TestCoreLargeD` | PASS |
| 9 | `P` construction bytes | 2016 Alg. 7 p.15 and 2PD Alg. 5 p.12 `P = [1]1 ‖ [2]1 ‖ [1]1 ‖ [radix]3 ‖ [10]1 ‖ [u mod 256]1 ‖ [n]4 ‖ [t]4` | `fpe/prf.go:27-41` | `core_test.go:TestCoreBuildP,TestCorePRF,TestCoreNISTVectors`; `differential_test.go:TestV1DifferentialRadix65536Exclusion` | PASS |
| 10 | `Q` construction (zero pad, round, big-endian NUM) | 2016 Alg. 7 p.15 / Alg. 8 p.16 and 2PD Alg. 5 p.12 / Alg. 6 p.13 `Q = T ‖ [0]^(−t−b−1) mod 16 ‖ [i]1 ‖ [NUM_radix(B)]b` (A for decrypt) | `fpe/prf.go:50-81`; `fpe/round.go:55-64` | `core_test.go:TestCoreQPad,TestCoreBuildQ,TestCoreRoundY` | PASS |
| 11 | PRF: CBC-MAC, zero IV, forward AES | 2PD Alg. 4 p.10 `Y0 = 0^128, and for j from 1 to m let Yj = CIPHK (Yj–1 ⊕ Xj)`; 2016 Alg. 6 p.13 same | `fpe/prf.go:97-110` | `core_test.go:TestCorePRF`; `reference_test.go:TestRefCipherCrossCheck`; `internal_scan_test.go:TestV3ForwardAESOnly` | PASS |
| 12 | `S` expansion and truncation | 2016 Alg. 7 p.15 / 2PD Alg. 5 p.12 `Let S be the first d bytes ... R ‖ CIPH(R ⊕ [1]16) ‖ CIPH(R ⊕ [2]16) …` | `fpe/prf.go:124-148` | `core_test.go:TestCoreExpandS,TestCoreLargeD,TestCoreNISTVectors`; `reference_test.go:TestRefLongInputsAndWideS` | PASS |
| 13 | 10 rounds; `u=⌊n/2⌋`, `v=n−u`; encrypt 0→9 / decrypt 9→0 | 2016 §4.5 p.10 `Let u = ⌊n/2⌋; v = n – u`; Alg. 7–8 pp.15–16 `For i from 0 to 9` / `from 9 to 0`; 2PD §3.4 p.6, Alg. 5–6 pp.12–13 | `fpe/ff1.go:29-30,43-53,63-65,76-86` | `core_test.go:TestCoreNISTVectors,TestCoreIntegerStateEquivalence,TestCoreRoundTrip`; `kat_test.go:TestV1NISTFF1Samples`; `reference_test.go:TestRefCipherCrossCheck`; `property_test.go:TestV3RoundTripCipher` | PASS |
| 14 | Modular add/sub nonnegative mod `radix^m` | 2016 Alg. 7 p.15 `c = (NUM_radix(A) + y) mod radix^m`, Alg. 8 p.16 `(NUM_radix(B) – y) mod radix^m`; 2PD Alg. 5 p.12 / Alg. 6 p.13 | `fpe/arithmetic.go:123-135`; `fpe/ff1.go:45-50,78-83` | `arithmetic_test.go:TestArithModAdd,TestArithModSub`; `core_test.go:TestCoreIntegerStateEquivalence` | PASS |
| 15 | `NUM_radix`/`STR_radix` most-significant first | 2016 §4.1 p.6 `decreasing order of significance`; §4.6 pp.11–12; 2PD §3.1 p.4; §3.5 p.8 `first (i.e., leftmost) numeral ... most significant` | `fpe/arithmetic.go:76-107` | `arithmetic_test.go:TestArithNumRadix,TestArithStrRadix,TestArithRadixRoundTrip,TestArithRadixLargeWidth`; `reference_test.go:TestRefCipherCrossCheck` | PASS |
| 16 | Big-endian fixed-width bytes; `y = NUM(S)` | 2016 §4.2 p.8 `[x]s = STR^s_{2^8}(x)`; 2PD §3.5 p.8, App. E p.22; 2PD Alg. 5 p.12 `Let y = NUM(S)` | `fpe/arithmetic.go:115-118`; `fpe/prf.go:32-39,80,140-143`; `fpe/round.go:63` | `arithmetic_test.go:TestArithFixedBytes`; `core_test.go:TestCoreBuildP,TestCoreBuildQ,TestCoreExpandS,TestCorePRF` | PASS |
| 17 | Forward AES only for `CIPH_K`; no inverse path | 2016 §4.3 p.8 `either the forward transformation or the inverse transformation`; 2PD §3.2 p.5, App. G p.26 `requires CIPHK to be instantiated as the forward transformation` | `fpe/cipher.go:33`; `fpe/prf.go:102,108,144` (only `aes.Block.Encrypt`) | `internal_scan_test.go:TestV3ForwardAESOnly`; `kat_test.go:TestV1NISTFF1Samples` | PASS |
| 18 | No floating point in the library | 2PD §5 p.14 `shall not be implemented with floating-point representations nor floating-point arithmetic` | all production `fpe/*.go` (integer `big.Int`/`uint64` only; no `math` float import) | `internal_scan_test.go:TestV3NoFloatingPoint`; `arithmetic_test.go:TestArithBBytes` | PASS |
| 19 | Strict validation, sentinel errors, fixed precedence | 2PD §4 p.11 `shall only accept inputs that are formatted correctly`; 2016 §5 p.14 out of scope; 2PD §5 p.14 `may replace ... any mathematically equivalent set of steps` | `fpe/validate.go:44-131`; `fpe/cipher.go:26-39,58-76,91-109`; `fpe/string.go:26-39,61-82,99-120`; `fpe/byte.go:20-26,42-66,80-104`; `fpe/codec.go:34-103`; `fpe/errors.go:9-36` | `api_test.go:TestAPICipherValidationOrder,TestAPIStringCipherValidationOrder,TestAPIByteCipherValidationOrder,TestAPIUninitializedCiphers,TestAPIErrorHygiene,TestAPINewCipher,TestAPINewStringCipher,TestAPINewByteCipher`; `property_test.go:TestV3ValidationAndPrecedence,TestV3InvalidConstructors,TestV3AlphabetErrors,TestV3UninitializedReceivers`; `reference_test.go:TestRefCallValidationOrder,TestRefReceiverAndConstructorSemantics,TestRefErrorHygiene`; `fuzz_test.go:FuzzV3CipherRoundTrip,FuzzV3StringCipher,FuzzV3ByteCipher` | PASS |
| 20 | FF1 only; no FF3/FF2; component functions unexported | 2PD §4 p.11, §1 p.1, App. G p.26 (FF3 removed); 2016 §6 p.19 / 2PD §5 p.14 `Component functions ... are not approved for use independent` | public surface `fpe/cipher.go`, `fpe/string.go`, `fpe/byte.go`, `fpe/errors.go`; unexported `fpe/prf.go`, `fpe/round.go`, `fpe/arithmetic.go`, `fpe/ff1.go` | `internal_scan_test.go:TestV3ExportedSurface,TestV3ImportsStdlibOnly`; `kat_test.go:TestTestdataIntegrity` | PASS |

## Remaining uncertainties

- Rev.1 is still a **draft** (2PD, February 2025). A final revision could
  change limits or validation wording. In particular, if the floor or
  validation rules change, the strict policy and the handling of the 138
  Wycheproof `SmallMessageSize` cases must be re-reviewed.
- `t < 2^32` is inferred from `[t]4`, not stated as a separate bullet.
- "Formatted correctly" does not enumerate exact checks; this library treats
  V1–V8 and the explicit validation order as the required set.
- The spec permits `n` up to `2^32 − 1` (`maxlen < 2^32`), and the `[t]4`
  field bounds `t` below `2^32` (`maxTlen` is an implementation choice). The
  library fixes `maxLen = maxTlen = 2^32 − 1` (not configurable) and documents
  that callers must impose their own practical memory/time limits.
- ACVP-Server's FF1 parameter validator encodes the Rev.1 2PD rules; the 750
  imported ACVP cases all satisfy `radix^n ≥ 1,000,000`
  (`docs/TEST_INVENTORY.md`), while Wycheproof still carries 138 2016-era
  `SmallMessageSize` cases (expected rejections).
- Rev.1 2PD App. E contains an editorial typo in the ceiling-division example
  (`⌊5/2⌋ = 3`); it does not affect the algorithm.
- The exact validation order for constructor errors (key-first everywhere:
  `NewCipher` key before radix; `NewStringCipher` key before alphabet) and for
  per-call errors (receiver → length/tweak → symbols → domain) is a library
  policy, documented in `docs/API.md` and pinned by API contract tests.

## References

- NIST SP 800-38G, *Recommendation for Block Cipher Modes of Operation:
  Methods for Format-Preserving Encryption*, March 2016.
- NIST SP 800-38G Rev.1 (2nd Public Draft), February 2025 (comment period
  closed 2025-04-04).
- NIST FF1 example values (`FF1samples.pdf`, linked from SP 800-38G App. D).
