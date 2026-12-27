# FPE Library Architecture and v1 Design (FF1)

Status: **v1 architecture baseline** (2026-12-27). This document records the
package architecture, algorithm core, validation, error, and test design for
the v1 library. Package `fpe` (module `github.com/FachengG/fpe`, package directory
`fpe/`) is the umbrella Go format-preserving-encryption library;
**v1 implements FF1 only**, and FF1 is its current and primary implementation.
Future FPE implementations may be added later as new files and concrete types
in the same package, without pre-built abstractions or interfaces in v1. The
normative public API is in `docs/API.md`; specification policy is in
`docs/SPEC_COMPLIANCE.md`; test-vector provenance and traceability are in
`docs/TEST_INVENTORY.md`; maintenance, upgrade procedures, and decision
records are in `docs/UPGRADE.md`.

This baseline supersedes the earlier option/config/legacy design proposal.
The old proposal (public options, configurable limits, legacy-mode switch,
accessors, stored tweak, and similarly named compatibility surfaces) is
removed and is not part of v1.

## 1. Scope, goals, non-goals

### 1.1 Goals

1. **Pure Go, zero third-party dependencies, no CGO.** Runtime imports are
   limited to the standard library: `crypto/aes` (only `cipher.go`),
   `crypto/cipher` (for the `cipher.Block` interface only), `encoding/binary`,
   `errors`, `fmt`, `math/big`, `strings`, and `unicode/utf8`. No other
   production import is permitted (`TestV3ImportsStdlibOnly` in
   `fpe/internal_scan_test.go` enforces this exact set).
   Tests may additionally import `testing`, `encoding/json`, `encoding/hex`,
   `crypto/sha256`, `go/ast`, `go/parser`, `go/token`, `runtime`, `sync`, etc.
   No assembly, no build tags, no cgo.
2. **v1 implements FF1 only** (NIST SP 800-38G Rev.1 2PD Alg. 5–6; identical
   transform to SP 800-38G (2016) Alg. 7–8). FF1 is the current and primary
   implementation; no FF3, FF3-1, or FF2 in v1. Future FPE implementations may
   be added to package `fpe` as new files and concrete types, leaving room for
   them without pre-building interfaces or abstractions now.
3. **Forward AES only.** `CIPH_K` is always `aes.Block.Encrypt`. There is no
   inverse-AES code path and no injection mechanism.
4. **Exact integer arithmetic only.** No `float32`, `float64`, `math.Log`,
   `math.Ceil`, `math.Pow` or any floating-point type anywhere in the library,
   including validation and parameter derivation. `b` uses
   `BITLEN(radix^v − 1)` from Rev.1, which is mathematically equal to the 2016
   `LOG` formula (see `docs/SPEC_COMPLIANCE.md`).
5. **Strict domain policy is the only public mode.** Every operation requires
   `radix^n ≥ 1,000,000`. There is no legacy 2016 switch, no small-domain
   option, no auto-detection, and no silent fallback. `maxLen` and
   `maxTlen` are fixed at `2^32 − 1`.
6. **Never panic on caller input.** Every invalid key, radix, alphabet,
   length, tweak, symbol, rune, or uninitialized receiver produces a wrapped
   sentinel error.
7. **Errors are `errors.Is`-compatible sentinels** and contain no key, tweak,
   plaintext, ciphertext, symbol, or alphabet material.
8. **Immutable, concurrency-safe ciphers.** All three public types are
   constructed once, then safe for concurrent use by multiple goroutines with
   no shared mutable state.
9. **No hidden state or aliasing.** Key, tweak, alphabet and message data are
   never retained by reference; inputs are never mutated; outputs are always
   freshly allocated; leading zeros are always preserved.
10. **Verifiable correctness first.** Official vectors (NIST samples, ACVP,
    Wycheproof, third-party, differential) and an independent literal reference
    oracle in tests are the acceptance bar; performance work comes later.
11. **Minimal, concrete v1 FF1 API.** Exactly three concrete types (`Cipher`,
    `StringCipher`, `ByteCipher`) for v1, no public interfaces, no
    options/config struct, no accessors, no stored tweak, no
    streaming/context/Destroy APIs. Future implementations add their own
    concrete types/files rather than extending v1 through interfaces or
    options.
12. **Boring, idiomatic, predictable code** in a single `fpe` package under
    `fpe/` with a clear dependency direction.

### 1.2 Non-goals

- No FF3 / FF3-1 / FF2 in v1 (future FPE implementations may be added later
  as new concrete types/files in package `fpe`, not via v1 options or
  interfaces).
- No pre-built abstraction layer (public interfaces, plugin registry, or
  generic mode framework) for future implementations in v1.
- No inverse AES as `CIPH_K` and no injectable block cipher.
- No authentication or integrity protection (FF1 is a deterministic,
  unauthenticated length-preserving cipher; decryption with a wrong key/tweak
  returns well-formed wrong data, never an error).
- No constant-time guarantee or side-channel hardening claims. `crypto/aes` is
  constant-time only where hardware AES support exists, and `math/big` is not
  constant-time.
- No key management, key derivation, random tweak generation, key erasure, or
  encoding of tweaks into ciphertext.
- No legacy 2016 / small-domain compatibility mode in v1. If ever added, it
  requires a separate design and security review.
- No streaming API, no context-aware API, no in-place API, no stored tweak, no
  `Destroy`/`Close`.
- No predefined alphabet constants, no exported codec types, no exported
  constants, no exported PRF/S/P/Q helpers (NIST: component functions are not
  approved for independent use).
- No build tags, assembly implementations, or platform-specific code.
- No `sync.Pool` or other shared mutable scratch state.

## 2. Package layout, module, and file ownership

Single public package `fpe` in directory `fpe/` of module
`github.com/FachengG/fpe` (import path `github.com/FachengG/fpe/fpe`). The
`cmd/fpe` directory holds a separate `package main` CLI that imports the
library. Package
`fpe` is the umbrella Go format-preserving-encryption library; v1 implements
FF1 only. One library package; no library `internal/` subpackage, no `util`/`common`
packages,
no exported interfaces, no sub-modules. Future FPE implementations would be
added as new files and concrete types in this same package, without pre-built
abstractions in v1.

`go.mod` at the repository root contains `module github.com/FachengG/fpe` and
`go 1.26.0`, with no `toolchain` directive.

| File (under `fpe/`) | Responsibility |
|---|---|
| `cipher.go` | Public `Cipher` type, `NewCipher`, `Encrypt`, `Decrypt`; immutable core state and wiring to validation and FF1 drivers. No accessors. |
| `string.go` | Public `StringCipher` type, `NewStringCipher`, `Encrypt`, `Decrypt`; immutable rune alphabet adapter. |
| `byte.go` | Public `ByteCipher` type, `NewByteCipher`, `Encrypt`, `Decrypt`; fixed radix-256 byte adapter. |
| `doc.go` | Package documentation: umbrella `fpe` library, v1 FF1 implementation, three public types, strict domain policy, and error model. No implementation bodies. |
| `errors.go` | The 11 exported sentinel errors. No validation logic; production code builds wrapped errors inline with `fmt.Errorf("%w: ...", sentinel)`. |
| `validate.go` | Constructor and per-call validation rules, validation order/precedence, fixed spec limits, symbol checks, error mapping. |
| `codec.go` | Unexported rune and byte alphabet/symbol conversion helpers: explicit UTF-8 decoding, alphabet tables, numeral↔string/byte mapping. No crypto. |
| `arithmetic.go` | Exact integer math: domain minimum length/check, `b` and `d`, radix powers, `NUM_radix`, `STR_radix`, fixed-width big-endian encoding, nonnegative modular add/sub. No floats. |
| `prf.go` | `P` block builder, `Q`/`P‖Q` layout helpers, CBC-MAC PRF, `S` expansion (forward AES only, per-call scratch). |
| `round.go` | Round function and single-round Feistel arithmetic glue, per-call scratch. |
| `ff1.go` | Core FF1 encrypt/decrypt drivers over validated integer state (10 rounds, final `STR`). No public types. |

**Dependency direction:**

```
StringCipher ("string.go") ─┐
ByteCipher ("byte.go")   ───┼─> shared FF1 core ("cipher.go", "ff1.go",
codec.go (alphabets)   ─────┘      "round.go", "prf.go", "arithmetic.go",
                                   "validate.go")
                                         │
                                         ▼
                         crypto/aes -> crypto/cipher.Block (forward Encrypt only)
```

- `StringCipher` and `ByteCipher` use immutable alphabet/lookup tables from
  `codec.go` and delegate the cryptographic transform to the shared unexported
  FF1 core after converting symbols to `[]uint16`.
- The FF1 core files (`arithmetic.go`, `prf.go`, `round.go`, `ff1.go`) never
  import `unicode/utf8` and never inspect strings; UTF-8 is strictly an outer
  adapter concern (`codec.go`, `string.go`, `byte.go`).
- `crypto/aes` and `crypto/cipher` are used only in the core constructor (AES
  block creation) and PRF/S expansion (forward `Encrypt` calls). No
  `cipher.BlockMode`/CBC object is retained.
- No cycles; no exported helpers outside `cipher.go`, `string.go`, `byte.go`,
  and the sentinels in `errors.go`. Public types/functions are not prefixed
  with `FF1`, leaving room for future implementations to add their own
  concrete types/files in package `fpe`.

Tests live in `fpe/` alongside the package (see §10); the CLI lives in
`cmd/fpe/`; vendored test data lives under `fpe/testdata/`.

**Why the FF1 core is unexported files in package `fpe` (not a separate
`internal/ff1` package).** Go's visibility boundary is the package: the FF1
core (`arithmetic.go`, `prf.go`, `round.go`, `ff1.go`, `validate.go`,
`codec.go`) is unexported, so importers of `github.com/FachengG/fpe/fpe` can
reach it only through the three public types and constructors, exactly as if
it lived in an `internal/` package. Keeping it in `fpe/` avoids a second
library package and an artificial public-facing seam, lets white-box tests
(`package fpe`) exercise internal layouts and invariants directly, and keeps
the module layout minimal (`fpe/`, `cmd/fpe/`, `internal/cli/`). The CLI's own
internals live under `internal/cli` so they are not importable by other
modules; the library has no `internal/` package.

The library has no `init()` functions and no package-level mutable state. The
only package-level variables in `fpe` are the eleven exported sentinel errors
in `errors.go`, created once with `errors.New` and treated as immutable
identities. `cmd/fpe/main.go` likewise has no `init()`; its only package-level
variables are the ldflags-injected `version`, `commit`, and `built` strings.

## 3. Public API design

The normative API, doc-comment style, examples, and compatibility policy are
in `docs/API.md`. Summary for architecture purposes:

### 3.1 Exported surface

- `type Cipher struct{...}`; `NewCipher(radix int, key []byte) (*Cipher, error)`;
  `(*Cipher).Encrypt([]uint16, []byte) ([]uint16, error)`;
  `(*Cipher).Decrypt([]uint16, []byte) ([]uint16, error)`.
- `type StringCipher struct{...}`; `NewStringCipher(key []byte, alphabet string) (*StringCipher, error)`;
  `(*StringCipher).Encrypt(string, []byte) (string, error)`;
  `(*StringCipher).Decrypt(string, []byte) (string, error)`.
- `type ByteCipher struct{...}`; `NewByteCipher(key []byte) (*ByteCipher, error)`;
  `(*ByteCipher).Encrypt([]byte, []byte) ([]byte, error)`;
  `(*ByteCipher).Decrypt([]byte, []byte) ([]byte, error)`.
- 11 sentinel errors in `errors.go`; no exported constants; no exported
  interfaces; no options/config; no accessors; no stored tweak; no
  streaming/context/Destroy; no injectable block cipher.

### 3.2 Design decisions

| Decision | Choice | Why |
|---|---|---|
| Primary representation | `[]uint16` numerals (values `0..radix-1`), most-significant first | Fits radix 65536 (`uint16` holds `0..65535`); one numeral type for the whole range; distinct Go type from `[]byte`; matches Wycheproof list format and most FF1 implementations. |
| Function-style constructors vs options | `NewCipher(radix, key)`, `NewStringCipher(key, alphabet)`, `NewByteCipher(key)` with positional arguments only | Radix/key/alphabet are the only configuration; fixed spec limits and no legacy switch. No option ordering, mutable config, or future hidden knobs. |
| Exported `Config` / `Option` | None | Configuration is not reusable mutable state; public surface stays exactly three concrete types. |
| `radix` type | `int` (signed, not `uint`) | Idiomatic Go; negative, `0`, `1`, and `> 65536` flow through ordinary validation to `ErrInvalidRadix` instead of wrapping/converting. This is a deliberate approved baseline choice, superseding any illustrative sketch that used an unsigned radix. |
| Method argument order | Message first, per-call tweak last: `Encrypt(plaintext, tweak)` / `Decrypt(ciphertext, tweak)` on all three types | The primary input comes first and the per-call optional parameter last, consistent across the API. This is a deliberate approved baseline choice, not an accident: tweak-first sketches are superseded. Message-first also matches the function-style constructors, whose arguments are fixed as approved. |
| Pointer receivers and nil safety | Methods have pointer receivers; nil receiver and zero value return `ErrUninitializedCipher` | Avoids copying cipher state and makes misuse deterministic instead of panicking. |
| Tweak lifetime | Per call only, never stored in the cipher | Tweak is per-message in the spec; a stored default tweak is an aliasing/concurrency hazard. |
| Codec layering | Core always works on `[]uint16`; `StringCipher` and `ByteCipher` are separate public types that adapt to the same core | Keeps UTF-8/string concepts out of the crypto core, avoids duplicated ciphers, and gives each representation its own strict contract. |
| Method names | `Encrypt` / `Decrypt` on each type | Numeric, string, and byte concepts are explicit in the type, so separate method-name variants are unnecessary. |
| Byte API | `ByteCipher` with fixed radix 256, identity byte mapping, one byte per symbol | Supports arbitrary binary data with no alphabet ceremony; same-length in/out; strict minimum 3 bytes. |
| String API | `StringCipher` with an explicit ordered rune alphabet | There is no natural default rune ordering; explicit alphabet prevents silent interop mistakes. |
| Zero value / nil receiver | Methods return `ErrUninitializedCipher`, never panic | Zero value has no key/radix; "no panics on invalid input" remains true. |
| Error model | 11 sentinel `error` values in `errors.go`, wrapped with `fmt.Errorf("%w: detail", sentinel)` | `errors.Is` works; exactly one sentinel per error; messages carry positions/lengths, never secret bytes. |
| Legacy 2016 mode | Not exposed in v1 | Rev.1 2PD requires `radix^n ≥ 1,000,000`; a simple option would weaken the default. Any future mode needs separate design and security review. |

### 3.3 Operations contract (all types)

- `tweak` is per call. `nil` and empty (`[]byte{}`) tweaks are identical
  (`t = 0`). The tweak is never retained after the call.
- Length rules: `Cipher` `n = len(plaintext)` symbols; `StringCipher` `n` =
  number of runes; `ByteCipher` `n = len(plaintext)` bytes. Validation order
  and errors are in §6.
- Inputs are never mutated. Outputs are always newly allocated and never alias
  inputs, tweak, key, or cipher state.
- Length is preserved exactly: output symbol count equals input symbol count;
  for `StringCipher`, rune count is preserved (not necessarily UTF-8 byte
  length unless the alphabet is ASCII). Leading zeros are preserved.
- On error the return value is the zero value (`nil` slice, `""` string); no
  partial output is ever returned.
- Deterministic: same key, radix/alphabet, tweak, and input always produce the
  same output. Decryption is the exact inverse for valid inputs.
- All methods are safe for concurrent use on a shared pointer. A nil receiver
  or zero-value receiver returns `ErrUninitializedCipher`, never panics.
- There are no accessors and no `SetTweak`; radix/alphabet are fixed at
  construction and tweak is supplied per call.

### 3.4 Numeral representation and boundaries (`Cipher`)

- Numerals are `uint16` values `0..radix-1`, most-significant numeral first.
- For `radix = 65536`, every `uint16` value (`0..65535`) is a valid numeral.
  For `radix < 65536`, any value `>= radix` is rejected with
  `ErrSymbolOutOfRange` (checked in `uint32`/`int` arithmetic:
  `uint32(v) >= uint32(radix)`).
- `[]uint16` cannot represent negative values or 65536. JSON list vectors that
  contain `-1` or `65536` (Wycheproof) are rejected at the type boundary by the
  test harness and counted separately; they are not API inputs (see §10.3).
- Input `[]uint16` may contain leading zeros; output has exactly `n` entries
  with `STR` width `u` and `v`, so leading zeros are never dropped.

## 4. String and byte codec design (`string.go`, `byte.go`)

### 4.1 Layer separation

The FF1 core consumes only `[]uint16` numerals and never imports
`unicode/utf8` or inspects strings. `StringCipher` and `ByteCipher` own
immutable conversion tables, convert input symbols to `[]uint16` after
validation, invoke the shared core, and convert output numerals back. No
custom alphabet options exist; each type has one fixed conversion model.

### 4.2 Symbol validation at the API boundary

- `Cipher.Encrypt`/`Decrypt`: after receiver, length, and tweak checks, scan
  `plaintext`/`ciphertext`; if any `uint32(x[i]) >= uint32(radix)`, return
  `ErrSymbolOutOfRange` with the index. Domain is checked after this scan.
- `StringCipher.Encrypt`/`Decrypt`: after receiver, length, and tweak checks,
  validate the input string as UTF-8; invalid UTF-8 returns `ErrInvalidUTF8`.
  Then map each rune through the alphabet; an unknown rune returns
  `ErrSymbolNotInAlphabet` with the rune position. Domain is checked after
  symbol validity.
- `ByteCipher.Encrypt`/`Decrypt`: after receiver, length, and tweak checks,
  every byte `0..255` is valid; there is no symbol-validity error. Domain is
  checked next (`n >= 3` under the strict floor).

### 4.3 Byte codec (`ByteCipher`, `byte.go`)

- Fixed radix 256. No custom byte alphabet and no options.
- Identity mapping: byte value `b` maps to numeral `uint16(b)`; numeral `d`
  maps to byte `byte(d)`.
- Every byte value `0..255` is valid, including `0x00` and bytes that are not
  valid UTF-8. Output is arbitrary binary data.
- One byte per symbol, most-significant first; length is preserved exactly;
  leading zero bytes are preserved.
- No truncation, padding, case folding, or Unicode conversion is ever applied
  to bytes.
- Strict domain `256^n >= 1,000,000` gives a minimum accepted length of 3
  bytes (`256^2 = 65,536` → `ErrDomainTooSmall`; `256^3 = 16,777,216` →
  accepted).

### 4.4 String codec (`StringCipher`, `string.go`)

- `NewStringCipher(key, alphabet)` requires the alphabet to be:
  - valid UTF-8 (decoded with explicit `utf8.DecodeRuneInString`, not `for
    range`, to detect invalid encodings unambiguously);
  - a sequence of 2 to 65536 runes, inclusive;
  - all runes distinct (duplicates rejected, no silent dedup);
  - invalid UTF-8, duplicates, or rune count outside `[2, 65536]` all map to
    `ErrInvalidAlphabet`.
- Alphabet order is significant and part of the ciphertext contract: numeral
  `d` ↔ the `d`-th rune of the alphabet, left to right.
- No Unicode normalization, no case folding, no NFC/NFD/NFKC/NFKD
  equivalence, no predefined alphabets, no grapheme-cluster splitting: each
  Unicode code point (rune) is one symbol. A combining sequence is multiple
  symbols.
- Input strings are validated as valid UTF-8 (`ErrInvalidUTF8` otherwise) and
  every rune must be present in the alphabet (`ErrSymbolNotInAlphabet`
  otherwise). Inputs are never normalized, trimmed, padded, or case-folded.
- Output strings are built by writing the alphabet rune for each output
  numeral; output rune count equals input rune count. UTF-8 byte length may
  change (unless the alphabet is ASCII).
- UTF-8 never reaches the crypto core, numeral conversion, or `P`/`Q`/`S`
  calculations: it is strictly an outer adapter. `P` encodes `n` as the number
  of runes (numerals), not bytes.

### 4.5 Mapping official/third-party vector formats

| Source | Formats | API mapping |
|---|---|---|
| NIST `FF1samples.pdf` (9 samples) | radix 10/36; ASCII digit strings | `NewStringCipher(key, "0123456789")` or `NewStringCipher(key, "0123456789abcdefghijklmnopqrstuvwxyz")` with `Encrypt`/`Decrypt`, or `Cipher` with numerals parsed from the alphabet. All satisfy the strict domain (minimum lengths 6 / 4). |
| ACVP `internalProjection.json` (750 cases) | group `alphabet` string, `radix`, group/test `pt`/`ct` strings, hex key/tweak, key lengths 128/192/256 | `NewStringCipher(key, group.alphabet)`; `Encrypt(pt, tweak) == ct` and `Decrypt(ct, tweak) == pt` for every test (both fields exist). |
| Wycheproof `FpeStrTest` (`base*` files, 9 files) | group `alphabet` string, `radix`; `msg`/`ct` strings over the alphabet | `NewStringCipher(key, group.alphabet)`; use `Encrypt`/`Decrypt` on the string inputs. |
| Wycheproof `FpeListTest` (`radix*` files, 13 files) | no alphabet; `msg`/`ct` arrays of JSON integers | Decode JSON into `[]int` (not `[]uint16`) first; digits outside `0..65535` are counted as unrepresentable at the `[]uint16` boundary and never passed to the API; remaining out-of-range digits (`value == radix`, `<= 65535`) are passed as `[]uint16` and must yield `ErrSymbolOutOfRange`. Valid cases use `Cipher.Encrypt`/`Decrypt` directly. |
| Third-party `thirdparty_vectors.json` (69 vectors) | `radix`, `tweak` hex, `pt`/`ct` as `[]uint16`, optional `alphabet` and `pt_str`/`ct_str` | Numerals via `Cipher.Encrypt`/`Decrypt`; where `alphabet` and strings are present, additionally check `StringCipher`. `match` → KAT both directions; `roundtrip` → both directions self-consistent; `error` → expected sentinel via `errors.Is` as detailed in §10.6. |
| Differential vectors (1,480) | `radix`, hex tweak/key, `pt`/`ct` as `[]uint16` | `Cipher.Encrypt`/`Decrypt` in strict mode; see §10.5 for the recorded BC radix-65536 exclusion. |

Case sensitivity is part of the alphabet: ACVP radix-16/64 alphabets are
lowercase with `+/`, Wycheproof `base16` is uppercase and `base64` uses `-_`.
Never share an alphabet between sources; always take the group's `alphabet`.

## 5. Algorithm core design (`prf.go`, `round.go`, `ff1.go`, `arithmetic.go`)

### 5.1 Step mapping to SP 800-38G Rev.1 Alg. 5–6

Names below follow Rev.1 2PD (Alg. 5 = FF1.Encrypt, Alg. 6 = FF1.Decrypt).
2016 Alg. 7–8 are identical for all steps except the `b` formula wording.

| Spec step | Meaning | Design |
|---|---|---|
| 1 | `u = ⌊n/2⌋`, `v = n − u` | Plain `int` arithmetic after validation (`n < 2^32`); for odd `n`, `v = u + 1`. |
| 2 | `A = X[1..u]`, `B = X[u+1..n]` | Split numerals at `u`; converted to integers `a = NUM_radix(X[:u])`, `bval = NUM_radix(X[u:])`. |
| 3 | `b = ⌈BITLEN(radix^v − 1)/8⌉` | Exact `big.Int`: `p = radix^v`; `p −= 1`; `k = p.BitLen()`; `b = (k + 7) / 8`. `v >= 1` since `n >= 2`. No floats. |
| 4 | `d = 4⌈b/4⌉ + 4` | Integer: `d = 4*((b+3)/4) + 4`; always `d >= b + 4` and `d` is a multiple of 4. |
| 5 | `P = [1]1 ‖ [2]1 ‖ [1]1 ‖ [radix]3 ‖ [10]1 ‖ [u mod 256]1 ‖ [n]4 ‖ [t]4` | Fixed 16-byte buffer, big-endian fields; see §5.2. |
| 6 loop | 10 rounds: `i = 0..9` encrypt, `i = 9..0` decrypt | See §5.4 and §5.5. |
| 6.i | `Q = T ‖ [0]^z ‖ [i]1 ‖ [NUM_radix(B)]b` (encrypt) / `[NUM_radix(A)]b` (decrypt) | `z = (−(t + b + 1)) mod 16` as a nonnegative remainder; see §5.2. |
| 6.ii | `R = PRF(P ‖ Q)` | CBC-MAC, zero IV, forward AES only; see §5.3. |
| 6.iii | `S` = first `d` bytes of `R ‖ CIPH(R⊕[1]16) ‖ CIPH(R⊕[2]16) ‖ …` | Forward AES, 16-byte big-endian block counters; see §5.3. |
| 6.iv | `y = NUM(S)` | `new(big.Int).SetBytes(S)` (unsigned big-endian). |
| 6.v | `m = u` if `i` even, else `v` | Integer select. |
| 6.vi | encrypt: `c = (NUM_radix(A) + y) mod radix^m`; decrypt: `c = (NUM_radix(B) − y) mod radix^m` | `big.Int` add/sub followed by Euclidean `Mod` with positive modulus `radix^m` (result in `[0, radix^m)`). |
| 6.vii | `C = STR_radix^m(c)` | Deferred to final output (see §5.4): the integer-state Feistel only needs the value, not its digits, until the end. |
| 6.viii–ix | encrypt: `A = B; B = C`; decrypt: `B = A; A = C` | Integer-state swap; see §5.4. |
| 7 | Return `A ‖ B` | Final fixed-width `STR_radix^u(A)` ‖ `STR_radix^v(B)`. |

### 5.2 Block layouts

`P` (16 bytes, indices 0..15):

| Bytes | Value |
|---|---|
| 0 | `0x01` |
| 1 | `0x02` |
| 2 | `0x01` |
| 3..5 | `radix` as 3-byte big-endian (`65536` → `01 00 00`) |
| 6 | `0x0A` (decimal 10) |
| 7 | `byte(u mod 256)` (low 8 bits, not a rejection of large `u`) |
| 8..11 | `n` as 4-byte big-endian (`uint32(n)` after `n < 2^32` check) |
| 12..15 | `t` as 4-byte big-endian (`uint32(t)` after tweak bound check) |

The whole 3-byte radix field must be encoded; hard-coding `P[3] = 0` (a bug in
`vdparikhrh/fpe` and `bouncycastle`'s historical radix limit) is prohibited and
covered by radix-65536 regression tests.

`Q` and PRF input (`t + z + 1 + b` bytes, multiple of 16):

| Region | Length | Content |
|---|---|---|
| Tweak `T` | `t` | copy of caller tweak bytes |
| Zero padding | `z` | zero bytes, `z = (16 − ((t + b + 1) mod 16)) mod 16`, computed with `uint64` arithmetic so it cannot overflow on 32-bit |
| Counter `i` | 1 | round index byte (`0..9`) |
| Encoded number | `b` | `[NUM_radix(value)]_b`, big-endian, left-zero-padded to exactly `b` bytes |

`P ‖ Q` is `16 + t + z + 1 + b` bytes, always a multiple of 16. The value in
the last field is the current right half `B` for encrypt and current left half
`A` for decrypt (`NUM_radix` as an integer). It always fits in `b` bytes
because its length is at most `v` numerals and `radix^v ≤ 2^(8b)`.
`big.Int.FillBytes` provides zero-padded big-endian encoding; an internal
invariant check may guard against programmer error, but no valid input can
overflow `b`.

### 5.3 PRF and S expansion (`prf.go`)

- **PRF** (`Alg. 4` / 2016 `Alg. 6`): `Y = 0^16`; for each 16-byte block
  `Xj` of `P ‖ Q`: `Y = AES_Encrypt(Y ⊕ Xj)`. Forward AES only. No padding
  inside PRF (the input is already block-aligned by construction). There is no
  `cipher.BlockMode` (CBC) object retained or created; the loop is manual with
  a per-call buffer, so no CBC state can be shared between calls.
- **S expansion**: `R` is the 16-byte PRF output. Block 0 of `S` is `R`
  itself. For `j = 1 .. ⌈d/16⌉ − 1`: form the 16-byte big-endian counter
  `[j]16` (upper 8 bytes zero, lower 8 bytes `uint64(j)`); compute
  `AES_Encrypt(R ⊕ [j]16)`; append. Truncate to `d` bytes. For `d <= 16`
  (common for short messages) there are no extra AES calls: `S` is the first
  `d` bytes of `R`. Block count is `ceil(d/16)`; `d >= 8` always.
- All AES calls use the single `cipher.Block` stored in the immutable cipher
  state and `Encrypt(dst, src)` with distinct or non-overlapping buffers
  (forward only).

### 5.4 Integer-state Feistel (mathematically equivalent optimization)

The spec describes `A` and `B` as numeral strings, converting `NUM_radix` and
`STR` every round. Because `C = STR_radix^m(c)` followed by re-reading
`NUM_radix(C)` is the identity on `c ∈ [0, radix^m)`, the core keeps `A` and
`B` as integers `a`, `bval` throughout the 10 rounds and converts to digits
only once at the start and once at the end:

- **Initial:** `a = NUM_radix(X[:u])`, `bval = NUM_radix(X[u:])`; precompute
  `modU = radix^u`, `modV = radix^v` once per call.
- **Encrypt** for `i = 0..9`:
  - `y` computed from `Q` encoding `bval` (current `B`);
  - `m = u` if `i` even else `v`; `mod = modU` or `modV`;
  - `c = (a + y) mod mod`;
  - `(a, bval) = (bval, c)`.
- **Decrypt** for `i = 9..0`:
  - `y` computed from `Q` encoding `a` (current `A`);
  - `m = u` if `i` even else `v`;
  - `c = (bval − y) mod mod`;
  - `(a, bval) = (c, a)`.
- **Final:** output `STR_radix^u(a) ‖ STR_radix^v(bval)` as `n` numerals,
  zero-padded within each half to its fixed width.

State-width invariants (must hold and be asserted in white-box tests):
after round `i`, the length of the left component is `v` if `i` is even and
`u` if `i` is odd; after 10 rounds (even) the final widths are `u` and `v`.
All modular results are in `[0, radix^m)`. Encryption and decryption use the
same integer-state core; only the round order and add/sub direction differ.
NIST explicitly permits mathematically equivalent steps (Rev.1 §5, 2016 §6).
The test-only literal reference oracle (§10.7) implements the unoptimized
numeral-string algorithm and cross-checks this optimization.

### 5.5 Where math/big is used; why correctness first

Used:

- `b` (and hence `d`): `radix^v − 1` and `BITLEN` are exact via `big.Int.Exp`
  and `BitLen`; never `math.Log`.
- `radix^u`, `radix^v` moduli: `big.Int.Exp`, computed once per call (not
  cached on the cipher; see §11).
- `NUM_radix` (Horner loop with small multipliers) and `STR_radix`
  (fixed-width division by `radix`), `y = NUM(S)`, and Q's `[num]_b`
  (`FillBytes`).
- Per-round modular addition/subtraction: `Add`/`Sub` then `Mod` with a
  positive modulus (Euclidean remainder, always nonnegative).
- Domain check (`radix^n >= 1,000,000`) does **not** need `big.Int` for speed:
  a small exact integer loop with early stop is sufficient (the intermediate
  product is `< floor * radix <= 1,000,000 * 65536`, well within `uint64`).
  It is still integer-only and exact; a `big.Int` formulation is also
  permitted. No floats.

Performance-conscious design without premature optimization: wraparound future
work may replace `big.Int` with fixed-width limb arithmetic, radix-power-of-two
shifts/masks, or local allocation-free scratch buffers. Not in v1: the
reference implementation, vectors and review must be green first. Any future
optimization must be output-identical and pass the reference-oracle
differential tests.

**No floating point anywhere in the package.** No float types, no `math`
float functions, no `math/big.Float`, no `float64` conversions; validation
and limits are integer-only as well. This is enforced by an AST-scanning test
(`TestV3NoFloatingPoint`, §10.8) and code review.

## 6. Validation rules, precedence, error mapping

All rules below are enforced identically by every `Encrypt` and `Decrypt`
method (V7). Validation never depends on secret values and never includes
key/tweak/input bytes in error messages.

### 6.1 Strict domain minimum length

`minLen(radix)` = the smallest integer `n >= 2` with `radix^n >= 1,000,000`.
Computed with an exact integer loop, clamped to at least 2.

Strict minimum lengths (`radix^n >= 1,000,000`):

| radix | 2 | 3 | 8 | 10 | 16 | 26 | 36 | 62 | 256 | 1000 | 65536 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| strict minLen | 20 | 13 | 7 | 6 | 5 | 5 | 4 | 4 | 3 | 2 | 2 |

Boundary examples: radix 10 strict accepts `n >= 6` (10^6 exactly), rejects
`n = 5` with `ErrDomainTooSmall`; radix 2 strict accepts `n >= 20`, rejects
`n = 19` with `ErrDomainTooSmall`; radix 1000 strict accepts `n = 2`;
`ByteCipher` accepts `n >= 3`, rejects `n = 2` with `ErrDomainTooSmall`;
`n = 0` and `n = 1` are rejected earlier with `ErrInputTooShort`.

### 6.2 Per-call validation precedence

Applied in this exact order before any output allocation:

1. **Cipher usable:** nil receiver or zero-value cipher →
   `ErrUninitializedCipher`.
2. **Input length and tweak limits** (`n` and `t` compared as `int64`/`uint64`,
   never truncated):
   - `n < 2` → `ErrInputTooShort`.
   - `n > 2^32 − 1` → `ErrInputTooLong`.
   - `len(tweak) > 2^32 − 1` → `ErrTweakTooLong`.
3. **Symbol validity:**
   - `Cipher`: any numeral `>= radix` → `ErrSymbolOutOfRange` (at the reported
     index).
   - `StringCipher`: input not valid UTF-8 → `ErrInvalidUTF8`; else any rune
     not in the alphabet → `ErrSymbolNotInAlphabet` (at the reported rune
     index).
   - `ByteCipher`: all bytes valid; no symbol error.
4. **Exact domain check:** `radix^n < 1,000,000` → `ErrDomainTooSmall`.
5. **Compute.** Allocate the remaining per-call state, run the core, and (for
   `StringCipher`) build the output string.

Allocation note: `Cipher` validates symbols with no allocation and `ByteCipher`
has no symbol check, so for those two types no input-sized buffer is allocated
until step 5. `StringCipher`'s `stringCodec.encode` validates UTF-8 first, then
allocates a `[]uint16` numeral slice while checking alphabet membership (step
3), before the step-4 domain check; the returned output string is still
allocated only after every check passes. No partial output is ever returned.

Ordering notes:

- For `StringCipher`, `n` is the rune count (each invalid UTF-8 byte counts
  as one rune for this count); the length check runs before UTF-8 validity and
  alphabet membership. UTF-8 validity is checked for the whole input before
  alphabet membership.
- **The domain check is deliberately after symbol validity** (user
  specification §8.2). Invalid symbols are reported even if the message also
  falls below the domain floor.
- Consequences to test:
  - a huge input or tweak with an invalid symbol is rejected by the
    length/tweak check first, without scanning/allocating proportionally;
  - invalid symbol with valid length → `ErrSymbolOutOfRange` or
    `ErrSymbolNotInAlphabet`;
  - `n = 0`/`n = 1` → `ErrInputTooShort`, not `ErrDomainTooSmall`;
  - radix 10, `n = 5` with symbol `10` → `ErrSymbolOutOfRange`; valid symbols
    with `n = 5` → `ErrDomainTooSmall`;
  - `ByteCipher`, `n = 2` → `ErrDomainTooSmall`; `n = 3` accepted;
  - `StringCipher` with invalid UTF-8 and a rune not in the alphabet →
    `ErrInvalidUTF8`;
  - nil/zero receiver with any other invalid arguments →
    `ErrUninitializedCipher`.

### 6.3 Constructor validation

| Condition | Sentinel |
|---|---|
| `NewCipher`, `NewStringCipher`, `NewByteCipher`: `len(key)` not in `{16, 24, 32}` (including nil/empty) | `ErrInvalidKeySize` |
| `NewCipher`: `radix < 2` or `radix > 65536` | `ErrInvalidRadix` |
| `NewStringCipher`: alphabet invalid UTF-8, duplicate runes, or rune count outside `[2, 65536]` | `ErrInvalidAlphabet` |
| `aes.NewCipher` error (defensive, unreachable after length check) | `ErrInvalidKeySize` |

Constructor validation order is **key first everywhere**:

1. `NewCipher`: key length → `ErrInvalidKeySize`, then radix range →
   `ErrInvalidRadix`.
2. `NewStringCipher`: key length → `ErrInvalidKeySize`, then alphabet validity
   → `ErrInvalidAlphabet`.
3. `NewByteCipher`: key length → `ErrInvalidKeySize`.
4. Build AES block and immutable cipher state.

There is no options/config layer; constructor validation is complete once
`NewCipher`/`NewStringCipher`/`NewByteCipher` returns. The resolved radix
(and alphabet table for `StringCipher`) is stored as immutable state; the
per-call path does not re-derive or re-check configuration.

### 6.4 Length type and platform notes

- Per-call `n` and `t` are computed from `len()`/rune counts as `int`, widened
  to `int64`/`uint64` for comparisons against fixed limits before any
  narrowing. Only after all bounds pass are `uint32(n)` and `uint32(t)` formed
  for `P` (safe because both are `< 2^32`).
- On 32-bit platforms (`GOARCH=386`), `int` cannot express `2^32 − 1`; Go
  slice/string lengths are bounded by `MaxInt` (`2^31 − 1`), which is below
  `2^32 − 1`. Comparisons still use `int64` so no length arithmetic relies on
  `int` overflow, and the `n < 2^32` / `t < 2^32` spec bounds remain enforced.
- The spec's `n < 2^32` and `t < 2^32` are enforced directly; larger values
  cannot pass step 2.

### 6.5 Fixed limits and caller responsibility

- `maxLen = maxTlen = 2^32 − 1` fixed by the SP 800-38G fields; not
  configurable. There is no hidden lower default cap and no options.
- Practical implementations must still bound memory/time. This library
  accepts any length within the fixed spec bounds; callers handling untrusted
  input must impose their own practical limits on `n`, tweak length, and
  number of concurrent calls before invoking the API.
- Every official vector fits easily (largest message: Wycheproof 260 symbols;
  ACVP 512; largest tweak: differential 1000 bytes).
- Length/tweak validation is O(1); symbol validation scans input; the output
  is allocated only after all checks pass. White-box tests in
  `fpe/validate_test.go` exercise the length helpers with synthetic lengths
  near `2^32 − 1` without allocating slices of that size, and
  `TestValidateNoAllocations` asserts that the validator helpers are
  allocation-free on the success path. API-level rejection-path allocations
  are not currently asserted by a dedicated test (the `StringCipher` codec
  numeral slice of §6.2 is allocated during step 3).

## 7. Strict-only domain policy and legacy 2016 compatibility

- v1 exposes **only** the strict Rev.1 2PD policy: `radix^n >= 1,000,000` for
  every operation. There is no legacy switch, no option, no environment
  variable, no magic value, no auto-detection, and no retry path.
- Rationale: the smaller `radix^n >= 100` floor from SP 800-38G (2016) is
  weaker with respect to small-domain attacks described in Rev.1 App. A.2; a
  Rev.1-conformant implementation must reject such inputs. A single validator
  cannot both accept them by default and conform to Rev.1.
- Legacy-only vectors are verified as **expected rejections** through the
  public strict API, never skipped:
  - Wycheproof: all 138 valid `SmallMessageSize` cases (`100 <= radix^n <
    1,000,000`, all `n >= 2`) return `ErrDomainTooSmall` from both `Encrypt`
    and `Decrypt`.
  - Third-party: 4 vectors labeled as domain errors in the JSON (reclassified
    from 2016-valid cases) — 3 have `n >= 2` and return `ErrDomainTooSmall`
    (`bc/testFF1Bounds/ABCDEFGHI`, `bc/testFF1Bounds/ABCD`,
    `capitalone/TestIssue14`), and `bc/testFF1/too-short` has `n = 1` and
    returns `ErrInputTooShort` because length (`n < 2`) precedes the domain
    check. The two out-of-radix Bouncy Castle vectors return
    `ErrSymbolOutOfRange`.
  - There are no legacy-mode test variants and no legacy helper; the old
    option/legacy design is removed from this baseline.
- If a legacy 2016 compatibility mode is ever added, it must be separately
  designed and security-reviewed, documented as Rev.1-nonconformant and
  security-weaker, must never weaken the default, and must not silently fall
  back. It is not part of v1.

## 8. Error taxonomy

All sentinels are defined in `errors.go` as package-level `var` errors of
type `error`, created with `errors.New("fpe: <short text>")`. Every returned
error wraps **exactly one** sentinel with `fmt.Errorf("%w: <detail>",
sentinel)`; never `errors.Join`, never multiple `%w`. `errors.Is(err, ErrX)`
is the supported matching mechanism; callers must not match by string.

| Sentinel | Message | Returned when | Example detail (never includes secret bytes) |
|---|---|---|---|
| `ErrInvalidKeySize` | `fpe: invalid AES key size` | Constructor: key length not 16, 24, or 32 (including nil/empty). | `key length 15 must be 16, 24, or 32 bytes` |
| `ErrInvalidRadix` | `fpe: invalid radix` | `NewCipher`: `radix < 2` or `radix > 65536`. | `radix 65537 must be in [2, 65536]` |
| `ErrInputTooShort` | `fpe: input is too short` | Per call: `n < 2` (symbols, runes, or bytes). | `input length 1 is below minimum 2` |
| `ErrInputTooLong` | `fpe: input is too long` | Per call: `n > 2^32 − 1`. | `input length 4294967296 exceeds maximum 4294967295` |
| `ErrDomainTooSmall` | `fpe: input domain is too small` | Per call: after length/tweak and symbol checks pass, `radix^n < 1,000,000`. | `input length 5 is below minimum 6 for radix 10: radix^n must be >= 1000000` |
| `ErrSymbolOutOfRange` | `fpe: symbol is outside the radix` | `Cipher` call: numeral value `>= radix`. | `symbol at index 4 is outside valid range [0, 10)` |
| `ErrSymbolNotInAlphabet` | `fpe: symbol is not in the alphabet` | `StringCipher` call: valid UTF-8 input rune not present in alphabet. | `symbol at rune index 3 is not in the alphabet` |
| `ErrInvalidAlphabet` | `fpe: invalid alphabet` | `NewStringCipher`: alphabet invalid UTF-8, duplicate runes, or rune count outside `[2, 65536]`. | `alphabet rune count 1 is below minimum 2`; also `duplicate rune in alphabet at rune index 9`, `invalid UTF-8 in alphabet at byte index 10`, `alphabet has more than 65536 runes` |
| `ErrInvalidUTF8` | `fpe: input is not valid UTF-8` | `StringCipher` call: input string is not valid UTF-8. | `invalid UTF-8 at rune index 5` |
| `ErrTweakTooLong` | `fpe: tweak is too long` | Per call: `len(tweak) > 2^32 − 1`. | `tweak length 4294967296 exceeds maximum 4294967295` |
| `ErrUninitializedCipher` | `fpe: cipher is not initialized` | Per call: nil receiver or zero-value receiver of any cipher type. | `Cipher is nil or zero value` (likewise `StringCipher` / `ByteCipher`) |

Hygiene rules (tested):

- No key bytes, tweak bytes, plaintext/ciphertext symbols, bytes, runes, or
  alphabet data are ever formatted into error strings. Only lengths, indices,
  radix, and constant descriptions appear.
- No error is created with `%s`/`%v` on user data. No `fmt.Printf`/logging in
  the library.
- On error, methods return zero output (`nil` or `""`), never a partial
  result.
- Every error returned from the public API wraps one of the 11 sentinels. No
  `panic` is used for input validation. Production code does contain defensive
  `panic("fpe: internal error: ...")` guards in unexported helpers in
  `prf.go` and `round.go` for programmer-contract violations (Q-block
  alignment, value bounds, PRF alignment, S-expansion buffer, round scratch
  match); these are unreachable through the validated public API, and no
  exported function contains a direct `panic` statement.

## 9. Concurrency and memory

- **Immutability:** after `NewCipher`/`NewStringCipher`/`NewByteCipher`
  returns, cipher fields are never modified. No mutexes or atomics are needed.
- **AES state:** `cipher.Block` returned by `aes.NewCipher` is stateless for
  `Encrypt` and is safe for concurrent use. The library never creates or
  stores a `cipher.BlockMode`/CBC state (unlike capitalone/fpe and
  go-fpe-bytes, whose shared mutable CBC encryptor is a data race). PRF
  chaining state lives in per-call local variables.
- **Per-call state:** all big integers, `P`/`Q`/`S` buffers, numeral slices,
  and codec outputs are local to the call. No package-level mutable variables,
  no lazy initialization, no caches, and no `sync.Pool`.
- **No retained caller memory:** the key is consumed by `aes.NewCipher` (the
  key schedule copies it); the key slice is not stored. Tweak is used only
  during the call. `StringCipher` decodes the alphabet to owned tables at
  construction. Inputs and outputs never alias.
- **Memory growth:** per-call allocations are O(n · log2(radix) / 8 + t)
  bytes for the big integers and `Q`/`S` buffers, plus the output slice.
  Validation runs before output allocation. No per-cipher state grows with
  use.
- **No key erasure:** no `Destroy`/`Close`/zeroization API; the library makes
  no claim that keys or expanded schedules can be erased from Go memory.
- **No constant-time claims:** `math/big` is not constant-time;
  `crypto/aes` is constant-time only on platforms with hardware AES support.
  The library makes no constant-time or side-channel-resistance claim.
- Verified by a `-race` concurrency test sharing one cipher across goroutines
  with different inputs and tweaks (§10.8).

## 10. Testing architecture

### 10.1 File layout

Test data is imported and verified under `fpe/testdata/` (see §10.2); Go test
files live in `fpe/` alongside the package. All test files are external
`package fpe_test` (black-box, importing `github.com/FachengG/fpe/fpe`)
except the white-box files (`fpe/arithmetic_test.go`, `fpe/codec_test.go`,
`fpe/validate_test.go`, `fpe/core_test.go`, `fpe/internal_scan_test.go`, all
`package fpe` for unexported arithmetic, codec, validation, layout, and core
helpers). API contract tests in `fpe/api_test.go` are external
`package fpe_test` and exercise only the exported surface. Test files
present: `fpe/api_test.go`, `fpe/arithmetic_test.go`,
`fpe/benchmark_test.go`, `fpe/codec_test.go`, `fpe/core_test.go`,
`fpe/differential_test.go`, `fpe/example_test.go`, `fpe/fuzz_test.go`,
`fpe/internal_scan_test.go`, `fpe/kat_test.go`,
`fpe/property_test.go`, `fpe/reference_test.go`, `fpe/thirdparty_test.go`,
`fpe/validate_test.go`, and `fpe/wycheproof_test.go`. Tests never copy implementation code
from research repos; expected outputs are never modified.

Examples live in `fpe/example_test.go` as `Example*` functions rather than in
a separate `examples/` directory: Go compiles them with the test binary and
checks their printed output, so they cannot silently drift from the public
API, and the repository root stays minimal. There is no `examples/`
directory.

| File (under `fpe/`) | Contents |
|---|---|
| `fpe/api_test.go` | External API contract tests: constructors, all 11 sentinels and `errors.Is`, wrapped-error hygiene, validation order/precedence table, nil/zero receiver, `Cipher`/`StringCipher`/`ByteCipher` behavior, UTF-8/rune rules, alphabet validation, nil vs empty tweak, tweak non-retention, input immutability, output freshness/non-aliasing, return-zero-on-error, cross-API equivalence, shared-cipher concurrency, and no-secret error hygiene. |
| `fpe/arithmetic_test.go` | White-box (`package fpe`): arithmetic helpers, `b`/`d`, fixed-width conversion, `minLen`/domain checks, modular add/sub, radix round-trips. |
| `fpe/codec_test.go` | White-box (`package fpe`): string alphabet validation, encode/decode errors and round-trips, full Unicode alphabet, U+FFFD as an ordinary rune, no normalization/case folding, input isolation, concurrency. |
| `fpe/validate_test.go` | White-box (`package fpe`): validation helpers, length/tweak/domain rules, exhaustive domain minimality, allocation-free validator success path, concurrency. |
| `fpe/core_test.go` | White-box (`package fpe`): P/Q/PRF/S layouts, round function, integer-state equivalence, NIST sample wiring at core level, round-trip, large `d`, concurrency. |
| `fpe/kat_test.go` | 9 NIST `FF1samples.pdf` KATs (inline constants with citation, strict policy, both directions, string + numeral APIs, nil/empty tweak equivalence); `TestTestdataIntegrity`: SHA-256 verification of all vendored files and hard-coded counts; format assertions on each vendored file. |
| `fpe/acvp_test.go` | Parse `fpe/testdata/acvp/internalProjection.json`; assert `algorithm == "ACVP-AES-FF1"`, `revision == "1.0"`, 30 groups × 25 tests = 750 cases; ignore the group-level `tweakLen` domain array (it is an array, not an int); per test verify key length vs `keyLen`, tweak length vs `tweakLen` (bits), alphabet membership, then `NewStringCipher(key, group.alphabet)` and `Encrypt(pt, tweak) == ct`, `Decrypt(ct, tweak) == pt`. No skips. |
| `fpe/wycheproof_test.go` | All 22 files, 57,246 cases; assert `numberOfTests`, tcId contiguity, schema/type, known flags only, known result values only (fail on anything unexpected), and per-file tallies against a hard-coded table; execute strict expectations per §10.3–§10.4; `FpeStrTest` uses `StringCipher`, `FpeListTest` uses `Cipher` with `[]int` JSON decoding; assert decryption never panics and never produces the invalid plaintext where representable. |
| `fpe/thirdparty_test.go` | 69 vectors from `fpe/testdata/thirdparty/thirdparty_vectors.json`: validate provenance metadata (sources, commits, licenses, expect counts 60 match / 3 roundtrip / 6 error); execute `match`, `roundtrip`, `error` (expected sentinel via `errors.Is`, see §10.6); check `StringCipher` where alphabet/`pt_str` present. |
| `fpe/differential_test.go` | 1,480 generated vectors (846 `fpe-rs`, 634 Bouncy Castle) in strict mode; metadata/seed provenance checks; BC radix-65536 exclusion record (assert BC's recorded output is indeed different and that our output matches the correct oracle); Rust float-`b` mismatch count 0 assertion. |
| `fpe/property_test.go` | Round-trip, domain boundaries, invalid constructors/alphabets, validation precedence, uninitialized receivers, exhaustive radix-10 length-6 permutation, key/tweak sensitivity, concurrency, input non-mutation and output isolation, and cross-API equivalence (§10.8). |
| `fpe/fuzz_test.go` | Fuzz targets and seeds (§10.9). |
| `fpe/benchmark_test.go` | Benchmark matrix (§11). |
| `fpe/internal_scan_test.go` | White-box (`package fpe`): static source scans with `go/parser` over production files — no floating point (`TestV3NoFloatingPoint`), forward AES only (`TestV3ForwardAESOnly`), exact exported API surface (`TestV3ExportedSurface`), standard-library-only imports (`TestV3ImportsStdlibOnly`), and no direct `panic` statements in exported functions (`TestV3NoPanicStatementsInProduction`). |
| `fpe/reference_test.go` | Independent literal transcription of the spec algorithms (test-only oracle, §10.7), validated against the 9 NIST samples and used to cross-check the public APIs across 19 radices, 12 tweak lengths, and 3 AES key sizes. |
| `fpe/example_test.go` | Compilable, output-checked examples for `Cipher`, `StringCipher`, `ByteCipher`, and error handling (`ExampleV3Cipher`, `ExampleV3StringCipher`, `ExampleV3ByteCipher`, `ExampleV3Errors`). |

### 10.2 Testdata layout and integrity

Test data is **imported** under `fpe/testdata/` (under the `fpe/` package
directory) and
verified byte-identical to upstream. Go test harness files live under `fpe/`; the data and provenance READMEs are
present.

```
fpe/testdata/
  README.md
  acvp/
    internalProjection.json      # unmodified upstream, 245,988 bytes, 750 tests
    README.md                    # NIST notice, commit pin, source path, hash
  wycheproof/
    aes_ff1_*_test.json          # 22 unmodified files, 57,246 tests
    README.md                    # Apache-2.0 attribution, commit pin, per-file counts
    SHA256SUMS
  thirdparty/
    thirdparty_vectors.json      # 69 vectors with per-source provenance
    README.md                    # sources, commits, licenses, counts
  differential/
    differential_fpe-rs.json     # 846 vectors
    differential_bouncycastle.json # 634 vectors
    README.md                    # generator versions, seeds, licenses
```

Verified at import time (2026-12-27):

- ACVP `internalProjection.json`: 245,988 bytes, SHA-256
  `63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee`,
  git blob `39faea241274305417050ac2b75f599d89ff1334`, 30 groups × 25 = 750
  tests.
- Wycheproof: 22 files, 3,230 groups, 57,246 tests, 25,333,937 bytes; all 22
  hashes in `fpe/testdata/wycheproof/SHA256SUMS` verify.
- Third-party: 69 vectors, 91,389 bytes, SHA-256
  `6c3107beaf3f95919298db40976302afc78557e53291551dcf05c5d8595525ca`;
  60 match / 3 roundtrip / 6 error.
- Differential: 1,480 vectors = 846 `fpe-rs` + 634 `bouncycastle`.
- NIST nine samples are inline in `fpe/kat_test.go` with citation (no testdata
  copy needed).

Upstream pins (record in READMEs and assert in tests): ACVP-Server commit
`975de31eb83d87039ec88934fdc47d8c312b892d` (tag `v1.1.0.43`), path
`gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json`;
C2SP/Wycheproof commit `3fa63dd0344abb611f1fb1d77e119938603ea230`, path
`testvectors_v1/aes_ff1_*_test.json`, Apache-2.0; third-party sources
Bouncy Castle `6d7d611b...`, `str4d/fpe` `913e533c...`, capitalone/fpe
`b7dcc90b...`, ubiq-fpe-go `f0d5bc06...` (full hashes in the JSON sources
and `docs/TEST_INVENTORY.md`).

`TestTestdataIntegrity` (in `fpe/kat_test.go`) hashes every vendored
file (Wycheproof SHA-256 from `fpe/testdata/wycheproof/SHA256SUMS`,
ACVP/third-party/differential from hard-coded expected hashes plus expected
counts) and fails on any mismatch, missing file, or unexpected extra file.
Tests assert exact counts: 750 ACVP cases; 57,246 Wycheproof cases (49,240
valid = 49,102 strict-valid + 138 SmallMessageSize; 8,006 invalid = 110
InvalidKeySize + 132 InvalidMessageSize + 5,577 representable InvalidPlaintext
+ 2,187 unrepresentable); 69 third-party vectors (60/3/6); 1,480 differential
vectors (846 + 634).

- No silent skips: every case in every vendored file is either executed or
  explicitly counted in a documented category whose expected count is asserted.
  Unknown flags, unknown results, unknown schemas, or changed case counts fail
  the test.

### 10.3 Strict vector runs

- All 9 NIST samples, 750 ACVP cases, 49,102 strict-valid Wycheproof cases,
  60 third-party `match` + 3 `roundtrip` vectors, and the 1,480 differential
  vectors run under the public strict API and must pass exactly.
- Wycheproof valid `SmallMessageSize` (138): both `Encrypt` and `Decrypt`
  return `ErrDomainTooSmall` (`errors.Is`) per case; no legacy mode; never
  skipped (§10.4).
- Wycheproof invalid cases:
  - `InvalidKeySize` (110): construction returns `ErrInvalidKeySize`.
  - `InvalidMessageSize` (132, `n = 0` or `n = 1`): `Encrypt` returns
    `ErrInputTooShort` (length checked before domain). Decrypt of a
    representable `ct` must not panic and must not return the invalid
    plaintext.
  - `InvalidPlaintext` representable (5,577 = 3,510 unknown characters in
    string files + 2,067 list digits equal to `radix`): string files return
    `ErrSymbolNotInAlphabet`; list files return `ErrSymbolOutOfRange`.
  - `InvalidPlaintext` unrepresentable (2,187: 2,127 with `-1`, 60 with
    `65536`): decoded as `[]int`, counted at the type boundary, **not** passed
    to the API; the test asserts the exact per-file count and never silently
    drops them.

### 10.4 Wycheproof strict-only handling

- 49,102 valid cases with `radix^n >= 1,000,000`: encrypt/decrypt KATs under
  the public strict API.
- 138 valid `SmallMessageSize` cases (`100 <= radix^n < 1,000,000`, all
  `n >= 2`): both `Encrypt` and `Decrypt` return `ErrDomainTooSmall`
  (`errors.Is`), verified per case. There is no legacy cipher and no legacy
  KAT verification; the recorded `ct`/`msg` fields are not used as expected
  outputs because the public API rejects these inputs. They are never skipped.
- All 22 files are used (including the 9 duplicate string/list pairs) so both
  the string codec and the numeral API are exercised against the same
  underlying vectors.
- Empty `ct` cases (30 invalid-plaintext cases where the upstream generator
  emitted no ciphertext) are handled explicitly: decrypt is attempted only
  when `ct` is a representable, non-empty, valid-length input, and the test
  does not assume a particular result.

### 10.5 Differential oracle strategy

- `fpe/testdata/differential/*.json` were generated by independent
  implementations (Rust `fpe` 0.6.1 and Bouncy Castle 1.86) against pinned
  seeds. They are cross-checks for the core across radices 2..65535 and long
  inputs; they are not proof of correctness on their own.
- The Bouncy Castle generator cannot handle radix 65536; its recorded
  radix-65536 case (wrong result `[6653, 42184]` vs correct `[18476, 48157]`)
  is excluded from the match loop and asserted separately: our implementation
  must produce the correct result and must differ from the recorded BC output.
  This pins the 3-byte radix encoding fix.
- The Rust generator's float-`b` mismatches (reported as
  `skipped_float_b_mismatch: 0`) are tracked; our exact BITLEN formula is
  additionally tested on known rounding traps: the power-of-two loop in
  `TestArithBBytes` covers radix 256, v = 29, the `bc/testFF1Rounding` KAT
  (radix 256, n = 57) runs through `fpe/thirdparty_test.go`, and radix 2,
  v = 232 (b = 29) is covered by ACVP radix-2 n = 463 and `TestArithBBytes`.

### 10.6 Legacy-only vector handling (strict-only public API)

- No legacy-mode cipher exists. Legacy-only vectors are verified through the
  public strict API as expected rejections:
  - Wycheproof `SmallMessageSize` 138 cases → `ErrDomainTooSmall` (all have
    `n >= 2`).
  - Third-party domain-error vectors (4): `bc/testFF1Bounds/ABCDEFGHI`,
    `bc/testFF1Bounds/ABCD`, and `capitalone/TestIssue14` → `ErrDomainTooSmall`;
    `bc/testFF1/too-short` has `n = 1` and → `ErrInputTooShort` because
    `n < 2` precedes the domain check.
  - Third-party out-of-radix vectors (2): `bc/testFF1w/out-of-radix` and
    `bc/testFF1/outside-radix` → `ErrSymbolOutOfRange`.
- The third-party JSON's `error` field records the legacy/internal sentinel
  labels from extraction time; `fpe/thirdparty_test.go` maps those labels to
  the v1 expectations above. Expected outputs in the JSON are never modified.
- Official NIST samples run only under the strict API (all satisfy 10^6).
- No mutating or legacy helper exists; tests construct a fresh strict cipher
  via the public constructor for each case.

### 10.7 Literal reference oracle

- `fpe/reference_test.go` contains an **independent** transcription of
  SP 800-38G Rev.1 Alg. 1–4 and 5–6 (NUM/STR, PRF, P/Q/S, numeral-string
  Feistel) using `big.Int` and byte-string indexing exactly as written in the
  spec, with no shared code from `arithmetic.go`/`ff1.go`. It is
  test-only and never compiled into the library.
- It is validated against the 9 NIST samples (`TestRefOracleNIST`). ACVP
  vectors are validated by `fpe/acvp_test.go` against the public API, not by
  the oracle.
- It is then used to cross-check the public APIs and production code across
  19 radices (2, 3, 4, 5, 7, 8, 9, 10, 15, 16, 31, 32, 36, 62, 255, 256, 1000,
  65535, 65536), 12 tweak lengths (0, 1, 7, 15, 16, 17, 22, 31, 32, 40, 100,
  257), and 3 AES key sizes (128, 192, 256), including odd/even lengths,
  lengths crossing `b`/`d` block boundaries, all-zero and all-max inputs,
  minimal strict lengths, and dedicated string/byte/error/aliasing checks.
- Keeping the oracle's algorithm distinct (numeral-string rounds vs
  integer-state rounds) ensures the optimized core is genuinely checked.
- The oracle itself is integer-only; it is used only by tests.

### 10.8 Property tests (`fpe/property_test.go`)

- **Exhaustive permutation:** radix 10, length 6 (domain = 10^6 = 1,000,000,
  the strict boundary): enumerate all 10^6 inputs, assert encryption is a
  bijection (bitset of 10^6 outputs, no duplicates), `Decrypt(Encrypt(x)) == x`
  for sampled and boundary inputs, and nothing violates fixed length. The
  test is skipped under `-short`; CI runs the full (not `-short`) suite.
- **Round-trip:** random valid inputs across radices 2..65536 for `Cipher`,
  random valid rune alphabets for `StringCipher`, and arbitrary bytes for
  `ByteCipher`; lengths including minLen/minLen+1/odd/even/long; tweak lengths
  0/1/7/15/16/17/22/31/32/40/100 for `Cipher` and 0/1/16/32/100 for
  `StringCipher` and `ByteCipher`; assert `Decrypt(Encrypt(x)) == x` and
  `Encrypt(Decrypt(y)) == y`.
- **Leading zeros:** inputs with leading zeros preserved in both directions,
  including all-zero strings/bytes and all-max digits; `STR` widths for `u`,
  `v`.
- **Determinism and immutability:** repeated calls identical; input slices and
  tweak not mutated (snapshot compare); mutating input after call does not
  affect results; mutating key/alphabet source data after construction does
  not affect cipher behavior; outputs do not alias inputs.
- **Sensitivity:** single-bit key changes alter ciphertext (all 3 key sizes);
  tweak bit flips/length changes alter output; plaintext changes diffuse.
- **Concurrency:** one cipher shared by many goroutines encrypting and
  decrypting concurrently (with different tweaks) under `go test -race`; results
  match serial computation.
- **Allocation behavior (`fpe/validate_test.go`, white-box):**
  `TestValidateNoAllocations` asserts that the validator helpers are
  allocation-free on the success path, and the length helpers are exercised
  with synthetic values without allocating huge slices. Output freshness and
  non-aliasing are asserted behaviorally by `fpe/api_test.go` and
  `fpe/property_test.go`. There is currently no API-level
  `testing.AllocsPerRun`/`runtime.MemStats` assertion for rejection paths;
  see §6.2 for the `StringCipher` codec allocation during symbol validation.
- **No floating point:** `TestV3NoFloatingPoint` (in
  `fpe/internal_scan_test.go`) parses all non-test `.go` files in the package
  (`fpe/`) with `go/parser` and fails if any `float32`/`float64` type, `math`
  float function, or `big.Float`/`big.Rat` float conversion appears. (The test
  oracle also uses integers only.)

### 10.9 Fuzz targets (`fpe/fuzz_test.go`)

Seeds: NIST sample vectors, edge radix/length combinations, valid and invalid
alphabets/UTF-8, tiny and long messages, and boundary key/tweak lengths.
Inputs are capped to modest sizes so fuzzing stays fast; failing inputs are
stored by Go under `fpe/testdata/fuzz/` and checked in when they expose a
regression.

| Target | Assertions |
|---|---|
| `FuzzV3CipherRoundTrip` | Arbitrary radix, key, tweak, and numeral inputs: never panic; errors wrap exactly one expected sentinel; valid inputs satisfy `Decrypt(Encrypt(x)) == x`, length preservation, output numerals `< radix`, input non-mutation, and non-aliasing fresh outputs. |
| `FuzzV3StringCipher` | Arbitrary key, tweak, alphabet bytes, and input strings: valid alphabets/inputs dominate round-trip and rune-length preservation; invalid alphabets return `ErrInvalidAlphabet`; invalid UTF-8 returns `ErrInvalidUTF8`; out-of-alphabet runes return `ErrSymbolNotInAlphabet`; no panics, input mutation, or aliasing. |
| `FuzzV3ByteCipher` | Arbitrary key, tweak, and byte inputs: `n < 2` gives `ErrInputTooShort`, `n = 2` gives `ErrDomainTooSmall`, `n >= 3` round-trips with length preserved and fresh output; invalid key lengths return `ErrInvalidKeySize`; no panics or aliasing. |

Each target asserts that errors wrap exactly one package sentinel via
`errors.Is` and that output is `nil`/`""` on error. Fuzz targets run a short
time-boxed smoke pass in CI (`-fuzztime=5s` per target, sequential, discovered
dynamically from `fpe/*_test.go`) and the seed corpus runs under normal
`go test`.

### 10.10 Benchmarks and CI

Benchmarks are in `fpe/benchmark_test.go` (§11). The current CI workflow
(`.github/workflows/ci.yml`) runs:

- `gofmt -l .` (fails on any unformatted file), `go build ./...`,
  `go vet ./...`, and `go test -count=1 ./...` on Linux, macOS, and Windows
  with the latest Go 1.26 patch and latest Go 1.27 patch (`1.26.x`, `1.27.x`).
- `go test -race -count=1 ./...` on Linux and macOS for both Go lines.
- A dependency job (Go 1.27.x) that asserts `go.mod` is exactly
  `module github.com/FachengG/fpe` plus `go 1.26.0` (no `toolchain`,
  `require`, or other directives), that `go list -deps` contains only
  standard-library packages plus packages inside `github.com/FachengG/fpe/...`,
  and that `go list -m all` lists only the main module.
- Benchmarks (`-bench=. -benchmem -benchtime=100ms`), informational only.
- A fuzz smoke pass that discovers every `func Fuzz*` in `*_test.go` and runs
  `-fuzztime=5s` per target under `./fpe`.
- The full non-`-short` test run includes the vector suites, testdata integrity
  test, `TestV3NoFloatingPoint`, and the exhaustive radix-10 length-6
  permutation test.

CI also runs a `go mod tidy` cleanliness check in the `deps` job and an
offline Markdown link / whitespace hygiene job.

The following checks are required by project policy but are **not yet wired
into `.github/workflows/ci.yml`** and are tracked as open follow-up items:

- `GOARCH=386 go test ./...` for 32-bit length logic (at least the non-fuzz
  tests).
- `CGO_ENABLED=0 go test ./...`.
- A `go test -cover` report (coverage is not gated).

## 11. Performance design (no premature optimization)

Correctness and review come first; measure and optimize only after all
vectors and the oracle pass.

**Per-call cost model (expected allocations):**

- Output: one `[]uint16` (or `[]byte`/string) of length `n`.
- Numeral conversion: `P`/`Q`/`S` scratch buffers (`Q` size `t + z + 1 + b`,
  `S` size `d`), a `b`-byte temporary for the Q numeral; big integers for
  `a`, `bval`, `y`, moduli, temporaries; codec intermediate slice for
  string/byte input/output.
- Per round: PRF over `(16 + t + z + 1 + b)` bytes
  `= 16 + 16·ceil((t+b+1)/16)` bytes, plus `ceil(d/16) − 1` S-expansion AES
  calls. With `b ≈ v·log2(radix)/8` and `d ≈ b`, this is
  `O((t + n·log2(radix)/8)/16)` AES block calls per round, ×10 rounds. Total
  complexity is linear in `n` and `t`.
- No construction-time cost proportional to message length; constructors do
  only validation, alphabet table copying, and AES key expansion.

**Possible future optimizations (not in v1):**

- Reuse per-call `big.Int` temporaries via a local scratch struct (reduces
  allocations, still per call).
- Replace `big.Int` with fixed-width word arithmetic for `n` up to a bound;
  fast paths for power-of-two radices (shifts/masks instead of Exp/Div).
- Precompute per-cipher immutable radix powers only if proven safe: any cached
  value must be created in the constructor, never mutated, and operands
  cloned before mutation; alternatively cache nothing and recompute per call.
  `radix^u`/`radix^v` depend on `n`, so caching them per cipher is not
  generally possible; avoid transitive maps and locks.
- Direct `[]byte` ↔ numeral handling for `ByteCipher` to avoid an
  intermediate `[]uint16` copy.
- Avoid recomputing PRF prefix blocks (P and tweak are constant across
  rounds); stream the CBC-MAC over Q alone after the constant prefix state.
- `sync.Pool` is **rejected** for v1: shared mutable scratch state violates
  the simple per-call-workspace model and adds concurrency/retention risk;
  revisit only with benchmarks and review if ever needed.

Correctness guardrails for any optimization: all vectors, exhaustive
permutation, oracle differential tests, `-race`, and no-float checks must
continue to pass.

**Benchmark matrix (`fpe/benchmark_test.go`):**

- `BenchmarkV3CipherEncrypt` / `BenchmarkV3CipherDecrypt`: a targeted
  matrix (not a full cross product) with `b.ReportAllocs()`: AES key sizes
  128/192/256 at radix 10 length 6 and radix 36 length 19; radices
  {2, 10, 36, 62, 256, 65536} at their strict minimum lengths
  (20/6/4/4/3/2); longer inputs (radix 2 length 128, radix 10 length 64,
  radix 36 length 128, radix 256 length 64, radix 65536 length 32); tweak
  sizes {0, 16, 32, 100} at radix 10 length 6.
- `BenchmarkV3StringCipherEncrypt` / `BenchmarkV3StringCipherDecrypt`: 10
  named cases over ASCII digit/base-36 and Greek/mixed Unicode alphabets,
  rune counts 4/6/16/64, tweaks 0/16.
- `BenchmarkV3ByteCipherEncrypt` / `BenchmarkV3ByteCipherDecrypt`: byte
  lengths 3/16/64/1024, tweaks 0/16.
- `BenchmarkV3NewCipher`: `NewCipher` (AES-128/192/256, radix 10),
  `NewStringCipher` (ASCII-10, ASCII-36, Greek-10, mixed-10, and Unicode-64
  alphabets), and `NewByteCipher` (AES-128/AES-256).
- No micro-benchmarks of unexported helpers are currently present.

## 12. Module path, Go version and compatibility policy

- **Module path:** `github.com/FachengG/fpe`; public package `fpe` in
  directory `fpe/`; import path `github.com/FachengG/fpe/fpe`. Single module;
  `cmd/fpe` is a separate `package main`; CLI internals live in `internal/cli`.
  The library has no internal packages. Package `fpe` is the umbrella Go FPE
  library; v1 implements FF1 only, and future FPE implementations may be added
  as new files/types in the same package without changing the v1 FF1 API.
- **Go directive:** `go 1.26.0` (three-part form). **Minimum supported Go
  version: Go 1.26.0.** Do not require Go 1.27 as the minimum merely because
  it is the latest release; do not add a `toolchain` directive.
- **Development/CI toolchains:** primary development uses the latest Go 1.27
  patch release. CI must test the latest available Go 1.26 patch release and
  the latest available Go 1.27 patch release.
- **Language/stdlib horizon:** avoid language features and standard-library
  APIs introduced after Go 1.26. Standard-library cryptographic packages
  (`crypto/aes`, `crypto/cipher`) are used; tests use `crypto/sha256`, etc.
  No third-party runtime dependencies.
- **Documentation:** README and release documentation must state the minimum
  Go version (1.26.0) and strict-domain-only policy. Future minimum-version
  increases require justification from security/maintenance/technical needs, a
  check of the official Go release and support policy, documentation of
  compatibility impact, and must land in a minor release, not a patch release.
- **API stability:** v1 exported identifiers, signatures, sentinel identities,
  and documented behavior are frozen per `docs/API.md` §12.
- **Upgrade and maintenance procedures:** minimum-Go-version increases,
  dependency review, NIST/security tracking, deprecation, and decision records
  follow `docs/UPGRADE.md`.

## 13. Implementation structure and internal interfaces

### 13.1 File boundaries and responsibility

See §2. Additional rules:

- `errors.go` owns sentinel definitions only. Validation and API code build
  each wrapped error inline with `fmt.Errorf("%w: ...", sentinel)`; detail
  formatting never receives secret bytes.
- `validate.go` owns all constructor and per-call checks in the exact order
  of §6. Constructor validation is key first everywhere: `NewCipher` validates
  key then radix; `NewStringCipher`/`NewByteCipher` validate key, and
  `NewStringCipher` then validates the alphabet. Per-call validation is
  receiver → length/tweak → symbols → domain.
- `cipher.go`, `string.go`, `byte.go` expose only the public types and
  methods. They call `validate.go` and the core drivers, and never duplicate
  validation.
- The core drivers (`ff1.go`) assume validated inputs and never re-validate
  user input. Public API input validation returns wrapped sentinels and never
  panics. Defensive `panic("fpe: internal error: ...")` guards exist in
  unexported helpers in `prf.go` and `round.go` for programmer-contract
  violations (Q alignment, value bounds, PRF alignment, S-expansion buffer,
  round scratch match); they are unreachable through the validated public
  API, and no exported function contains a direct `panic` statement.
- `StringCipher`/`ByteCipher` conversion is strictly an outer adapter
  (`string.go`, `byte.go`, `codec.go`); `arithmetic.go`, `prf.go`, `round.go`,
  `ff1.go` never import `unicode/utf8` and never inspect strings.
- Future FPE implementations, if added, would introduce new files and concrete
  public types in package `fpe` rather than extending or abstracting the v1
  FF1 internals.

### 13.2 Internal helpers (current signatures, informative)

```go
// errors.go: sentinel definitions only; wrapped errors are built inline with
// fmt.Errorf("%w: ...", sentinel).

// validate.go: pure helpers; the API methods in cipher.go/string.go/byte.go
// enforce the cross-step validation order (receiver -> length/tweak ->
// symbols -> domain). validateDomain delegates to minLenForDomain in
// arithmetic.go.
const (
	minRadix        = 2
	maxRadix        = 65536
	minInputLength  = 2
	maxInputLength  = int64(1<<32 - 1)
	maxTweakLength  = int64(1<<32 - 1)
	strictMinDomain = 1_000_000
)
func validateRadix(radix int) error          // ErrInvalidRadix
func validateKey(key []byte) error           // ErrInvalidKeySize
func validateInputLength(n int) error        // ErrInputTooShort / ErrInputTooLong
func validateTweakLength(t int) error        // ErrTweakTooLong
func validateDomain(radix, n int) error      // ErrDomainTooSmall (exact integer)
func validateNumerals(radix int, x []uint16) error // ErrSymbolOutOfRange
func domainMinLen(radix int) int             // minLenForDomain(radix, 1_000_000)

// codec.go: validated in newStringCodec; immutable after construction.
type stringCodec struct {
	runes []rune          // numeral -> rune; len(runes) is the radix
	index map[rune]uint16 // rune -> numeral
}
func newStringCodec(symbols string) (*stringCodec, error) // ErrInvalidAlphabet
func (c *stringCodec) radix() int
func countRunes(s string) int                // utf8.RuneCountInString semantics
func (c *stringCodec) encode(s string) ([]uint16, error) // ErrInvalidUTF8 then ErrSymbolNotInAlphabet
func (c *stringCodec) decode(src []uint16) string

// arithmetic.go: exact integers only.
func minLenForDomain(radix int, floor uint64) int
func bBytes(radix, v int) int                // (BITLEN(radix^v - 1) + 7) / 8
func dBytes(b int) int                       // 4*((b+3)/4) + 4
func powRadix(radix, exp int) *big.Int
func numRadix(radix int, x []uint16) *big.Int
func strRadix(radix, width int, x *big.Int) []uint16 // fixed width, leading zeros kept
func fixedBytes(x *big.Int, width int) []byte        // big-endian, left zero padded
func modAdd(x, y, mod *big.Int) *big.Int     // (x+y) mod mod, nonnegative
func modSub(x, y, mod *big.Int) *big.Int     // (x-y) mod mod, nonnegative

// prf.go: forward AES only.
func buildP(radix, u, n, t int) [16]byte
func qPad(tweakLen, b int) int               // z in [0,15]
func buildQ(q, tweak []byte, b, z, i int, value *big.Int)
func prf(block cipher.Block, p [16]byte, q []byte, out *[16]byte)
func expandS(block cipher.Block, r [16]byte, d int, dst []byte) // writes dst[:d]

// round.go
type callScratch struct {
	t, b, d, z int
	q, s       []byte
}
func newCallScratch(t, b, d int) *callScratch
func (s *callScratch) roundY(block cipher.Block, p [16]byte, tweak []byte, b, i int, num *big.Int) *big.Int

// ff1.go
func encryptCore(block cipher.Block, radix, n, t int, x []uint16, tweak []byte) []uint16
func decryptCore(block cipher.Block, radix, n, t int, x []uint16, tweak []byte) []uint16
```

These signatures describe the current implementation. Unexported names and
layouts may evolve, but module boundaries, validation order, sentinel mapping,
and no-float rules must stay as specified. The shared core state is immutable
after construction; no options, accessors, legacy helpers, or interface
abstractions appear.

## 14. Resolved design decisions

| # | Decision |
|---|---|
| R1 | Module `github.com/FachengG/fpe`, package `fpe` in `fpe/` (import path `github.com/FachengG/fpe/fpe`); `cmd/fpe` is a separate main package; `go 1.26.0`; no toolchain directive; stdlib only. Package `fpe` is the umbrella Go FPE library; v1 implements FF1 only, with future implementations possible as new files/types. |
| R2 | Public API is exactly `Cipher`, `StringCipher`, `ByteCipher` with the constructors/methods in §3.1 and 11 sentinels; no interfaces, options, config, accessors, constants, or helpers. |
| R3 | Strict domain only (`radix^n >= 1,000,000`); `maxLen = maxTlen = 2^32 - 1` fixed; no legacy switch. |
| R4 | Validation order: receiver → input length/tweak (`n<2`, `n>2^32-1`, `t>2^32-1`) → symbol validity (range / UTF-8 / alphabet) → domain → compute. Domain after symbols. |
| R5 | Constructor order is key-first everywhere: `NewCipher` key then radix; `NewStringCipher` key then alphabet; `NewByteCipher` key. |
| R6 | Errors: 11 fixed sentinels, wrapped with exactly one `%w`, no secret bytes, zero output on error; no panics on caller input (defensive internal-invariant panics in unexported helpers are unreachable via the public API). |
| R7 | Inputs immutable, outputs fresh, tweak per call, nil==empty tweak, immutable concurrency-safe ciphers, no stored tweak, no `sync.Pool`, no `Destroy`. |
| R8 | Legacy-only vectors (142 total: 138 Wycheproof SmallMessageSize + 4 third-party domain-error vectors) run as expected rejections through the public strict API; the 2 third-party out-of-radix vectors expect `ErrSymbolOutOfRange`; no legacy mode and no silent skips. |
| R9 | Test-only literal reference oracle in `fpe/reference_test.go`; external API contract tests in `fpe/api_test.go` (`package fpe_test`). |
| R10 | Test data imported and verified under `fpe/testdata/`; Go test files live under `fpe/` per §10.1. |
