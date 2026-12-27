# FPE Library v1 Public API Design (FF1)

Status: **final v1 public API baseline** (2026-12-27). This document is
normative for the exported surface, validation order, error sentinels, and
behavioral contracts of the `fpe` package's v1 FF1 API. Architecture and
algorithm details are in `docs/ARCHITECTURE.md`; specification conformance policy is
in `docs/SPEC_COMPLIANCE.md`; test-vector provenance and coverage are in
`docs/TEST_INVENTORY.md`; maintenance, upgrade procedures, and decision records
are in `docs/UPGRADE.md`.

Package `fpe` (module `github.com/FachengG/fpe`, package directory `fpe/`) is the umbrella Go
format-preserving-encryption library. **v1 implements FF1 only** (no FF3,
FF3-1, or FF2 now); FF1 is the current and primary implementation. Future FPE
implementations may be added to the same package later as new files and
concrete types, without pre-building interfaces or abstractions in v1 and
without changing the v1 FF1 API. The public types `Cipher`, `StringCipher`, and
`ByteCipher` are the v1 FF1 API.

This API supersedes the earlier option/config/legacy proposal. That proposal
is not part of v1 and is not carried forward as a compatibility shim.

## 1. Package identity and Go policy

| Item | Value |
|---|---|
| Module | `github.com/FachengG/fpe` |
| Package | `fpe`, located in directory `fpe/` |
| Import path | `github.com/FachengG/fpe/fpe` |
| v1 scope | FF1 implementation only (future FPE implementations may add new files/types to package `fpe` later) |
| Minimum Go version | Go 1.26.0 (`go 1.26.0` in `go.mod`) |
| Toolchain directive | None |
| CI Go versions | Latest Go 1.26 patch release and latest Go 1.27 patch release |
| Dependencies | Standard library only (`crypto/aes`, `crypto/cipher`, `encoding/binary`, `errors`, `fmt`, `math/big`, `strings`, `unicode/utf8`) |
| Language/stdlib horizon | No language or standard-library features introduced after Go 1.26 |
| CGO / assembly / build tags | None |
| Build constraints | None |
| Internal packages | Library: none (single package `fpe` under `fpe/`; no library `internal/`, no `util`/`common`). The optional CLI has `cmd/fpe` (main) and `internal/cli`. |

The v1 FF1 API has exactly three concrete public types (`Cipher`,
`StringCipher`, `ByteCipher`), three constructors, six methods, and eleven
sentinel errors. There are no public interfaces, no options or configuration
struct, no accessors, no exported constants, and no exported helpers. Future
FPE implementations, if added, will follow the same concrete-type pattern in
new files/types; v1 does not reserve or pre-build abstraction points for
them.

**Approved signature baseline.** The approved, frozen v1 signatures are the
ones in §2: `radix` is a signed `int` (so negative and out-of-range values
flow through ordinary validation to `ErrInvalidRadix`, with no special
case), and every operation takes the message first and the per-call tweak last
(`Encrypt(plaintext, tweak)`, `Decrypt(ciphertext, tweak)`). Constructor
arguments are likewise fixed: `NewCipher(radix int, key []byte)`,
`NewStringCipher(key []byte, alphabet string)`, and `NewByteCipher(key []byte)`.
These choices — together with the key-first constructor *validation* order in
§5.1 — are deliberate, approved v1 baseline decisions, not incidental details,
and supersede any earlier illustrative sketch that used an unsigned radix type
or tweak-first method arguments. See `docs/ARCHITECTURE.md` §3.2.

## 2. Exported API surface

```go
package fpe

// Cipher is an immutable, concurrency-safe FF1 cipher bound to one radix and
// one AES key. Use NewCipher to construct it. The zero value is not usable and
// returns ErrUninitializedCipher from its methods.
type Cipher struct{ /* unexported immutable fields */ }

// NewCipher validates key and radix (key first) and returns a ready Cipher.
// key must be 16, 24, or 32 bytes (AES-128/192/256); radix must be in
// [2, 65536]. The key slice is not retained.
func NewCipher(radix int, key []byte) (*Cipher, error)

// Encrypt encrypts plaintext, a numeral string in base radix, with the
// per-call tweak. plaintext symbols must be in [0, radix-1]; leading zeros are
// preserved. Nil and empty tweaks are equivalent. The input is not modified
// and the returned slice is freshly allocated. On error it returns nil.
func (c *Cipher) Encrypt(plaintext []uint16, tweak []byte) ([]uint16, error)

// Decrypt decrypts ciphertext, a numeral string in base radix, with the
// per-call tweak. Valid decryption is the exact inverse of Encrypt.
func (c *Cipher) Decrypt(ciphertext []uint16, tweak []byte) ([]uint16, error)

// StringCipher is an immutable, concurrency-safe FF1 cipher bound to one AES
// key and one ordered Unicode rune alphabet. Use NewStringCipher to construct
// it. The zero value is not usable and returns ErrUninitializedCipher.
type StringCipher struct{ /* unexported immutable fields */ }

// NewStringCipher validates key and alphabet and returns a ready StringCipher.
// key must be 16, 24, or 32 bytes. alphabet must be valid UTF-8 with 2 to
// 65536 distinct runes; alphabet order defines numeral values. The key and
// alphabet are not retained by reference.
func NewStringCipher(key []byte, alphabet string) (*StringCipher, error)

// Encrypt encrypts plaintext, a string whose runes all belong to the cipher's
// alphabet, using the per-call tweak. Rune count is preserved (not necessarily
// UTF-8 byte length). The input must be valid UTF-8. On error it returns "".
func (c *StringCipher) Encrypt(plaintext string, tweak []byte) (string, error)

// Decrypt decrypts ciphertext using the per-call tweak. Valid decryption is
// the exact inverse of Encrypt.
func (c *StringCipher) Decrypt(ciphertext string, tweak []byte) (string, error)

// ByteCipher is an immutable, concurrency-safe FF1 cipher with fixed radix 256
// bound to one AES key. Each byte is one symbol. Use NewByteCipher to
// construct it. The zero value is not usable and returns
// ErrUninitializedCipher.
type ByteCipher struct{ /* unexported immutable fields */ }

// NewByteCipher validates key and returns a ready ByteCipher with radix 256.
// key must be 16, 24, or 32 bytes. The key slice is not retained.
func NewByteCipher(key []byte) (*ByteCipher, error)

// Encrypt encrypts plaintext bytes with the per-call tweak. Input and output
// have the same byte length; any byte value 0..255 is valid. The input is not
// modified and the returned slice is freshly allocated. On error it returns
// nil.
func (c *ByteCipher) Encrypt(plaintext []byte, tweak []byte) ([]byte, error)

// Decrypt decrypts ciphertext bytes with the per-call tweak. Valid decryption
// is the exact inverse of Encrypt.
func (c *ByteCipher) Decrypt(ciphertext []byte, tweak []byte) ([]byte, error)

var (
	ErrInvalidKeySize      = errors.New("fpe: invalid AES key size")
	ErrInvalidRadix        = errors.New("fpe: invalid radix")
	ErrInputTooShort       = errors.New("fpe: input is too short")
	ErrInputTooLong        = errors.New("fpe: input is too long")
	ErrDomainTooSmall      = errors.New("fpe: input domain is too small")
	ErrSymbolOutOfRange    = errors.New("fpe: symbol is outside the radix")
	ErrSymbolNotInAlphabet = errors.New("fpe: symbol is not in the alphabet")
	ErrInvalidAlphabet     = errors.New("fpe: invalid alphabet")
	ErrInvalidUTF8         = errors.New("fpe: input is not valid UTF-8")
	ErrTweakTooLong        = errors.New("fpe: tweak is too long")
	ErrUninitializedCipher = errors.New("fpe: cipher is not initialized")
)
```

Doc-comment style: every exported type, function, method, and sentinel has a
Go doc comment beginning with its identifier; the package doc lives in
`doc.go`. Comments state preconditions, error conditions, mutation and
aliasing behavior, and concurrency safety.

The sentinel message strings above are fixed v1 API values and intentionally
use the fixed `fpe:` package prefix; sentinel names (`Err*`) are the stable
identity.

## 3. Usage examples

Examples use a fixed, public NIST test key for illustration; real callers
must use a cryptographically random key of 16, 24, or 32 bytes.

### 3.1 Numeric (`Cipher`)

```go
package main

import (
	"fmt"

	fpe "github.com/FachengG/fpe/fpe"
)

func main() {
	key := []byte{0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c}

	c, err := fpe.NewCipher(10, key)
	if err != nil {
		panic(err)
	}

	// radix 10, n = 6: 10^6 = 1,000,000 satisfies the strict domain floor.
	plaintext := []uint16{0, 1, 2, 3, 4, 5}
	ciphertext, err := c.Encrypt(plaintext, nil)
	if err != nil {
		panic(err)
	}
	recovered, err := c.Decrypt(ciphertext, nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(ciphertext, recovered)
}
```

### 3.2 String (`StringCipher`)

```go
package main

import (
	"fmt"

	fpe "github.com/FachengG/fpe/fpe"
)

func main() {
	key := []byte{0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c}

	sc, err := fpe.NewStringCipher(key, "0123456789")
	if err != nil {
		panic(err)
	}

	ct, err := sc.Encrypt("012345", []byte("tweak"))
	if err != nil {
		panic(err)
	}
	pt, err := sc.Decrypt(ct, []byte("tweak"))
	if err != nil {
		panic(err)
	}
	fmt.Println(ct, pt)
}
```

Alphabet order is significant: `"0123456789"` and `"9876543210"` are
different ciphers. The alphabet may contain arbitrary Unicode runes (up to
65536 distinct code points); normalization and case folding are never applied.

### 3.3 Bytes (`ByteCipher`)

```go
package main

import (
	"fmt"

	fpe "github.com/FachengG/fpe/fpe"
)

func main() {
	key := []byte{0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c}

	bc, err := fpe.NewByteCipher(key)
	if err != nil {
		panic(err)
	}

	// 256^3 = 16,777,216 >= 1,000,000; 3 bytes is the strict minimum.
	plaintext := []byte{0x00, 0x7f, 0xff}
	ciphertext, err := bc.Encrypt(plaintext, nil)
	if err != nil {
		panic(err)
	}
	recovered, err := bc.Decrypt(ciphertext, nil)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%x %x\n", ciphertext, recovered)
}
```

## 4. Domain model and length semantics

### 4.1 Representation

- `Cipher`: symbols are `uint16` values in `[0, radix-1]`, most-significant
  numeral first. Radix is fixed at construction in `[2, 65536]`.
- `StringCipher`: symbols are Unicode code points (runes). The alphabet is an
  ordered sequence of `r` distinct runes, `2 <= r <= 65536`, encoded as valid
  UTF-8 in a Go `string`. Numeral `d` is the rune at alphabet index `d`; order
  defines values. No Unicode normalization (NFC/NFD/NFKC/NFKD), no case
  folding, no grapheme-cluster handling: each rune is one symbol. A user
  combining sequence counts as multiple symbols.
- `ByteCipher`: radix is fixed at 256. Each byte `b` is symbol `uint16(b)`;
  conversion back is `byte(d)`. Any byte value is valid, including `0x00` and
  bytes that are not UTF-8. Output bytes are arbitrary binary data.

### 4.2 Length semantics

| Type | `n` (input length) | Output length | Preserved quantity |
|---|---|---|---|
| `Cipher` | number of `uint16` symbols | `n` | symbol count; leading zeros preserved |
| `StringCipher` | number of runes | same rune count | rune count (not UTF-8 byte length unless the alphabet is ASCII) |
| `ByteCipher` | number of bytes | `n` bytes | byte count; leading zero bytes preserved |

- FF1 is a length-preserving deterministic permutation; `Encrypt` and
  `Decrypt` never change `n`.
- Leading zero symbols (numeral `0`, rune at alphabet index 0, byte `0x00`)
  are significant and preserved.
- For `StringCipher`, the output is a new Go string built from the same
  alphabet; its UTF-8 byte length may differ from the input's byte length while
  its rune count is identical.
- The tweak is not part of the length and does not change output length.

### 4.3 Input symbol rules

- `Cipher`: every `uint16` symbol must satisfy `symbol < radix`. The first
  violating index causes `ErrSymbolOutOfRange`.
- `StringCipher`: input must be valid UTF-8 (`ErrInvalidUTF8` otherwise), and
  every rune must occur in the alphabet (`ErrSymbolNotInAlphabet` otherwise,
  at the first offending rune). The empty alphabet is impossible (alphabet
  count is at least 2).
- `ByteCipher`: every byte is valid; there is no symbol-validity error.
- Inputs are never normalized, trimmed, case-folded, or padded.

## 5. Validation order and precedence

All checks are deterministic, independent of key material, and free of panics
on bad caller input. `Encrypt` and `Decrypt` apply the same rules in the same
order.

### 5.1 Constructors

Validation is ordered; the first failing check determines the returned
sentinel.

| Constructor | Order | Condition | Sentinel |
|---|---|---|---|
| `NewCipher` | 1 | `len(key)` not in `{16, 24, 32}` (including nil/empty) | `ErrInvalidKeySize` |
| `NewCipher` | 2 | `radix < 2` or `radix > 65536` | `ErrInvalidRadix` |
| `NewStringCipher` | 1 | `len(key)` not in `{16, 24, 32}` (including nil/empty) | `ErrInvalidKeySize` |
| `NewStringCipher` | 2 | alphabet is not valid UTF-8, contains duplicate runes, or its rune count is outside `[2, 65536]` | `ErrInvalidAlphabet` |
| `NewByteCipher` | 1 | `len(key)` not in `{16, 24, 32}` (including nil/empty) | `ErrInvalidKeySize` |

Constructor order is **key first everywhere**: `NewCipher` validates key
length first, then radix; `NewStringCipher` and `NewByteCipher` validate key
first, and `NewStringCipher` then validates the alphabet. A failure in AES key
expansion after the length check is unreachable in practice and is mapped
defensively to `ErrInvalidKeySize`. The alphabet is validated as a whole (valid UTF-8,
uniqueness, rune count) under the single sentinel `ErrInvalidAlphabet`; no
alphabet bytes or rune values are included in the error message (only
indices and rune counts are reported).

### 5.2 Per-call methods

Fixed order:

| Step | Check | Sentinel |
|---:|---|---|
| 1 | Receiver/cipher initialized: nil receiver or zero-value receiver (no key/state) | `ErrUninitializedCipher` |
| 2a | `n < 2` | `ErrInputTooShort` |
| 2b | `n > 2^32 - 1` (`4,294,967,295`) | `ErrInputTooLong` |
| 2c | `len(tweak) > 2^32 - 1` | `ErrTweakTooLong` |
| 3a | `Cipher` only: a symbol `>= radix` | `ErrSymbolOutOfRange` |
| 3b | `StringCipher` only: input is not valid UTF-8 | `ErrInvalidUTF8` |
| 3c | `StringCipher` only: a rune is not in the alphabet | `ErrSymbolNotInAlphabet` |
| 4 | Exact domain check: `radix^n < 1,000,000` | `ErrDomainTooSmall` |
| 5 | Compute the FF1 transform | — |

Notes on the order:

- **Step 1 precedes everything.** A nil `*Cipher`/`*StringCipher`/
  `*ByteCipher` and a zero-value `Cipher`/`StringCipher`/`ByteCipher` all
  return `ErrUninitializedCipher` from `Encrypt`/`Decrypt`, even if the other
  arguments are also invalid.
- **Step 2 precedes symbol validation.** An input with too few or too many
  symbols, or an over-long tweak, is rejected before symbols are scanned. For
  `StringCipher`, `n` is the rune count (each invalid UTF-8 byte counts as one
  rune for this count); the length check runs before UTF-8 validity, so a
  short malformed string is `ErrInputTooShort` first.
- **Step 3b precedes 3c.** For `StringCipher`, the whole input is checked for
  UTF-8 validity first; only if it is valid UTF-8 are runes checked against the
  alphabet.
- **Step 4 is deliberately after symbol validity** (per user specification
  §8.2). Invalid symbols are reported even when the message is also too short
  for the domain. Consequences:
  - `n = 0` or `n = 1` always returns `ErrInputTooShort` in step 2, not
    `ErrDomainTooSmall`.
  - `ByteCipher` with `n = 2` passes step 2 (`n >= 2`) and returns
    `ErrDomainTooSmall` because `256^2 = 65,536 < 1,000,000`. The strict
    minimum accepted `ByteCipher` length is 3 (`256^3 = 16,777,216`).
  - A radix-10 input of length 5 with a symbol `10` returns
    `ErrSymbolOutOfRange`, while a valid-symbol length-5 input returns
    `ErrDomainTooSmall`.
- Step 2 bounds are fixed and not configurable: `n` and tweak length are
  limited only by the SP 800-38G fields (`n < 2^32`, `t < 2^32`). Callers must
  impose their own practical memory/time limits; see §7.
- `nil` and empty (`[]byte{}`) tweaks are equivalent: both have length 0 and
  represent `t = 0`.
- Validation does not mutate or retain any input, and no partial output is
  returned on error: a slice result is `nil` and a string result is `""`.
- If multiple errors of the same step class exist, the one in the step's
  stated order wins (length and tweak checks in the listed order; symbol
  scanning left to right). Once a step fails, later steps are not reached.

## 6. Error model

### 6.1 Sentinels and matching

- The eleven sentinels in §2 are package-level `var` values created with
  `errors.New` and exact fixed message strings. They are the complete public
  error surface.
- Every error returned by an exported constructor or method is either one of
  these sentinels or wraps **exactly one** sentinel via
  `fmt.Errorf("%w: <detail>", sentinel)`. `errors.Is(err, ErrSentinel)` is the
  supported matching mechanism; callers must not match error strings.
- No error joins multiple sentinels (`errors.Join` is not used) and no error
  wraps more than one `%w`.
- Sentinel values are never redefined; callers may compare with `errors.Is`.
  Wrapped detail text may become more descriptive within v1 but never includes
  key, tweak, plaintext, ciphertext, symbol, or alphabet bytes.
- No panics are used for caller-input validation, and every error returned by
  an exported function wraps one of the 11 sentinels. Production code contains
  defensive `panic("fpe: internal error: ...")` guards in unexported helpers
  (`prf.go`, `round.go`) for programmer-contract violations (Q alignment,
  value bounds, PRF alignment, S-expansion buffer, round scratch match); these
  are unreachable from validated public API inputs, and no exported function
  contains a direct `panic` statement.

### 6.2 Returned-when summary

| Sentinel | Returned when |
|---|---|
| `ErrInvalidKeySize` | Constructor: `len(key)` is not 16, 24, or 32 (including nil/empty). |
| `ErrInvalidRadix` | `NewCipher`: `radix < 2` or `radix > 65536`. |
| `ErrInputTooShort` | Per call: input length `n < 2` (symbols, runes, or bytes). |
| `ErrInputTooLong` | Per call: input length `n > 2^32 - 1`. |
| `ErrDomainTooSmall` | Per call: after length/tweak and symbol checks pass, `radix^n < 1,000,000`. For `StringCipher`, `radix` is the alphabet rune count; for `ByteCipher`, radix is 256 (so 2 bytes is rejected, 3 is accepted). |
| `ErrSymbolOutOfRange` | `Cipher` call: some `uint16` symbol is `>= radix`. |
| `ErrSymbolNotInAlphabet` | `StringCipher` call: input is valid UTF-8 but some rune is not present in the alphabet. |
| `ErrInvalidAlphabet` | `NewStringCipher`: alphabet is invalid UTF-8, has duplicate runes, or has a rune count outside `[2, 65536]`. |
| `ErrInvalidUTF8` | `StringCipher` call: input string is not valid UTF-8. |
| `ErrTweakTooLong` | Per call: `len(tweak) > 2^32 - 1`. |
| `ErrUninitializedCipher` | Per call: nil receiver or zero-value receiver of any of the three types. |

## 7. Strict domain policy and limits

- Strict mode is the **only** public mode: for every call,
  `radix^n >= 1,000,000` is required. There is no option, environment
  variable, magic value, auto-detection, or retry path for the 2016 floor of
  100.
- `maxLen` and `maxTlen` are fixed at `2^32 - 1` (the SP 800-38G field
  bounds). They are not configurable. The library does not impose a hidden
  default length or tweak cap. On 32-bit platforms Go's maximum slice/string
  length (`2^31 - 1`) is lower than `2^32 - 1`; length checks still compare as
  `int64` and never truncate (see `docs/ARCHITECTURE.md` §6.4).
- Practical resource limits are the caller's responsibility. A valid request
  with a very large `n` or tweak can consume proportional memory and CPU; it
  is not rejected as "too long" merely for being impractical. Callers handling
  untrusted lengths should pre-check their own limits before calling.
- Minimum accepted lengths under strict domain (`radix^n >= 1,000,000`):

| radix | 2 | 3 | 8 | 10 | 16 | 26 | 36 | 62 | 256 | 1000 | 65536 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| strict min length | 20 | 13 | 7 | 6 | 5 | 5 | 4 | 4 | 3 | 2 | 2 |

Boundary examples: radix 10 accepts `n >= 6` (`10^6 = 1,000,000`), rejects
`n = 5` with `ErrDomainTooSmall`; radix 2 accepts `n >= 20`, rejects `n = 19`;
radix 1000 accepts `n = 2`; `ByteCipher` accepts `n >= 3`, rejects `n = 2`;
`n = 0` and `n = 1` return `ErrInputTooShort` before the domain check.
- The exact check uses integer arithmetic only (`math/big` or exact integer
  loop); no floating point is used anywhere in validation or computation.

## 8. Memory, aliasing, and output contract

- **Key:** the caller's key slice is consumed during construction and never
  retained by reference. Mutating the key slice after construction has no
  effect on the cipher.
- **Alphabet:** `NewStringCipher` copies/decodes the alphabet into immutable
  internal tables; the caller's string is immutable in Go and no reference to
  its storage is retained. Mutating any source buffer has no effect.
- **Tweak:** per call only, never stored on the cipher, never retained after
  return. `nil` and empty tweak are identical.
- **Inputs:** never mutated (`[]uint16`, `[]byte`, `string`).
- **Outputs:** always freshly allocated; never alias inputs, tweaks, key, or
  internal cipher state. `Encrypt`/`Decrypt` return:
  - `Cipher`: a new `[]uint16` of length `n`;
  - `StringCipher`: a new Go `string` of `n` runes;
  - `ByteCipher`: a new `[]byte` of length `n`.
- **On error:** return the zero value only (`nil` slice, `""` string); never a
  partial result.
- **Workspace:** all per-call scratch (big integers, `P`/`Q`/`S` buffers,
  temporary numeral slices, codec buffers) is local to the call. No
  package-level mutable state, no lazy initialization, no caches mutated after
  construction, and no `sync.Pool`.
- **No key erasure:** there is no `Destroy`, `Close`, or zeroization API. Go
  cannot guarantee erasure of copies made by the runtime or by AES key
  expansion; the library does not claim otherwise.
- **Leading zeros:** preserved in all directions. Output numeral `0`, rune at
  alphabet index 0, and byte `0x00` are emitted when the fixed-width result
  requires them.

## 9. Concurrency, lifecycle, and receiver state

- **Immutable after construction:** `Cipher`, `StringCipher`, and
  `ByteCipher` contain only immutable fields after their constructors return.
- **Concurrency-safe:** one pointer may be shared by any number of goroutines
  calling `Encrypt`/`Decrypt` concurrently with different inputs and tweaks.
  No locks or atomics are required because there is no mutable shared state.
  `crypto/aes` `cipher.Block.Encrypt` is stateless and safe for concurrent use.
- **Per-call tweak:** the tweak is passed to each call; there is no stored
  tweak and no `SetTweak`. Two goroutines can use different tweaks safely.
- **Lifecycle:** construct once, use any number of times, drop the reference
  when done. There is no finalizer, no `Close`, no `Destroy`, no reset.
- **Nil and zero receivers:** a nil pointer or a zero-value `Cipher`,
  `StringCipher`, or `ByteCipher` is uninitialized. Every method returns
  `ErrUninitializedCipher` (with `nil` or `""` output) and never panics.
- **Value copies:** copying a dereferenced cipher value is not a supported
  construction path; the copies share immutable state and remain safe to read,
  but the zero value remains unusable. Construct with the constructors.

## 10. Security properties and non-claims

- FF1 is a deterministic, unauthenticated, length-preserving format-preserving
  encryption mode. Equal key/radix/tweak/plaintext yield equal ciphertext.
- Decryption with a wrong key or tweak returns well-formed wrong data, not an
  error. There is no authentication or integrity check.
- **No constant-time claim:** `math/big` operations have data-dependent timing,
  and `crypto/aes` is hardware-dependent in its timing characteristics. The
  library makes no constant-time or side-channel-hardening guarantee.
- Forward AES only (`aes.Block.Encrypt`) for `CIPH_K`; inverse AES is not
  implemented or selectable (SP 800-38G Rev.1 requires forward AES for FF1).
- The strict `radix^n >= 1,000,000` floor mitigates small-domain attacks
  described in Rev.1 Appendix A.2. The 2016 small-domain compatibility mode is
  not exposed in v1; if it is ever added, it must be separately designed and
  security-reviewed, and must not silently weaken the default.
- Callers are responsible for key generation, key management, key rotation,
  random tweak selection where needed, and imposing practical input-size
  limits.

## 11. Not in v1 (and rationale)

| Excluded item | Rationale |
|---|---|
| Public interfaces | The three concrete v1 FF1 types are the whole contract. Interfaces add mocking/implementation surface without a use case; future FPE implementations can add new concrete types/files in package `fpe` without interfaces. `crypto/cipher.Block` injection is deliberately excluded (see below). |
| `Options` / config struct | Radix and key are the only configuration, supplied at construction. Fixed spec limits avoid mutable configuration, default drift, and option-ordering bugs. |
| Legacy 2016 / allow-small-domain switch | v1 implements the stricter Rev.1 2PD policy (`radix^n >= 1,000,000`). Exposing a weaker floor via a simple flag conflates two security policies. If needed, a legacy mode must be separately designed and security-reviewed, not added as an option in v1. |
| Accessors (`Radix`, limits, alphabets, etc.) | Limits are fixed spec bounds, and inputs already define radix/alphabet. Accessors add surface and invite treating configuration as mutable state. |
| Stored tweak / `SetTweak` | Tweak is per-message and per-call. Storing it creates aliasing, concurrency, and misuse hazards. |
| Streaming / `io.Reader`-style APIs | FF1 is a global permutation over the whole message (Feistel over all symbols); it cannot be composed block-by-block. Callers buffer the full message and impose their own practical limits. |
| `context.Context` parameters | A single FF1 call is a bounded synchronizable transform; cancellation mid-call would require partial-state semantics and per-call checking overhead. Callers that need cancellation can run calls in their own goroutine/worker pool. |
| `Destroy` / key erasure / zeroization | Go provides no reliable erasure guarantee for runtime copies, AES key schedule state, or the GC; such an API would imply security it cannot deliver. |
| Injectable block cipher | SP 800-38G Rev.1 mandates forward AES for FF1 with AES-128/192/256. Injection enables non-interoperable inverse AES or weak ciphers. `crypto/aes` is standard-library only. |
| Streaming or in-place encryption | Outputs must be freshly allocated and never alias inputs; in-place APIs complicate error atomicity and aliasing guarantees. |
| Predefined alphabets, normalization, case folding | Alphabet order defines numeral values and is part of the ciphertext contract; implicit normalization breaks interoperability and determinism. Callers supply the exact rune sequence. |
| Exported component helpers (`PRF`, `S`, `P`, `Q`, codecs) | NIST does not approve FF1 component functions for independent use; exposing them invites misuse and freezes internals. |
| Exported sentinel-detail constructors or error types | `errors.Is` against the 11 sentinels is the contract; detail text is not a stable API. |
| Exported constants for limits | Limits are fixed and documented; exported constants add surface and risk versioning mismatches without practical value. |
| FF3, FF3-1, FF2, other FPE modes | Not part of v1: Rev.1 2PD's FF1 is the current implementation (FF3-1 was in the obsoleted 2019 IPD). Future implementations may be added to package `fpe` later as separate concrete types/files, not through v1 options or interfaces. |
| Floating-point math | Rev.1 2PD prohibits floating-point representations/arithmetic; all math is exact integers via `math/big`. |
| Non-stdlib dependencies, CGO, assembly | Keeps the module auditable and portable: standard library only, pure Go, no build tags. |

## 12. Compatibility and release policy

- **v1 API stability:** the exported identifiers in §2, their signatures,
  sentinel identities and fixed sentinel texts, and the behavioral contracts in
  §4–§9 are frozen for v1. Backward-compatible bug fixes are allowed only when
  they preserve outputs for valid SP 800-38G inputs and all documented error
  outcomes.
- **No silent output changes:** for fixed AES key, radix/alphabet, tweak, and
  input, ciphertext/plaintext outputs are fixed by SP 800-38G Rev.1 and 2016
  (identical FF1 transform). Optimizations must remain output-identical.
- **Additive changes:** v1 fixes the FF1 API. Future FPE implementations, if
  added, would be additive (new concrete types/files in package `fpe`), require
  a minor version bump and design review, and must not alter the v1 FF1 types,
  methods, sentinels, or behavior. An additive legacy FF1 mode would require
  separate design and security review first. Removing or changing existing
  exported identifiers would require a new major version.
- **Error behavior:** the 11 sentinels remain matchable with `errors.Is`
  throughout v1. Wrapped detail wording is not frozen, but never includes
  secret/user data.
- **Go version policy:** minimum Go 1.26.0; `go.mod` uses `go 1.26.0` with no
  `toolchain` directive; CI tests the latest Go 1.26 patch and latest Go 1.27
  patch; library code avoids language/stdlib features added after Go 1.26. A
  future increase in the minimum Go version requires a documented
  security/maintenance reason, a check of the Go release/support policy, and
  must land in a minor release, never a patch release.
- **Dependencies:** standard library only; no third-party modules, no CGO, no
  assembly, no platform-specific files.
- **Documentation:** `README`, package docs, and release notes must state the
  minimum Go version and the strict-domain-only policy.
- **Maintenance and upgrade procedures:** the step-by-step procedures for
  raising the minimum Go version, reviewing/adding dependencies, tracking
  SP 800-38G and FF1 security developments, deprecating API or CLI behavior,
  and recording decisions are in `docs/UPGRADE.md`.

## 13. Conformance mapping

The validation rules above implement `docs/SPEC_COMPLIANCE.md` V1–V8:

- V1 radix/symbol range → `ErrInvalidRadix`, `ErrSymbolOutOfRange`.
- V2 key length → `ErrInvalidKeySize`.
- V3 length/domain → `ErrInputTooShort`, `ErrInputTooLong`,
  `ErrDomainTooSmall` (fixed `n < 2^32`, strict floor `10^6`).
- V4 tweak → `ErrTweakTooLong` (fixed `t < 2^32`, empty allowed).
- V5 constructor validation → key-first sentinels (`NewCipher`: key then radix; `NewStringCipher`: key then alphabet; `NewByteCipher`: key).
- V6 symbols/Unicode → `ErrInvalidUTF8`, `ErrSymbolNotInAlphabet`,
  `ErrSymbolOutOfRange`.
- V7 operations → identical validation order for encrypt/decrypt, length
  preservation, leading-zero preservation, no input mutation.
- V8 precedence → domain checked after symbol validity (step 4 after step 3);
  receiver → length/tweak → symbols → domain → compute.
