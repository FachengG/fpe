# Using `fpe`

This guide describes how to use the `fpe` Go library and summarizes CLI
usage. The normative API contract is [API.md](API.md); the full CLI reference
is [CLI.md](CLI.md). For concepts and when to use FPE, start with
[overview.md](overview.md).

All keys in this guide are **example-only public values**. Generate a random
AES key for real data (see "Key management" in [SECURITY.md](../SECURITY.md)).

## Library at a glance

Import the package with:

```go
import fpe "github.com/FachengG/fpe/fpe"
```

The v1 public API has exactly three concrete types and eleven sentinel
errors:

| Type | Input and output | Radix / alphabet | Minimum input |
|---|---|---|---|
| `Cipher` | `[]uint16` numerals; each must be in `[0, radix-1]` | Fixed `int` radix in `2..65536` | 2 symbols, and `radix^n >= 1,000,000` |
| `StringCipher` | `string` of Unicode runes; every rune must be in the alphabet | Ordered alphabet of `2..65536` distinct runes | 2 runes, and `radix^n >= 1,000,000` |
| `ByteCipher` | `[]byte`; every byte value is valid | Fixed radix 256 | 3 bytes (`256^2 < 1,000,000 <= 256^3`) |

The constructors are `NewCipher(radix int, key []byte)`,
`NewStringCipher(key []byte, alphabet string)`, and
`NewByteCipher(key []byte)`. Every cipher type has:

```go
Encrypt(plaintext, tweak)
Decrypt(ciphertext, tweak)
```

The message is always the first argument and the per-call tweak is always
the second. Keys must be AES-128, AES-192, or AES-256 keys: exactly 16, 24,
or 32 bytes. Ciphers are immutable after construction and safe for
concurrent use.

## Numeric strings with `Cipher`

`Cipher` encrypts numeral strings represented as `[]uint16` values in a fixed
radix in `[2, 65536]`. The digits are most significant first. Leading zero
numerals are significant and preserved.

```go
package main

import (
	"encoding/hex"
	"fmt"
	"log"

	fpe "github.com/FachengG/fpe/fpe"
)

func main() {
	// EXAMPLE KEY ONLY: the public AES-128 sample key from NIST SP 800-38G.
	key, err := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	if err != nil {
		log.Fatal(err)
	}

	c, err := fpe.NewCipher(10, key) // radix 10, key validated first
	if err != nil {
		log.Fatal(err)
	}

	// NIST SP 800-38G FF1 sample 1: 10 decimal digits, empty tweak.
	plaintext := []uint16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	ct, err := c.Encrypt(plaintext, nil) // nil is the empty tweak
	if err != nil {
		log.Fatal(err)
	}
	pt, err := c.Decrypt(ct, nil)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(ct)
	fmt.Println(pt)
}
```

Output:

```text
[2 4 3 3 4 7 7 4 8 4]
[0 1 2 3 4 5 6 7 8 9]
```

At radix 10 the minimum input length is 6 digits, because `10^5 = 100,000`
is below the strict domain floor and `10^6 = 1,000,000` meets it.

## Unicode strings with `StringCipher`

`StringCipher` encrypts and decrypts Go strings over an ordered alphabet. The
alphabet is a valid UTF-8 string containing between 2 and 65,536 distinct
Unicode code points (runes). The rune at alphabet index `d` is the numeral
for digit value `d`, so **alphabet order is significant**: `"0123456789"` and
`"9876543210"` define different ciphers. The radix is the number of runes in
the alphabet.

```go
package main

import (
	"fmt"
	"log"

	fpe "github.com/FachengG/fpe/fpe"
)

func main() {
	// EXAMPLE KEY ONLY: 16 ASCII bytes = AES-128. Use a random key in real code.
	key := []byte("0123456789abcdef")

	sc, err := fpe.NewStringCipher(key, "0123456789")
	if err != nil {
		log.Fatal(err)
	}

	tweak := []byte("example-tweak") // public context; optional per call
	ct, err := sc.Encrypt("123456", tweak)
	if err != nil {
		log.Fatal(err)
	}
	pt, err := sc.Decrypt(ct, tweak)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ct)
	fmt.Println(pt)
}
```

Output:

```text
215498
123456
```

Because the alphabet has 10 runes, 6 runes are the minimum accepted length.
With the empty tweak and the same key and alphabet, `"123456"` encrypts to
`"419177"`; see [Tweaks](#tweaks) below.

### Unicode and symbol rules

- **Each rune is one symbol.** No Unicode normalization (NFC, NFD, NFKC,
  NFKD), no case folding, and no grapheme-cluster segmentation is applied. A
  combining sequence counts as multiple runes. Normalize or fold input
  yourself before encryption if your application needs canonical forms, and
  apply the same transformation before decryption.
- **Rune count is preserved, not UTF-8 byte length.** The output has the same
  number of runes as the input and uses the same alphabet, but its UTF-8 byte
  length may differ when the alphabet mixes 1-byte and multi-byte runes. For
  ASCII-only alphabets, rune count and byte length coincide.
- **Every input rune must appear in the alphabet.** The entire input must be
  valid UTF-8; otherwise `ErrInvalidUTF8` is returned before alphabet
  membership is checked. An unknown but valid rune returns
  `ErrSymbolNotInAlphabet`.
- **Whitespace and control characters are ordinary symbols only when they
  are in the alphabet.** Spaces, tabs, newlines, and NUL are not trimmed or
  rejected unless they are absent from the alphabet. For example,
  `"01 \n\x00"` is a valid 5-rune alphabet (radix 5, minimum 9 runes), and
  inputs must match those symbols exactly.

Rune length versus UTF-8 byte length, with an 18-rune alphabet that mixes
ASCII digits and 2-byte Greek letters:

```go
alpha := "0123456789αβγδεζηθ" // 18 runes; 18^5 = 1,889,568 >= 1,000,000
c, err := fpe.NewStringCipher([]byte("0123456789abcdef"), alpha) // EXAMPLE KEY
if err != nil {
	log.Fatal(err)
}
ct, err := c.Encrypt("01234", nil) // 5 runes, 5 UTF-8 bytes
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct, utf8.RuneCountInString(ct), len(ct))
```

Output:

```text
5γθε2 5 8
```

The plaintext is 5 runes (5 bytes); the ciphertext is 5 runes (8 bytes). The
rune count is preserved; the byte length is not.

**Trailing-newline pitfall.** A newline in the input is a real symbol. If
your alphabet is `"0123456789"`, then `"123456\n"` has 7 runes, and the
newline is rejected with `ErrSymbolNotInAlphabet` at rune index 6. `echo`
adds a newline automatically; when building inputs in a shell, prefer
`printf '%s'`, and in Go do not append `\n` unless your alphabet includes it
and you intend to encrypt it. The same applies to CLI `--input-file` and
stdin, which preserve bytes exactly.

Alphabet validation uses `ErrInvalidAlphabet` for invalid UTF-8, duplicate
runes, or a rune count outside `2..65536`. For example, `"001"`, `"0"`, `""`,
and `"01\xff"` are rejected at construction. The alphabet is copied at
construction; mutating the original string is impossible, and the cipher
does not depend on later state.

## Binary data with `ByteCipher`

`ByteCipher` has fixed radix 256. Each byte is one symbol, and every byte
value `0x00..0xFF` is valid: there is no symbol-validity error. Input and
output are arbitrary binary data of the same byte length, and outputs are not
required to be valid UTF-8 or printable. The minimum input is 3 bytes.

```go
package main

import (
	"encoding/hex"
	"fmt"
	"log"

	fpe "github.com/FachengG/fpe/fpe"
)

func main() {
	// EXAMPLE KEY ONLY: 16 ASCII bytes = AES-128.
	key := []byte("0123456789abcdef")

	bc, err := fpe.NewByteCipher(key)
	if err != nil {
		log.Fatal(err)
	}

	plaintext := []byte{0x00, 0x01, 0x02} // 3 bytes; leading 0x00 is preserved
	ct, err := bc.Encrypt(plaintext, []byte("example-tweak"))
	if err != nil {
		log.Fatal(err)
	}
	pt, err := bc.Decrypt(ct, []byte("example-tweak"))
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(hex.EncodeToString(ct))
	fmt.Println(hex.EncodeToString(pt))
}
```

Output:

```text
295cf4
000102
```

Encrypting the minimum-length 3-byte plaintext `00 00 00` with the empty
tweak gives `b5277b`. A 2-byte input passes the length rule (`n >= 2`) but
fails the domain floor with `ErrDomainTooSmall`, because `256^2 = 65,536 <
1,000,000`.

## Tweaks

A tweak is optional per-call context. It is the second argument to every
`Encrypt` and `Decrypt` call and is never stored on the cipher.

- **Length:** `0..2^32-1` bytes. A longer tweak returns `ErrTweakTooLong`.
- **Empty tweak:** `nil` and `[]byte{}` (or `""`) are equivalent; both have
  length 0 and produce the same result.
- **Public, not secret:** the tweak is mixed into the FF1 computation to
  separate contexts, but it is assumed to be visible to an attacker. It is
  not a key, secret nonce, or integrity tag.
- **Sensitivity:** encryption with different tweaks produces different
  permutations, and decryption requires the same tweak that was used to
  encrypt. A wrong tweak does not fail; it returns different, well-formed
  plaintext.
- **No length effect:** the tweak does not change the input/output length.
- **Concurrency:** because the tweak is per call, concurrent calls on the
  same cipher may use different tweaks.

Using the example key `"0123456789abcdef"` and decimal alphabet
`"0123456789"`:

| Operation | Tweak | Result |
|---|---|---|
| Encrypt `"123456"` | `nil` or empty | `"419177"` |
| Encrypt `"123456"` | `"example-tweak"` | `"215498"` |
| Decrypt `"215498"` | `"example-tweak"` | `"123456"` |
| Decrypt `"215498"` | `"other-tweak"` | `"944562"` with no error |

The last row illustrates both tweak sensitivity and the absence of
authentication: the wrong tweak still produces a valid 6-digit string.

## Domain, length, and validation rules

Every `Encrypt` and `Decrypt` call must satisfy the strict domain floor:

```text
radix^n >= 1,000,000
```

where `n` is the number of symbols, runes, or bytes and `radix` is the
configured radix or alphabet rune count. This floor comes from the SP 800-38G
Rev.1 Second Public Draft parameter profile and is the only mode `fpe`
offers; there is no legacy small-domain option, flag, or environment
variable.

Minimum input length under this floor:

| Radix | Minimum `n` | Boundary |
|---:|---:|---|
| 2 | 20 | `2^20 = 1,048,576` |
| 3 | 13 | `3^13 = 1,594,323` |
| 8 | 7 | `8^7 = 2,097,152` |
| 10 | 6 | `10^6 = 1,000,000` |
| 16 | 5 | `16^5 = 1,048,576` |
| 26 | 5 | `26^5 = 11,881,376` |
| 36 | 4 | `36^4 = 1,679,616` |
| 62 | 4 | `62^4 = 14,776,336` |
| 256 | 3 | `256^3 = 16,777,216` |
| 1000 or more | 2 | `1000^2 = 1,000,000` |

Other limits:

- **Input length:** `2 <= n <= 2^32-1` symbols, runes, or bytes. `n < 2`
  returns `ErrInputTooShort`; `n > 2^32-1` returns `ErrInputTooLong`.
  The upper bound is an SP 800-38G field limit, not a practical resource
  limit.
- **Tweak length:** `0..2^32-1` bytes; longer returns `ErrTweakTooLong`.
- **Keys:** 16, 24, or 32 bytes; any other length returns
  `ErrInvalidKeySize`.
- **Radix:** integer `2..65536` for `NewCipher`; an alphabet of `2..65536`
  distinct runes for `NewStringCipher`; fixed 256 for `ByteCipher`.
- **StringCipher length count:** `n` is the rune count. For invalid UTF-8
  input, each invalid byte counts as one rune for the length check, so a
  1-byte invalid string is `ErrInputTooShort`, while a 2-byte invalid string
  reaches `ErrInvalidUTF8`.
- **Practical limits:** the library does not impose size caps beyond those
  field limits. A request near the field limits can consume large amounts of
  memory and CPU; callers handling untrusted lengths must impose their own
  limits before calling. The CLI documents separate practical limits (64 MiB
  input, 1 MiB alphabet file, 4 KiB key file).

## Validation order and sentinel errors

Constructors validate the **key first**:

1. `NewCipher`: key length (`ErrInvalidKeySize`), then radix
   (`ErrInvalidRadix`).
2. `NewStringCipher`: key length (`ErrInvalidKeySize`), then alphabet
   (`ErrInvalidAlphabet`).
3. `NewByteCipher`: key length (`ErrInvalidKeySize`).

`Encrypt` and `Decrypt` validate in the same fixed order:

1. **Cipher initialized.** A nil receiver or zero-value `Cipher`,
   `StringCipher`, or `ByteCipher` returns `ErrUninitializedCipher`. Methods
   on these values never panic.
2. **Input length.** `n < 2` returns `ErrInputTooShort`; `n > 2^32-1`
   returns `ErrInputTooLong`.
3. **Tweak length.** `len(tweak) > 2^32-1` returns `ErrTweakTooLong`.
4. **Symbols.**
   - `Cipher`: the first numeral `>= radix` returns `ErrSymbolOutOfRange`.
   - `StringCipher`: invalid UTF-8 in the input returns `ErrInvalidUTF8`
     (checked for the whole input first); then the first rune not in the
     alphabet returns `ErrSymbolNotInAlphabet`.
   - `ByteCipher`: every byte is valid; no symbol error exists.
5. **Domain.** `radix^n < 1,000,000` returns `ErrDomainTooSmall`.
6. **Compute.** The FF1 transform runs and returns a fresh result.

Consequences of this order:

| Call (radix 10 unless noted) | Result |
|---|---|
| `sc.Encrypt("1", nil)` | `ErrInputTooShort` (not `ErrDomainTooSmall`) |
| `sc.Encrypt("12345", nil)` | `ErrDomainTooSmall` |
| `sc.Encrypt("1234x", nil)` | `ErrSymbolNotInAlphabet` (symbol check precedes domain) |
| `sc.Encrypt("\xff\xfe", nil)` | `ErrInvalidUTF8` |
| `sc.Encrypt("\xff", nil)` | `ErrInputTooShort` (length check precedes UTF-8) |
| `cc.Encrypt([]uint16{0, 1, 2, 3, 10}, nil)` | `ErrSymbolOutOfRange` |
| `bc.Encrypt([]byte{1, 2}, nil)` | `ErrDomainTooSmall` (256^2 < 1,000,000) |
| `NewCipher(1, []byte("short"))` | `ErrInvalidKeySize` (key validated before radix) |

Every failure wraps exactly one of these eleven sentinels. Match them with
`errors.Is`; do not compare error strings. Error messages start with `fpe:`
and contain only lengths, indices, radix values, and limits — never key,
tweak, plaintext, or ciphertext material. Error detail text may become more
descriptive within v1, so only `errors.Is` matching is stable. On error,
slice results are `nil` and string results are `""`; no partial output is
returned.

| Sentinel | Returned when |
|---|---|
| `ErrInvalidKeySize` | Constructor: key length is not 16, 24, or 32 bytes, including nil or empty. |
| `ErrInvalidRadix` | `NewCipher`: radix `< 2` or `> 65536`. |
| `ErrInvalidAlphabet` | `NewStringCipher`: alphabet is not valid UTF-8, contains duplicate runes, or has a rune count outside `2..65536`. |
| `ErrInputTooShort` | Call: input length `n < 2` symbols, runes, or bytes. |
| `ErrInputTooLong` | Call: input length `n > 2^32 - 1` (4,294,967,295). |
| `ErrTweakTooLong` | Call: tweak length `> 2^32 - 1` bytes. |
| `ErrSymbolOutOfRange` | `Cipher` call: a `uint16` symbol is `>= radix`. |
| `ErrInvalidUTF8` | `StringCipher` call: input string is not valid UTF-8. |
| `ErrSymbolNotInAlphabet` | `StringCipher` call: a rune is not present in the alphabet. |
| `ErrDomainTooSmall` | Call: after earlier checks pass, `radix^n < 1,000,000`. |
| `ErrUninitializedCipher` | Call: nil receiver or zero-value receiver of any of the three cipher types. |

## Error handling pattern

```go
package main

import (
	"errors"
	"fmt"

	fpe "github.com/FachengG/fpe/fpe"
)

func main() {
	key := []byte("0123456789abcdef") // EXAMPLE KEY ONLY
	c, err := fpe.NewCipher(10, key)
	if err != nil {
		fmt.Println("constructor:", errors.Is(err, fpe.ErrInvalidKeySize), errors.Is(err, fpe.ErrInvalidRadix))
		return
	}

	for _, input := range [][]uint16{
		{0, 1, 2, 3, 4, 5},  // valid: 10^6 >= 1,000,000
		{0, 1, 2, 3, 4},     // too small domain
		{0, 1, 2, 3, 4, 10}, // symbol 10 is out of range for radix 10
	} {
		_, err := c.Encrypt(input, nil)
		switch {
		case err == nil:
			fmt.Println("ok")
		case errors.Is(err, fpe.ErrDomainTooSmall):
			fmt.Println("domain too small")
		case errors.Is(err, fpe.ErrSymbolOutOfRange):
			fmt.Println("symbol out of range")
		default:
			fmt.Println("other error:", err)
		}
	}
}
```

Output:

```text
ok
domain too small
symbol out of range
```

## Ownership, concurrency, and memory

- **Immutable ciphers.** `Cipher`, `StringCipher`, and `ByteCipher` are
  immutable after construction and safe for concurrent use by multiple
  goroutines. There is no mutable shared state; per-call workspace is local
  to each call.
- **Key handling.** The key slice is consumed during AES key expansion and
  is not retained. Mutating the key slice after the constructor returns has
  no effect on the cipher. The alphabet is copied into immutable internal
  tables.
- **No mutation of inputs.** Plaintext, ciphertext, and tweak slices are
  never modified. Do not mutate an input buffer while a call using it is in
  flight.
- **Fresh outputs.** Results are always newly allocated and never alias
  inputs, tweaks, keys, or cipher state. Strings are immutable in Go.
- **No partial results.** On any error, slice results are `nil` and string
  results are `""`.
- **Uninitialized values.** The zero value of each cipher type and a nil
  pointer receiver are unusable: every method returns `ErrUninitializedCipher`
  and never panics.
- **No key erasure or key management.** There is no `Destroy`, `Close`, or
  zeroization API. Go's garbage collector does not guarantee erasure of key
  material or intermediate copies. Key generation, storage, rotation, and
  protection are the caller's responsibility.

## Leading zeros and format preservation

Leading zero symbols are significant and preserved. For `Cipher`, numeral
`0` is a leading zero; for `StringCipher`, the rune at alphabet index 0 is
the zero symbol; for `ByteCipher`, the byte `0x00` is a zero symbol.

```go
c, err := fpe.NewCipher(10, []byte("0123456789abcdef")) // EXAMPLE KEY ONLY
if err != nil {
	log.Fatal(err)
}
in := []uint16{0, 0, 1, 2, 3, 4}
ct, err := c.Encrypt(in, nil)
if err != nil {
	log.Fatal(err)
}
pt, err := c.Decrypt(ct, nil)
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct) // [2 8 9 8 8 1]
fmt.Println(pt) // [0 0 1 2 3 4]
```

Treat FPE-protected values as fixed-length symbol strings, not as integers
or numeric values to be normalized; converting through a type that drops
leading zeros changes the value and breaks decryption.

Format-preservation properties and caveats:

- **Length is preserved in symbols:** the output has the same number of
  `uint16` numerals, Unicode runes, or bytes as the input, and leading zero
  symbols are preserved.
- **Alphabet is preserved:** `StringCipher` output uses only runes from the
  input alphabet; `ByteCipher` output can be any byte sequence of the same
  length.
- **UTF-8 byte length can change** for `StringCipher` when the alphabet
  contains multi-byte runes, even though rune count is preserved.
- **Decryption success is not authenticity.** Any string over the alphabet
  of a valid length can be decrypted; changing ciphertext symbols or using
  the wrong key/tweak yields another well-formed result without an error.
  Format checks after decryption do not prove the plaintext is authentic.
  Add an independent MAC or authenticated encryption layer if integrity or
  tamper detection is required.
- **Determinism leaks equality.** Encrypting equal values with the same key,
  alphabet, and tweak produces equal ciphertexts. See
  [SECURITY.md](../SECURITY.md).

## CLI quick reference

The `fpe` CLI is a thin wrapper over `StringCipher` with key generation and
file handling. It accepts keys only from a key file and input only from stdin
or `--input-file`; keys and plaintext are never accepted as command-line
arguments or environment variables. Full flag semantics, key-file format,
and examples are in [CLI.md](CLI.md).

```sh
# Generate a random AES-256 key file (mode 0600 on Unix); the key is never printed.
fpe keygen --bits 256 --output-file key.hex

# Encrypt from stdin to stdout (printf '%s' avoids adding a newline).
printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789

# Encrypt/decrypt with files and a public tweak.
fpe encrypt --key-file key.hex --alphabet 0123456789 \
  --tweak-hex 00ff --input-file plain.txt --output-file cipher.txt
fpe decrypt --key-file key.hex --alphabet 0123456789 \
  --tweak-hex 00ff --input-file cipher.txt --output-file recovered.txt
```

- **Commands:** `encrypt`, `decrypt`, `keygen`, `version`, `help`;
  `--help`/`-h` and `--version` at the root.
- **`encrypt` / `decrypt` flags:** required `--key-file`; exactly one of
  `--alphabet` or `--alphabet-file`; optional `--tweak-hex` (strict
  even-length hex, default empty); `--input-file` (default stdin);
  `--output-file` (default stdout); `--force`; `-h`/`--help`. Command help
  is also available via `fpe help <command>`.
- **Key file:** 32, 48, or 64 hex characters (AES-128/192/256), optionally
  followed by one newline (`\n` or `\r\n`). No prefix, spaces, or extra
  lines. Create one with `fpe keygen --bits 128|192|256 --output-file PATH
  [--force]`, which uses `crypto/rand`, writes mode 0600 atomically, and
  never prints the key.
- **Input and output:** input bytes are used exactly as read — no trimming,
  newline conversion, case folding, or Unicode normalization.
  `--alphabet-file` uses the file's exact raw bytes as the alphabet, so a
  trailing newline becomes an alphabet symbol. Stdout carries only the
  result; diagnostics go to stderr. Output files are written through a mode
  0600 temp file and rename, and existing files are not overwritten without
  `--force`.
- **Limits:** input 64 MiB, alphabet file 1 MiB, key file 4 KiB. A key file
  granting group/other permissions triggers a warning on Unix; use
  `chmod 600`.
- **Exit codes:** `0` success; `1` runtime, validation, cryptographic, or I/O
  error; `2` invalid command-line usage; `130` interrupted.

CLI examples use the same example semantics as the library: a decimal
alphabet needs at least 6 digits, input is deterministic and unauthenticated,
and a wrong key or tweak may decrypt to valid-looking digits without an
error. See [CLI.md](CLI.md) and [SECURITY.md](../SECURITY.md) for details.
