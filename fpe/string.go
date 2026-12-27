package fpe

import "fmt"

// StringCipher is an immutable, concurrency-safe FF1 cipher bound to one AES
// key and one ordered Unicode rune alphabet. Use [NewStringCipher] to
// construct it. The zero value and a nil receiver are not usable: their
// methods return [ErrUninitializedCipher].
type StringCipher struct {
	core  *Cipher
	codec *stringCodec
}

// NewStringCipher validates key and alphabet and returns a ready
// [StringCipher].
//
// key must be 16, 24, or 32 bytes (AES-128, AES-192, or AES-256); any other
// length returns [ErrInvalidKeySize]. alphabet must be valid UTF-8 containing
// between 2 and 65536 distinct runes; otherwise [ErrInvalidAlphabet] is
// returned. The d-th rune of alphabet is the symbol for numeral d, so
// alphabet order is significant. No Unicode normalization, case folding, or
// grapheme-cluster handling is applied: each rune is one symbol.
//
// The key slice is consumed during AES key expansion and never retained. The
// returned StringCipher is immutable and safe for concurrent use.
func NewStringCipher(key []byte, alphabet string) (*StringCipher, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	codec, err := newStringCodec(alphabet)
	if err != nil {
		return nil, err
	}
	core, err := NewCipher(codec.radix(), key)
	if err != nil {
		return nil, err
	}
	return &StringCipher{core: core, codec: codec}, nil
}

// Encrypt encrypts plaintext, a string whose runes all belong to the cipher's
// alphabet, with the per-call tweak.
//
// Validation runs in a fixed order: first the receiver must be initialized
// (otherwise [ErrUninitializedCipher]); then the rune count n must satisfy
// 2 <= n <= 2^32-1 (otherwise [ErrInputTooShort] or [ErrInputTooLong]),
// followed by the tweak length check (at most 2^32-1, otherwise
// [ErrTweakTooLong]); then the input must be valid UTF-8 (otherwise
// [ErrInvalidUTF8], checked for the whole input before alphabet membership);
// then every rune must occur in the alphabet (otherwise
// [ErrSymbolNotInAlphabet]); finally the domain must satisfy
// radix^n >= 1,000,000, where radix is the alphabet rune count (otherwise
// [ErrDomainTooSmall]). Invalid UTF-8 bytes each count as one rune for the
// length check, so length errors take precedence over UTF-8 errors. Nil and
// empty tweaks are equivalent.
//
// plaintext and tweak are never modified. The returned string has the same
// rune count n (not necessarily the same UTF-8 byte length), preserves
// leading zero-alphabet symbols, and is freshly allocated. On error the
// result is "". Encrypt is deterministic and safe for concurrent use.
func (c *StringCipher) Encrypt(plaintext string, tweak []byte) (string, error) {
	if c == nil || c.core == nil || c.codec == nil || c.core.block == nil ||
		c.core.radix < 2 || c.core.radix > 65536 {
		return "", fmt.Errorf("%w: StringCipher is nil or zero value", ErrUninitializedCipher)
	}
	n := countRunes(plaintext)
	if err := validateInputLength(n); err != nil {
		return "", err
	}
	if err := validateTweakLength(len(tweak)); err != nil {
		return "", err
	}
	nums, err := c.codec.encode(plaintext)
	if err != nil {
		return "", err
	}
	if err := validateDomain(c.core.radix, n); err != nil {
		return "", err
	}
	out := encryptCore(c.core.block, c.core.radix, n, len(tweak), nums, tweak)
	return c.codec.decode(out), nil
}

// Decrypt decrypts ciphertext, a string over the cipher's alphabet, with the
// per-call tweak. Valid decryption is the exact inverse of
// [StringCipher.Encrypt].
//
// Validation uses the same fixed order as Encrypt: initialized receiver
// ([ErrUninitializedCipher]); rune count n in [2, 2^32-1] ([ErrInputTooShort],
// [ErrInputTooLong]); tweak length at most 2^32-1 ([ErrTweakTooLong]); input
// must be valid UTF-8 ([ErrInvalidUTF8]); runes must be in the alphabet
// ([ErrSymbolNotInAlphabet]); domain radix^n >= 1,000,000
// ([ErrDomainTooSmall]).
//
// ciphertext and tweak are never modified. The returned string has the same
// rune count n (not necessarily the same UTF-8 byte length), preserves
// leading zero-alphabet symbols, and is freshly allocated. On error the
// result is "". Decrypt is deterministic and safe for concurrent use.
func (c *StringCipher) Decrypt(ciphertext string, tweak []byte) (string, error) {
	if c == nil || c.core == nil || c.codec == nil || c.core.block == nil ||
		c.core.radix < 2 || c.core.radix > 65536 {
		return "", fmt.Errorf("%w: StringCipher is nil or zero value", ErrUninitializedCipher)
	}
	n := countRunes(ciphertext)
	if err := validateInputLength(n); err != nil {
		return "", err
	}
	if err := validateTweakLength(len(tweak)); err != nil {
		return "", err
	}
	nums, err := c.codec.encode(ciphertext)
	if err != nil {
		return "", err
	}
	if err := validateDomain(c.core.radix, n); err != nil {
		return "", err
	}
	out := decryptCore(c.core.block, c.core.radix, n, len(tweak), nums, tweak)
	return c.codec.decode(out), nil
}
