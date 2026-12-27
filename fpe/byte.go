package fpe

import "fmt"

// ByteCipher is an immutable, concurrency-safe FF1 cipher with fixed radix
// 256 bound to one AES key. Each byte is one symbol; any byte value 0..255 is
// valid. Use [NewByteCipher] to construct it. The zero value and a nil
// receiver are not usable: their methods return [ErrUninitializedCipher].
type ByteCipher struct {
	core *Cipher
}

// NewByteCipher validates key and returns a ready [ByteCipher] with radix
// 256.
//
// key must be 16, 24, or 32 bytes (AES-128, AES-192, or AES-256); any other
// length returns [ErrInvalidKeySize]. The key slice is consumed during AES
// key expansion and never retained. The returned ByteCipher is immutable and
// safe for concurrent use.
func NewByteCipher(key []byte) (*ByteCipher, error) {
	core, err := NewCipher(256, key)
	if err != nil {
		return nil, err
	}
	return &ByteCipher{core: core}, nil
}

// Encrypt encrypts plaintext bytes with the per-call tweak.
//
// Validation runs in a fixed order: first the receiver must be initialized
// (otherwise [ErrUninitializedCipher]); then the plaintext length n must
// satisfy 2 <= n <= 2^32-1 (otherwise [ErrInputTooShort] or
// [ErrInputTooLong]), followed by the tweak length check (at most 2^32-1,
// otherwise [ErrTweakTooLong]); finally the domain must satisfy
// 256^n >= 1,000,000, so n >= 3 (otherwise [ErrDomainTooSmall]). Every byte
// value is a valid symbol. Nil and empty tweaks are equivalent.
//
// plaintext and tweak are never modified. The returned slice has length n
// (bytes are preserved one-for-one, including leading zero bytes), is freshly
// allocated, and never aliases plaintext or cipher state. On error the result
// is nil. Encrypt is deterministic and safe for concurrent use.
func (c *ByteCipher) Encrypt(plaintext []byte, tweak []byte) ([]byte, error) {
	if c == nil || c.core == nil || c.core.block == nil {
		return nil, fmt.Errorf("%w: ByteCipher is nil or zero value", ErrUninitializedCipher)
	}
	n := len(plaintext)
	if err := validateInputLength(n); err != nil {
		return nil, err
	}
	if err := validateTweakLength(len(tweak)); err != nil {
		return nil, err
	}
	if err := validateDomain(256, n); err != nil {
		return nil, err
	}
	nums := make([]uint16, n)
	for i, b := range plaintext {
		nums[i] = uint16(b)
	}
	out := encryptCore(c.core.block, 256, n, len(tweak), nums, tweak)
	res := make([]byte, n)
	for i, d := range out {
		res[i] = byte(d)
	}
	return res, nil
}

// Decrypt decrypts ciphertext bytes with the per-call tweak. Valid decryption
// is the exact inverse of [ByteCipher.Encrypt].
//
// Validation uses the same fixed order as Encrypt: initialized receiver
// ([ErrUninitializedCipher]); length n in [2, 2^32-1] ([ErrInputTooShort],
// [ErrInputTooLong]); tweak length at most 2^32-1 ([ErrTweakTooLong]); domain
// 256^n >= 1,000,000 ([ErrDomainTooSmall]). Every byte value is valid.
//
// ciphertext and tweak are never modified. The returned slice has length n,
// is freshly allocated, and never aliases ciphertext or cipher state. On
// error the result is nil. Decrypt is deterministic and safe for concurrent
// use.
func (c *ByteCipher) Decrypt(ciphertext []byte, tweak []byte) ([]byte, error) {
	if c == nil || c.core == nil || c.core.block == nil {
		return nil, fmt.Errorf("%w: ByteCipher is nil or zero value", ErrUninitializedCipher)
	}
	n := len(ciphertext)
	if err := validateInputLength(n); err != nil {
		return nil, err
	}
	if err := validateTweakLength(len(tweak)); err != nil {
		return nil, err
	}
	if err := validateDomain(256, n); err != nil {
		return nil, err
	}
	nums := make([]uint16, n)
	for i, b := range ciphertext {
		nums[i] = uint16(b)
	}
	out := decryptCore(c.core.block, 256, n, len(tweak), nums, tweak)
	res := make([]byte, n)
	for i, d := range out {
		res[i] = byte(d)
	}
	return res, nil
}
