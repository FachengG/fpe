// Package fpe implements format-preserving encryption (FPE). The current
// implementation is FF1 as specified in NIST SP 800-38G (Recommendation for
// Block Cipher Modes of Operation: Methods for Format-Preserving Encryption).
//
// Version 1 of this package provides FF1 only: there are no public
// interfaces, no options or configuration structs, and no legacy mode. FF3
// and FF3-1 are not implemented. Future FPE implementations may be added in
// later versions.
//
// # Specification profile
//
// The FF1 transform follows SP 800-38G (2016) and enforces the stricter
// parameter profile of NIST SP 800-38G Rev.1 Second Public Draft (February
// 2025), which is a public draft and not a final standard: the input domain
// must satisfy radix^n >= 1,000,000. Inputs whose domain is smaller are
// rejected with [ErrDomainTooSmall]. There is no option, environment
// variable, or legacy mode for the weaker 2016 floor of 100. The FF1
// transform itself is unchanged between the two documents.
//
// Keys are AES keys of 16, 24, or 32 bytes (AES-128, AES-192, or AES-256).
// Only forward AES is used. All arithmetic is exact integer arithmetic via
// math/big; no floating-point operations are used anywhere.
//
// # Public API
//
// The package exposes three concrete, immutable cipher types and no
// interfaces, options, configuration structs, accessors, or mutable state:
//
//   - [Cipher] encrypts and decrypts numeral strings ([]uint16) in a fixed
//     radix in [2, 65536].
//   - [StringCipher] encrypts and decrypts Unicode strings over an ordered
//     rune alphabet supplied at construction.
//   - [ByteCipher] encrypts and decrypts byte strings with a fixed radix of
//     256.
//
// A tweak is supplied per call; nil and empty tweaks are equivalent. Inputs
// are never mutated, and outputs are always freshly allocated and never
// alias inputs or cipher state. Leading zero symbols are preserved and the
// input length is preserved. Every failure returns an error wrapping exactly
// one of the eleven sentinel errors defined in this package; match them with
// errors.Is rather than by comparing error strings.
//
// # Security properties
//
// FF1 is deterministic: the same key, radix, tweak, and plaintext always
// produce the same ciphertext. It is unauthenticated: there is no integrity,
// authentication, or replay protection, and decryption with a wrong key or
// tweak silently produces well-formed, incorrect plaintext. This package
// makes no constant-time claim; math/big operations and crypto/aes have
// data-dependent or hardware-dependent timing. Callers are responsible for
// key generation, key management, choosing tweaks where needed, and imposing
// practical input-size limits.
//
// # Concurrency
//
// [Cipher], [StringCipher], and [ByteCipher] are immutable after construction
// and safe for concurrent use by multiple goroutines. There is no mutable
// shared state and all per-call workspace is local to the call. The zero
// value of each type and a nil receiver are not usable: every method returns
// [ErrUninitializedCipher] and never panics.
//
// # Go version
//
// This package requires Go 1.26.0 or later and uses only the standard
// library.
package fpe
