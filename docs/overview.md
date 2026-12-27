# Overview: Format-Preserving Encryption and `fpe`

This document explains the problem `fpe` solves, what the project provides,
and when to use it or choose something else. For concrete API and CLI details,
see [usage.md](usage.md) and [CLI.md](CLI.md).

## What format-preserving encryption is

Format-preserving encryption (FPE) encrypts plaintext while keeping its
format. The encrypted output has the same length and uses the same alphabet
as the input:

- a 10-digit account number becomes a different 10-digit number;
- an 8-character uppercase code becomes a different 8-character uppercase
  code;
- an arbitrary byte string keeps its byte length.

The output is not a random-looking encrypted blob with padding, a nonce, or a
tag attached. It is a valid value of the same shape, so existing database
columns, fixed-width fields, validation rules, and downstream systems can
keep working without schema changes.

**FF1** is the format-preserving encryption mode specified in
[NIST SP 800-38G](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38G.pdf)
(2016). It is a keyed pseudorandom permutation over strings in a chosen radix:
for a fixed key, radix, and tweak, encryption is a one-to-one mapping of
accepted inputs to outputs of the same length, and decryption is its exact
inverse. It is deterministic: encrypting the same plaintext twice with the
same key, radix, and tweak gives the same ciphertext.

Internally FF1 is built from AES and a Feistel-like construction over the
input symbols. An optional **tweak** is mixed into each call so the same key
can produce independent permutations for different contexts (for example,
one per tenant, column, or field).

## What `fpe` provides

The project has two deliverables:

- **Go library (primary):** module `github.com/FachengG/fpe`, package `fpe`
  in directory `fpe/`, import path `github.com/FachengG/fpe/fpe`. It exposes
  exactly three immutable, concurrency-safe types:
  - `Cipher`: numeric strings as `[]uint16` in a fixed radix `2..65536`;
  - `StringCipher`: Unicode strings over an ordered rune alphabet of
    `2..65536` distinct runes;
  - `ByteCipher`: arbitrary byte strings with fixed radix 256.
- **Optional CLI:** executable `fpe` in `cmd/fpe/` (implementation in
  `internal/cli/`). It is a thin wrapper that calls only the public library
  API, uses `StringCipher`, and adds key generation and file/stdin handling.
  It does not contain a second FF1 implementation and adds no cryptographic
  primitives.

The package is an umbrella for format-preserving encryption: v1 implements
FF1 only. Future FPE implementations may be added in later versions as new
concrete types, without changing the v1 FF1 API. FF3, FF3-1, and FF2 are not
implemented.

Relationship between the components:

```text
          Go applications                     shell / scripts / pipelines
                 |                                        |
                 | import                                 | invoke
                 v                                        v
   +---------------------------+            +-----------------------------+
   | package fpe               |  public    | fpe CLI                     |
   | Cipher                    |  API only  | cmd/fpe + internal/cli      |
   | StringCipher              | <--------- | encrypt, decrypt, keygen,   |
   | ByteCipher                |            | version, help               |
   | AES-FF1 core, stdlib only |            | uses StringCipher only      |
   +---------------------------+            +-----------------------------+
```

The library does not depend on the CLI. Library users do not need the CLI,
and CLI-only changes do not change the library API.

### Specification profile

The FF1 encryption and decryption transform follows the final SP 800-38G
(2016) specification. Parameter validation is deliberately stricter and is
aligned with the **NIST SP 800-38G Rev.1 Second Public Draft (February
2025)**:

- every call must satisfy the domain floor `radix^n >= 1,000,000`; there is
  no legacy `radix^n >= 100` mode, option, or environment variable;
- only forward AES is used, with AES-128, AES-192, or AES-256 keys;
- arithmetic is exact integer arithmetic (`math/big`); no floating point is
  used;
- the package uses only the Go standard library, requires Go 1.26.0 or newer,
  and has no CGO, assembly, or third-party runtime dependencies.

The Rev.1 Second Public Draft is a **draft**, not a final standard; no final
Rev.1 was published as of 2026-12-27. The transform
itself is unchanged between SP 800-38G (2016) and Rev.1 for valid inputs; the
stricter floor changes which inputs are accepted. See
[SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md) and [COMPATIBILITY.md](COMPATIBILITY.md)
for the detailed comparison and interoperability notes.

## Determinism and the missing authentication

Two properties matter more than any others when deciding whether FPE is the
right tool:

1. **It is deterministic.** The same key, radix/alphabet, tweak, and
   plaintext always produce the same ciphertext. Anyone who can see the
   ciphertexts can see when two records contain equal plaintexts. For
   low-entropy data (short codes, small numeric ranges, common names), an
   attacker can guess values and compare ciphertexts, or analyze symbol
   frequencies across many records.
2. **It is not authenticated.** FF1 has no MAC, tag, or integrity check.
   Decryption with the wrong key or wrong tweak normally succeeds and
   returns a well-formed string of the same length that passes alphabet and
   domain validation. Modifying ciphertext symbols produces another
   well-formed plaintext. There is no tamper detection and no replay
   protection. Successful decryption does **not** prove that the ciphertext
   is authentic or untampered.

The tweak is public context, not a secret key. It separates permutations,
but it is not a nonce in the authenticated-encryption sense and provides no
integrity. If your application needs integrity, add an independent MAC or
authenticated encryption layer around the data.

The library also makes no constant-time or side-channel hardening claim, has
no key erasure or key management API, and has no NIST certification, FIPS
validation, formal verification, or third-party security audit. See
[SECURITY.md](../SECURITY.md) for the threat model and non-claims.

## When to use `fpe`

`fpe` is designed for format-constrained fields where the encrypted value
must still fit the original format:

- **Numeric identifiers and database columns:** account or reference
  numbers, fixed-width numeric IDs, and codes stored in columns with length
  or character constraints. Remember the domain floor: radix 10 needs at
  least 6 digits, radix 16 or 26 needs at least 5 symbols, radix 36 needs at
  least 4.
- **Structured strings over a controlled alphabet:** uppercase letters,
  digits, a custom symbol set, or a specific Unicode alphabet. With
  `StringCipher`, the alphabet order defines digit values and the rune count
  is preserved.
- **Fixed-format fields in legacy or partner systems:** places where a
  random-looking token or a longer AEAD ciphertext would break validation,
  parsing, or stored-procedure assumptions.
- **Pseudonymizing formatted identifiers** while keeping joins and format
  intact, combined with access control, key management, and appropriate
  tweaks per context.
- **Byte strings of at least 3 bytes** where byte length must be preserved
  and arbitrary binary output is acceptable (`ByteCipher`).

Use FPE only when preserving the format is a real requirement and when you
understand the equality leakage. For an honest assessment of a specific
design, including key management, threat model, and whether external
integrity protection is needed, consult [SECURITY.md](../SECURITY.md).

## When not to use `fpe`

Do not use `fpe` for:

- **Passwords or password-based encryption.** FF1 is not a password hash or
  key-derivation function; it has no salt, work factor, or memory hardness.
  Passwords are low-entropy and form a small, guessable domain. Use a
  dedicated password hashing scheme such as Argon2id, scrypt, or bcrypt.
- **General file or data encryption where format preservation is not
  required.** Use an authenticated encryption mode such as AES-GCM or
  ChaCha20-Poly1305 so ciphertexts are randomized and tamper-evident.
- **Any requirement for authentication, integrity, tamper detection, or
  replay protection from the ciphertext alone.** Add a MAC/AEAD envelope or
  choose an authenticated scheme instead.
- **MACs, signatures, random tokens, nonces, IVs, key wrapping, or key
  derivation.** `fpe` provides none of these and its output is deterministic.
- **Use cases that require randomized or non-deterministic ciphertext.**
  Determinism is inherent to this FPE mode.
- **Small domains below `radix^n = 1,000,000`.** These inputs are rejected by
  design; there is no legacy small-domain mode.
- **Strong side-channel requirements.** The implementation makes no timing or
  side-channel hardening guarantee.
- **Regulated environments that require a certified cryptographic module.**
  `fpe` has no NIST certification and no FIPS validation; the application's
  own compliance and key-management controls remain the caller's
  responsibility.

For short inputs rejected by the domain floor, see
[usage.md](usage.md#domain-length-and-validation-rules) for the minimum
length per radix and [faq.md](faq.md) for common questions.

## Current scope (v1)

- **Algorithm:** FF1 only. No FF3, FF3-1, or FF2; no injectable block cipher
  or inverse-AES path.
- **API:** three concrete types, three constructors, six methods, eleven
  sentinel errors. No public interfaces, options, configuration structs,
  accessors, or exported constants.
- **Tweak:** supplied per call; never stored on the cipher. `nil` and empty
  tweaks are equivalent.
- **Validation:** constructors validate the key first. Per-call checks run
  in a fixed order: receiver initialized, input length, tweak length,
  symbols, domain floor, then computation. There is no option to relax the
  rules.
- **Specification:** FF1 transform per SP 800-38G (2016); stricter parameter
  profile aligned with SP 800-38G Rev.1 Second Public Draft (February 2025),
  which remains a draft.
- **Runtime:** Go 1.26.0 minimum for library and source builds; standard
  library only; no CGO.

## Where to go next

- [installation.md](installation.md) — install the library or build the CLI.
- [usage.md](usage.md) — library API usage, parameters, validation order,
  error table, and CLI quick reference.
- [faq.md](faq.md) — common questions about security, determinism, tweaks,
  limits, and versioning.
- [API.md](API.md) — normative v1 public API contract.
- [ARCHITECTURE.md](ARCHITECTURE.md) — architecture, algorithm core, and test
  design.
- [CLI.md](CLI.md) and [CLI_DESIGN.md](CLI_DESIGN.md) — CLI usage and design.
- [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md) — NIST specification profile.
- [COMPATIBILITY.md](COMPATIBILITY.md) — 2016/Rev.1 differences,
  interoperability, migration, and versioning.
- [SECURITY.md](../SECURITY.md) — threat model, security properties, and
  vulnerability reporting.
