# Frequently Asked Questions

Short answers to common questions about `fpe`. Each answer links to the
document that covers the topic in detail.

### What is FPE / FF1?

Format-preserving encryption (FPE) encrypts data without changing its format:
the ciphertext has the same length and uses the same alphabet as the
plaintext. FF1 is the FPE mode specified in
[NIST SP 800-38G](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38G.pdf)
(2016). For a fixed key, radix, and tweak it is a deterministic keyed
permutation over strings in that radix. See [overview.md](overview.md).

### Why another FF1 package?

Most Go FF1 packages were written for much older Go releases and carry legacy API or validation choices (for example, small domain floors or shared mutable cipher state). `fpe` is a clean-room implementation for modern Go (minimum Go 1.26.0) with zero third-party runtime dependencies, exact integer arithmetic, forward AES only, a concurrency-safe immutable API, and the stricter SP 800-38G Rev.1 draft profile (`radix^n >= 1,000,000`). It is verified against NIST samples, ACVP test data, Project Wycheproof, and independent implementations. See [overview.md](overview.md) and [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md).

### Is FF1 encryption authenticated?

No. FF1 has no MAC, tag, or integrity check. Decryption with a wrong key or
wrong tweak usually succeeds and returns well-formed, incorrect plaintext,
and modified ciphertext symbols decrypt to other valid strings. There is no
tamper or replay protection. Add an independent MAC or authenticated
encryption layer if you need integrity; see
[SECURITY.md](../SECURITY.md).

### Can I use FF1 for passwords?

No. `fpe` is not a password hash and provides no key derivation, salt, work
factor, or memory hardness. Passwords are low-entropy and guessable, and FF1
is deterministic. Use a password hashing scheme such as Argon2id, scrypt, or
bcrypt instead.

### Why is FF1 deterministic, and is that safe?

FF1 is deterministic by design: the same key, radix/alphabet, tweak, and
plaintext always produce the same ciphertext, so the ciphertext remains in
the same format without extra per-message metadata. That also means equal
plaintexts produce equal ciphertexts. For low-entropy data, an observer can
perform frequency analysis or test guesses against ciphertexts. Use FPE only
when format preservation is required and equality leakage is acceptable or
mitigated; do not use it for general-purpose data encryption. See
[SECURITY.md](../SECURITY.md) and [overview.md](overview.md).

### Is `fpe` constant-time or hardened against side channels?

No. The library makes no constant-time or side-channel hardening claim.
`math/big` arithmetic and allocations have data-dependent timing, `crypto/aes`
timing depends on hardware and platform implementation, and validation
branches are data-dependent. Do not rely on `fpe` to resist an attacker who
can observe fine-grained timing, cache, power, or similar side channels. See
[SECURITY.md](../SECURITY.md).

### Is `fpe` NIST-certified or FIPS validated?

No. `fpe` is an independent implementation of the FF1 transform. It has no
NIST certification and is not a FIPS 140-3 validated module; it also has no
formal verification and no third-party security audit. Passing test vectors,
property tests, race tests, and fuzzing is evidence of tested behavior, not a
security certification. See [SECURITY.md](../SECURITY.md).

### Which NIST specification version does `fpe` follow?

The FF1 encryption and decryption transform follows the final SP 800-38G
(2016). Parameter validation is deliberately stricter: every call must
satisfy `radix^n >= 1,000,000`, aligned with the SP 800-38G Rev.1 Second
Public Draft (February 2025). That document is a **draft**, not a final
standard, and no final Rev.1 was published as of 2026-12-27. There is no legacy `radix^n >= 100` mode, flag, or environment
variable. See [SPEC_COMPLIANCE.md](SPEC_COMPLIANCE.md) and
[COMPATIBILITY.md](COMPATIBILITY.md).

### Why is my short input rejected?

Every call must satisfy the strict domain floor `radix^n >= 1,000,000`, where
`radix` is the configured radix (or alphabet rune count) and `n` is the
number of symbols, runes, or bytes. Examples of minimum lengths: 20 symbols
at radix 2, 13 at radix 3, 7 at radix 8, 6 decimal digits at radix 10, 5 at
radix 16 or 26, 4 at radix 36 or 62, 3 bytes for `ByteCipher`, and 2 symbols
for radix 1000 and above. There is no option to lower the floor.

The check runs after length, tweak-length, and symbol validation, so an
input with an invalid symbol reports `ErrSymbolNotInAlphabet` or
`ErrSymbolOutOfRange` before `ErrDomainTooSmall`, while a 1-symbol input
reports `ErrInputTooShort`. The full table and validation order are in
[usage.md](usage.md#domain-length-and-validation-rules).

### What is a tweak, and is it secret?

A tweak is optional per-call public context mixed into the FF1 permutation,
for example to separate tenants, columns, or record types under one key. It
is passed to each `Encrypt`/`Decrypt` call, is never stored on the cipher,
and tolerates `0..2^32-1` bytes (`nil` and empty are the same empty tweak).
A tweak is **not secret**, not a nonce with integrity, and not a MAC. Using
the same key, alphabet, and tweak on equal plaintexts produces equal
ciphertexts, and decrypting with the wrong tweak returns wrong plaintext
without an error. See [usage.md](usage.md#tweaks) and
[SECURITY.md](../SECURITY.md).

### Why can't I pass a key or plaintext on the CLI command line?

Command-line arguments can be visible in process listings, shell history,
and audit logs, and environment variables can leak through process
inspection or logs. The CLI therefore accepts keys only from a hex key file
(`--key-file`, or generated by `fpe keygen`), and accepts input only from
stdin or `--input-file`. There are no flags or environment variables for
keys or plaintext. Protect key files with mode 0600 on Unix (use ACLs on
Windows); the CLI warns on Unix when a key file grants group or other
permissions. See [CLI.md](CLI.md).

### Why did my string change length in bytes?

`StringCipher` preserves **rune count**, not UTF-8 byte length. If the
alphabet contains multi-byte runes, the ciphertext has the same number of
runes as the plaintext but may occupy a different number of UTF-8 bytes. For
example, with the 18-rune alphabet `"0123456789αβγδεζηθ"`, `"01234"` (5
runes, 5 bytes) can encrypt to `"5γθε2"` (5 runes, 8 bytes). If you need byte
length preserved, encode your values as bytes and use `ByteCipher`, or use an
ASCII-only alphabet. See [usage.md](usage.md#unicode-and-symbol-rules).

### Why doesn't `fpe` reject tampered ciphertext?

FF1 is an unauthenticated permutation, not an authenticated encryption mode.
For a given key, alphabet, and tweak, any string over the alphabet with a
valid length is a valid ciphertext candidate and decrypts to some string of
the same length. Changing ciphertext symbols yields a different, well-formed
plaintext with no error, and the library cannot tell whether that plaintext
is the original one. If you need tamper detection or integrity, add an
independent MAC or use an authenticated encryption scheme around the data.
See [SECURITY.md](../SECURITY.md) and
[usage.md](usage.md#leading-zeros-and-format-preservation).

### What happens if I decrypt with the wrong key or tweak?

Decryption normally succeeds without an error and returns a well-formed
string over the same alphabet of the same length. Because the key or tweak
selects a different permutation, that plaintext is wrong with overwhelming
probability, but it still passes alphabet and other structural validation.
`fpe` provides no way to detect this from the ciphertext alone; use an
independent integrity mechanism if you need to detect wrong keys or tweaks.
See [SECURITY.md](../SECURITY.md).

### Can I add FF3 or other algorithms?

Not in v1. Version 1 implements FF1 only: there is no FF3, FF3-1, or FF2
support, no pluggable block cipher, and no public interfaces or options for
adding one. The package is intended as an umbrella for format-preserving
encryption, so future implementations may be added in later versions as new
concrete types without changing the v1 FF1 API. New algorithms or API
additions are contributions that require specification references, test
vectors, and review; see [CONTRIBUTING.md](../CONTRIBUTING.md) and
[overview.md](overview.md).

### How do I report a vulnerability?

Do not open a public issue, pull request, or discussion for a suspected
vulnerability. Report it privately through GitHub's private vulnerability
reporting for the repository:

<https://github.com/FachengG/fpe/security/advisories/new>

Use synthetic test keys and data; never include production keys, secrets, or
sensitive plaintext/ciphertext. Reports are handled on a best-effort basis.
See [SECURITY.md](../SECURITY.md) and [SUPPORT.md](../SUPPORT.md).

### How do versions and Go compatibility work?

The first public release is **v1.0.0** (2026-12-27); releases follow
semantic-version tags `vX.Y.Z`, versioning the Go module and the CLI together. Within v1, the public API and FF1 ciphertext outputs for
identical inputs are documented as stable; breaking changes require a new
major version. The minimum Go version for v1 is Go 1.26.0 (`go.mod` declares
`go 1.26.0`), raised only in a minor release with justification. CI tests the
latest Go 1.26 and 1.27 patch releases. CLI binaries do not require Go at
runtime, and their compatibility depends on the target OS/ABI. See
[COMPATIBILITY.md](COMPATIBILITY.md), [UPGRADE.md](UPGRADE.md), and
[RELEASE.md](RELEASE.md).

### Does `fpe` need cgo or third-party dependencies?

No. The library and CLI use only the Go standard library. There is no CGO,
no assembly, no build tags, and `go.mod` has no `require` lines. Source
builds require Go 1.26.0 or newer. Vendored test-vector data under
`fpe/testdata/` is used only for tests and remains under its own licenses;
see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[fpe/testdata/README.md](../fpe/testdata/README.md).

### Is there a tagged release or prebuilt binary yet?

Yes. **v1.0.0** (2026-12-27) is the first tagged release. It publishes
prebuilt CLI archives for Linux, macOS, and Windows (`amd64` and `arm64`)
together with SHA-256 checksums, a CycloneDX SBOM, and GitHub build
provenance attestations; see [RELEASE.md](RELEASE.md) for artifact names and
verification commands. `go get github.com/FachengG/fpe/fpe@latest` and
`go install github.com/FachengG/fpe/cmd/fpe@latest` resolve the tagged
release once module-proxy indexing completes. You can still build from a
source checkout with a `replace` directive; see [installation.md](installation.md).
