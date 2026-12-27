# Security Policy and Threat Model

Status: v1, 2026-12-27. Applies to the Go module `github.com/FachengG/fpe`
(package `fpe` in directory `fpe/`, import path
`github.com/FachengG/fpe/fpe`) and the `cmd/fpe` CLI, v1 FF1 implementation.
License: Apache License 2.0 (see `LICENSE`).

This document describes what the library is designed to protect, what it is
**not** designed to protect, the security-relevant behavior callers can rely
on, and how to report a vulnerability. It does not replace a security audit.

## 1. Scope and assurance status

`fpe` implements NIST FF1 format-preserving encryption (SP 800-38G) as an
independent, pure-Go, standard-library-only implementation. Version 1 follows
the final SP 800-38G (2016) FF1 transform with the stricter parameter profile
of the SP 800-38G Rev.1 Second Public Draft (February 2025).

- **Not a third-party security audit.** This library has not undergone an
  external third-party security audit or certification. An internal security
  review (code review plus targeted experiments) was performed on 2026-12-27;
  it is not an audit or certification. Passing test vectors, property tests,
  race tests, and fuzzing is evidence of correctness on tested inputs, not a
  proof of security.
- **No formal verification.** There is no machine-checked proof of the
  implementation or of its side-channel properties.
- **No FIPS or CMVP claim.** The library uses Go's standard `crypto/aes`, but
  this package is not FIPS 140-3 validated, has no CMVP certificate, and makes
  no validated-module claim.
- **Draft specification.** The stricter `radix^n >= 1,000,000` domain floor
  follows SP 800-38G Rev.1 Second Public Draft (February 2025), which is a
  draft. No final Rev.1 publication existed as of 2026-12-27. See
  [SPEC_COMPLIANCE.md](docs/SPEC_COMPLIANCE.md) and
  [COMPATIBILITY.md](docs/COMPATIBILITY.md).

Security properties, non-claims, and limits are summarized in section 16.

## 2. Intended use

`fpe` is intended for **format-preserving encryption** of structured data where
the encrypted value must remain in the same format and length as the plaintext
and where the application controls the key and surrounding system:

- numeric identifiers, account/reference numbers, and codes over a fixed
  radix (for example radix 10 with at least 6 digits, or radix 36 with at least
  4 characters);
- Unicode strings over a caller-supplied ordered alphabet, preserving rune
  count;
- arbitrary byte strings of at least 3 bytes via `ByteCipher` (radix 256).

Typical appropriate uses include encrypting database columns, pseudonymizing
formatted identifiers, and protecting data that must pass legacy
fixed-format validation. FPE is most useful when combined with access
controls, key management, and—where tamper detection is required—an
independent MAC or authenticated encryption layer outside this package.

### Not intended for

- Replacing an authenticated encryption scheme (AES-GCM, ChaCha20-Poly1305) for
  general data protection where format preservation is not required.
- Password storage or password-based encryption (no KDF is provided).
- Key wrapping or key derivation.
- Any use requiring integrity, authenticity, tamper detection, or replay
  protection from the ciphertext alone.
- Protection against an adversary who can observe fine-grained timing,
  allocation, cache, power, or electromagnetic side channels.
- Compliance certification (FIPS 140-3, PCI, HIPAA, or any other regime)
  without the application's own validation and key-management controls.

## 3. Threat model and non-goals

### 3.1 Assets and assumptions

- **Key:** the caller is responsible for generating and protecting a uniformly
  random AES key of 16, 24, or 32 bytes. The library assumes the key remains
  secret from the attacker. Security is at most AES-key security under the
  FF1 construction.
- **Plaintext:** the data to be encrypted. Callers should assume the attacker
  knows or can guess the plaintext distribution, length, alphabet/radix, and
  tweak.
- **Tweak:** assumed **public**. A tweak is not a key, secret, nonce, or MAC;
  it only selects a different permutation for the same key and radix.
- **Environment:** the library assumes a correct Go runtime, a cryptographically
  secure random source for key generation (`crypto/rand`), a correct caller,
  and a host not compromised by an attacker with memory access or code
  execution.
- **Specification:** the library follows SP 800-38G with the stricter Rev.1 2PD
  validation profile described in
  [SPEC_COMPLIANCE.md](docs/SPEC_COMPLIANCE.md).

### 3.2 Attacker capabilities considered

The design and validation rules address an attacker who:

- can see ciphertexts, ciphertext lengths, tweaks, radices/alphabets, and the
  fact that the same library/key is used;
- can obtain encryptions of chosen plaintexts (chosen-plaintext attack),
  including repeated plaintexts and structured low-entropy inputs;
- can choose or modify tweaks;
- can submit malformed or out-of-range inputs to the API and observe returned
  errors;
- can reorder, replay, or alter ciphertext symbols within the valid alphabet;
- can run concurrent requests against a shared cipher.

### 3.3 Out of scope (attacker capabilities not defended against)

- Cryptanalysis of AES or FF1 beyond the standard assumptions of those
  algorithms; the library makes no independent cryptographic strength claim
  beyond implementing the standard construction.
- Timing, cache, power, electromagnetic, or other physical side-channel
  attacks (see section 9; the library makes **no constant-time claim**).
- Memory dump, core dump, swap inspection, debugger access, or process
  compromise; there is no key erasure (see section 10).
- Key management failures: weak or predictable keys, key reuse across
  contexts, key leakage, failure of `crypto/rand`, missing rotation, or
  compromised HSMs/secret stores.
- Fault injection, hardware fault attacks, or row-hammer-style attacks.
- Denial of service via very large inputs; callers must impose their own
  resource limits (see section 12).
- Authentication, integrity, tamper detection, and replay protection: not
  provided by FF1 or by this library (see section 5).
- Misuse by the caller: using the wrong tweak, mishandling errors, mutating
  buffers during a call, logging plaintext/ciphertext inappropriately, or
  applying normalization/case folding outside the library's documented
  behavior.

## 4. Determinism, repeated plaintexts, and frequency analysis

FF1 is a **deterministic** length-preserving permutation. For a fixed key,
radix/alphabet, tweak, and plaintext, `Encrypt` always returns the same
ciphertext, and `Decrypt` always recovers the plaintext.

Consequences:

- Encrypting the same value twice under the same key, radix, and tweak
  produces identical ciphertexts. Anyone who can see ciphertexts learns which
  records share the same plaintext (equality leakage).
- On small or low-entropy domains, deterministic encryption is vulnerable to
  frequency analysis, dictionary/codebook attacks, and plaintext guessing. The
  strict floor `radix^n >= 1,000,000` reduces—but does not eliminate—these
  risks; it is a minimum, not a security guarantee.
- Deduplication, equality queries, and grouping by ciphertext are possible if
  the same tweak is reused. Use per-record or per-context tweaks where equal
  plaintexts must not be linkable, and prefer larger domains where the format
  allows.
- A tweak cannot restore semantic security if plaintexts are predictable and
  the domain is small: an attacker who knows the tweak (it is not secret) can
  encrypt guesses and compare. Keep sensitive comparisons and queries inside a
  system that enforces authentication and rate limiting.

If your application requires semantic security (IND-CPA) with randomized
ciphertexts, use an authenticated encryption mode; FF1 is not a replacement.

## 5. No authentication, integrity, tamper, or replay protection

The library provides **confidentiality-shaped permutation of a format**, and
nothing more:

- **No MAC or authentication tag.** There is no integrity check on ciphertext
  or tweak. `Decrypt` with a wrong key or wrong tweak returns well-formed,
  incorrect plaintext and **no error**. The only errors are input-validation
  errors (wrong key length, bad radix/alphabet, bad length, out-of-range
  symbol, small domain, uninitialized cipher).
- **No tamper detection.** An attacker who can modify ciphertext symbols
  (within the radix/alphabet, preserving length) gets a different valid
  ciphertext that decrypts to a different plaintext. Because FF1 is a
  permutation, any valid ciphertext has a corresponding plaintext.
- **No replay protection.** Replaying a previously observed ciphertext yields
  the original plaintext again. There is no nonce or counter in the API.
- **No length hiding.** Ciphertext length always equals plaintext length.
- **No associated data binding.** The tweak can separate contexts, but it is
  not authenticated and provides no integrity or origin binding.

If you need integrity or authenticity, wrap or accompany the ciphertext with
an independent MAC/AEAD using a separate key (for example, keyed HMAC-SHA-256
or AES-GCM over the ciphertext and context metadata) and verify it *before*
decrypting or acting on the plaintext. Because FPE output must fit the original
format, the MAC generally has to be stored separately from the ciphertext. Do
not treat a successful FF1 `Decrypt` as proof of authenticity.

## 6. Tweak properties and context separation

- The tweak is a per-call `[]byte`; `nil` and empty (`[]byte{}`) are
  equivalent and represent a zero-length tweak.
- There is no stored tweak, no `SetTweak`, and no default tweak on the cipher.
  The tweak is never retained after the call returns.
- Tweak length may be `0..2^32-1` bytes; there is no 16-byte alignment or
  block-size requirement. Empty tweaks are allowed and are covered by official
  ACVP and NIST sample vectors.
- For a fixed key and radix, different tweaks select different permutations
  (heuristically independent). Using distinct tweaks per record, column, or
  tenant prevents identical plaintexts from producing identical ciphertexts
  across those contexts.
- **The tweak is not secret.** It is visible to anyone who has it and may be
  guessable. It is not a nonce in the AEAD sense, does not provide freshness,
  and does not authenticate data. Do not embed secrets in tweaks and do not
  rely on tweak secrecy for security.
- Reusing a tweak with equal plaintexts yields equal ciphertexts; rotating or
  varying tweaks does not change the deterministic nature of FF1 within a
  single tweak value.
- The tweak is covered by FF1's PRF construction, so decryption with a
  different tweak produces different, well-formed plaintext (not an error).
  Callers must store or derive the tweak consistently with the ciphertext.

## 7. Domain-size policy and rationale

FF1 operates on a message of `n` symbols in base `radix`, giving a domain of
size `radix^n`.

| Specification | Domain requirement |
|---|---|
| SP 800-38G (2016), §5.1 | `radix^minlen >= 100` required; `radix^minlen >= 1,000,000` only suggested (Appendix A) |
| SP 800-38G Rev.1 2PD (February 2025), §4, App. A.2/G | `radix^minlen >= 1,000,000` required (draft) |
| `fpe` v1 (this library) | `radix^n >= 1,000,000` required on every call; no other mode |

Rationale for the strict floor:

- Small domains make the permutation easy to enumerate or attack with
  frequency analysis and chosen-plaintext/codebook techniques. A domain of
  `radix^n = 100` (for example, two decimal digits) has only 100 possible
  outputs.
- Rev.1 2PD strengthens the floor for new designs, and NIST has long
  suggested the 1,000,000 figure. Adopting the stricter policy by default
  avoids shipping a weak mode that callers might enable without understanding
  the risk.
- The FF1 transform itself is unchanged between 2016 and Rev.1, so accepting
  only strict-domain inputs preserves interoperability for all valid inputs
  under the stronger policy.

**No legacy mode in v1.** There is no option, configuration struct,
environment variable, magic value, auto-detection, or silent fallback for the
2016 `radix^n >= 100` floor. Inputs with `100 <= radix^n < 1,000,000` are
rejected with `ErrDomainTooSmall` (and inputs with `n < 2` are rejected earlier
with `ErrInputTooShort`), after length, tweak, and symbol checks pass.

Any future legacy or compatibility mode would:

1. require a separate design document and explicit security review;
2. be opt-in, additive, and documented as non-conformant to Rev.1 2PD and
   security-weaker (see Rev.1 Appendix A.2);
3. never alter the strict default, the v1 API, or existing v1 behavior; and
4. follow the versioning policy in [COMPATIBILITY.md](docs/COMPATIBILITY.md).

**Draft caveat.** The 1,000,000 floor is from a public draft (2PD, February
2025), not a final standard. If a final Rev.1 changes the floor or validation
requirements, this policy and the test-vector handling (notably the 138
Wycheproof `SmallMessageSize` cases) must be re-reviewed and any behavioral
change handled under the versioning policy.

## 8. Key management and key material

- **Key sizes:** exactly 16, 24, or 32 bytes, corresponding to AES-128,
  AES-192, and AES-256. Any other length is rejected with
  `ErrInvalidKeySize`. No other key sizes, passphrases, or encoded key formats
  are accepted.
- **Key generation is the caller's responsibility.** Generate keys with
  `crypto/rand` (or a hardware-backed CSPRNG). Example:

  ```go
  key := make([]byte, 32) // AES-256
  if _, err := rand.Read(key); err != nil {
      return err
  }
  ```

  Never derive FF1 keys from passwords, short secrets, or predictable values
  without an appropriate password KDF, and do not reuse keys across unrelated
  purposes.
- **No key derivation, wrapping, storage, or HSM integration.** The library
  does not provide a KDF, key wrap, key ID/versioning, envelope encryption, or
  integration with secret managers. It validates key length only; there are no
  weak-key checks (AES has no practical weak-key classes).
- **No key logging or material in errors.** Error messages contain only
  lengths, indices, radix values, and limits. They never include key, tweak,
  plaintext, ciphertext, symbol, or alphabet bytes. The library performs no
  logging.
- **Key slice lifetime.** The key slice is consumed during AES key expansion
  and is not retained by reference; mutating the caller's key slice after
  construction has no effect on the cipher. The caller remains responsible for
  the original buffer, for copies, and for any key material in its own memory.
- **Rotation.** There is no rekey method. To rotate, construct a new cipher
  with the new key and re-encrypt or migrate data according to your own
  strategy. There is no built-in re-encryption API, key version header, or
  ciphertext metadata (ciphertexts are not self-describing; the caller must
  track key/radix/alphabet/tweak).
- **Tweaks are not keys.** Do not store key material in tweaks; see section 6.
- **Wrong key or tweak is undetectable.** Decryption with the wrong key or
  tweak produces well-formed wrong plaintext with no error. Applications must
  not use decryption success as an authentication signal.
- **CLI key handling.** The optional `fpe` CLI (`cmd/fpe/`) never accepts a
  key as a command-line flag or environment variable and reads no environment
  variables or configuration files. Keys come only from a hex-encoded
  `--key-file` or from `fpe keygen`; plaintext/ciphertext is supplied only on
  stdin or via `--input-file`, and results go to stdout or `--output-file`.
  The alphabet and `--tweak-hex` are command-line data and are visible in
  shell history and process listings; the tweak is public, never a secret.
  See the CLI security model in section 12 and [CLI.md](docs/CLI.md).

### 8.1 CLI security model and caveats

- **Key file format and permissions.** The key file parser accepts only an
  exact canonical form: 32, 48, or 64 hexadecimal digits (AES-128/192/256),
  upper or lower case, optionally followed by one `\n` or `\r\n`. It rejects
  whitespace, `0x`, extra lines, odd lengths, non-hex and non-ASCII bytes, and
  files larger than 4 KiB. Errors report only the path, length, or offset,
  never key digits. On non-Windows systems a regular key file with any group
  or other permission bit (`mode & 0077 != 0`) triggers one advisory warning
  on stderr and is still used: the check is **not enforcement**, does not
  refuse the file, and never changes its mode. Symlinks are followed by
  `os.Open`, so the target's mode is checked. On Windows the warning is
  skipped because POSIX permission bits are unreliable there; protect key
  files with NTFS ACLs. Key files are read once per invocation and never
  cached. A file can be swapped between opening and reading only by someone
  who can already modify the key path or directory; the size cap and strict
  parser still apply to whatever is read.
- **Key generation.** `fpe keygen --bits 128|192|256 --output-file PATH
  [--force]` fills the key from `crypto/rand.Reader` via `io.ReadFull` only,
  fails closed on RNG error (no fallback source), writes lowercase hex plus
  one newline through a mode-0600 temporary file and atomic rename, refuses
  to overwrite without `--force`, and never prints the key. On Windows mode
  0600 is best effort. No key zeroization is performed (see section 10).
- **Output files.** `--output-file` (and keygen) writes to a hidden
  `.<name>.tmp-*` file created with `O_CREATE|O_EXCL` and mode 0600 in the
  target directory, calls `Sync` and `Close`, then renames it into place.
  Existing paths (including symlinks) are refused unless `--force` is given;
  a directory target is always refused. Without `--force`, the existence
  check and the rename are separate operations, so a concurrent process that
  creates the same path in that window can still be overwritten;
  `--force=false` is not a lock against hostile concurrent writers. With
  `--force`, an existing symlink is replaced rather than followed. On any
  normal error the temporary file is removed and an existing target is left
  untouched; a process killed between temp creation and rename can leave a
  hidden mode-0600 temp file behind, and the parent directory is not fsynced
  after rename. On Windows, replacement uses `MoveFileEx` and may fail if the
  destination is open elsewhere or read-only; atomic replacement guarantees
  are weaker on Windows and on network or FUSE filesystems.
- **Exact I/O and limits.** Input bytes are processed exactly as read: no
  trimming, newline conversion, case folding, BOM removal, or Unicode
  normalization. Stdin/input files are capped at 64 MiB, alphabet files at
  1 MiB, and key files at 4 KiB; limits are enforced without truncation and
  an over-limit input is rejected with no output. Inputs are held in memory.
  These caps bound memory, not CPU time (see section 12).
- **Output and diagnostics hygiene.** For `encrypt`/`decrypt`, stdout
  receives only the result and `--output-file` writes nothing to stdout.
  Help, version, and keygen success messages go to stdout. Errors are printed
  once to stderr by `cmd/fpe`; the key-file permission warning is the only
  other stderr line, and no log file or verbose mode exists. CLI-constructed
  errors include paths, lengths, offsets/indices, radix values, limits, and
  the key-file permission mode, never key file contents, processed plaintext
  or ciphertext values, user-supplied flag tokens or values, or `--tweak-hex`
  bytes. Flag parsing errors are sanitized so malformed tokens, unknown flag
  names, invalid boolean values, and repeated-flag values are never echoed;
  only the declared flag name may appear (for example, `invalid boolean value
  for -force`). **Caveat:** OS file errors include the user-supplied path, so
  do not put secret material in file names. Never pass keys or plaintext as
  command-line arguments.
- **Cancellation and exit codes.** Exit codes are 0 (success), 1 (runtime,
  validation, cryptographic, or I/O error), 2 (usage error), and 130 (context
  canceled, normally SIGINT/Ctrl+C). Cancellation is checked at command and
  I/O boundaries: a blocked OS read is not interrupted until it returns, and
  an FF1 computation already in progress is **not preemptible**. SIGINT is
  intercepted by `signal.NotifyContext`; a second SIGINT does not force-quit
  while the CLI is still running.
- **No network or telemetry.** The CLI imports no network or process-execution
  packages, performs no shell-outs, and reads no environment variables or
  configuration files. It does not log keys, tweaks, plaintext, or ciphertext.
- **Same cryptographic limitations.** Deterministic output, no integrity or
  authentication, no tamper or replay protection, a public tweak, no
  constant-time claim, and no key erasure all apply to the CLI exactly as to
  the library. Decryption success is never evidence of authenticity. Windows
  console/PowerShell pipelines may alter bytes (for example line endings);
  prefer `--input-file`/`--output-file` when exact bytes matter.

## 9. Side channels and constant-time behavior

**This library makes no constant-time or side-channel-hardening claim.**

- **`math/big` is variable-time.** FF1 arithmetic—base conversion, modular
  addition/subtraction, exponentiation for domain checks, and big-integer
  state—runs through `math/big`. Its algorithms, loop counts, branch patterns,
  and memory allocations depend on the values being processed (including
  plaintext symbols and tweak-derived values). Timing, cache, allocation, and
  garbage-collection side channels cannot be excluded.
- **`crypto/aes` timing is platform-dependent.** On CPUs with AES hardware
  instructions (for example, AES-NI/ARMv8 Crypto Extensions), Go's
  `crypto/aes` normally uses constant-time hardware instructions. On platforms
  or configurations without hardware AES, the implementation may use
  table-based software AES with data-dependent memory access. The package does
  not guarantee constant-time execution on every architecture or build.
- **Validation and errors are data-dependent.** Validation short-circuits at
  the first failing check (receiver, input length, tweak length, first invalid
  symbol, domain floor) and returns errors that include lengths, indices, and
  radix values. Timing and error content can reveal whether an input is within
  the configured alphabet/radix/domain and where a symbol is invalid. These
  errors contain no key, tweak, plaintext, ciphertext, symbol, or alphabet
  bytes, but they can act as an input-validity oracle for an attacker who can
  submit queries.
- **Lengths are not hidden.** Ciphertext length equals plaintext length by
  design; tweak and message lengths are visible to observers of the API or
  stored format.
- **No hardening against physical or co-resident attackers.** Fault
  injection, power/EM analysis, speculative execution, and cache attacks are
  out of scope.

Do not rely on this library to resist a timing or side-channel adversary. If
that is in your threat model, isolate the deployment, avoid exposing
encryption/decryption or error feedback to untrusted co-residents, or use a
validated hardware-backed alternative and seek dedicated review.

## 10. Memory handling and key erasure

- **No deterministic erasure.** Go's garbage collector does not guarantee
  when or whether memory is zeroed, and the runtime, compiler, and `crypto/aes`
  may make copies of key material (for example, the AES key schedule).
  Therefore there is no `Destroy`, `Close`, `Zero`, or other erasure API; such
  an API could not honestly guarantee erasure of all copies. Keys, key
  schedules, plaintexts, tweaks, and ciphertexts may remain in process memory
  until overwritten by the runtime or the process exits, and may appear in
  swap, hibernation files, or core dumps depending on the operating system.
- **Key retention by the library.** The caller's key slice is not retained
  after construction; `aes.NewCipher` expands it into the AES block state held
  by the immutable cipher. The library does not keep a reference to the
  caller's key buffer. The cipher must remain in memory to encrypt/decrypt;
  dropping all references allows it to be garbage-collected like any Go value.
- **Per-call workspaces.** Scratch big integers, buffers, and temporary
  numeral slices are local to each call and become garbage after return. There
  is no package-level mutable state, no cache mutated after construction, and
  no `sync.Pool` that could retain per-call data across calls.
- **Aliasing and isolation.** Inputs are never modified. Outputs are freshly
  allocated and never alias inputs, tweaks, keys, or internal cipher state. The
  string alphabet is copied into immutable internal tables during
  construction; no reference to the caller's storage is retained.
- **Process-level controls.** If residual memory exposure matters, use
  OS-level and deployment controls appropriate to the environment (for
  example, disable core dumps and swap, restrict debugger access, and run in an
  isolated process). The library does not attempt to control these.

## 11. Concurrency and thread safety

- `Cipher`, `StringCipher`, and `ByteCipher` are immutable after construction
  and safe for concurrent use by multiple goroutines. All per-call state is
  local to the call; there are no locks or atomics because there is no mutable
  shared state.
- The underlying AES block cipher is used only through
  `cipher.Block.Encrypt`, which is stateless and safe for concurrent use with
  the Go standard library implementation.
- Callers must not mutate an input slice or tweak slice, or the key slice
  passed to a constructor, while the call or constructor is using it. Doing so
  is a Go data race and is undefined behavior; strings are immutable in Go.
- The trust boundary is the process/goroutine model: the library protects
  against data races on its own state, not against an attacker who can execute
  code or read memory in the process.

## 12. Practical limits and denial of service

- SP 800-38G bounds `n` (symbols) and `t` (tweak bytes) at `2^32 - 1`. The
  library enforces these fixed bounds (`ErrInputTooLong`, `ErrTweakTooLong`)
  and exposes no configurable minimum or maximum length.
- These bounds are field-encoding limits, not practical resource limits. A
  valid input near the maximum can require enormous memory and CPU; even
  moderate untrusted lengths can exhaust memory or worker time. FF1 processes
  the entire message globally; there is no streaming API, so the full message
  is held in memory and per-call workspaces grow with `n` (and tweak size).
- The library validates length and tweak length before allocating per-call
  numeric workspaces for the transform and before computing any round output.
  Symbol validation scans the input before the domain check and before
  computing. This avoids spending transform resources on structurally invalid
  inputs, but does not make very large valid inputs safe to accept from
  untrusted callers.
- Callers handling untrusted lengths or tweak sizes must impose their own
  limits before calling (for example, cap `len(input)` and `len(tweak)` per
  request and enforce timeouts or worker pools). Do not expect the library's
  `2^32 - 1` cap to protect availability.
- The library returns no partial output on error: slices are `nil` and strings
  are `""`.
- **StringCipher validation allocation.** `Cipher` rejects out-of-range
  numerals without allocating, and `ByteCipher` has no symbol check, so neither
  allocates an input-sized buffer before validation. `StringCipher`'s codec
  validates UTF-8 without allocating, then allocates a temporary `[]uint16`
  of `n` numerals while checking alphabet membership (before the domain check).
  A string containing an out-of-alphabet rune therefore allocates about `2n`
  bytes transiently even though it returns no output; the returned string is
  still allocated only after every check passes.
- **CLI caps bound memory, not CPU time.** The CLI limits accepted input to
  64 MiB (alphabet file 1 MiB, key file 4 KiB), which bounds the input and
  workspace sizes far better than the library's field limits. However, FF1's
  big-integer conversions are superlinear in message length: a large valid
  input near the cap can require very long CPU time (hours at the 64 MiB cap
  for a decimal alphabet in the v1 implementation), and the computation is not
  preemptible by cancellation. Wrappers exposing the CLI to untrusted input
  should impose much smaller length, time, and concurrency budgets of their
  own.

## 13. Testing, fuzzing, and assurance status

Correctness evidence in the repository:

- Official NIST SP 800-38G FF1 sample vectors (9), NIST ACVP AES-FF1 vectors
  (750), Project Wycheproof (57,246 cases across 22 files, including
  49,102 strict-valid outputs verified and legacy small-domain/invalid cases
  checked for the documented rejection behavior), third-party
  cross-implementation vectors (69), and differential vectors against Rust
  `fpe` 0.6.1 and Bouncy Castle 1.86 (1,480).
- Property tests for round-trip, permutation, leading-zero, and concurrency
  invariants; API contract tests for exported surface, validation order, error
  identity, aliasing, and concurrency; an independent literal reference oracle;
  and internal source scans (for example, no floating point or non-stdlib
  imports).
- Fuzz targets for round-trip and no-panic/no-misuse invariants. CI runs a
  short time-boxed fuzz smoke pass per target; this is not exhaustive fuzzing.
- Race-detector runs on Linux and macOS, and tests on Linux, macOS, and
  Windows with the latest patch releases of the supported Go lines.

**Limitations of this evidence:**

- Passing published vectors demonstrates conformance to those test cases and
  the specification's transform; it does not prove the absence of bugs,
  side channels, or security weaknesses.
- Fuzzing is time-boxed and may miss rare states; a passing smoke run is not a
  correctness proof.
- No external security audit, formal verification, or FIPS validation has
  been performed. An internal code review and targeted testing exercise
  (2026-12-27) is not a third-party audit or certification.
- Test-vector coverage is uneven in places (for example, not every radix or
  error precedence is covered by published vectors); the project adds its own
  boundary, property, and API tests to fill gaps, as recorded in
  [TEST_INVENTORY.md](docs/TEST_INVENTORY.md).

## 14. Dependency surface and supply chain

- **Runtime dependencies: Go standard library only.** The library package
  imports `crypto/aes` (only in `cipher.go`), `crypto/cipher` (for the
  `cipher.Block` interface only), `encoding/binary`, `errors`, `fmt`,
  `math/big`, `strings`, and `unicode/utf8`. The CLI adds only standard-library
  packages (`bytes`, `context`, `crypto/rand`, `encoding/hex`, `errors`,
  `flag`, `fmt`, `io`, `io/fs`, `os`, `os/signal`, `path/filepath`, `runtime`,
  `strings`), `internal/cli`, and the public `fpe` package. No third-party
  modules, no CGO, no assembly, no build tags, and no platform-specific files.
- **CI verification.** The CI dependency job verifies that `go.mod` pins
  `go 1.26.0`, has no `toolchain` directive and no `require` lines, that
  `go list -m all` lists only the main module, and that `go list -deps` contains
  no non-standard-library packages beyond the module's own packages.
- **Trust assumptions.** Security of AES and `math/big` relies on the Go
  standard library and toolchain. Use current Go patch releases (CI tests the
  latest patch of Go 1.26 and Go 1.27) and monitor Go security releases.
- **Release pipeline.** Pushing a `v*` tag triggers
  `.github/workflows/release.yml`. The `test` job validates that the tag
  matches `vMAJOR.MINOR.PATCH` with an optional pre-release or build suffix
  and must succeed (Go 1.26.x/1.27.x matrix running `go vet`, `go test`, and
  `go test -race`; on Go 1.27.x also `gofmt`, `go.mod`/zero-dependency checks,
  and a fuzz smoke pass). The `release` job builds six CLI targets with
  `CGO_ENABLED=0`, `GOAMD64=v1` (amd64), `GOARM64=v8.0` (arm64), `-trimpath`,
  and `-buildvcs=true`; it then runs a host-binary smoke test, packages
  archives, generates SHA-256 checksums and a minimal CycloneDX SBOM, creates
  Sigstore-backed build provenance attestations, and publishes the GitHub
  Release. CI and release workflows default to `contents: read`; only the
  release job adds the `contents: write`, `id-token: write`, and
  `attestations: write` permissions it needs.
- **Workflow supply-chain residual risk.** Third-party actions are pinned to
  full commit SHAs (`actions/checkout`, `actions/setup-go`,
  `actions/attest-build-provenance`) with Dependabot configured for review;
  every checkout sets `persist-credentials: false`. Residual risk remains: a
  compromised upstream action at the pinned SHA, a compromised Go patch
  release (`1.27.x` is used to build release binaries), or GitHub
  infrastructure could affect a published release. Tag protection/signing
  rules and private vulnerability reporting are repository settings, not
  enforced by files in this repository; the workflow validates the tag format
  and uses a `release` environment that maintainers should configure with
  required reviewers.
- **No secrets in repository.** No signing keys, API tokens, or credentials
  are stored in the repository; release publishing uses the ephemeral
  `GITHUB_TOKEN` and OIDC identity for attestation. No runtime code is loaded
  from test data (test vectors are JSON/README/SHA256SUMS only).
- **Test data.** Vendored test vectors are data only, not runtime code, and
  are kept byte-identical to their pinned upstream revisions with hashes and
  notices in [TEST_INVENTORY.md](docs/TEST_INVENTORY.md),
  [fpe/testdata/README.md](fpe/testdata/README.md), and
  [THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md). No implementation
  code is copied from reference libraries.

## 15. Vulnerability reporting

Please report suspected security vulnerabilities privately:

1. Use GitHub's private vulnerability reporting for the repository:
   <https://github.com/FachengG/fpe/security/advisories/new> (repository
   **Security** tab → **Report a vulnerability**).
2. **Do not open a public issue, discussion, or pull request for a sensitive
   report.** Public disclosure before a fix is available can put users at
   risk.
3. No personal email address is published for security reports; use the
   private advisory thread on <https://github.com/FachengG/fpe>.

A helpful report includes:

- the affected version, commit, or release, and the Go version/platform;
- a clear description of the issue and its security impact (what property is
  broken and under what assumptions);
- a minimal reproducer or failing test case, if available;
- any suggested fix or mitigation, and whether you plan to disclose publicly.

This is a small project; reports are handled on a best-effort basis. Please
allow reasonable time for investigation and a coordinated fix before public
disclosure. Do not include real secrets, production keys, or sensitive
personal data in a report; use synthetic test keys only.

## 16. Summary of properties and non-claims

| Property | Status in `fpe` v1 |
|---|---|
| Format/length preservation | Yes: output length equals input length (symbols, runes, or bytes); leading zero symbols preserved |
| Deterministic encryption | Yes: same key/radix/tweak/plaintext gives the same ciphertext |
| Randomized encryption | No (FF1 is a deterministic permutation) |
| Authentication / integrity / tamper detection | **No** |
| Replay protection | **No** |
| Nonce/IV semantics | No; optional per-call tweak is public and not authenticated |
| Wrong key/tweak detection | **No**; returns well-formed wrong plaintext without error |
| Key management, KDF, rotation, HSM | **No**; caller responsibility |
| Constant-time execution claim | **No** (`math/big`; platform-dependent `crypto/aes`; validation branches) |
| Key erasure / `Destroy` | **No** (Go GC; no reliable zeroization) |
| Streaming / partial encryption | **No**; whole message in memory |
| Strict domain floor `radix^n >= 1,000,000` | Yes; only public mode, no legacy switch |
| Forward AES only | Yes; `aes.Block.Encrypt`, no inverse AES, no injectable cipher |
| Floating-point arithmetic | None (exact integer math only) |
| External runtime dependencies | None (Go standard library only) |
| Independent third-party audit / formal verification / FIPS validation | **None**; an internal code review and targeted testing (2026-12-27) are not a third-party audit or certification |
| Public specification status | SP 800-38G (2016) final transform + Rev.1 Second Public Draft (Feb 2025) stricter policy; draft not final as of 2026-12-27 |

## 17. Related documents

- [API.md](docs/API.md) — normative v1 API, validation order, error
  model, and contracts
- [CLI.md](docs/CLI.md) and [CLI_DESIGN.md](docs/CLI_DESIGN.md) — CLI usage, security
  model, and design
- [RELEASE.md](docs/RELEASE.md) — release engineering, binary distribution, and
  artifact verification
- [SPEC_COMPLIANCE.md](docs/SPEC_COMPLIANCE.md) — SP 800-38G (2016) vs Rev.1 2PD
  compliance profile and selected validation rules
- [COMPATIBILITY.md](docs/COMPATIBILITY.md) — 2016 compatibility, interoperability,
  migration, and versioning
- [ARCHITECTURE.md](docs/ARCHITECTURE.md) — architecture and algorithm core
- [TEST_INVENTORY.md](docs/TEST_INVENTORY.md) — test-vector inventory and
  traceability
- [THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md) — third-party notices
  and licenses
