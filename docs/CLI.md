# fpe CLI User Guide (FF1)

`fpe` is the optional command-line tool for format-preserving encryption
(FF1, NIST SP 800-38G) built on the public Go library
`github.com/FachengG/fpe/fpe`. It encrypts and decrypts strings over an
ordered alphabet you supply (decimal digits, base-36, Unicode symbols, and so
on) while preserving the exact number of symbols, and it generates AES key
files.

- Tool, binary, and package name: `fpe` (`fpe.exe` on Windows).
- Algorithm: FF1 only (the library package is also named `fpe`; FF1 is the
  algorithm name).
- Design and security rationale: [CLI_DESIGN.md](CLI_DESIGN.md).
- Library API: [API.md](API.md). Release artifacts:
  [RELEASE.md](RELEASE.md).

## Contents

1. [Installation](#1-installation)
2. [Quick start](#2-quick-start)
3. [Commands and flags](#3-commands-and-flags)
4. [Key generation and key file format](#4-key-generation-and-key-file-format)
5. [Encrypting and decrypting](#5-encrypting-and-decrypting)
6. [Custom alphabets and alphabet files](#6-custom-alphabets-and-alphabet-files)
7. [Tweaks](#7-tweaks)
8. [Input, output, and diagnostics](#8-input-output-and-diagnostics)
9. [Exit codes and error handling](#9-exit-codes-and-error-handling)
10. [Size limits](#10-size-limits)
11. [Security considerations](#11-security-considerations)
12. [FF1 limitations](#12-ff1-limitations)
13. [Platform support and CPU notes](#13-platform-support-and-cpu-notes)
14. [Windows PowerShell examples](#14-windows-powershell-examples)
15. [Building and development](#15-building-and-development)

## 1. Installation

### Option A: `go install`

With Go 1.26.0 or newer (the module's minimum Go version):

```sh
go install github.com/FachengG/fpe/cmd/fpe@latest
```

No tagged release exists yet; this command resolves once the repository is
public and the first release is tagged. This builds and installs the `fpe` binary into `GOBIN`, or into
`$(go env GOPATH)/bin` when `GOBIN` is unset. Make sure that directory is on
your `PATH`. You need Go only to install/build the tool; the installed binary
runs on its own.

### Option B: Prebuilt binaries

Prebuilt binaries are attached to each GitHub Release at
`https://github.com/FachengG/fpe/releases`. No Go installation is needed to
run them.

| OS (`GOOS`) | Architecture (`GOARCH`) | Archive |
|---|---|---|
| Linux (`linux`) | `amd64` | `fpe_<version>_linux_amd64.tar.gz` |
| Linux (`linux`) | `arm64` | `fpe_<version>_linux_arm64.tar.gz` |
| macOS (`darwin`) | `amd64` | `fpe_<version>_darwin_amd64.tar.gz` |
| macOS (`darwin`) | `arm64` | `fpe_<version>_darwin_arm64.tar.gz` |
| Windows (`windows`) | `amd64` | `fpe_<version>_windows_amd64.zip` |
| Windows (`windows`) | `arm64` | `fpe_<version>_windows_arm64.zip` |

- `<version>` in file names is the release tag without the leading `v`
  (tag `v1.0.0` produces `fpe_1.0.0_linux_amd64.tar.gz`).
- Each archive contains a top-level directory
  `fpe_<version>_<os>_<arch>/` holding the binary (`fpe`, or `fpe.exe` on
  Windows), `LICENSE`, `README.md`, `docs/CLI.md`, and `VERSION`. The
  `VERSION` file contains the release tag (for example `v1.0.0`).
- A checksum file `fpe_<version>_checksums.txt` covers all archives and the
  SBOM `fpe_<version>_sbom.cdx.json`.

Verify downloads before running them. Linux:

```sh
sha256sum -c fpe_<version>_checksums.txt
tar -xzf fpe_<version>_linux_amd64.tar.gz
sudo install -m 0755 fpe_<version>_linux_amd64/fpe /usr/local/bin/fpe
```

macOS:

```sh
shasum -a 256 -c fpe_<version>_checksums.txt
tar -xzf fpe_<version>_darwin_arm64.tar.gz
sudo install -m 0755 fpe_<version>_darwin_arm64/fpe /usr/local/bin/fpe
```

Windows (PowerShell): compare the SHA-256 hash with the entry in
`fpe_<version>_checksums.txt`, then expand the archive:

```powershell
Get-FileHash .\fpe_<version>_windows_amd64.zip -Algorithm SHA256
Expand-Archive -Path .\fpe_<version>_windows_amd64.zip -DestinationPath .
```

Verify the build provenance attestation with the GitHub CLI (`gh`):

```sh
gh attestation verify fpe_<version>_linux_amd64.tar.gz --repo FachengG/fpe
gh attestation verify fpe_<version>_windows_amd64.zip --repo FachengG/fpe
```

Check which version you have:

```sh
fpe version
```

Release binaries print the release tag as the version (for example
`fpe version: v1.0.0`), the commit, the build timestamp, and Go runtime
information. Local builds print `dev`, `unknown`, `unknown`. The version is
informational; it is not a minimum Go version requirement.

## 2. Quick start

```sh
# 1. Generate a random AES-256 key (mode 0600 on Unix).
fpe keygen --bits 256 --output-file key.hex

# 2. Encrypt a decimal string. printf '%s' sends no trailing newline.
printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789

# 3. Decrypt with the same key, alphabet, and tweak (here the default empty
#    tweak). This writes the 10-digit plaintext to stdout, with no newline.
printf '%s' '<ciphertext>' | fpe decrypt --key-file key.hex --alphabet 0123456789
```

Only the result is written to stdout; shell prompts and diagnostics go to
stderr. See the following sections for the exact rules.

## 3. Commands and flags

```
fpe <command> [options]
fpe --help | -h
fpe --version
```

The only commands are `encrypt`, `decrypt`, `keygen`, `version`, and `help`.
Every command accepts `--help`/`-h` (printed to stdout, exit 0). Commands do
not accept positional arguments; any extra argument is a usage error.

Flags may be written `--flag value` or `--flag=value`. The standard Go flag
parser also accepts single-dash forms such as `-alphabet`; examples in this
guide use double dashes. Flags must come before any positional arguments (and
since positional arguments are rejected, effectively all flags must precede
anything that is not a flag). A single-valued flag may appear only once.

### `fpe encrypt` and `fpe decrypt`

```
fpe encrypt --key-file PATH (--alphabet STR | --alphabet-file PATH)
            [--tweak-hex HEX] [--input-file PATH] [--output-file PATH] [--force]
fpe decrypt --key-file PATH (--alphabet STR | --alphabet-file PATH)
            [--tweak-hex HEX] [--input-file PATH] [--output-file PATH] [--force]
```

| Flag | Required | Default | Description |
|---|---|---|---|
| `--key-file PATH` | yes | - | Hex-encoded AES key file (32, 48, or 64 hex characters; see section 4). |
| `--alphabet STR` | one of the two | - | Alphabet supplied directly as a string of Unicode code points (runes). Must contain 2..65536 unique runes. |
| `--alphabet-file PATH` | one of the two | - | Alphabet read as the exact raw bytes of the file (no trimming; see section 6). |
| `--tweak-hex HEX` | no | empty tweak | Tweak as strict hex: an even number of `[0-9a-fA-F]` characters, no `0x` prefix, no whitespace. `--tweak-hex ""` is also the empty tweak. |
| `--input-file PATH` | no | stdin | Read the input bytes from `PATH` instead of stdin. |
| `--output-file PATH` | no | stdout | Write the result to `PATH` instead of stdout (mode 0600, atomic temp file + rename). |
| `--force` | no | off | Allow replacing an existing `--output-file`. Without it an existing file is refused. |
| `-h`, `--help` | no | - | Show help for the command. |

`--alphabet` and `--alphabet-file` are mutually exclusive; exactly one is
required. There are no other flags (for example, there is no `--key`,
`--password`, `--bytes`, `--radix`, `--trim`, or `--tweak-file`).

### `fpe keygen`

```
fpe keygen --bits 128|192|256 --output-file PATH [--force]
```

| Flag | Required | Default | Description |
|---|---|---|---|
| `--bits N` | yes | - | Key size: exactly `128`, `192`, or `256`. |
| `--output-file PATH` | yes | - | Destination key file (mode 0600, written atomically). |
| `--force` | no | off | Allow replacing an existing file. |
| `-h`, `--help` | no | - | Show keygen help. |

On success keygen writes the key file and prints exactly this to stdout
(`<PATH>` is the path as you supplied it):

```
Generated AES-<bits> key.
Key file: <PATH>
```

The key itself is never printed. Keygen never overwrites an existing file
without `--force`, and `--force` replaces it atomically.

### `fpe version`

```
fpe version
fpe --version
```

Prints:

```
fpe version: <Version>
commit: <Commit>
built: <Built>
go: <go version> (<GOOS>/<GOARCH>)
```

`<Version>`, `<Commit>`, and `<Built>` are injected at build time with
`-ldflags "-X main.version=... -X main.commit=... -X main.built=..."`. Local
builds and unset values show `dev`, `unknown`, and `unknown`. The version is
informational and does not state the minimum supported Go version.

### `fpe help`

```
fpe help [command]
```

Prints the root help, or help for `encrypt`, `decrypt`, `keygen`, `version`,
or `help`. An unknown help topic is a usage error.

## 4. Key generation and key file format

### Generating a key

```sh
fpe keygen --bits 256 --output-file key.hex
fpe keygen --bits 128 --output-file existing.hex --force
```

- Key bytes come only from `crypto/rand` (128, 192, or 256 bits = 16, 24, or
  32 bytes). Keygen fails with exit 1 if the random source fails.
- The file contains lowercase hex followed by one newline: 32, 48, or 64 hex
  characters plus `\n` (33, 49, or 65 bytes).
- The file is written through a mode-0600 temporary file in the same
  directory and renamed into place, so a partial key file is never left
  behind. On Unix the final file has mode 0600 even if it replaced a file
  with other permissions.
- Existing files are refused unless `--force` is given.

### Key file format

A key file is a single hex-encoded raw AES key:

```
key-file = ( 32 hex chars | 48 hex chars | 64 hex chars ) [ "\n" | "\r\n" ]
```

| Key size | Hex characters | Key bytes | Bits flag |
|---|---|---|---|
| AES-128 | 32 | 16 | `--bits 128` |
| AES-192 | 48 | 24 | `--bits 192` |
| AES-256 | 64 | 32 | `--bits 256` |

Rules enforced by `encrypt` and `decrypt`:

- Upper- and lowercase hex digits are both accepted.
- Optionally followed by **at most one** line terminator: `\n` or `\r\n`,
  after the hex digits only. For example, an AES-128 key file may hold exactly
  the 32 characters `000102030405060708090a0b0c0d0e0f` with no newline, or
  those 32 characters followed by a single `\n` or `\r\n` (the form `fpe
  keygen` writes is 32 characters plus `\n`). The bytes shown here are an
  illustrative test key, not a secret; generate real keys with `fpe keygen`.
- Everything else is rejected with exit code 1: any other length (including
  odd lengths), non-hex characters, a `0x` prefix, leading or trailing spaces
  or tabs, blank lines, more than one newline, a bare `\r`, lines with extra
  content, multiple keys, empty files, and non-ASCII bytes.
- Errors report only the reason, the file path, the length, or a character
  offset. They never include key digits.
- Keys are read once per invocation and never cached or written anywhere
  else.

### Key file permissions

On Linux and macOS, if a key file grants any group or other permission bits
(anything outside mode 0600-style owner-only permissions), `fpe` prints a
warning to stderr and continues:

```
warning: key file permissions 0644 are too permissive; chmod 600 is recommended
```

Use `chmod 600 key.hex` to protect the file. On Windows, POSIX permission bits
are not reliable and this warning is not emitted; protect key files with
Windows ACLs instead. `fpe` never changes the permissions of a key file you
supply.

## 5. Encrypting and decrypting

### Pipelines

Use `printf '%s'` in POSIX shells. `echo` appends a newline, which becomes an
extra input symbol and usually fails because the newline is not in the
alphabet:

```sh
# Correct: exactly 10 input runes.
printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789

# Wrong: echo adds '\n', so the input has 11 runes and '\n' is not in the
# alphabet -> exit code 1:
# fpe: encrypt: symbol is not in the alphabet: symbol at rune index 10 is not in the alphabet
echo '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789
```

Store the ciphertext and decrypt it, noting that the output has no trailing
newline either:

```sh
printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789 > cipher.txt
fpe decrypt --key-file key.hex --alphabet 0123456789 --input-file cipher.txt > plain.txt
printf '%s' '1234567890' > expected.txt
cmp plain.txt expected.txt && echo "round-trip OK"
```

### Files and overwrite protection

```sh
printf '%s' '0123456789' > plain.txt
fpe encrypt --key-file key.hex --alphabet 0123456789 \
  --input-file plain.txt --output-file cipher.txt
fpe decrypt --key-file key.hex --alphabet 0123456789 \
  --input-file cipher.txt --output-file recovered.txt
```

- `--output-file` writes through a temporary file in the same directory and
  renames it into place with mode 0600.
- If the output path already exists (file, symlink, or anything else except a
  directory), the command fails with exit 1 and leaves it untouched. Use
  `--force` to replace it atomically:

  ```sh
  fpe encrypt --key-file key.hex --alphabet 0123456789 \
    --input-file plain.txt --output-file cipher.txt --force
  ```
- A directory as the output path is always an error, with or without
  `--force`.
- On any failure the temporary file is removed and no partial output file or
  partially modified target is left behind. With `--output-file`, nothing is
  written to stdout for encrypt/decrypt.

### Exact input preservation

Input is processed byte-for-byte as read. There is no trimming, newline
conversion, case folding, BOM removal, or Unicode normalization:

- `123456\n`, ` 123456`, and `123456 ` are 7-rune inputs and fail with
  `fpe: encrypt: symbol is not in the alphabet: symbol at rune index 6 is not
  in the alphabet` (index 0 for the leading space) with the decimal alphabet.
- An empty input fails with `input is too short`.
- Invalid UTF-8 fails with `input is not valid UTF-8` (after the length
  check).
- Leading zero-alphabet symbols are preserved: encrypting `000123` and
  decrypting the result returns `000123`.

## 6. Custom alphabets and alphabet files

The alphabet is an ordered list of Unicode code points (runes), 2 to 65536
symbols. The first rune represents digit value 0, the second value 1, and so
on. Order and exact code points are significant: changing the alphabet (even
reordering it) changes both encryption and decryption.

```sh
# Base-36 (4 or more symbols are required for the domain floor).
printf '%s' 'invoice42' | fpe encrypt --key-file key.hex \
  --alphabet 0123456789abcdefghijklmnopqrstuvwxyz

# Unicode symbols (Greek letters; 6 or more runes are needed here).
printf '%s' 'αβγδεζ' | fpe encrypt --key-file key.hex --alphabet αβγδεζηθικ
```

### `--alphabet-file`

`--alphabet-file` uses the **exact raw bytes** of the file as the alphabet.
Nothing is stripped:

```sh
printf '%s' '0123456789' > digits.txt    # 10 bytes, no trailing newline
fpe encrypt --key-file key.hex --alphabet-file digits.txt \
  --input-file plain.txt --output-file cipher.txt
```

If an editor adds a trailing newline, the file contains 11 runes
(`0123456789` plus U+000A). The newline then becomes the 11th alphabet symbol,
so ciphertexts differ and inputs may themselves contain a newline symbol. A
file `digits.txt` whose last byte is `\n` is not the decimal alphabet. Check
size and bytes explicitly:

```sh
wc -c digits.txt        # expect 10
od -An -tx1 digits.txt  # expect 30 31 32 33 34 35 36 37 38 39
```

A missing or unreadable alphabet file, a directory, or a file larger than
1 MiB is an I/O error (exit 1), not an alphabet validation error. An empty
alphabet file is read successfully and then rejected by the library
(`invalid alphabet`, exit 1).

### Code points, not graphemes

The alphabet is a sequence of Unicode **code points** (runes). There is no
grapheme-cluster handling, normalization, or case folding:

- `a` and `A` are different symbols.
- `é` precomposed (U+00E9) and `e` followed by combining acute (U+0065
  U+0301) are different sequences: the latter is two symbols unless the
  alphabet lists both runes.
- Emoji with variation selectors, flags, or skin-tone modifiers consist of
  multiple code points. Each code point must appear in the alphabet and each
  counts toward the rune length.

Define the alphabet using the exact code points that appear in your data, and
test with inputs containing the trickiest symbols you expect.

## 7. Tweaks

A tweak is optional public data mixed into FF1. The default is the empty
tweak (zero bytes), which is identical to `--tweak-hex ""`.

```sh
printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789 \
  --tweak-hex 00112233 > cipher.txt
fpe decrypt --key-file key.hex --alphabet 0123456789 --tweak-hex 00112233 \
  --input-file cipher.txt
```

- `--tweak-hex` takes strict hex: an even number of characters from
  `0-9`, `a-f`, `A-F`, no `0x` prefix, no spaces, no separators. Odd lengths,
  invalid digits, and other whitespace are usage errors (exit 2).
- `--tweak-hex ""` and omitting the flag both mean the empty tweak.
- Decryption must use the same tweak as encryption. A different tweak
  decrypts "successfully" to different, well-formed symbols in the alphabet
  (FF1 is unauthenticated; see section 11).
- The tweak is not a secret. Do not put keys or plaintext in it; it may appear
  in shell history and process listings like any other flag value.

## 8. Input, output, and diagnostics

- **Input**: stdin by default, or the exact contents of `--input-file`. Input
  is read completely before processing. No trimming, newline conversion, case
  folding, or normalization is applied.
- **Output**: stdout by default, or `--output-file`. For `encrypt`/`decrypt`,
  stdout receives only the result string: no trailing newline, no status text,
  no warnings. The result is written only after the cryptographic operation
  succeeds. With `--output-file`, stdout is not used for encrypt/decrypt.
- **stdout for other commands**: `help`, `--help`, `version`, and `--version`
  print their text to stdout; `keygen` prints its two-line success message to
  stdout.
- **stderr**: error messages (one line, printed once by `main`) and the
  advisory key-file permission warning. stderr never contains key material,
  plaintext, or ciphertext.
- **On error**: nothing is written to stdout for encrypt/decrypt; `--output-file`
  leaves no partial file and removes its temporary file. If writing directly
  to a stdout stream fails partway (for example a broken pipe), a prefix of
  the output may already have been delivered before the error is reported.
- **Platform note**: shells and terminals can alter bytes (for example CRLF
  handling on Windows console input). When exact bytes matter, use
  `--input-file` and `--output-file`.

## 9. Exit codes and error handling

| Exit code | Meaning | Examples |
|---|---|---|
| `0` | Success | encrypt, decrypt, keygen, version, help, `--help`/`-h`, `--version` |
| `1` | Runtime, cryptographic, validation, or I/O error | invalid key file, invalid alphabet, input symbol not in alphabet, domain too small, invalid UTF-8, missing/unreadable/oversized file, existing output without `--force`, write/rename failure, random source failure |
| `2` | Invalid command-line usage | unknown command or flag, missing required flag, mutually exclusive `--alphabet`/`--alphabet-file`, invalid `--tweak-hex` or `--bits`, malformed flag syntax, repeated single-valued flag, extra positional argument, unknown help topic |
| `130` | Interrupted | The context was canceled (SIGINT / Ctrl+C) at a safe checkpoint |

Error messages are concise, start with `fpe: `, and are printed once to
stderr, without stack traces.

- Usage errors add a hint: `run 'fpe help' for usage` or
  `run 'fpe help <command>' for usage`. For example:

  ```
  fpe: unknown command "encipher"; run 'fpe help' for usage
  fpe: missing required flag --key-file; run 'fpe help encrypt' for usage
  fpe: invalid value for --tweak-hex: odd number of hex digits (3); must be even; run 'fpe help encrypt' for usage
  ```

- Library validation errors are prefixed with the operation:

  ```
  fpe: encrypt: symbol is not in the alphabet: symbol at rune index 6 is not in the alphabet
  fpe: encrypt: input domain is too small: input length 5 is below minimum 6 for radix 10: radix^n must be >= 1000000
  fpe: decrypt: input is not valid UTF-8: invalid UTF-8 at rune index 5
  fpe: encrypt: invalid alphabet: duplicate rune in alphabet at rune index 9
  ```

- File errors include the role and path:

  ```
  fpe: key file "key.hex": invalid length: got 31 bytes before any line terminator; want 32, 48, or 64 hex characters optionally followed by one newline
  fpe: output file "cipher.txt" already exists (use --force to overwrite)
  fpe: input file "plain.txt" exceeds maximum size of 67108864 bytes (64 MiB)
  ```

- Errors never include key bytes, plaintext, ciphertext, or tweak values.
- Interrupted runs print `fpe: interrupted` and exit 130.
- When SIGINT arrives, cancellation is observed at checkpoints: before and
  after reads, before and after the FF1 computation, and before writes. An
  FF1 computation already in progress is not preempted, and an OS read that is
  already blocked is not interrupted until it returns.

## 10. Size limits

| Object | Maximum size | Behavior when exceeded |
|---|---|---|
| encrypt/decrypt input (stdin or `--input-file`) | 64 MiB (67,108,864 bytes) | error, exit 1; never truncated |
| alphabet file (`--alphabet-file`) | 1 MiB (1,048,576 bytes) | error, exit 1 |
| key file (`--key-file`) | 4 KiB (4,096 bytes) | error, exit 1 |

- Inputs are held in memory: the whole input and output strings, the decoded
  symbols, and the library's working buffers. The 64 MiB cap bounds memory
  use. For reference, a valid alphabet is at most 65,536 runes (at most
  262,144 UTF-8 bytes) and a valid key file is at most 66 bytes.
- The limit check is exact: an input of exactly 67,108,864 bytes is accepted;
  one byte more is rejected before any output is produced. Regular input files
  are rejected from their size before reading; pipes and other streams are
  read up to the cap plus one byte.
- No flag changes these limits. Process inputs larger than 64 MiB in smaller
  pieces with your own wrapper if needed.

## 11. Security considerations

- **No secrets on the command line or in environment variables.** Keys are
  supplied only through `--key-file` (or generated by `fpe keygen`). Plaintext
  and ciphertext are supplied only through stdin or `--input-file`, and output
  goes to stdout or `--output-file`. The CLI reads no `FPE_*` or other
  environment variables and no configuration files. This keeps secrets out of
  shell history, process listings, and CI logs.
- **Protect key files.** Use `chmod 600 key.hex` on Unix (the CLI warns when
  group/other bits are set, but does not fix them). On Windows, restrict the
  file with NTFS ACLs; the POSIX permission warning is not available and mode
  0600 is best effort.
- **Key generation uses `crypto/rand` only.** Keys are written with mode 0600
  through a temporary file and atomic rename, and are never printed.
- **FF1 is deterministic.** The same key, alphabet, tweak, and input always
  produce the same ciphertext. Equal plaintexts produce equal ciphertexts, and
  related plaintexts are deterministically related; do not expect
  randomized-looking output across encryptions.
- **FF1 is unauthenticated.** There is no MAC, integrity tag, or replay
  protection. Decryption with a wrong key or tweak, or of corrupted ciphertext
  that still contains alphabet symbols, usually succeeds and returns
  well-formed symbols. **Successful decryption does not prove authenticity.**
  If you need integrity, authenticate the ciphertext (and its context) with a
  separate MAC.
- **The tweak is public.** It is not a key and should not contain secrets.
- **No constant-time guarantee.** Timing may depend on data through the
  library's arithmetic and AES implementation.
- **No key zeroization claim.** Decoded keys and plaintext remain in process
  memory until garbage collection or exit and may be captured in swap files,
  hibernation files, or core dumps. The CLI does not lock memory or wipe
  buffers.
- **Temporary files.** Output files are written as hidden
  `.<name>.tmp-<random>` files with mode 0600 in the target directory and
  removed on failure. A process killed at the wrong moment can leave one
  behind; delete stray `.*.tmp-*` files if needed.
- **Overwrite behavior.** Without `--force`, existing outputs are refused, but
  the existence check and the final rename are separate operations, so a
  concurrent process creating the same path at the same moment can still be
  overwritten; do not rely on `--force=false` as a lock against hostile
  concurrent writers. With `--force`, an existing symlink is replaced rather
  than followed.
- **Platform caveats for atomic rename.** `rename(2)` within one directory is
  atomic on POSIX filesystems. On Windows, replacement uses `MoveFileEx` and
  can fail if the destination is open elsewhere or read-only; guarantees on
  network or FUSE filesystems vary. The directory is not fsynced after
  rename.
- **No logs.** The CLI has no log file, no verbose mode, and never prints
  keys, plaintext, ciphertext, or tweaks in errors.

## 12. FF1 limitations

- **Algorithm scope.** v1 implements FF1 only (SP 800-38G, with the stricter
  Rev.1 Second Public Draft parameter profile). FF3 and FF3-1 are not
  available, and there are no byte-mode or raw-numeral modes in the CLI.
- **Minimum domain.** The input length `n` in runes must satisfy
  `radix^n >= 1,000,000`, where `radix` is the number of runes in the
  alphabet (2..65536). Shorter inputs fail with `ErrDomainTooSmall`. Minimum
  rune counts for common alphabet sizes:

  | Alphabet size (radix) | Minimum runes |
  |---|---|
  | 2 | 20 |
  | 3 | 13 |
  | 8 | 7 |
  | 10 | 6 |
  | 16 | 5 |
  | 26 | 5 |
  | 36 | 4 |
  | 62 | 4 |
  | 256 | 3 |
  | 1000 | 2 |
  | 65536 | 2 |

  For example, decimal digits need at least 6 digits; a 4-digit PIN over
  digits cannot be encrypted (radix 10, n = 4 fails), and with binary symbols
  the minimum is 20 runes.
- **Length is preserved in runes, not bytes.** Ciphertext and plaintext have
  the same number of Unicode code points. Because different symbols can have
  different UTF-8 lengths (for example ASCII vs emoji), the UTF-8 byte length
  can change.
- **Input must be valid UTF-8 and use only alphabet symbols.** Empty or
  1-rune inputs fail with `input is too short`. Invalid UTF-8 fails with
  `input is not valid UTF-8`.
- **No normalization or case folding.** Symbols must match alphabet code
  points exactly.
- **Alphabet order is part of the cipher state.** Both encryption and
  decryption must use the same alphabet string (same runes, same order).
  Changing the alphabet produces different results or rejects inputs.
- **Tweak length.** The library accepts tweaks up to `2^32 - 1` bytes; in
  practice `--tweak-hex` is bounded by command-line length limits.
- **Deterministic and unauthenticated**, as described in section 11.

## 13. Platform support and CPU notes

Release binaries are built for six targets:

| OS | Architecture | Archive format |
|---|---|---|
| Linux | `amd64` | `.tar.gz` |
| Linux | `arm64` | `.tar.gz` |
| macOS (`darwin`) | `amd64` | `.tar.gz` |
| macOS (`darwin`) | `arm64` | `.tar.gz` |
| Windows | `amd64` | `.zip` |
| Windows | `arm64` | `.zip` |

Build and runtime properties:

- **Pure Go, static binaries.** All targets are built with `CGO_ENABLED=0`
  and `-trimpath`. There is no C compiler, OpenSSL, or external cryptographic
  library dependency and no Go installation needed on the machine that runs a
  release binary.
- **CPU baseline.** `amd64` binaries are built with `GOAMD64=v1` so they run
  on any x86-64 CPU without requiring AVX2 or newer instructions. `arm64`
  binaries are built with `GOARM64=v8.0` (broad ARMv8.0 baseline) and require
  no optional CPU extensions.
- **Runtime compatibility depends on the target OS and architecture/ABI, not
  on the Go toolchain version.** Binaries are not published per Go version.
  The Go version in `fpe version` output is build metadata; it is not a
  minimum Go requirement for library users or binary users.
- **Windows specifics.** The key-file permission warning is skipped (POSIX
  permission bits are not available); mode 0600 is best effort; atomic
  replacement uses `MoveFileEx` and may fail if the destination is open or
  read-only; Ctrl+C is handled as an interrupt (exit 130 at the next
  checkpoint). Use `--input-file`/`--output-file` for exact bytes (section
  14).
- **macOS specifics.** Prebuilt binaries are not signed/notarized by Apple
  unless the release notes say otherwise; Gatekeeper may require allowing the
  downloaded binary. Verify checksums and attestations as in section 1.

## 14. Windows PowerShell examples

PowerShell's `echo` (`Write-Output`) and `Get-Content` pipelines can append
line endings when sending strings to native programs. A trailing `\r\n` or
`\n` becomes an extra input rune and is usually rejected. The reliable
approach on Windows is to write input files without a trailing newline and use
`--input-file`/`--output-file`:

```powershell
# Generate a key file (mode 0600 best effort; restrict with ACLs as needed).
fpe keygen --bits 256 --output-file key.hex

# Write plaintext as UTF-8 without BOM and without a trailing newline.
# [System.IO.File]::WriteAllText works in Windows PowerShell 5.1 and PowerShell 7.
[System.IO.File]::WriteAllText("$PWD\plain.txt", "1234567890",
    [System.Text.UTF8Encoding]::new($false))

# Encrypt with files only: nothing secret on the command line.
fpe encrypt --key-file key.hex --alphabet 0123456789 `
    --input-file plain.txt --output-file cipher.txt

# Decrypt with the same key and alphabet.
fpe decrypt --key-file key.hex --alphabet 0123456789 `
    --input-file cipher.txt --output-file recovered.txt

# Read the exact result (no added newline from the CLI).
[System.IO.File]::ReadAllText("$PWD\recovered.txt")
```

Notes for PowerShell users:

- `Set-Content -NoNewline -Path plain.txt -Value '1234567890'` also writes
  without a trailing newline. Be careful with `-Encoding`: Windows PowerShell
  5.1's `-Encoding UTF8` writes a BOM, and a BOM would be treated as an input
  symbol. Use `-Encoding utf8NoBOM` on PowerShell 6+ or the
  `[System.IO.File]::WriteAllText` form above for non-ASCII text.
- Avoid `echo '1234567890' | fpe encrypt ...` and `'1234567890' | fpe
  encrypt ...`: PowerShell can append a line ending when piping to native
  commands. If you must pipe and your data is ASCII, `[Console]::Out.Write`
  does not add a newline, but note it writes to the console rather than the
  pipeline; prefer files.
- Use backticks (`` ` ``) or keep each command on one line instead of `\` for
  line continuation.
- Reading output: `Get-Content -Raw cipher.txt` returns the file content as
  one string; `[System.IO.File]::ReadAllText` avoids any line-splitting
  surprises. Neither modifies the file.
- Unicode alphabets and inputs: save files as UTF-8 without BOM (as above)
  and pass `--alphabet-file` so PowerShell quoting does not alter the
  characters.
- **No environment variables.** The CLI does not read `FPE_*` or any other
  environment variables and has no configuration file. Always pass
  `--key-file`, `--alphabet`/`--alphabet-file`, and other options explicitly.

## 15. Building and development

From the repository root (Go 1.26.0 or newer):

```sh
go build -o fpe ./cmd/fpe      # or: go build ./cmd/fpe
go test ./...                  # library and CLI tests
go test -race ./cmd/... ./internal/...
go vet ./...
gofmt -l cmd internal
```

The binary is self-contained and uses the standard library only. The CLI
lives in `cmd/fpe` (entry point) and `internal/cli` (implementation); see
[CLI_DESIGN.md](CLI_DESIGN.md) for the architecture and test strategy.

### Injecting version metadata

`cmd/fpe/main.go` defines package-level variables `version = "dev"`,
`commit = "unknown"`, and `built = "unknown"`. Override them with `-X` linker
flags:

```sh
go build -trimpath \
  -ldflags "-s -w -X main.version=v1.0.0 -X main.commit=$(git rev-parse HEAD) -X main.built=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o fpe ./cmd/fpe
./fpe version
```

Empty or unset values are tolerated and display the defaults. Release builds
set `main.version` to the release tag, `main.commit` to the commit SHA, and
`main.built` to the UTC build time. `fpe version` also prints the Go runtime
version and `GOOS`/`GOARCH` of the binary; that runtime version is
informational and is not a minimum Go version for library consumers (the
library's minimum is Go 1.26.0).

Cross-compiling a release-style binary:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOAMD64=v1 go build -trimpath -o fpe-linux-amd64 ./cmd/fpe
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOAMD64=v1 go build -trimpath -o fpe-windows-amd64.exe ./cmd/fpe
```
