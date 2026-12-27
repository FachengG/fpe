# fpe CLI Design (FF1)

Status: **v1 design baseline** (2026-12-27). This document records the Phase 1
design of the optional `fpe` command-line tool: what it builds on, its command
and flag contract, its I/O and key-handling rules, its error and exit-code
model, its security properties, and its test strategy. The user-facing manual
is [CLI.md](CLI.md). Release engineering is in [RELEASE.md](RELEASE.md); the
library API is in [API.md](API.md).

Naming: the tool, binary, and Go package are `fpe` (`cmd/fpe`, binary `fpe`,
`fpe.exe` on Windows). FF1 is only the algorithm name (NIST SP 800-38G
format-preserving encryption). The library package is `fpe`
(`github.com/FachengG/fpe/fpe`).

## 1. Purpose and scope

The CLI is an **optional distribution wrapper** around the public `fpe`
library. It exists so that people and scripts can format-preservingly encrypt
and decrypt short strings without writing Go code, and so that keys can be
generated safely in a standard format. It is deliberately small:

- Commands: `encrypt`, `decrypt`, `keygen`, `version`, `help` only.
- One algorithm: FF1 via `fpe.StringCipher` (the alphabet/string API only).
- One operation mode: exact-input string encryption/decryption over a user
  supplied ordered rune alphabet.
- No byte mode, radix mode, FF3/FF3-1, network service, daemon, KMS/HSM
  integration, password-based key derivation, TUI/GUI, batch mode,
  configuration files, or environment-variable configuration.

The CLI calls only the public API of `github.com/FachengG/fpe/fpe`. It does not
reimplement FF1 arithmetic, PRF/S/P/Q logic, validation order, or error
mapping, and it does not add cryptographic primitives. Library users are not
affected by the CLI, and the CLI adds no dependencies to the Go module.

## 2. Public API inspected and confirmed capabilities

The design was checked against the library documentation (`fpe/doc.go`) and
the public API tests (`fpe/api_test.go`). The relevant surface is exactly:

```go
func NewStringCipher(key []byte, alphabet string) (*StringCipher, error)
func (c *StringCipher) Encrypt(plaintext string, tweak []byte) (string, error)
func (c *StringCipher) Decrypt(ciphertext string, tweak []byte) (string, error)
```

Confirmed properties used by the design:

| Property | Library behavior | CLI consequence |
|---|---|---|
| Key | 16, 24, or 32 bytes (AES-128/192/256); key slice never retained | Hex key file decodes to exactly those lengths |
| Alphabet | Valid UTF-8, 2..65536 distinct Unicode code points (runes); alphabet order defines numeral values | Alphabet flag/file is passed through verbatim; no normalization |
| Alphabet size | Each rune is one symbol; no grapheme-cluster handling; no case folding | Documented explicitly; users must build the alphabet they mean |
| Input | Runes must all be in the alphabet; input must be valid UTF-8 | Invalid input is a library error (exit 1), never trimmed or repaired |
| Length/domain | `2 <= n`; strict domain floor `radix^n >= 1,000,000` (SP 800-38G Rev.1 Second Public Draft profile); `n < 2^32` | `12345` with decimal digits is rejected with `ErrDomainTooSmall` |
| Length preservation | Output has the same **rune** count, not necessarily the same UTF-8 byte length; leading zero-alphabet symbols preserved | CLI returns the library output string as-is |
| Tweak | Per-call `[]byte`; nil and empty equivalent; arbitrary bytes up to `2^32-1` | Optional strict-hex `--tweak-hex`; default is the empty tweak |
| Determinism | Same key, alphabet, tweak, and input always produce the same output | Documented; no random IV/salt |
| Authentication | None; decryption with a wrong key/tweak silently yields well-formed symbols | Documented prominently; decryption success does not imply authenticity |
| Errors | Every failure wraps exactly one of eleven sentinels (`errors.Is`), messages carry only lengths/indices/radix/limits | CLI wraps sentinels with `%w`-equivalent unwrapping and maps all to exit 1 |
| State | `StringCipher` is immutable and concurrency-safe; no global state | CLI constructs one cipher per invocation and keeps no caches |
| Context | Library API has no `context.Context` | Cancellation exists only at the CLI boundary (section 9) |

Reachable sentinels through the CLI: `ErrInvalidKeySize` (defensive: the key
parser already enforces 16/24/32 bytes), `ErrInvalidAlphabet`,
`ErrInvalidUTF8`, `ErrSymbolNotInAlphabet`, `ErrDomainTooSmall`,
`ErrInputTooShort`, `ErrInputTooLong` (unreachable under the 64 MiB cap),
`ErrTweakTooLong` (unreachable from command-line lengths), and
`ErrUninitializedCipher` (defensive; the CLI never passes a nil cipher).
`ErrInvalidRadix` and `ErrSymbolOutOfRange` are not reachable through
`StringCipher`. The CLI does not special-case sentinel texts; it wraps the
returned error, preserving `errors.Is` for callers of the `cli` package.

No library gaps were found. No library files were modified, and no library
API change is requested.

## 3. Package and dependency architecture

```
cmd/fpe/main.go          package main: build vars, signal handling, exit-code mapping
cmd/fpe/main_test.go     exit-code mapping tests for run()
internal/cli/
  app.go                 BuildInfo, Run, RunWithBuildInfo, command dispatch
  crypt.go               encrypt/decrypt flags, tweak hex parsing, cipher invocation
  keygen.go              keygen flags and key generation
  key.go                 key-file reading, permission warning, format parser
  input.go               size limits, limited/context-aware reading
  output.go              output target checks, atomic temp-file + rename writer
  version.go             version output
  help.go                root and per-command help text, help command
  errors.go              usageError, IsUsageError, wrapping, ctxReader, writeAll
  cli_test.go            in-process CLI tests
```

Dependency direction is strictly one way:

```
cmd/fpe  ->  internal/cli  ->  github.com/FachengG/fpe/fpe
```

- `internal/cli` lives under `internal/`, so it cannot be imported by other
  modules; it is not part of the public library API. Its only exported
  identifiers are `BuildInfo`, `Run`, `RunWithBuildInfo`, and `IsUsageError`.
  There are no framework types, no dependency injection, and no crypto mocks.
- `cmd/fpe` is a thin `package main` wrapper: it injects build metadata,
  installs a signal-aware context, calls `cli.RunWithBuildInfo`, prints any
  returned error once to stderr, and exits with the mapped status.
- The CLI uses the Go standard library only: `flag`, `os`, `io`, `io/fs`,
  `os/signal`, `context`, `crypto/rand`, `encoding/hex`, `errors`, `fmt`,
  `bytes`, `strings`, `runtime`, `path/filepath`, `unicode/utf8` (tests).
  There is no Cobra, no third-party dependency, and no `go.mod` change.
- The CLI never imports or couples to library internals. All cryptographic
  operations and validation-order decisions are delegated to `StringCipher`.
- `cmd/fpe` defines package-level `version = "dev"`, `commit = "unknown"`,
  `built = "unknown"`, overridable with
  `-ldflags "-X main.version=... -X main.commit=... -X main.built=..."`, and
  passes them as `cli.BuildInfo`. Empty values normalize to the same defaults.

## 4. Command surface and flag contract

### 4.1 Root syntax

```
fpe <command> [options]
fpe --help | -h
fpe --version
```

- Commands: `encrypt`, `decrypt`, `keygen`, `version`, `help`. Nothing else.
- Root `--help`/`-h` (and `-help`) print the root help to stdout and exit 0.
  Root `--version` (and `-version`) prints version information and exits 0.
  Extra arguments after a root flag are a usage error.
- No command given, an unknown command, or an unknown root flag is a usage
  error (exit 2). Commands do not accept positional arguments; any leftover
  argument is a usage error. This also rejects flags placed after a positional
  argument, because the flag parser stops at the first non-flag token.
- `fpe help [command]` prints root help or the named command's help to stdout
  and exits 0. `fpe help --help` prints help about help. An unknown topic or
  more than one argument is a usage error.

### 4.2 encrypt / decrypt

The two commands are symmetric and share one parser.

```
fpe encrypt --key-file PATH (--alphabet STR | --alphabet-file PATH)
            [--tweak-hex HEX] [--input-file PATH] [--output-file PATH] [--force]
fpe decrypt --key-file PATH (--alphabet STR | --alphabet-file PATH)
            [--tweak-hex HEX] [--input-file PATH] [--output-file PATH] [--force]
```

| Flag | Required | Default | Semantics |
|---|---|---|---|
| `--key-file PATH` | yes | - | Hex key file (section 6); non-empty path |
| `--alphabet STR` | one of the two | - | Alphabet as a literal string of Unicode code points passed unchanged to `NewStringCipher`; may be empty, which the library rejects (`ErrInvalidAlphabet`, exit 1) |
| `--alphabet-file PATH` | one of the two | - | Alphabet as the exact raw bytes of the file, no trimming (section 5.3) |
| `--tweak-hex HEX` | no | empty tweak | Strict hex: even number of `[0-9a-fA-F]`, no `0x`, no whitespace; `""` is a valid empty tweak |
| `--input-file PATH` | no | stdin | Read exact input bytes from PATH |
| `--output-file PATH` | no | stdout | Write result atomically to PATH (section 7) |
| `--force` | no | false | Allow replacing an existing `--output-file` |
| `-h`, `--help` | no | - | Print this command's help to stdout, exit 0 |

- `--alphabet` and `--alphabet-file` are mutually exclusive and exactly one is
  required. Both or neither is a usage error (exit 2).
- A missing `--key-file`, or a path flag supplied with an empty value, is a
  usage error. (An empty `--alphabet ""` is *not* a usage error: the flag was
  provided, so the empty alphabet is rejected by the library as
  `ErrInvalidAlphabet`, exit 1.)
- No other flags exist. There is intentionally no `--key`, `--password`,
  `--bytes`, `--radix`, `--trim`, or `--tweak-file`.

### 4.3 keygen

```
fpe keygen --bits 128|192|256 --output-file PATH [--force]
```

| Flag | Required | Default | Semantics |
|---|---|---|---|
| `--bits N` | yes | - | Exactly `128`, `192`, or `256`; anything else (including empty) is a usage error |
| `--output-file PATH` | yes | - | Destination key file; non-empty path |
| `--force` | no | false | Allow replacing an existing destination |
| `-h`, `--help` | no | - | Print keygen help to stdout, exit 0 |

On success keygen writes a key file (section 6.3) and prints exactly to
stdout:

```
Generated AES-<bits> key.
Key file: <PATH>
```

where `<PATH>` is the path exactly as supplied by the user. Key material is
never printed. Extra positional arguments and unknown flags are usage errors.

### 4.4 version and help

- `fpe version` and `fpe --version` print to stdout and exit 0:

  ```
  fpe version: <Version>
  commit: <Commit>
  built: <Built>
  go: <runtime.Version()> (<runtime.GOOS>/<runtime.GOARCH>)
  ```

  `<Version>`, `<Commit>`, and `<Built>` come from `BuildInfo` (ldflags in
  release builds; `dev`, `unknown`, `unknown` locally and when unset). The
  reported version is informational and is not a minimum Go version
  requirement. `fpe version --help` prints version help.
- `fpe <command> --help` / `-h` prints that command's help to stdout and exits
  0. Help text is static and lives in `internal/cli/help.go`; it documents
  flags, required/optional status, defaults, key-file format, tweak encoding,
  alphabet semantics, exact-input preservation, overwrite behavior, limits,
  and shell/PowerShell examples without dumping the full manual.

### 4.5 Parsing mechanics

The CLI uses the standard library `flag.FlagSet` with `ContinueOnError`, with
its output discarded and `Usage` disabled, so parse errors never print
anything themselves:

- `--flag value` and `--flag=value` are both accepted. Go's `flag` package also
  accepts single-dash forms (`-alphabet value`); documentation and examples
  use double dashes.
- Undefined flags, missing values, bad boolean values (`--force=maybe`), and
  malformed syntax produce a parse error, which is wrapped as a usage error
  (`flag ...` reason plus the `run 'fpe help <command>' for usage` hint).
- `-h`/`--help` (when not defined as a flag) returns `flag.ErrHelp`, which is
  treated as success and prints the command's help.
- Single-valued flags are backed by a custom `flag.Value` that rejects a
  second occurrence as a usage error; this avoids ambiguous repeated flags
  such as two `--alphabet` or two `--key-file` flags. `--force` is a boolean
  and may be repeated harmlessly.
- After parsing, a non-zero `FlagSet.NArg()` is a usage error. The positional
  argument's text is not echoed (it could be a plaintext accidentally placed
  on the command line).
- Required/mutually-exclusive checks run after parsing; they are all usage
  errors.
- Flag-parser errors are sanitized (`sanitizeFlagError`) so malformed flag
  tokens, unknown flag names, invalid boolean values, and repeated-flag values
  are never echoed; usage errors include only structural information and
  constant messages. Keys and plaintext are never accepted on the command
  line.

## 5. I/O formats and exactness

### 5.1 stdin and stdout

- Default input is stdin (the `io.Reader` passed to `RunWithBuildInfo`),
  default output is stdout. With `--output-file`, stdout is not written for
  encrypt/decrypt.
- Input is read completely as raw bytes and converted to a Go string without
  any transformation: no trimming, newline conversion, case folding, Unicode
  normalization, BOM removal, or length restriction other than the cap in
  section 5.5. The bytes are passed directly to `StringCipher.Encrypt` or
  `.Decrypt`.
- Consequences that are documented and tested: a trailing `\n` or space is an
  extra symbol and normally fails with `ErrSymbolNotInAlphabet`; an empty
  input fails with `ErrInputTooShort`; invalid UTF-8 fails with
  `ErrInvalidUTF8` (after the length check).
- On success, stdout (when used) receives exactly the result bytes: no added
  newline, status line, or warning. The result is written only after the
  cryptographic operation has succeeded.
- On error, stdout is untouched (empty when captured in-process). For a
  streaming stdout, a write failure can leave a partial prefix on the stream
  before the error is reported; that is inherent to streams and documented.
- Writes to stdout use a full-write helper that treats a short write with no
  error as `io.ErrShortWrite`; write errors become runtime errors (exit 1).

### 5.2 alphabet flag

`--alphabet STR` is passed byte-for-byte to `fpe.NewStringCipher`. The library
decodes valid UTF-8 into runes; each rune is one symbol and the rune's index
in the string is its numeral value (most significant symbol first). An empty
value, invalid UTF-8, duplicate runes, or a rune count outside `[2, 65536]`
returns `ErrInvalidAlphabet`, which the CLI maps to exit 1 (not usage).

### 5.3 alphabet file

`--alphabet-file PATH` reads the file's raw bytes and passes them as the
alphabet string. **Nothing is stripped.** In particular, a file containing
`0123456789\n` defines an 11-symbol alphabet whose last symbol is U+000A; the
newline is a perfectly valid symbol and inputs may contain it. Users who
create alphabet files with editors must remove the trailing newline. A missing
or unreadable file, a directory, or an oversized file is an I/O error (exit 1)
and is not confused with `ErrInvalidAlphabet`.

### 5.4 tweak

`--tweak-hex HEX` is decoded by the CLI's own strict hex parser:

- length must be even; `""` yields an empty tweak (equivalent to the default);
- every byte must be `[0-9a-fA-F]`; upper and lower case are accepted;
- no `0x`/`0X` prefix, no whitespace, no separators, no `_`;
- invalid or odd values are usage errors (exit 2); the error reports only the
  length or digit position, never the value.

The decoded bytes are passed to the library's `tweak` parameter. The tweak is
public data, not a secret; the same tweak must be supplied to decrypt.

### 5.5 Size limits

| Object | Limit | Constant | Check |
|---|---|---|---|
| encrypt/decrypt input | 64 MiB (67,108,864 bytes) | `maxInputBytes = 64 << 20` | stat size for regular files, then limited read capped at `limit+1` |
| alphabet file | 1 MiB (1,048,576 bytes) | `maxAlphabetFileBytes = 1 << 20` | same |
| key file | 4 KiB (4,096 bytes) | `maxKeyFileBytes = 4 << 10` | same |

- A valid alphabet is at most 65,536 runes, i.e. at most 262,144 UTF-8 bytes; a
  valid key file is at most 66 bytes (64 hex digits + CRLF). The caps give
  generous headroom while bounding memory use and rejecting runaway inputs.
- Inputs are read with `io.LimitedReader{N: limit+1}`. If more than `limit`
  bytes are available, no data is returned: the CLI reports an explicit
  "exceeds maximum size" error (exit 1) and never processes a truncated
  value. For regular input files the size is rejected from `stat` before any
  read; streams and non-regular files are bounded by the limited read.
- The entire input and output are held in memory (as Go strings and the
  library's internal `[]uint16` workspace); the 64 MiB cap bounds this.

## 6. Key management and permissions

### 6.1 Key sources

Keys come only from `--key-file` or from `fpe keygen`. Keys are never accepted
as command-line arguments, environment variables, or prompts, and the CLI
reads no environment variables or configuration files.

### 6.2 Key file format

One unambiguous canonical format:

```
key-file = ( 32HEX / 48HEX / 64HEX ) [ LF / CRLF ]
```

- The hex body is exactly 32 (AES-128, 16 bytes), 48 (AES-192, 24 bytes), or 64
  (AES-256, 32 bytes) hexadecimal characters, upper or lower case.
- Optionally followed by **at most one** line terminator: `\n` or `\r\n`.
- Rejected: any other whitespace (leading/trailing spaces, tabs, blank lines,
  embedded spaces/newlines), a bare `\r`, multiple line terminators, a `0x`
  prefix, odd lengths, any other length (for example 30, 34, 40, 56, 66), non-
  hex characters, multiple keys, empty files, and non-ASCII bytes.
- Parsing strips at most one trailing `\r\n` or `\n`, then requires the body
  length to be 32, 48, or 64 and every body byte to be a hex digit, then
  decodes with `encoding/hex`.
- Errors include only the file path, the body length, or the offending
  character offset — never key bytes or hex digits. Tests assert this with a
  recognizable marker key across every rejection class.

The file is opened once per invocation, read once with the 4 KiB cap, parsed
before any cryptographic call, and its decoded bytes are passed to
`fpe.NewStringCipher`. Nothing is cached across invocations and no key is
written anywhere except the requested output.

### 6.3 Key generation

`fpe keygen`:

- accepts only `--bits 128|192|256`, `--output-file PATH`, `--force`, help;
- checks the destination first so an unusable destination fails before
  randomness is consumed;
- fills `bits/8` bytes from `crypto/rand.Reader` via `io.ReadFull`; a read
  error fails the command with exit 1 (no fallback to any other source; never
  `math/rand`, time, or process identifiers);
- encodes lowercase hex plus a single `\n` (33, 49, or 65 bytes), a valid key
  file in the format above;
- writes it with the atomic writer of section 7 (temp file 0600, rename,
  refuse existing destination without `--force`, safe replace with `--force`);
- prints only the `Generated AES-<bits> key.` / `Key file: <PATH>` message.
  The key is never printed to stdout, stderr, or any log. Tests check the
  message contains no hex substring, that generated files parse and are
  accepted by the library, that two invocations differ, and that Unix mode is
  0600.

### 6.4 Permission model

- **Unix (all non-Windows GOOS):** after `stat`, if the key file is a regular
  file and `mode.Perm() & 0077 != 0` — that is, any group or other permission
  bit (read, write, or execute) is set — the CLI prints one concise warning to
  stderr and proceeds:

  ```
  warning: key file permissions 0644 are too permissive; chmod 600 is recommended
  ```

  The warning reports only the octal mode and contains no key material.
  It is printed for both encrypt and decrypt. Files with mode 0600, 0400, 0700,
  and similar (no group/other bits) produce no warning. The check is advisory:
  it does not refuse the file, and it does not change its permissions.
- Symlinks are followed by `os.Open`, so the target's mode is checked.
- **Windows:** POSIX permission bits are not meaningful or reliable there; the
  warning is skipped (`runtime.GOOS != "windows"` guard) and the docs state
  the limitation. Users are responsible for protecting key files with Windows
  ACLs.
- Files created by the CLI (`keygen` output; any `--output-file` result) are
  mode 0600 through `CreateTemp` plus an explicit `Chmod(0600)` before rename;
  the mode travels with the file across the rename. This is best effort on
  Windows, where Go's `Chmod` cannot express full POSIX ACLs.
- No key zeroization is claimed: decoded key bytes, intermediate strings, and
  process memory may persist until garbage collection or process exit, and may
  be captured by swap or core dumps. See [CLI.md](CLI.md) security notes.

## 7. Output file atomicity and overwrite behavior

`--output-file PATH` (encrypt, decrypt) and keygen's `--output-file` use one
writer, `writeFileAtomic`:

1. **Target check** (`os.Lstat`): a directory is always refused, with or
   without `--force`. Any other existing path — regular file, symlink
   (including a dangling symlink), device, FIFO — is refused without
   `--force` with `output file "<path>" already exists (use --force to
   overwrite)` (exit 1). The existing path is not modified or truncated. With
   `--force`, an existing non-directory target is allowed. For encrypt/decrypt
   this check also runs before any input is read.
2. **Temp file**: `os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")`
   in the same directory as the target. Same directory means same filesystem
   in normal layouts, so the final rename does not copy across filesystems.
   `CreateTemp` uses `O_CREATE|O_EXCL` with mode 0600; the writer calls
   `Chmod(0600)` explicitly as well.
3. **Write and make durable**: write all bytes (short writes detected), `Sync`,
   `Close`. Any error aborts the write.
4. **Re-check for `--force=false`**: `Lstat` the target again to narrow the
   race window between the first check and placement.
5. **Place**: `os.Rename(temp, path)`.
6. **Cleanup**: a deferred handler removes the temp file and closes the
   handle on every path that has not committed. Failed operations therefore
   leave no temp file and no partial target; an existing target is untouched.
   On success the temp name is no longer present (it became the target).

Properties and caveats (also documented in [CLI.md](CLI.md)):

- Rename within one directory is atomic on POSIX filesystems: readers see
  either the old file or the complete new file, never a partial write. The
  new file has mode 0600 even if it replaced a file with different
  permissions.
- Without `--force`, the existence check and the rename are two separate
  operations. A concurrent process that creates the target after the final
  check but before `os.Rename` can be overwritten; `--force=false` is not a
  hard mutual-exclusion primitive against hostile concurrent writers. For
  sequential scripts (the intended use) it refuses reliably.
- With `--force`, an existing target is replaced by rename. If the target is a
  symlink, the symlink itself is replaced, not followed.
- **Windows:** `os.Rename` maps to `MoveFileEx` with replace semantics; it can
  fail if the destination is open in another process or marked read-only
  (error, exit 1, temp cleaned up). Unix-style atomic replacement guarantees
  are weaker on Windows and on network/FUSE filesystems.
- The parent directory is not fsynced after rename; durability of the rename
  across a power failure is not guaranteed on all filesystems.
- A process killed between temp-file creation and rename can leave a hidden
  `.<base>.tmp-*` file; normal error paths always remove it.
- `--force` has no effect when `--output-file` is not given.
- Keygen performs the destination check before generating randomness and
  `writeFileAtomic` performs it again before placing the file.

## 8. Exit codes and error taxonomy

| Exit code | Meaning | Sources |
|---|---|---|
| 0 | Success | encrypt, decrypt, keygen, version, help, `--help`/`-h`, `--version` |
| 1 | Runtime / cryptographic / validation / I/O error | library sentinels, missing/unreadable/oversized files, invalid key or alphabet, invalid input content, existing output without `--force`, output directory/create/write/rename failures, random source failure, write failures |
| 2 | Invalid command-line usage | missing/unknown command, unknown flag, missing required flag, mutually exclusive flags, invalid flag value (bad `--tweak-hex`, bad `--bits`, bad boolean), malformed flag syntax, repeated single-valued flag, extra positional argument, unknown help topic |
| 130 | Interrupted | `ctx.Err() != nil` when `run` maps the result (SIGINT via `signal.NotifyContext`) |

Error taxonomy inside `internal/cli`:

- `usageError` (unexported struct) carries a message and an optional command
  name. Its `Error()` renders `fpe: <message>; run 'fpe help <command>' for
  usage` (or `run 'fpe help' for usage` at root). `IsUsageError(err)` uses
  `errors.As`. Usage errors are never wrapped around other errors.
- All other errors are ordinary values with a leading `fpe: ` prefix, often
  wrapping the underlying `*os.PathError` or library error with `%w`.
- Library errors pass through `wrapOp(op, err)`: it strips the library's own
  `fpe: ` prefix, renders `fpe: <op>: <library message>`, and keeps the
  library sentinel reachable through `Unwrap()`, so `errors.Is(err,
  fpe.ErrDomainTooSmall)` and friends work for callers of `cli.Run` while the
  printed message has a single `fpe: ` prefix.
- Message hygiene: errors contain paths, lengths, offsets, limits, and
  library-supplied indices/radix values. They never contain key bytes, key
  hex, plaintext/ciphertext symbols, or tweak values. (A path itself is echoed
  because the user supplied it; do not put secrets in file names.)
- `cli.Run`/`RunWithBuildInfo` never call `os.Exit` and never print returned
  errors. `cmd/fpe`'s `run` is the single place that prints errors to stderr
  (once, newline-terminated) and maps codes: `nil` -> 0; `ctx.Err() != nil` ->
  print `fpe: interrupted` and return 130; otherwise print `err` and return 2
  if `cli.IsUsageError(err)`, else 1. There are no panic traces: errors are
  values throughout, and nil readers/writers/contexts are tolerated.

## 9. Context and cancellation

The library API stays context-free. `cmd/fpe` creates
`signal.NotifyContext(context.Background(), os.Interrupt)` and passes the
context through `run` to `cli.RunWithBuildInfo`. `RunWithBuildInfo` accepts a
nil context (treated as `context.Background()`).

Cancellation is cooperative and checkpoint-based:

1. At entry to `RunWithBuildInfo`, before inspecting arguments or dispatching.
2. Before opening/reading files and before writing outputs.
3. Inside reads: `readAllLimited` wraps the reader in a `ctxReader` that checks
   `ctx.Err()` before every `Read` call and returns `ctx.Err()` once canceled.
4. After each completed read, before constructing the cipher, before reading
   input, before invoking `Encrypt`/`Decrypt`, after the cipher call, and
   before writing.
5. Keygen checks before destination validation and again after filling the
   random key, before the atomic write.

When a checkpoint observes cancellation, the CLI returns `ctx.Err()`
(`context.Canceled`) without producing output. `cmd/fpe`'s `run` sees a
non-nil error with `ctx.Err() != nil`, prints `fpe: interrupted` once to
stderr, and returns 130.

Accurate limitations, documented for users:

- An `os.File` read already blocked in the kernel (for example a pipe with no
  data yet) is not interrupted by `ctxReader`; cancellation is noticed on the
  next `Read` call after the blocked call returns. The process still receives
  SIGINT (signal.NotifyContext consumes it), so a blocked read on a terminal or
  pipe can delay exit until the read returns.
- The FF1 computation itself (`StringCipher.Encrypt`/`Decrypt`) is not
  preemptible. The CLI checks the context before and after the call; a very
  large input (up to the 64 MiB cap) can take a noticeable time to finish or
  fail before the cancellation is observed.
- No goroutines are spawned for cancellation, so there are no goroutine leaks.
- A second SIGINT does not force-quit from inside the CLI because
  `NotifyContext` continues to intercept `os.Interrupt` until `stop` runs.

## 10. Security model

- **No secrets on the command line or in the environment.** Keys are read only
  from `--key-file` or produced by `keygen`; plaintext/ciphertext is read only
  from stdin or `--input-file`. The CLI reads no environment variables and no
  configuration files. This keeps secrets out of process listings, shell
  history, and CI logs. Tweaks are public and may be passed via `--tweak-hex`.
- **Key file hygiene.** Unix group/other permission bits trigger an advisory
  warning (section 6.4); docs recommend 0600. The CLI never changes a
  user-supplied key file's permissions. Windows ACLs are the user's
  responsibility.
- **Randomness.** `keygen` uses `crypto/rand.Reader` only, fails on error, and
  writes the key with mode 0600 atomically without printing it.
- **Deterministic, unauthenticated cipher.** FF1 produces the same ciphertext
  for the same key, alphabet, tweak, and input. Equal plaintexts are visible
  as equal ciphertexts; sequential inputs produce related ciphertexts within
  the same domain. There is no authentication tag, integrity check, or replay
  protection: decryption with a wrong key, wrong tweak, or corrupted
  ciphertext usually succeeds and returns well-formed symbols from the
  alphabet. Applications needing integrity must add a MAC over the ciphertext
  and context. Decryption success is never evidence of authenticity.
- **No constant-time claim.** Library documentation states timing may depend on
  data through `math/big` and AES implementations; the CLI adds no claim.
- **Error hygiene.** Errors never echo key hex, plaintext, or ciphertext
  symbols; tests assert marker strings are absent from every error class.
  Stdout carries only results (or help/version/keygen messages); diagnostics
  go to stderr; there is no logging facility.
- **No zeroization claim.** Key bytes and plaintext remain in memory until
  garbage collection or process exit; swap, hibernation files, and core dumps
  may capture them. The CLI does not lock memory or wipe buffers.
- **Resource bounds.** The documented 64 MiB / 1 MiB / 4 KiB caps bound memory
  use for adversarial inputs; keygen is not affected.
- **Output safety.** Atomic writer with 0600, refusal to overwrite by default,
  directory targets refused, temp files cleaned on error. Without `--force`
  the no-overwrite check is subject to a documented TOCTOU window.
- **Out of scope:** constant-time operation, side-channel resistance, HSM/KMS
  key custody, multi-party access control, audit logging, and secure erasure.

## 11. Test strategy

All CLI tests are in-process (no subprocesses, no network, deterministic) and
use the real library implementation for cryptography; there are no crypto
mocks. Failures are simulated with small custom `io.Reader`/`io.Writer` types
and real filesystem conditions in `t.TempDir()`.

`internal/cli/cli_test.go` covers:

- Routing and help: root help (`--help`, `-h`, `-help`, `help`), every
  command's `--help`/`-h`, `help <command>`, `help --help`, help text
  content requirements (flags, limits, key format, tweak encoding, examples).
- Usage errors: unknown command/flag/topic, missing required flags, flag
  conflicts, empty path values, invalid/odd/0x/whitespace `--tweak-hex`,
  invalid `--bits`, extra positionals, flags after positionals, repeated
  single-valued flags, bad boolean syntax; asserts `IsUsageError`, the help
  hint, and empty stdout/stderr; verifies no files are created.
- Flag forms: `--flag=value`, single-dash forms, `-h`/`--help`.
- Cryptography: NIST SP 800-38G sample vector through the CLI; round-trips
  with decimal, base-36, Greek, mixed multibyte/emoji, and binary alphabets;
  empty default, explicit empty, non-empty, and uppercase tweaks; parity with
  direct `fpe.NewStringCipher` calls; determinism; rune-count preservation;
  leading zeros; wrong-tweak behavior (succeeds with the library's wrong
  plaintext).
- Validation errors: trailing newline/space and non-alphabet symbols
  (`ErrSymbolNotInAlphabet`), `12345` and binary-19
  (`ErrDomainTooSmall`), empty/one-rune inputs (`ErrInputTooShort`), invalid
  UTF-8 (`ErrInvalidUTF8`), invalid/duplicate/too-short/too-long alphabets
  (`ErrInvalidAlphabet`); asserts `errors.Is`, non-usage classification,
  empty stdout/stderr, and no plaintext in messages.
- Alphabet files: exact content, Unicode content, trailing-newline-as-symbol
  semantics (including inputs that contain the newline), empty/duplicate
  files, missing file, directory, and over-1-MiB file.
- Key files: AES-128/192/256 in bare, LF, CRLF, uppercase, and mixed-case
  forms; a large table of invalid lengths, non-hex characters, 0x prefixes,
  spaces, tabs, blank lines, extra terminators, CR-only, embedded newlines,
  and multiple keys; marker-based assertions that no error leaks key content;
  missing file, directory, over-4-KiB file, unreadable (`chmod 000`, skipped
  when privileges bypass permissions or on Windows).
- Permission warning (non-Windows): exact warning text for permissive modes
  (0644, 0640, 0604, 0666, 0755, 0607, 0770), silence for 0600/0400/0700,
  no key in the warning, and warning on decrypt as well.
- Streams and files: exact stdout with no newline, stdin precedence when
  `--input-file` is given, file-to-file encrypt/decrypt, 0600 output mode,
  trailing-newline input file rejected without trimming, missing input file,
  input directory, missing output directory, output directory target (with
  and without `--force`), existing output refused and left untouched,
  `--force` replacement (mode reset to 0600), crypto failure creating no
  output, and directory-entry assertions proving no temp files remain.
- Size limits: constants equal the documented values; an oversized sparse
  input file (64 MiB + 1, created with `Truncate`) is rejected with an
  explicit error without being read; `readAllLimited` is unit-tested at its
  limit boundary, on reader errors, and on canceled contexts.
- I/O failure and context: failing readers/writers, short writers, failing
  stdout for help/version/keygen messages, nil reader/writer/context
  tolerance, canceled context before dispatch (all commands, no file created),
  canceled during read via a reader that cancels the context, and unwrapped
  `ctx.Err()`/`errors.Is(context.Canceled)` with non-usage classification.
- keygen: all three sizes produce valid lowercase hex + newline, library-
  accepted keys, 0600 mode on Unix, no key material in messages, no temp files,
  distinct keys across invocations, end-to-end use of a generated key; refusal
  to overwrite, `--force` replacement, usage errors that create nothing,
  missing output directory, and directory target.
- Version: explicit `BuildInfo`, `--version`, per-field defaults
  (`dev`/`unknown`), exact output format including runtime OS/architecture,
  and `version --help`.

`cmd/fpe/main_test.go` covers `run`: exit 0 for version/help/encrypt/decrypt/
keygen success, exit 2 for usage errors, exit 1 for runtime/validation/IO
errors, single-line error output printed exactly once, empty stdout on errors,
no leaked key/plaintext in stderr, exit 130 with `fpe: interrupted` for
canceled contexts, nil context/stderr tolerance, and non-empty build-variable
defaults.

Tests are portable: POSIX permission assertions and `chmod 000` are guarded by
`runtime.GOOS != "windows"`, the unreadable-file test skips itself when
running with privileges that bypass file permissions (for example root in a
container), and test binaries are cross-compiled for Windows in verification
(`GOOS=windows go test -c`). The suite runs under `-race`.

## 12. Out of scope

- Byte-mode (`ByteCipher`), numeral/radix mode (`Cipher`), and any raw binary
  format.
- FF3, FF3-1, or any algorithm other than FF1; algorithm selection flags.
- Authenticated encryption, MACs, integrity tags, or replay protection.
- Network services, HTTP APIs, daemons, servers, or client/server key custody.
- KMS/HSM/cloud key management, PKCS#11, smartcards, OS keychains.
- Password-based key derivation (PBKDF2/scrypt/Argon2), passphrases, key
  wrapping, key rotation, or keys supplied via stdin, environment variables,
  or command-line arguments.
- Interactive prompts, TUI, GUI, shell completion, config files, profiles.
- Batch/multi-file processing, directory traversal, streaming/incremental
  processing beyond the 64 MiB whole-input cap, and stdin/stdout framing.
- Trimming, newline stripping for `--alphabet-file`, Unicode normalization,
  case folding, grapheme-cluster alphabets.
- Additional flags such as `--key`, `--password`, `--bytes`, `--radix`,
  `--trim`, or `--tweak-file`.
- Windows ACL hardening, key zeroization, memory locking, audit logging.
- Changes to the library API or to the context-free library design.

## 13. Key decisions and alternatives

- **Stdlib `flag` instead of Cobra.** The CLI has two small flag sets and
  five commands. The standard library keeps the module at zero third-party
  dependencies and the binary minimal. Custom single-value flags, usage
  wrapping, and help text are small and fully controlled.
- **String/alphabet API only.** `StringCipher` matches the user-facing
  contract (exact rune strings, Unicode alphabets) and the CLI need not expose
  the three library types or a mode switch.
- **Strict, single key-file format.** Accepting arbitrary whitespace would
  make ambiguous files silently valid and hide shell-created artifacts (such
  as `echo` newlines). One canonical format with at most one terminator keeps
  keygen output and hand-created keys interchangeable.
- **Keys only from files.** Avoids argv/environment exposure; the permission
  warning educates without breaking existing workflows.
- **No trimming anywhere.** Newlines and spaces are symbols. This is the only
  behavior consistent with FF1 format preservation and the library's exact
  semantics; the docs explain the `echo` trailing-newline pitfall.
- **Whole-input processing with explicit caps.** The library operates on
  whole strings and has no streaming API. Caps keep memory bounded and make
  the failure mode explicit rather than silently truncating.
- **Atomic output, refuse overwrite by default.** `--force` is explicit;
  otherwise scripts cannot silently destroy an existing file. Keygen shares
  the same writer so keys are never partially written.
- **Checkpoint cancellation only.** The library is context-free; the CLI
  checks at command and I/O boundaries and documents that FF1 computation and
  already-blocked OS reads are not preempted. This avoids adding context to
  the library and avoids goroutine-based read cancellation that could leak.
- **Single error-printing location.** `cli.RunWithBuildInfo` returns errors
  and writes only user-requested stdout content and the advisory warning.
  `cmd/fpe.run` prints errors once and maps exit codes, which makes exit-code
  behavior directly unit-testable without subprocesses.
- **`err` wrapping preserves sentinels.** `cliError` strips the duplicate
  `fpe: ` prefix for display but keeps `Unwrap()`, so callers of the internal
  package can still match library sentinels.
- **No context in the library, no crypto DI.** Tests use the real FF1
  implementation; I/O failure simulation uses readers/writers, not crypto
  mocks.

## 14. Possible future work (not in v1)

- Optional streaming mode for inputs beyond a practical in-memory cap, if a
  streaming library API is ever added.
- Shell completion generation.
- An optional `--tweak-file` if a real use case appears; deliberately omitted
  in v1 to keep the flag set minimal.
- Further platform-specific file-permission enforcement (for example Windows
  ACL checks), if it can be done portably and without misleading warnings.
- CLI fuzz targets for flag and key-file parsers. The current suite uses
  table-driven negative cases; the library's own fuzz tests cover the FF1
  core.
