# fpe

Format-Preserving Encryption (FF1) library and CLI in pure Go — a modern implementation for Go 1.26 and later.

[![Go Version](https://img.shields.io/badge/Go%20Version-1.26.0-00ADD8?style=flat-square)](go.mod) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)](LICENSE)

`fpe` encrypts values without changing their format, length, or alphabet: an immutable, concurrency-safe Go library and an optional CLI built only on that public API. v1 implements FF1 only, with zero third-party runtime dependencies.

Existing Go FF1 packages date from earlier toolchains and often carry legacy API and validation choices. `fpe` is a clean-room implementation designed for modern Go (minimum Go 1.26.0) using only the current standard library: exact integer arithmetic with no floating point, forward AES only, the stricter SP 800-38G Rev.1 draft parameter profile, and verification against NIST, ACVP, Wycheproof, and independent implementations.

> [!WARNING]
> **FF1 is deterministic and unauthenticated.** A wrong key or tweak usually decrypts to well-formed, incorrect plaintext; there is no integrity, authentication, tamper, or replay protection. There is no constant-time or side-channel-resistance claim, NIST certification, FIPS validation, or independent audit. Read [SECURITY.md](SECURITY.md) first.

**Status:** v1.0.0 — first tagged release (2026-12-27).

**Quick start:** [Go library](#quick-start-go-library) · [CLI](#quick-start-cli)

## Contents

- [What is FPE?](#what-is-fpe)
- [Features](#features)
- [Spec profile](#algorithm-and-specification-profile)
- [Installation](#installation)
- [Go quick start](#quick-start-go-library)
- [CLI quick start](#quick-start-cli)
- [API overview](#api-overview)
- [Inputs and constraints](#supported-inputs-and-constraints)
- [Testing](#testing-and-verification)
- [Security](#security-considerations)
- [Documentation](#documentation)
- [Compatibility](#compatibility)
- [Contact](#contact)
- [License](#license)
- [Contributing](#contributing-and-support)

## What is FPE?

Format-preserving encryption keeps the plaintext's length and alphabet (digits, letters, symbols, or bytes), so existing columns and validation rules keep working. `fpe` implements **FF1** from [NIST SP 800-38G](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38G.pdf): for a fixed key, radix, and tweak, a deterministic one-to-one map of valid inputs to same-length outputs (decryption is its inverse). Ciphertext generally differs from plaintext, though an input can map to itself. See [docs/overview.md](docs/overview.md).

## Features

- **FF1 only** (NIST SP 800-38G); no FF3, FF3-1, or FF2; **AES-128/192/256** keys, forward AES only, exact integer arithmetic (`math/big`), no floating point.
- **Radix 2..65536**, per-call tweaks including empty (`nil` equals `[]byte{}`), and three APIs (`Cipher`, `StringCipher`, `ByteCipher`).
- **Pure Go, standard library only:** zero third-party runtime dependencies; no CGO, assembly, or build tags; immutable, concurrency-safe ciphers with fresh outputs; optional `fpe` CLI with no keys or plaintext in arguments.
- **Broad test-vector verification:** NIST samples, NIST ACVP-AES-FF1, Project Wycheproof, and vectors from existing independent libraries (Bouncy Castle, str4d/fpe, Capital One, Ubiq); plus differential, property, exhaustive, fuzz, race, and CLI tests.

## Algorithm and Specification Profile

`fpe` implements the FF1 transform from NIST SP 800-38G (2016) and enforces the stricter parameter profile of NIST SP 800-38G Rev.1 Second Public Draft (February 2025) — a **draft, not a final standard**; the transform is unchanged between the two documents.

- Strict domain floor `radix^n >= 1,000,000` on every call; the 2016 floor of 100 is not exposed (no option, environment variable, or legacy mode).
- Forward AES only; exact integer arithmetic, no floating point; fixed validation order, 11 wrapped sentinels; no FF3, FF3-1, or FF2.

[docs/SPEC_COMPLIANCE.md](docs/SPEC_COMPLIANCE.md) · [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md)

## Installation

**Go library.** With Go 1.26.0 or newer:

```sh
go get github.com/FachengG/fpe/fpe@latest
```

`v1.0.0` is the first tagged release; `@latest` resolves it (module proxy and pkg.go.dev indexing can lag briefly after publication). You can also work from a source checkout: after adding code that imports the package (see the Quick Start below), run from your module directory:

```sh
go mod edit -replace=github.com/FachengG/fpe=/absolute/path/to/fpe
go mod tidy
```

**CLI.** With Go 1.26.0 or newer:

```sh
go install github.com/FachengG/fpe/cmd/fpe@latest
```

**Prebuilt binaries (no Go required).** The `v1.0.0` GitHub Release publishes archives for Linux, macOS, and Windows (`amd64` and `arm64`) with SHA-256 checksums, an SBOM, and build provenance attestations. For example, to install on Linux `amd64` with `curl`:

```sh
VER=v1.0.0
ASSET=fpe_1.0.0_linux_amd64.tar.gz
curl -fsSLO "https://github.com/FachengG/fpe/releases/download/${VER}/${ASSET}"
curl -fsSLO "https://github.com/FachengG/fpe/releases/download/${VER}/fpe_1.0.0_checksums.txt"
grep " ${ASSET}$" fpe_1.0.0_checksums.txt | sha256sum -c -   # macOS: shasum -a 256 -c -
tar -xzf "${ASSET}"
sudo install -m 0755 fpe_1.0.0_linux_amd64/fpe /usr/local/bin/fpe
fpe version
```

On macOS, use `fpe_1.0.0_darwin_arm64.tar.gz` (Apple silicon) or `fpe_1.0.0_darwin_amd64.tar.gz` (Intel), verify with `shasum -a 256 -c -`, and install `fpe_1.0.0_darwin_arm64/fpe` (or `fpe_1.0.0_darwin_amd64/fpe`). On Windows, download `fpe_1.0.0_windows_arm64.zip` or `fpe_1.0.0_windows_amd64.zip` and `fpe_1.0.0_checksums.txt` from the release, compare `Get-FileHash .\fpe_1.0.0_windows_amd64.zip -Algorithm SHA256` with the matching checksum line, then `Expand-Archive .\fpe_1.0.0_windows_amd64.zip -DestinationPath .` and run `.\fpe_1.0.0_windows_amd64\fpe.exe version`. You can also verify provenance with `gh attestation verify <archive> --repo FachengG/fpe`. To build from a clone instead: `mkdir -p bin && go build -trimpath -o bin/fpe ./cmd/fpe` (or `go install ./cmd/fpe`). Full guide: [docs/installation.md](docs/installation.md).

## Quick Start: Go Library

Requires Go 1.26.0+. Save this as `main.go` in your module, apply the `replace` directive above (or use a tagged release), then run `go run .`:

```go
package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"

	fpe "github.com/FachengG/fpe/fpe"
)

func main() {
	// TEST KEY ONLY: example value; use a random key for real data.
	key, err := hex.DecodeString("0123456789abcdef0123456789abcdef")
	if err != nil {
		log.Fatal(err)
	}
	sc, err := fpe.NewStringCipher(key, "0123456789") // alphabet order = digit values
	if err != nil {
		log.Fatal(err)
	}
	ct, err := sc.Encrypt("123456", nil) // nil = empty tweak
	if err != nil {
		if errors.Is(err, fpe.ErrDomainTooSmall) {
			log.Fatal("input domain must satisfy radix^n >= 1,000,000")
		}
		log.Fatal(err)
	}
	pt, err := sc.Decrypt(ct, nil) // same tweak
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ct) // 931810
	fmt.Println(pt) // 123456
}
```

Output: `931810`, then `123456`. More examples (including `Cipher` and `ByteCipher`): [docs/usage.md](docs/usage.md).

## Quick Start: CLI

Build from a clone as shown in [Installation](#installation), then:

```sh
# Random AES-256 key file (0600 on Unix); the key is never printed.
./bin/fpe keygen --bits 256 --output-file key.hex

# Test-only key for deterministic outputs below.
printf '%s\n' '0123456789abcdef0123456789abcdef' > example.hex
chmod 600 example.hex

# printf '%s' avoids a trailing newline (echo adds one, not a digit).
printf '%s' '123456' | ./bin/fpe encrypt --key-file example.hex --alphabet 0123456789
# 931810
printf '%s' '931810' | ./bin/fpe decrypt --key-file example.hex --alphabet 0123456789
# 123456
printf '%s' '123456' | ./bin/fpe encrypt --key-file example.hex --alphabet 0123456789 --tweak-hex 00ff
# 448875
```

- `--input-file`/`--output-file` use files (atomic output, mode 0600, refused if present unless `--force`); `--alphabet-file` reads exact bytes. Keys and plaintext are never accepted in arguments or environment variables.
- Exit codes: 0 success, 1 runtime/validation/I/O error, 2 usage, 130 interrupted. Windows: see [PowerShell examples](docs/CLI.md#14-windows-powershell-examples); full reference: [docs/CLI.md](docs/CLI.md).

## API Overview

Package `github.com/FachengG/fpe/fpe` exports three concrete types, three constructors, six methods, and eleven sentinel errors.

| Type | Constructor | Methods |
|---|---|---|
| `Cipher` | `NewCipher(radix int, key []byte)` | `Encrypt`/`Decrypt` on `[]uint16` |
| `StringCipher` | `NewStringCipher(key []byte, alphabet string)` | `Encrypt`/`Decrypt` on `string` |
| `ByteCipher` | `NewByteCipher(key []byte)` | `Encrypt`/`Decrypt` on `[]byte` |

Constructors return `(*T, error)`, validating the key first; methods take the message, then the tweak, returning `(output, error)`. Errors wrap one sentinel — match with `errors.Is`, not strings; messages contain no keys, tweaks, or data.

| Sentinel | Returned when |
|---|---|
| `ErrInvalidKeySize` | Key not 16, 24, or 32 bytes |
| `ErrInvalidRadix` | `NewCipher` radix not in `2..65536` |
| `ErrInvalidAlphabet` | Invalid UTF-8, duplicate runes, or rune count not `2..65536` |
| `ErrInputTooShort` | Input under 2 symbols/runes/bytes |
| `ErrInputTooLong` | Input over `2^32 - 1` symbols/runes/bytes |
| `ErrTweakTooLong` | Tweak over `2^32 - 1` bytes |
| `ErrSymbolOutOfRange` | `Cipher` numeral `>= radix` |
| `ErrInvalidUTF8` | `StringCipher` input not valid UTF-8 |
| `ErrSymbolNotInAlphabet` | `StringCipher` rune not in alphabet |
| `ErrDomainTooSmall` | `radix^n < 1,000,000` |
| `ErrUninitializedCipher` | Nil or zero-value receiver |

All three types are immutable and concurrency-safe; nil and zero-value receivers return `ErrUninitializedCipher` and never panic. Inputs are never modified; outputs are freshly allocated; leading zeros and length are preserved. Tweak is per call (`nil` equals `[]byte{}`). Contract: [docs/API.md](docs/API.md) (pkg.go.dev after publication).

## Supported Inputs and Constraints

| Parameter | Rule |
|---|---|
| Key | 16, 24, or 32 bytes (AES-128/192/256); forward AES only |
| Radix | `Cipher` 2..65536; `StringCipher` 2..65536 runes; `ByteCipher` 256 |
| Symbols | `Cipher`: `0..radix-1`; `StringCipher`: runes in alphabet (valid UTF-8); `ByteCipher`: any byte |
| Tweak | Per call, `0..2^32-1` bytes; `nil` equals `[]byte{}`; public, not secret |
| Message | `2 <= n <= 2^32-1` symbols/runes/bytes and `radix^n >= 1,000,000` |
| Minimum length | radix 2: 20; 3: 13; 8: 7; 10: 6; 16 or 26: 5; 36 or 62: 4; 256: 3 (`ByteCipher`); 1000+: 2 |
| String alphabet | Unicode code points, valid UTF-8, unique; order defines values; no normalization, case folding, or grapheme splitting; output keeps rune count, not UTF-8 bytes |
| CLI limits | Input 64 MiB; alphabet file 1 MiB; key file 4 KiB (format: 32, 48, or 64 hex chars plus optional single newline) |
| Validation order | Constructors: key first. Calls: initialized, length, tweak length, symbols, domain, compute |

No practical cap beyond these bounds; callers handling untrusted lengths should set their own limits. The CLI caps are separate.

## Testing and Verification

Test coverage is broad and cross-checks against existing independent implementations. Run `go test -count=1 ./...`, `go test -race -count=1 ./...`, and offline `./tools/testdata/verify.sh`.

- **NIST:** 9 official SP 800-38G samples; 750 ACVP-AES-FF1 cases (30 groups × 25) from a pinned ACVP-Server snapshot — local test data, **not** NIST validation or certification.
- **Project Wycheproof:** 22 files; 57,246 cases accounted for = 55,059 executed + 2,187 digits unrepresentable in `[]uint16`; 138 `SmallMessageSize` cases expect `ErrDomainTooSmall` under the strict profile.
- **Existing libraries and differential:** 69 cross-implementation vectors from Bouncy Castle (Java), str4d/fpe (Rust), Capital One, and Ubiq; 1,480 differential vectors against Rust `fpe` 0.6.1 (846) and Bouncy Castle 1.86 (634; documented radix-65536 exclusion).
- **Property, exhaustive, fuzz, race, CLI:** round-trips, format preservation, validation, concurrency, a 1,000,000-input radix-10 length-6 permutation check (skipped with `-short`), 3 fuzz targets, race runs, and CLI tests.

Benchmarks are informational only. Passing tests does not prove security or the absence of unknown attacks.

Tests: [docs/testing.md](docs/testing.md), [docs/TEST_INVENTORY.md](docs/TEST_INVENTORY.md), [docs/test-assets.md](docs/test-assets.md), [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md), [fpe/testdata/manifest.json](fpe/testdata/manifest.json)

## Security Considerations

- **Determinism leaks equality.** Same key, tweak, and plaintext give the same ciphertext; repeated plaintexts, query patterns, and low-entropy domains enable guessing and frequency analysis.
- **No integrity, authentication, tamper, or replay protection.** No MAC or tag: modified or replayed ciphertext decrypts without error; decryption success does not authenticate ciphertext. Not for AEAD, file/disk encryption, password hashing, MACs, key derivation, or tokens/nonces.
- **Domain and tweak:** the floor is a minimum, not a guarantee; the tweak is public context, not a key, nonce, or integrity tag.
- **Callers manage keys** (generation, storage, rotation); keys are not zeroized — use `crypto/rand` or `fpe keygen`.
- **No constant-time or side-channel-resistance claim:** `math/big` and `crypto/aes` timing depends on data and hardware. No FIPS 140 validation, NIST certification, independent audit, or formal verification; Rev.1 2PD is a draft.
- **CLI:** keys and plaintext never appear in arguments or environment variables; key files use mode 0600 (Unix permission warning). Report vulnerabilities privately.

See [SECURITY.md](SECURITY.md), [docs/overview.md](docs/overview.md), [docs/usage.md](docs/usage.md).

## Documentation

| Area | Guides |
|---|---|
| Concepts | [Overview](docs/overview.md), [Install](docs/installation.md), [Usage](docs/usage.md), [FAQ](docs/faq.md) |
| Reference | [API](docs/API.md), [CLI](docs/CLI.md), [CLI design](docs/CLI_DESIGN.md), [Spec](docs/SPEC_COMPLIANCE.md), [Compat](docs/COMPATIBILITY.md), [Architecture](docs/ARCHITECTURE.md), [Upgrade](docs/UPGRADE.md), [Release](docs/RELEASE.md) |
| Dev and tests | [Development](docs/development.md), [Testing](docs/testing.md), [Inventory](docs/TEST_INVENTORY.md), [Test assets](docs/test-assets.md), [Test data](fpe/testdata/README.md), [Notices](docs/THIRD_PARTY_NOTICES.md), [Licensing](docs/licensing.md) |
| Project | [Changelog](CHANGELOG.md), [Contributing](CONTRIBUTING.md), [Conduct](CODE_OF_CONDUCT.md), [Support](SUPPORT.md), [Security](SECURITY.md) |

## Compatibility

- **Go:** minimum Go 1.26.0 ([`go.mod`](go.mod), no `toolchain`). CI runs `gofmt -l .`, `go build ./...`, `go vet ./...`, and `go test -count=1 ./...` on Go 1.26.x and 1.27.x on Ubuntu, macOS, and Windows; race tests run on Ubuntu and macOS.
- **Dependencies:** standard library only; no CGO, assembly, build tags, `require` lines, or `go.sum`.
- **Binaries:** the `v1.0.0` GitHub Release publishes six static pure-Go targets (`linux`, `darwin`, `windows` × `amd64`, `arm64`) built by the `v*` tag workflow with `CGO_ENABLED=0`, `GOAMD64=v1`, `GOARM64=v8.0`, `-trimpath`; no Go runtime is needed on the target, only a compatible OS/ABI (the build Go version is not the library minimum).
- **Versioning:** SemVer tags `vX.Y.Z`; `v1.0.0` is the first stable release, and the API, sentinels, validation order, and identical-input outputs are frozen within v1.

See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md), [docs/UPGRADE.md](docs/UPGRADE.md), [docs/RELEASE.md](docs/RELEASE.md).

## Contact

Created and maintained by **Facheng Guo**.

- LinkedIn: [linkedin.com/in/fachengguo](https://www.linkedin.com/in/fachengguo/)
- Issues and feature requests: [GitHub Issues](https://github.com/FachengG/fpe/issues)

## License

[Apache License 2.0](LICENSE) — Copyright 2026 Facheng Guo. Third-party test-vector data keeps its own licenses; see [docs/licensing.md](docs/licensing.md) and [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).

## Contributing and Support

- **Security:** report privately via [GitHub private vulnerability reporting](https://github.com/FachengG/fpe/security/advisories/new); never open a public issue; see [SECURITY.md](SECURITY.md).
- **Questions and bugs:** [GitHub Issues](https://github.com/FachengG/fpe/issues); see [SUPPORT.md](SUPPORT.md). Use synthetic data and example keys only.
- **Contributions:** read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Status:** v1.0.0 (first tagged release, 2026-12-27); best-effort support with no SLA.
