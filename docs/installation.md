# Installing `fpe`

This guide covers installing the Go library and the optional `fpe` CLI, and
explains the Go version, platform, and release status you should expect.

**Release status:** the project is in pre-release / initial development. No
tagged release has been published yet, so `@latest` module queries and
prebuilt binary downloads are not available as of this writing. Everything in
this document can be built from a source checkout today.

## Requirements

| Use | Requirement |
|---|---|
| Go library | Go 1.26.0 or newer (`go.mod` declares `go 1.26.0`, no `toolchain` directive) |
| CLI from source | Go 1.26.0 or newer |
| CLI prebuilt binary | No Go installation needed; use the archive for your OS and architecture |
| C compiler / CGO | Not needed (`CGO_ENABLED=0`; no CGO, assembly, or build tags) |
| Third-party runtime dependencies | None; Go standard library only |

CI tests the latest Go 1.26 patch release and the latest Go 1.27 patch
release on Linux, macOS, and Windows, with the race detector on Linux and
macOS. See [COMPATIBILITY.md](COMPATIBILITY.md) and [UPGRADE.md](UPGRADE.md)
for the versioning and minimum-Go-version policy.

## Installing the Go library

- Module path: `github.com/FachengG/fpe`
- Package directory: `fpe/`
- Import path: `github.com/FachengG/fpe/fpe`

### Installing the package

```sh
go get github.com/FachengG/fpe/fpe@latest
```

`@latest` resolves the newest tagged release. No tagged release exists yet, so
this command becomes usable once the repository is public and the first
release is tagged. Go records the resolved module in your `go.mod` under the
module path `github.com/FachengG/fpe` (the repository root, without the `/fpe`
package suffix), and Go code imports the package as:

```go
import fpe "github.com/FachengG/fpe/fpe"
```

The planned versioning scheme is semantic versioning at repository tags; see
[COMPATIBILITY.md](COMPATIBILITY.md) and [RELEASE.md](RELEASE.md).

### Working from a source checkout today

Clone the repository and point your module at the checkout with a `replace`
directive. Write a small `main.go` that imports
`github.com/FachengG/fpe/fpe` first (if `go mod tidy` runs before any file
imports the package, it removes the unused requirement/replace directive):

```sh
git clone https://github.com/FachengG/fpe.git
cd your-project
# create main.go importing fpe "github.com/FachengG/fpe/fpe"

go mod edit -replace=github.com/FachengG/fpe=/absolute/path/to/fpe
go mod tidy
```

Replace `/absolute/path/to/fpe` with the path to your clone. After `go mod
tidy`, your `go.mod` contains a `replace` directive pointing at the checkout
and a `require` line with a local pseudo-version assigned automatically by the
Go toolchain; no version placeholder needs to be edited by hand.

The checkout's `go.mod` requires Go 1.26.0 or newer. When a tagged release is
available, remove the `replace` line and use
`go get github.com/FachengG/fpe/fpe@latest`.

### Upgrading the library

Update with `go get github.com/FachengG/fpe/fpe@latest` and run `go test ./...`
in your module. The v1 public API and FF1 ciphertext outputs for identical key,
radix/alphabet, tweak, and input are documented as stable within v1; breaking
changes require a new major version. The minimum Go version is raised only in
a minor release, with justification. See [COMPATIBILITY.md](COMPATIBILITY.md).

## Installing the CLI

### Option A: `go install` from a tagged release

With Go 1.26.0 or newer:

```sh
go install github.com/FachengG/fpe/cmd/fpe@latest
```

This requires a published module version (the first tagged release); none
exists yet. Once available, it installs the `fpe` binary into `GOBIN`, or
into `$(go env GOPATH)/bin` when `GOBIN` is unset. Add that directory to your
`PATH`.

### Option B: build from a clone

```sh
git clone https://github.com/FachengG/fpe.git
cd fpe
mkdir -p bin
go build -trimpath -o bin/fpe ./cmd/fpe
./bin/fpe version
```

The build embeds no release version unless you pass linker flags, so a local
build prints development metadata:

```text
fpe version: dev
commit: unknown
built: unknown
go: <go version> (<GOOS>/<GOARCH>)
```

The `go:` line reports the Go toolchain that built the binary and the target
OS/architecture; it is informational.

You can also run `go install ./cmd/fpe` from the clone to place the binary in
`GOBIN` or `$(go env GOPATH)/bin`.

**Output path note:** from the repository root, do not use
`go build -o fpe ./cmd/fpe`, because `fpe/` is the library package directory;
Go writes the executable to `fpe/fpe` instead of a file named `fpe` at the
root. Use an output path outside that directory, such as `bin/fpe`.

### Option C: prebuilt release archives

The release workflow ([.github/workflows/release.yml](../.github/workflows/release.yml))
is triggered by version tags matching `v*` and is set up to publish archives
for six targets. **No release has been published yet**, so these archives
cannot be downloaded at the time of writing. The planned artifact layout is:

| OS (`GOOS`) | Architecture (`GOARCH`) | Archive |
|---|---|---|
| Linux | `amd64` | `fpe_<version>_linux_amd64.tar.gz` |
| Linux | `arm64` | `fpe_<version>_linux_arm64.tar.gz` |
| macOS (`darwin`) | `amd64` | `fpe_<version>_darwin_amd64.tar.gz` |
| macOS (`darwin`) | `arm64` | `fpe_<version>_darwin_arm64.tar.gz` |
| Windows | `amd64` | `fpe_<version>_windows_amd64.zip` |
| Windows | `arm64` | `fpe_<version>_windows_arm64.zip` |

`<version>` is the release tag without the leading `v` (for example, tag
`v1.0.0` produces `fpe_1.0.0_linux_amd64.tar.gz`). Each archive was designed
to contain a top-level directory `fpe_<version>_<os>_<arch>/` with the
executable (`fpe`, or `fpe.exe` on Windows), `LICENSE`, `README.md`,
`docs/CLI.md`, and a `VERSION` file.

After a release is published, verify downloads before running them. The
release publishes SHA-256 checksums in `fpe_<version>_checksums.txt` and
build provenance attestations:

```sh
# Linux: verify all archives and the SBOM named in the checksum file
sha256sum -c fpe_<version>_checksums.txt

# macOS
shasum -a 256 -c fpe_<version>_checksums.txt

# Verify the build provenance attestation with the GitHub CLI
gh attestation verify fpe_<version>_linux_amd64.tar.gz --repo FachengG/fpe
```

```sh
# Example install on Linux after verification
tar -xzf fpe_<version>_linux_amd64.tar.gz
sudo install -m 0755 fpe_<version>_linux_amd64/fpe /usr/local/bin/fpe
fpe version
```

On Windows, compare the archive hash with the entry in the checksum file
(for example with `Get-FileHash`), then expand the `.zip` archive. The exact
release procedure, SBOM (`fpe_<version>_sbom.cdx.json`), and independent
rebuild instructions are in [RELEASE.md](RELEASE.md).

## Platform and runtime notes

- **Binaries do not need Go.** Release binaries are built with
  `CGO_ENABLED=0` as static pure-Go executables. No Go installation, C
  compiler, OpenSSL, or external cryptographic library is required on the
  machine that runs `fpe`.
- **Runtime compatibility depends on the target OS/ABI**, not on the Go
  version used to build the binary. Choose the archive matching your operating
  system and architecture. Binaries are not published per Go version.
- **CPU baseline.** `amd64` builds set `GOAMD64=v1`, so they do not require
  AVX2 or newer instructions. `arm64` builds set `GOARM64=v8.0`. No
  architecture-specific optimized variants are planned.
- **Build Go version versus minimum Go version.** The release workflow uses
  Go 1.27.x to build CLI binaries, and `fpe version` reports that Go runtime
  version. This is build metadata only: it does not raise the minimum Go
  version for library consumers, which is Go 1.26.0 for v1.
- **Windows specifics.** POSIX permission bits are not reliable on Windows,
  so the key-file permission warning is skipped and mode 0600 is best effort;
  protect key files with Windows ACLs. Atomic replacement may fail if the
  destination file is open or read-only.
- **macOS specifics.** Prebuilt binaries are not signed or notarized by Apple
  unless stated in the release notes; Gatekeeper may require an explicit
  allow step. Verify checksums and attestations first.

## Checking an installation

- CLI: run `fpe version` (or `fpe --version`) and `fpe help`.
- Library: build a small program such as the example in the
  [README](../README.md#quick-start-go-library) or in
  [usage.md](usage.md).

CLI usage, flag details, exit codes, and limits are documented in
[CLI.md](CLI.md); library usage is in [usage.md](usage.md).
