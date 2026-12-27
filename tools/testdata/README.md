# Test-data provenance tooling

`tools/testdata/` contains two standalone maintenance scripts for the vendored
FF1 vectors under `fpe/testdata/`. They are never invoked by `go test` or by
the library at runtime. Full provenance is documented in
`docs/test-assets.md`, `docs/TEST_INVENTORY.md`, and `docs/THIRD_PARTY_NOTICES.md`.

| Script | Network | Purpose |
|---|---|---|
| `fetch.sh` | yes (opt.) | Re-fetch the pinned vector files into a target directory, verify every SHA-256 before installing |
| `verify.sh` | **no** | Offline integrity and count verification of `fpe/testdata` (or a copied directory) |

Dependencies: `bash`, `curl`, `python3`, coreutils (`shasum`/`sha256sum`);
`git` is optional (used by `fetch.sh` for an ACVP blob check).

## `verify.sh` — offline verification

```sh
./tools/testdata/verify.sh                     # default: fpe/testdata
./tools/testdata/verify.sh --data DIR          # or: ./tools/testdata/verify.sh DIR
```

Read-only and offline. It:

1. Runs `shasum -a 256 -c SHA256SUMS` (or `sha256sum -c`) for the 22
   Wycheproof files.
2. If `fpe/testdata/manifest.json` is present, validates its `files[]`
   entries (every SHA-256, size, and the exact 32-file set), total bytes, suite
   counts, and upstream/suite commit pins (schema-tolerant: only fields that
   exist are checked).
3. Always runs built-in checks (and is the fallback when `manifest.json` is
   absent): exact file set (32 files besides `manifest.json`), ACVP (30 groups
   × 25 = 750 tests, SHA-256), Wycheproof (22 files, 3,230 groups, 57,246
   tests, 49,240 valid / 8,006 invalid, 138 `SmallMessageSize`, 2,187
   `[]uint16`-unrepresentable digits, `SHA256SUMS`), thirdparty (69 = 60
   match / 3 roundtrip / 6 error, 4 pinned sources), differential
   (846 + 634 = 1,480).

Exits 0 and prints a `PASS:` summary only if every check succeeds; prints
`FAIL:` lines and exits non-zero otherwise.

CI/test usage: run `tools/testdata/verify.sh` before `go test ./...` in CI if
you want an explicit pre-flight policy check. The Go tests themselves already
read only local files and enforce their own vector integrity checks, so no
network access is needed in either case.

## `fetch.sh` — reproducible re-fetch

```sh
# fetch into a scratch directory (recommended for reviewing an update)
./tools/testdata/fetch.sh --out /tmp/fpe-refetch

# overwrite the vendored vector files in place
./tools/testdata/fetch.sh --out fpe/testdata --force

./tools/testdata/fetch.sh --help
```

- Default `--out` is the repository's `fpe/testdata/`.
- Without `--force`, refuses to overwrite existing target files (checked
  before any network I/O).
- Downloads to a temporary directory, verifies each embedded SHA-256 (plus
  the ACVP git blob if `git` is present), and installs only after all checks
  pass.
- Writes the 27 vector/checksum files (ACVP JSON, 22 Wycheproof JSONs +
  `SHA256SUMS`, thirdparty JSON, 2 differential JSONs). It does **not** touch
  the five provenance/index READMEs (they are maintained in-repo) or
  `manifest.json`.
- Environment variables:
  - `HTTPS_PROXY`, `https_proxy`, `ALL_PROXY` — optional proxy honored by
    `curl`.
  - `FETCH_BASE_URL` — raw-content base URL override, default
    `https://raw.githubusercontent.com`. Useful for a mirror or for offline
    testing with a `file:///path` mirror using the same commit/path layout.

## Pinned revisions

| Dataset | Pin | Upstream path |
|---|---|---|
| NIST ACVP-AES-FF1-1.0 | `usnistgov/ACVP-Server` @ `975de31eb83d87039ec88934fdc47d8c312b892d` (tag `v1.1.0.43`) | `gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json` |
| Project Wycheproof AES-FF1 | `C2SP/wycheproof` @ `3fa63dd0344abb611f1fb1d77e119938603ea230` | `testvectors_v1/aes_ff1_*_test.json` (22 files) |
| Thirdparty + differential JSON | `joshuajorel/scrambler` @ `edf0d1c318fb86f57a118ba5c0d6215e7c38f66e` | `ff1/testdata/{thirdparty_vectors,differential_fpe-rs,differential_bouncycastle}.json` |

Third-party source pins embedded in `thirdparty_vectors.json`:
`bcgit/bc-java` @ `6d7d611b9dcb20c59b2172975ba2a863f17705dc`,
`str4d/fpe` @ `913e533c9345d5c8e11aac42318fc5743d6f58e9`,
`capitalone/fpe` @ `b7dcc90b924e240eac5af5ff2d4d913fbf9985f0`,
`ubiqsecurity/ubiq-fpe-go` @ `f0d5bc065c59a766b5e7f69e6eecd895d2112659`.
Differential generators: Rust `fpe` 0.6.1 (`aes` 0.8.4, rustc 1.98.1) and
Bouncy Castle `bcprov-jdk18on` 1.86 (OpenJDK 21.0.12.1+1-LTS).

## Updating a dataset

1. Fetch the new file at a full 40-hex upstream commit into a scratch directory
   and check its license/copyright and size/hash/counts.
2. Update the pinned commit/hashes and expected counts in `fetch.sh` and
   `verify.sh`; update `wycheproof/SHA256SUMS` if Wycheproof files change.
3. Diff the scratch copy against `fpe/testdata/`; update the relevant
   `fpe/testdata/.../README.md`, regenerate/review `fpe/testdata/manifest.json`
   (owned by the manifest workflow, not by these scripts), and update
   `docs/test-assets.md, docs/TEST_INVENTORY.md, and docs/THIRD_PARTY_NOTICES.md`, `docs/THIRD_PARTY_NOTICES.md`, and
   `docs/TEST_INVENTORY.md`.
4. Run `tools/testdata/verify.sh` and `go test ./...`; review the diff and
   commit data, manifest, and documentation together.

Never modify expected outputs to make a test pass; if a fetched file does not
match its pinned hash, treat it as untrusted and do not install it.
