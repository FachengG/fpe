# Test Assets, Provenance, and Licensing

This page summarizes the test data vendored under `fpe/testdata/`, where it
comes from, how it is licensed, and how to verify or re-fetch it. It is a
public summary; the detailed attribution and full license texts are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), the test-vector inventory is
in [TEST_INVENTORY.md](TEST_INVENTORY.md), and the machine-readable manifest
is [`fpe/testdata/manifest.json`](../fpe/testdata/manifest.json).

Plain `go test ./...` never downloads data. Every test reads only files
already present in the repository, and the integrity tests check local
hashes. Network access is needed only if you deliberately run
`tools/testdata/fetch.sh` to re-fetch pinned upstream files.

## Dataset summary

The vendored corpus under `fpe/testdata/` contains 32 files (26 vector-data
JSON files, 5 provenance READMEs, and 1 checksum file) plus the
`manifest.json` index. Every file's size and SHA-256 are recorded in
`manifest.json` (`files[]`).

| Dataset | Source and pinned revision | Local path under `fpe/testdata/` | License and attribution | Redistribution status | SHA-256 reference |
|---|---|---|---|---|---|
| NIST SP 800-38G sample vectors (`FF1samples.pdf`) | NIST CSRC example values linked from SP 800-38G Appendix D, <https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values>; publication, no commit pin | None: 9 samples are inline constants in `fpe/kat_test.go` | U.S. Government publication; not subject to copyright protection in the United States; attribution: "Test vectors from NIST SP 800-38G / FF1samples.pdf (NIST Computer Security Resource Center)" | Transcribed into Go constants; ciphertext values unmodified | Covered by `TestV1NISTFF1Samples` and recorded under `nist_samples_inline` in `manifest.json` |
| NIST ACVP-AES-FF1-1.0 (`internalProjection.json`) | <https://github.com/usnistgov/ACVP-Server> at commit `975de31eb83d87039ec88934fdc47d8c312b892d` (tag `v1.1.0.43`, 2026-08-12), path `gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json` | `acvp/internalProjection.json`; provenance in `acvp/README.md` | NIST-developed software notice, reproduced verbatim in `acvp/README.md` and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); upstream repository has no LICENSE or NOTICE file | Redistributed unmodified (byte-identical) | `63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee` (245,988 bytes); git blob `39faea241274305417050ac2b75f599d89ff1334` |
| Project Wycheproof AES-FF1 (22 files) | <https://github.com/C2SP/wycheproof> at commit `3fa63dd0344abb611f1fb1d77e119938603ea230` (2026-09-02), path `testvectors_v1/aes_ff1_*_test.json`; generator `google-wycheproof` 0.9rc5 | `wycheproof/aes_ff1_*_test.json` (22 files), `wycheproof/SHA256SUMS`, `wycheproof/README.md` | Apache License 2.0, Copyright 2016-2026 The Wycheproof Authors; no NOTICE file | Redistributed unmodified (byte-identical) | Per-file SHA-256s in `wycheproof/SHA256SUMS` (file SHA-256 `4eef4a56f30d2ff624ad610792cbbef3498407d3d26b5b2fbe041e3597b7531e`) and in `manifest.json` `files[]` |
| Third-party cross-implementation vectors | Derived from `joshuajorel/scrambler` at commit `edf0d1c318fb86f57a118ba5c0d6215e7c38f66e` using `tools/extract_vectors/extract.py`; per-vector provenance is embedded in the JSON | `thirdparty/thirdparty_vectors.json`; provenance in `thirdparty/README.md` | scrambler Apache License 2.0, Copyright 2026 Joshua Jorel Lee; embedded vectors from Bouncy Castle (MIT), str4d/fpe (MIT OR Apache-2.0), Capital One (Apache-2.0), and Ubiq (MIT); see the table below | Redistributed (data derived and normalized by scrambler; no upstream implementation code copied) | `6c3107beaf3f95919298db40976302afc78557e53291551dcf05c5d8595525ca` (91,389 bytes) |
| Differential vectors against Rust `fpe` 0.6.1 | Generated via `joshuajorel/scrambler` (`tools/differential/fpe-rs/`) at commit `edf0d1c318fb86f57a118ba5c0d6215e7c38f66e`; library `str4d/fpe` 0.6.1 (`aes` 0.8.4) | `differential/differential_fpe-rs.json`; provenance in `differential/README.md` | scrambler Apache License 2.0, Copyright 2026 Joshua Jorel Lee; str4d/fpe MIT OR Apache-2.0 | Redistributed unmodified from scrambler (generated test data) | `b8ba7eff980feb93f7ec6b4fcad38e83631cf0e10abb9486271d93b617e4a7ec` (606,597 bytes) |
| Differential vectors against Bouncy Castle 1.86 | Generated via `joshuajorel/scrambler` (`tools/differential/bouncycastle/`) at commit `edf0d1c318fb86f57a118ba5c0d6215e7c38f66e`; library `org.bouncycastle:bcprov-jdk18on` 1.86 | `differential/differential_bouncycastle.json`; provenance in `differential/README.md` | scrambler Apache License 2.0, Copyright 2026 Joshua Jorel Lee; Bouncy Castle MIT (Bouncy Castle licence), Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc. | Redistributed unmodified from scrambler (generated test data) | `d1a4e4d75ae13e0cf40bbbd3bc252dd585070aea2b4d6198862a93a94cb3abe4` (404,386 bytes) |

### Third-party source pins for cross-implementation vectors

The 69 vectors in `thirdparty/thirdparty_vectors.json` come from four
upstream implementations at fixed commits:

| Source | Pinned commit | License | Vectors |
|---|---|---|---:|
| [bcgit/bc-java](https://github.com/bcgit/bc-java) | `6d7d611b9dcb20c59b2172975ba2a863f17705dc` | MIT (Bouncy Castle licence), Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc. | 17 |
| [str4d/fpe](https://github.com/str4d/fpe) | `913e533c9345d5c8e11aac42318fc5743d6f58e9` | MIT OR Apache-2.0 | 15 |
| [capitalone/fpe](https://github.com/capitalone/fpe) | `b7dcc90b924e240eac5af5ff2d4d913fbf9985f0` | Apache License 2.0, Copyright (c) Capital One Services, LLC (2017) | 14 |
| [ubiqsecurity/ubiq-fpe-go](https://github.com/ubiqsecurity/ubiq-fpe-go) | `f0d5bc065c59a766b5e7f69e6eecd895d2112659` | MIT, Copyright (c) 2021- Ubiq Security, Inc. | 23 |

### Counts at a glance

| Suite | Raw cases | Notes |
|---|---:|---|
| NIST FF1 samples | 9 | Inline constants; encrypt and decrypt for AES-128/192/256 |
| NIST ACVP-AES-FF1-1.0 | 750 | 30 groups x 25 tests; AES-128/192/256, radices 2, 4, 16, 32, 64 |
| Project Wycheproof | 57,246 | 22 files; 49,240 valid (49,102 strict outputs + 138 `SmallMessageSize` rejections) and 8,006 invalid (including 2,187 digits outside `[]uint16`) |
| Third-party cross-implementation | 69 | 60 ciphertext matches, 3 round-trips, 6 expected errors (3 `ErrDomainTooSmall`, 1 `ErrInputTooShort`, 2 `ErrSymbolOutOfRange`) |
| Differential (Rust `fpe` 0.6.1) | 846 | 846 vectors |
| Differential (Bouncy Castle 1.86) | 634 | 634 vectors; radix-65536 encoding exclusion pinned separately |
| **Raw total** | **59,554** | **33,875 unique** after removing 25,679 Wycheproof base/radix duplicate encodings |

Per-file counts, hashes, flags, and traceability are in
[TEST_INVENTORY.md](TEST_INVENTORY.md), `manifest.json`, and the provenance
README in each subdirectory (`fpe/testdata/README.md` indexes them).

## Exclusions and policy-driven classifications

No vector is silently skipped or modified to make tests pass. Cases that v1
does not accept, or cannot represent at the Go type boundary, are counted and
asserted explicitly:

- **`ac999/go-fpe` is not imported.** Its `LICENSE` file is GPL-3.0 (the
  project's README claiming MIT is contradicted by its LICENSE). Other
  unimported repositories with no needed data are `vdparikhrh/fpe`,
  `bbqbyte/go-farm`, and `Tensai75/go-fpe-bytes`; no files, code, or test data
  from any of them are included. See
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.
- **138 Wycheproof `SmallMessageSize` cases are expected rejections.** These
  cases are valid under the 2016 domain floor `radix^n >= 100` but fall below
  v1's strict floor `radix^n >= 1,000,000`. Both `Encrypt` and `Decrypt` are
  asserted to return `ErrDomainTooSmall` (138 + 138 assertions); the cases are
  not skipped and their recorded ciphertexts are not used as KAT outputs.
- **2,187 Wycheproof digits are unrepresentable in `[]uint16`.** These are
  list-schema `InvalidPlaintext` cases whose digits are `-1` (2,127 cases) or
  `65536` (60 cases). They are classified and counted at the JSON/Go type
  boundary instead of being silently dropped or passed to the cipher.
- **No FF3 vectors are imported.** v1 implements FF1 only, and FF3 was
  removed in SP 800-38G Rev.1 Second Public Draft; 30 FF3 vectors present in
  upstream sources are excluded.
- **Other exclusions:** one Bouncy Castle radix-65536 differential case is
  excluded because Bouncy Castle mis-encodes radix 65536 as `00 00 00`
  (recorded as `radix65536_excluded` and covered by a regression test);
  inverse-AES (`CIPH_K`) vectors are out of scope and none exist in the
  surveyed sources; ACVP sibling prompt/expected/registration/validation files
  are not imported because `internalProjection.json` is canonical; no
  upstream implementation or test code was copied into this repository.

All 32 vendored files are attributed, with full license texts and modification
notes, in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Verification and refresh tooling

Two standalone scripts under `tools/testdata/` maintain the corpus. They are
project-authored code under the repository's Apache License 2.0 (Copyright
2026 Facheng Guo). Neither script is invoked by `go test` or by the library
and CLI at runtime; full script details are in
[`tools/testdata/README.md`](../tools/testdata/README.md).

```sh
# Offline integrity and count verification (default: fpe/testdata)
./tools/testdata/verify.sh
./tools/testdata/verify.sh --data fpe/testdata

# Optional network re-fetch of pinned upstream files into a preview directory
./tools/testdata/fetch.sh --out ./refetch-preview

# Replace the vendored vector files in place after reviewing the preview
./tools/testdata/fetch.sh --out fpe/testdata --force
```

- **`verify.sh`** is read-only and makes no network requests. It checks the 22
  Wycheproof SHA-256 checksums, validates `manifest.json` file hashes, sizes,
  pins, and counts when the manifest is present, and runs built-in file-set,
  count, and hash checks. It exits 0 only when all checks pass.
- **`fetch.sh`** downloads to a temporary directory, verifies every embedded
  SHA-256 (and the ACVP git blob when `git` is available), and installs files
  only after all checks pass. It refuses to overwrite an existing target
  without `--force`. It fetches the 27 vector and checksum files; provenance
  READMEs and `manifest.json` are maintained in the repository and are not
  overwritten. `FETCH_BASE_URL` can point at a mirror with the same
  commit/path layout, and the usual `HTTPS_PROXY`/`ALL_PROXY` variables are
  honored by `curl`.
- **Requirements:** `bash`, `curl`, `python3`, and coreutils
  (`shasum`/`sha256sum`); `git` is optional for the ACVP blob check.

## Related documents

- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — full attribution, copyright lines, and license texts
- [`fpe/testdata/README.md`](../fpe/testdata/README.md) — vendored data index and per-directory provenance READMEs
- [`fpe/testdata/manifest.json`](../fpe/testdata/manifest.json) — machine-readable file hashes, pins, suite counts, and exclusions
- [`tools/testdata/README.md`](../tools/testdata/README.md) — `fetch.sh` and `verify.sh` reference
- [TEST_INVENTORY.md](TEST_INVENTORY.md) — detailed test-vector inventory and traceability
- [testing.md](testing.md) — how the test suite is organized and run
- [licensing.md](licensing.md) — project license, dependencies, and third-party data summary
