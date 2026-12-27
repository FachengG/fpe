# Licensing

This page summarizes the project's license, its dependency surface, and the
licenses of third-party test-vector data. It is a practical summary, not
legal advice. The complete license terms and attributions are in
[`LICENSE`](../LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md);
source pins, hashes, and counts are in [test-assets.md](test-assets.md).

## Project license

`fpe` is licensed under the **Apache License, Version 2.0**:

- Copyright 2026 Facheng Guo. See [`LICENSE`](../LICENSE) for the full text.
- The license covers the project's original source code (`fpe/`,
  `cmd/fpe/`, `internal/cli/`), tests, scripts (`tools/testdata/`), and
  documentation, except for third-party material identified below and in
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Contributions are submitted under the same license; see
  [CONTRIBUTING.md](../CONTRIBUTING.md) for the contribution and licensing
  rules.
- The project does not add separate license files for individual directories.
  Third-party material remains under its own terms.

## Go module dependencies

`go.mod` contains only:

```text
module github.com/FachengG/fpe

go 1.26.0
```

- **Zero third-party Go module dependencies.** There are no `require` lines
  and no `go.sum`. The library and CLI use the Go standard library only.
- **No CGO, assembly, or build tags.** Builds are pure Go and need no C
  compiler, OpenSSL, or external cryptographic library.
- **No bundled third-party source code.** The library, CLI, and test harness
  are original project code; third-party material is limited to test-vector
  data and provenance metadata under `fpe/testdata/`.
- **Tools invoked at maintenance time only.** `tools/testdata/fetch.sh` and
  `tools/testdata/verify.sh` require `bash`, `curl`, `python3`, and coreutils
  (`shasum`/`sha256sum`), with `git` optional. These are not runtime
  dependencies of the library or CLI and are not redistributed with them.
  The scripts themselves are project code under the Apache License 2.0.
- CI verifies that `go.mod` stays dependency-free and that no third-party
  modules appear in the module graph.

## Test-vector data licenses and attribution

Vendored data lives under `fpe/testdata/`; the 9 NIST sample vectors are
inline Go constants in `fpe/kat_test.go`. None of this data is compiled into
the library or CLI; it is used only by tests and documentation. Each source
keeps its own license and attribution:

| Material and upstream | Local material | License and attribution | Notes |
|---|---|---|---|
| NIST SP 800-38G and `FF1samples.pdf` | 9 sample vectors as inline constants in `fpe/kat_test.go` (no testdata file) | U.S. Government publication; works of NIST employees are not subject to copyright protection in the United States; attribution: "Test vectors from NIST SP 800-38G / FF1samples.pdf (NIST Computer Security Resource Center)." | Ciphertext values transcribed unmodified into Go constants. |
| NIST ACVP-Server (`ACVP-AES-FF1-1.0`) | `fpe/testdata/acvp/internalProjection.json` and `fpe/testdata/acvp/README.md` | NIST-developed software notice, reproduced verbatim in `fpe/testdata/acvp/README.md` and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); upstream has no `LICENSE` or `NOTICE` file | JSON redistributed unmodified (byte-identical); README adapted with the NIST notice intact. |
| Project Wycheproof (`C2SP/wycheproof`) | `fpe/testdata/wycheproof/aes_ff1_*_test.json` (22 files), `SHA256SUMS`, and `README.md` | Apache License 2.0; Copyright 2016-2026 The Wycheproof Authors; no `NOTICE` file; attribution: "Project Wycheproof (C2SP/wycheproof), Copyright 2016-2026 The Wycheproof Authors, Apache License 2.0." | JSON files and `SHA256SUMS` redistributed unmodified; README adapted for local paths. |
| Bouncy Castle (`bcgit/bc-java`) | 17 vectors inside `fpe/testdata/thirdparty/thirdparty_vectors.json`; 634 differential vectors in `fpe/testdata/differential/differential_bouncycastle.json` | MIT License (Bouncy Castle licence); Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc.; attribution: "Bouncy Castle (bcgit/bc-java), Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc., MIT/Bouncy Castle licence." | Vectors extracted and normalized; differential vectors generated with `bcprov-jdk18on` 1.86. |
| `str4d/fpe` (Rust crate `fpe` 0.6.1) | 15 vectors inside `fpe/testdata/thirdparty/thirdparty_vectors.json`; 846 differential vectors in `fpe/testdata/differential/differential_fpe-rs.json` | MIT OR Apache-2.0; the upstream license files contain no copyright line (the crate author is listed as Jack Grigg); attribution: "str4d/fpe (crate `fpe` 0.6.1), MIT OR Apache-2.0." | The project relies on the MIT option (full text in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)) with Apache-2.0 available as an alternative; vectors extracted/normalized and differential vectors generated with `fpe` 0.6.1 and `aes` 0.8.4. |
| Capital One FPE (`capitalone/fpe`) | 14 vectors inside `fpe/testdata/thirdparty/thirdparty_vectors.json` | Apache License 2.0; Copyright (c) Capital One Services, LLC (2017); no `NOTICE` file; attribution: "Based on capitalone/fpe, Copyright (c) Capital One Services, LLC, Apache License 2.0." | Vectors extracted and normalized; no Capital One implementation or test code copied. |
| Ubiq Security (`ubiqsecurity/ubiq-fpe-go`) | 23 vectors inside `fpe/testdata/thirdparty/thirdparty_vectors.json` | MIT License; Copyright (c) 2021- Ubiq Security, Inc.; attribution: "ubiqsecurity/ubiq-fpe-go, Copyright (c) 2021- Ubiq Security, Inc., MIT License." | Vectors extracted and normalized. |
| `joshuajorel/scrambler` | `fpe/testdata/thirdparty/thirdparty_vectors.json`, `fpe/testdata/differential/differential_fpe-rs.json`, `fpe/testdata/differential/differential_bouncycastle.json`, and adapted provenance READMEs | Apache License 2.0; Copyright 2026 Joshua Jorel Lee; no `NOTICE` file; attribution: "Derived vector data from joshuajorel/scrambler, Copyright 2026 Joshua Jorel Lee, Apache License 2.0." | JSON files copied unmodified from scrambler; their contents were produced by scrambler's extraction and differential generator tools; provenance READMEs adapted for local paths. |

Additional project-authored material under the Apache License 2.0 includes
`fpe/testdata/manifest.json` (the machine-readable provenance and hash index)
and `tools/testdata/README.md`, `fetch.sh`, and `verify.sh`.

**Notices and provenance pointers:**

- Full copyright lines, modification records, attribution statements, and
  complete license texts: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Source URLs, pinned commits, local paths, hashes, counts, and exclusions:
  [test-assets.md](test-assets.md), [`fpe/testdata/manifest.json`](../fpe/testdata/manifest.json),
  and [`fpe/testdata/README.md`](../fpe/testdata/README.md).
- Test-vector inventory and traceability: [TEST_INVENTORY.md](TEST_INVENTORY.md).

### Material not redistributed

No files, code, or test data from the following repositories are included:
`ac999/go-fpe` (its `LICENSE` is GPL-3.0; a README claim of MIT is
contradicted by the license file), `vdparikhrh/fpe`, `bbqbyte/go-farm`, and
`Tensai75/go-fpe-bytes`. License identifiers recorded in the JSON footer
metadata (`sources[].license`, `provenance.license`) are preserved as
provenance information only. No third-party implementation or test code is
copied into this repository; the test harness is original.

## What is not covered by the project license

- The Apache License 2.0 for this project does **not** relicense third-party
  test-vector data or adapted provenance READMEs. Those materials remain under
  their own upstream terms (Apache-2.0, MIT, the NIST-developed software
  notice, or U.S. Government publication status) and must be used and
  redistributed with the attribution and notices described in
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Data from any upstream project not listed above is not part of this
  repository and is not licensed here.
- The license does not grant trademark or branding rights beyond customary
  attribution of the copyright notice; see the `LICENSE` text.

If you believe a file is missing a required notice or is attributed
incorrectly, please open an issue with the file path and the relevant upstream
source. Do not include keys, secrets, or sensitive data.
