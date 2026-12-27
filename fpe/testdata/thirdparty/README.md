# Third-party cross-implementation FF1 vectors

`thirdparty_vectors.json` (local path `fpe/testdata/thirdparty/thirdparty_vectors.json`)
is an unmodified copy of `ff1/testdata/thirdparty_vectors.json` from
`joshuajorel/scrambler` at commit
`edf0d1c318fb86f57a118ba5c0d6215e7c38f66e` (91,389 bytes; SHA-256
`6c3107beaf3f95919298db40976302afc78557e53291551dcf05c5d8595525ca`).
No modifications have been made to the JSON.

The file was derived by scrambler's `tools/extract_vectors/extract.py`
(stdlib-only Python), which fetched the four upstream files at pinned commits,
parsed their FF1 vectors, normalized keys/tweaks to uppercase hex and messages
to `[]uint16` numerals (preserving `alphabet`/`pt_str`/`ct_str` where
available), classified each vector, and embedded per-vector provenance
(`provenance.source_url` with the pinned commit, `commit`, `locator`,
`license`) plus a top-level `sources[]` list with source-file SHA-256 hashes.
FF3 vectors in the same files are skipped. Vectors violating
`radix^n >= 1,000,000` are reclassified as `expect: "error"` with
`error: "ErrDomainTooSmall"` and their `ct` removed.

| Source | Pinned commit | Upstream file | License | Vectors |
|---|---|---|---|---:|
| [bcgit/bc-java](https://github.com/bcgit/bc-java) | `6d7d611b9dcb20c59b2172975ba2a863f17705dc` | `core/src/test/java/org/bouncycastle/crypto/test/SP80038GTest.java` | MIT (Bouncy Castle licence) | 17 |
| [str4d/fpe](https://github.com/str4d/fpe) | `913e533c9345d5c8e11aac42318fc5743d6f58e9` | `src/ff1/test_vectors.rs` | MIT OR Apache-2.0 (fpe 0.6.1) | 15 |
| [capitalone/fpe](https://github.com/capitalone/fpe) | `b7dcc90b924e240eac5af5ff2d4d913fbf9985f0` | `ff1/ff1_test.go` | Apache-2.0 | 14 |
| [ubiqsecurity/ubiq-fpe-go](https://github.com/ubiqsecurity/ubiq-fpe-go) | `f0d5bc065c59a766b5e7f69e6eecd895d2112659` | `ff1_test.go` | MIT | 23 |
| **Total** | | | | **69** |

Counts: 69 vectors = 60 `match` + 3 `roundtrip` + 6 `error`
(v1 API expectations: 3 `ErrDomainTooSmall`, 1 `ErrInputTooShort`, 2
`ErrSymbolOutOfRange`). Every provenance URL and `sources[].url` contains its
pinned commit hash.

Attribution: Derived vector data from joshuajorel/scrambler, Copyright 2026
Joshua Jorel Lee, Apache License 2.0; per-vector licenses as listed above
(BC MIT, str4d/fpe MIT OR Apache-2.0, Capital One Apache-2.0, Ubiq MIT). See
`docs/THIRD_PARTY_NOTICES.md` for full notices and license texts, and
`docs/TEST_INVENTORY.md` section 3.4 for the full provenance analysis.
