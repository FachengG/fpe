# Test Vector Inventory

Status: v1 test-vector inventory (2026-12-27). This document records the
test-vector landscape evaluated for this library. The library is the umbrella
Go format-preserving-encryption package `fpe` in directory `fpe/` (module
`github.com/FachengG/fpe`); **v1 implements FF1 only** (NIST SP 800-38G), its
current and primary implementation. Future FPE implementations may be added
later to package `fpe`. The selected strict-only policy is in
`docs/SPEC_COMPLIANCE.md`, the v1 API baseline is in `docs/API.md`, and
third-party attribution is in `docs/THIRD_PARTY_NOTICES.md`.

The vendored test data is **imported and verified** under the
`fpe/testdata/` directory (files byte-identical to upstream; hashes and counts
re-verified on 2026-12-27); the machine-readable manifest is
`fpe/testdata/manifest.json` (generated 2026-12-27). Go test files live in
`fpe/` alongside the package (`*_test.go`, package `fpe_test`, with white-box
tests in `package fpe`): API, white-box, vector-suite, property, fuzz,
benchmark, example, reference-oracle, and internal-scan harnesses are
implemented and were executed on 2026-12-27 (initial-release tree). `go test -count=1
./...` and `go test -race -count=1 ./...` pass; all imported vector suites
execute and pass (section 5.3), and `TestTestdataIntegrity` allows the
manifest file listed below. Every count marked "upstream-verified" was
checked against the actual files; no runtime pass/fail claim is made for any
external reference suite.

## 1. Scope and methodology

Inputs (read in full):

- Internal research notes from the initial survey (not part of this
  repository) and the pinned upstream repository clones at the commits listed
  in `fpe/testdata/manifest.json` and `docs/THIRD_PARTY_NOTICES.md`: capitalone/fpe, vdparikhrh/fpe,
  ac999/go-fpe, bbqbyte/go-farm, Tensai75/go-fpe-bytes,
  joshuajorel/scrambler, usnistgov/ACVP-Server, and C2SP/wycheproof.
- NIST documents: SP 800-38G (2016 final), SP 800-38G Rev.1 Second Public
  Draft (February 2025), and `FF1samples.pdf`.
- `docs/SPEC_COMPLIANCE.md` (strict-only Rev.1 policy; no legacy mode),
  `docs/API.md` (v1 public API baseline).

Method:

- All counts below were derived statically by reading and parsing the actual
  files (Python stdlib `json`, `glob`, `hashlib`, `os`; `shasum -a 256`;
  `git hash-object`; `git rev-parse`), not by executing any reference
  repository's test suite. Auto-mode policy blocked running code from external
  clones, so no runtime pass/fail claim is made about any reference suite.
- All reference clones are shallow (1 commit); commit dates are HEAD dates.
- Cross-checks performed during synthesis: clone HEADs match the reported
  SHAs; scrambler's `ff1/testdata/` counts match the upstream
  `upstream_vectors_summary.csv` row for row; ACVP counts, SHA-256, Wycheproof
  per-file counts/groups/bytes, third-party mix and differential counts were
  re-parsed from the files listed above; the 9 NIST sample tuples in
  `capitalone_fpe/ff1/ff1_test.go` and in scrambler's `ff1/kat_test.go` match
  each other and the NIST table in the `gofpebytes` report.

### 1.1 Counts verified programmatically (2026-12-27)

| Item | Verified value |
|---|---|
| NIST FF1 sample vectors | 9 (3 AES key sizes x {radix 10 empty tweak, radix 10 10-byte tweak, radix 36 11-byte tweak}) |
| ACVP `internalProjection.json` | 30 groups x 25 tests = 750; SHA-256 `63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee`; 245,988 bytes |
| Wycheproof FF1 files | 22 files, 3,230 groups, 57,246 tests, 25,333,937 bytes (24.17 MiB); valid 49,240 / invalid 8,006; 9 base*/radix* pairs share 25,679 cases -> 31,567 unique |
| Third-party vectors | 69 total: 60 `match`, 3 `roundtrip`, 6 `error` (v1 expectations: 3 `ErrDomainTooSmall`, 1 `ErrInputTooShort`, 2 `ErrSymbolOutOfRange`) |
| Differential vectors | 1,480: 846 `fpe-rs` + 634 `bouncycastle` |
| Scrambler `ff1/testdata` total | 29 files, 26,691,544 bytes (25.46 MiB) |
| Scrambler test functions | 19 test files: 53 `Test*`, 2 `Fuzz*`, 4 `Benchmark*`, 5 `Example*`; 16 golden outputs (15 string + 1 numeral) |
| Capital One FF1 `ff1_test.go` | 4 Test funcs (20 cases), 2 Examples, 5 Benchmarks (29 configurations), 0 negative tests |
| go-fpe-bytes | 14 Test funcs, 2 Examples, 5 Benchmarks (29 configurations), 6 error-asserting cases (all in `fpeUtils`), 0 error tests in `ff1` |

Import verification (2026-12-27, `fpe/testdata/`): ACVP
`internalProjection.json` SHA-256 is
`63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee` (750 cases,
30 groups); all 22 Wycheproof files verify against
`fpe/testdata/wycheproof/SHA256SUMS` (57,246 cases, 3,230 groups);
`thirdparty_vectors.json` has 69 vectors (60/3/6); differential files contain
846 + 634 = 1,480 vectors. The Go test harnesses listed below are implemented
under `fpe/` and were executed on 2026-12-27 (section 5.3); the manifest is
`fpe/testdata/manifest.json`.

## 2. Summary of researched repositories and suites

Commit SHAs are full 40-hex HEADs of the shallow clones. "Independence" is from
the perspective of verifying our implementation: `independent` = authored by an
unrelated party / official source; `inherited` = KAT data copied from another
source; `duplicate` = same data as another row; `low value` = no reliable
oracle. License details and exact copyright lines are in
`docs/THIRD_PARTY_NOTICES.md` and section 4.

| Source / repo URL | Commit | License | What it contains | Verified case counts | Independence | Import decision |
|---|---|---|---|---|---|---|
| NIST FF1 samples, `FF1samples.pdf` (linked from SP 800-38G App. D) | n/a (publication) | U.S. Government publication; public domain in the US | 9 official FF1 sample vectors with intermediate values | 9 | independent (official) | Import inline as KAT constants in `fpe/kat_test.go` ; no upstream file |
| NIST ACVP-Server, https://github.com/usnistgov/ACVP-Server | `975de31eb83d87039ec88934fdc47d8c312b892d` (tag v1.1.0.43) | NIST-developed software notice in README.md; no LICENSE/NOTICE file | `gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json` (and 4 sibling files) | 750 (30 groups x 25; 375 enc + 375 dec; all valid) | independent (official) | Imported (verified): `fpe/testdata/acvp/` |
| C2SP/wycheproof, https://github.com/C2SP/wycheproof | `3fa63dd0344abb611f1fb1d77e119938603ea230` | Apache-2.0, Copyright 2016-2026 The Wycheproof Authors; no NOTICE | 22 FF1 files in `testvectors_v1/` (`aes_ff1_base*`, `aes_ff1_radix*`) | 57,246 in 3,230 groups; 49,240 valid / 8,006 invalid; 31,567 unique | independent | Imported all 22 files (verified): `fpe/testdata/wycheproof/` |
| joshuajorel/scrambler, https://github.com/joshuajorel/scrambler | `edf0d1c318fb86f57a118ba5c0d6215e7c38f66e` | Apache-2.0, Copyright 2026 Joshua Jorel Lee; no NOTICE | Vendored ACVP + Wycheproof copies, `thirdparty_vectors.json`, 2 differential JSONs, 19 test files, 29 testdata files | 19 test files, 53 Test, 2 Fuzz, 4 Bench, 5 Example; testdata 9 + 750 + 57,246 + 69 + 1,480 + 16 golden | aggregator; vendored data independent, own goldens self-referential | Import derived JSON files only (thirdparty, differential) + provenance metadata; no Go code |
| Third-party cross-implementation vectors (derived by scrambler) | see section 3.4 | per-vector provenance: MIT, MIT OR Apache-2.0, Apache-2.0, MIT | 69 vectors from Bouncy Castle, str4d/fpe, capitalone/fpe, ubiq-fpe-go | 69 (60 match, 3 roundtrip, 6 error) | independent cross-implementation (repeats some NIST samples) | Imported JSON (verified): `fpe/testdata/thirdparty/` |
| Differential vectors (fpe-rs + Bouncy Castle generators) | see section 3.5 | generated; sources MIT / MIT OR Apache-2.0; scrambler Apache-2.0 | 2 JSON files of generated `(key, radix, tweak, pt, ct)` tuples | 1,480 (846 + 634) | independent cross-implementation | Imported (verified): `fpe/testdata/differential/` |
| capitalone/fpe, https://github.com/capitalone/fpe | `b7dcc90b924e240eac5af5ff2d4d913fbf9985f0` | Apache-2.0, Copyright (c) Capital One Services, LLC (2017); no NOTICE | FF1 + FF3 implementation and tests; `ff1/ff1_test.go` (434 lines) | FF1: 4 Test funcs / 20 cases, 2 Examples, 5 Benchmarks (29 configs); 0 negative tests | inherited (NIST 9) + custom roundtrip only | Imported via `fpe/testdata/thirdparty/thirdparty_vectors.json` (14 vectors incl. `TestLong`, `TestIssue14`, 2 Examples, `BenchmarkEncryptLong`); NIST 9 inline KAT from NIST source |
| vdparikhrh/fpe, https://github.com/vdparikhrh/fpe | `c59d8ffdb089abf81c35c620d23023a0e2cdbd9d` | Apache-2.0 (Capital One headers retained); no NOTICE | Fork of capitalone/fpe + `fpeUtils` codec (FF1 + FF3); radix-65536 bug | FF1: 6 Test funcs (37 cases), 2 Examples, 5 Benchmarks; FF3 15+15; fpeUtils 12 unit cases | inherited / duplicate (no new KATs) | None |
| ac999/go-fpe, https://github.com/ac999/go-fpe | `b1c5a7114f1e90fa5a3e1a3c03703561909066ef` | **GPL-3.0** (LICENSE; README wrongly says MIT) | Independent FF1-only implementation + tests | 21 Test funcs; 5 FF1 cases (3 NIST + 2 custom), 3 AES KATs, 1 PRF KAT; 0 negative FF1 tests | independent implementation; 2 custom KATs unverified | **None** (GPL-3.0; no go.mod; unverified custom KATs) |
| bbqbyte/go-farm, https://github.com/bbqbyte/go-farm | `6bcf8dd4ed5c66fa0cc2109409e35d6cfe43c44e` | Root MIT ("Copyright (c) 2020 BBQ"); FPE files retain Capital One Apache-2.0 headers | Copy of Capital One FF1/FF3 inside a general library | 1 Test func, 0 assertions; no FF3 test | duplicate (copy); low value | None |
| Tensai75/go-fpe-bytes, https://github.com/Tensai75/go-fpe-bytes | `01cd5042edf94c228c75aa85bd4244f0ba3073ce` (tag v1.0.0) | Apache-2.0 template (unfilled); Go file headers Copyright (c) Capital One Services, LLC (2017) | Fork of vdparikhrh/fpe; byte-only API, radix <= 256, FF3 removed | 14 Test funcs, 2 Examples, 5 Benchmarks (29 configs); 9 NIST-derived; rest roundtrip/self-generated; 6 error cases in fpeUtils | inherited (NIST) + self-generated roundtrip; low value | None; byte-API design lessons only |

Additional vector sources inside third-party/differential (details in section 3.4):

| Source | Commit | License | Contributed vectors |
|---|---|---|---|
| bcgit/bc-java `SP80038GTest.java` | `6d7d611b9dcb20c59b2172975ba2a863f17705dc` | MIT (Bouncy Castle licence) | 17 third-party vectors (11 match, 1 roundtrip, 5 error); 634 differential vectors |
| str4d/fpe `src/ff1/test_vectors.rs` | `913e533c9345d5c8e11aac42318fc5743d6f58e9` | MIT OR Apache-2.0 (fpe 0.6.1) | 15 third-party vectors (all match); 846 differential vectors |
| capitalone/fpe `ff1/ff1_test.go` | `b7dcc90b924e240eac5af5ff2d4d913fbf9985f0` | Apache-2.0 | 14 third-party vectors (11 match, 2 roundtrip, 1 error) |
| ubiqsecurity/ubiq-fpe-go `ff1_test.go` | `f0d5bc065c59a766b5e7f69e6eecd895d2112659` | MIT | 23 third-party vectors (all match) |

## 3. Per-suite details

### 3.1 NIST official FF1 sample vectors (9 cases)

- Source: NIST `FF1samples.pdf`, the example values referenced from
  SP 800-38G Appendix D (CSRC example-values page). Local copy:
  NIST FF1samples.pdf
  (SHA-256 `1159f0e188cdafc54d9bbb285fdb83aa23233b6ac3bb346cf44bcca4ed0f2c39`),
  text extraction the NIST FF1samples.pdf text extraction.
- These are public U.S. Government publication data. They are not in
  ACVP-Server; they are a separate official source.
- The tuples are also reproduced in capitalone/fpe (`ff1/ff1_test.go:43-112`)
  and Tensai75/go-fpe-bytes (`ff1/ff1_test.go:45-114`); both copies match the
  NIST document. Scrambler keeps them inline in `ff1/kat_test.go:22-38`.

| # | Key (hex) | Radix | Tweak (hex) | Plaintext | Ciphertext |
|---|---|---|---|---|---|
| 1 | `2B7E151628AED2A6ABF7158809CF4F3C` | 10 | (empty) | `0123456789` | `2433477484` |
| 2 | `2B7E151628AED2A6ABF7158809CF4F3C` | 10 | `39383736353433323130` | `0123456789` | `6124200773` |
| 3 | `2B7E151628AED2A6ABF7158809CF4F3C` | 36 | `3737373770717273373737` | `0123456789abcdefghi` | `a9tv40mll9kdu509eum` |
| 4 | `2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F` | 10 | (empty) | `0123456789` | `2830668132` |
| 5 | `2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F` | 10 | `39383736353433323130` | `0123456789` | `2496655549` |
| 6 | `2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F` | 36 | `3737373770717273373737` | `0123456789abcdefghi` | `xbj3kv35jrawxv32ysr` |
| 7 | `2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94` | 10 | (empty) | `0123456789` | `6657667009` |
| 8 | `2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94` | 10 | `39383736353433323130` | `0123456789` | `1001623463` |
| 9 | `2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94` | 36 | `3737373770717273373737` | `0123456789abcdefghi` | `xs8a0azh2avyalyzuwd` |

- Key sizes: samples 1-3 AES-128, 4-6 AES-192, 7-9 AES-256. Samples 1, 4, 7
  have empty tweaks; 2, 5, 8 have a 10-byte tweak (ASCII `9876543210`); 3, 6,
  9 have an 11-byte tweak. Radix-36 plaintext/ciphertext length is 19
  characters (`0123456789abcdefghi`, alphabet `0-9a-z`); radix-10 length is 10.
- Strict conformance: domains are 10^10 and 36^19; strict minimum lengths are
  `minLen(10) = 6` and `minLen(36) = 4`, so all 9 pass in default strict mode.
  Forward AES only. No sample uses a small domain or inverse AES.
- Import: inline KAT constants in `fpe/kat_test.go` (Go harness; no
  testdata file). Test both encrypt and decrypt for all 9; [1] refers to the
  NIST document, not to Capital One's Go source. Verify the constants against
  the NIST text extraction when transcribing.
- Not imported: `FF1samples.pdf` also publishes intermediate values (`b`, `d`,
  `P`, `Q`, `R`, `S`, `y`, `c`, rounds) for each sample; these are useful as
  debugging oracles only and are not fixtures in this repository.
- Execution (2026-12-27): `TestV1NISTFF1Samples` passes all 9 leaf subtests
  (`sample1`..`sample9`); the inline table was programmatically compared with
  the NIST FF1samples.pdf text extraction and all 9 key/tweak/radix/pt/ct
  tuples match.

### 3.2 NIST ACVP (750 cases)

- Upstream: `usnistgov/ACVP-Server`, commit
  `975de31eb83d87039ec88934fdc47d8c312b892d` (tag `v1.1.0.43`, 2026-08-12).
- Path: `gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json`
  (245,988 bytes; SHA-256
  `63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee`;
  git blob `39faea241274305417050ac2b75f599d89ff1334`).
- Sibling files in the same directory (not imported): `prompt.json` (30 groups,
  750 inputs), `expectedResults.json` (30 groups, 750 answers),
  `registration.json`, `validation.json` (750 "passed" entries).
  `internalProjection.json` is canonical because it carries both `pt` and `ct`
  per test regardless of direction.
- Pin drift: origin/master at research time was
  `3adf0837732eab0f801b387692b2db2166687208`; `git diff` of the FF1 directory
  against the pinned commit is empty (files unchanged through v1.1.0.44). The
  FF1 directory was last changed in `b97fa5a` (RELEASE/v1.1.0.29).
- Byte-identical to scrambler's `ff1/testdata/acvp/internalProjection.json`
  (verified SHA-256, blob, `cmp`).

Schema summary (verified from the file):

- Top level: `vsId` (42), `algorithm` (`ACVP-AES-FF1`), `revision` (`1.0`),
  `isSample` (`false`), `testGroups` (30).
- Test group: `tgId`, `testType` (`AFT` in all 30), `direction`
  (`encrypt` / `decrypt`), `keyLen` (bits), `alphabet` (string), `radix`,
  `tweakLen` (array of domain segments, e.g.
  `[{"min":0,"max":128,"increment":8}]`; not an int), `tests` (25 per group).
- Test: `tcId`, `tweak` (uppercase hex, may be `""`), `tweakLen` (bits),
  `pt` (string over the group alphabet), `key` (uppercase hex), `ct` (string
  over the group alphabet). No `result`/`flags` field; no `tweakMode`.
- Group layout: 15 encrypt groups (tgId 1-15) + 15 decrypt groups (16-30);
  keyLen 128/192/256 (10 groups each); radix 2/4/16/32/64 (6 groups each);
  `tcId` 1-750 globally unique (1-375 encrypt, 376-750 decrypt).

Counts and coverage:

| Item | Value |
|---|---|
| Test groups x tests | 30 x 25 = 750 |
| Encrypt / decrypt cases | 375 / 375 |
| Key lengths | 128, 192, 256 bits (16, 24, 32 bytes) |
| Radices | 2, 4, 16, 32, 64 |
| Invalid / rejection cases | 0 (all 750 are valid AFT cases; `validation.json` marks all 750 passed) |
| Empty tweaks | 90 (45 encrypt + 45 decrypt; 3 per group) |
| Tweak lengths (bits) | 0 (90), 8-72 in 8-bit steps (60 each), 80/88/96/128 (30 each); all multiples of 8; max 16 bytes |
| Minimum domain | `4^10 = 1,048,576`, so every case satisfies `radix^n >= 1,000,000` |
| Maximum message length | 512 (radix 2); all n <= 512 |

Radix coverage (from ACVP-Server `registration.json` capabilities and the
actual test lengths):

| Radix | Alphabet | Message lengths |
|---:|---|---|
| 2 | `ab` | 100-120 plus 463, 512 |
| 4 | `0123` | 10-31 plus 231, 256 |
| 16 | `0123456789abcdef` | 10-31 plus 115, 128 |
| 32 | `012345abcdefghijklmnopqrstuvwxyz` | 10-31 plus 175, 256 |
| 64 | `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/` | 10-28 |

The "special" lengths correspond to ACVP-Server's `_specialCases` dictionary
`{2:463, 4:231, 16:115, 32:175}` (lengths chosen to catch library rounding
errors).

Strict conformance: ACVP-Server's FF1 parameter validator encodes the Rev.1
2PD rules (keyLen 128/192/256; tweak 0-128 bits in 8-bit steps;
radix 2..65536; `radix^minlen >= 1,000,000`; `minlen >= 2`; `maxlen >= minlen`;
`maxlen <= 2^32`). All 750 cases therefore satisfy the strict policy.

License / notice: NIST-developed software notice in ACVP-Server `README.md`
(no LICENSE or NOTICE file in the repository); full text in
`docs/THIRD_PARTY_NOTICES.md`. Empty tweak strings decode to a zero-length tweak.

Imported local layout (verified, under `fpe/testdata/`):

- `fpe/testdata/acvp/internalProjection.json` (unmodified copy; SHA-256 verified
  `63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee`).
- `fpe/testdata/acvp/README.md` (provenance: source URL, commit, hashes, and the
  full NIST notice verbatim; upstream README is the template).
- `fpe/acvp_test.go` (tests): assert header fields, 30 groups, 750
  cases, all `testType == AFT`, key/tweak lengths, alphabet membership; for
  every case build `NewStringCipher(key, group.alphabet)` and run
  `Encrypt(pt, tweak) == ct` and `Decrypt(ct, tweak) == pt` (both directions
  because both fields exist); per-group subtests. All cases satisfy the strict
  domain floor; no case is skipped.

### 3.3 Project Wycheproof (57,246 cases in 22 files)

- Upstream: `C2SP/wycheproof`, commit
  `3fa63dd0344abb611f1fb1d77e119938603ea230` (2026-09-02); files
  `testvectors_v1/aes_ff1_base{10,16,26,32,36,45,62,64,85}_test.json` and
  `testvectors_v1/aes_ff1_radix{10,16,26,32,36,45,62,64,85,255,256,65535,65536}_test.json`
  (22 files). The 22 files are byte-identical at pinned commit and at
  origin/main `cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14).
- Format: `aes_ff1_base*` = 9 files, `fpe_str_test_schema.json` (`FpeStrTest`
  groups, messages are strings over the group `alphabet`); `aes_ff1_radix*` =
  13 files, `fpe_list_test_schema.json` (`FpeListTest` groups, messages are
  integer lists). Group source: `google-wycheproof` 0.9rc5.
- Totals: 22 files, 3,230 groups (1,356 str + 1,874 list), 57,246 tests,
  25,333,937 bytes. Every file's declared `numberOfTests` equals its counted
  tests; `tcId` is 1..N contiguous within each file (tcIds restart at 1 in
  every file, so key tests by `(file, tcId)`).
- Integrity material: `SHA256SUMS` (22 lines) and the git blob table in
  `fpe/testdata/wycheproof/README.md` were verified 22/22.
- License: Apache-2.0, "Copyright 2016-2026 The Wycheproof Authors"; no NOTICE
  file.

Per-file table (counts verified from the JSON files):

| File | Schema | Groups | Tests | Valid | Invalid | Bytes |
|---|---|---:|---:|---:|---:|---:|
| `aes_ff1_base10_test.json` | str | 161 | 3,845 | 3,312 | 533 | 1,563,973 |
| `aes_ff1_base16_test.json` | str | 146 | 3,872 | 3,357 | 515 | 1,561,481 |
| `aes_ff1_base26_test.json` | str | 149 | 3,076 | 2,651 | 425 | 1,232,910 |
| `aes_ff1_base32_test.json` | str | 152 | 2,868 | 2,461 | 407 | 1,147,215 |
| `aes_ff1_base36_test.json` | str | 155 | 2,854 | 2,465 | 389 | 1,137,957 |
| `aes_ff1_base45_test.json` | str | 152 | 2,421 | 2,050 | 371 | 967,038 |
| `aes_ff1_base62_test.json` | str | 146 | 2,474 | 2,139 | 335 | 987,422 |
| `aes_ff1_base64_test.json` | str | 146 | 2,417 | 2,082 | 335 | 968,021 |
| `aes_ff1_base85_test.json` | str | 149 | 1,852 | 1,553 | 299 | 744,676 |
| `aes_ff1_radix10_test.json` | list | 161 | 3,845 | 3,312 | 533 | 1,869,093 |
| `aes_ff1_radix16_test.json` | list | 146 | 3,872 | 3,357 | 515 | 1,895,503 |
| `aes_ff1_radix26_test.json` | list | 149 | 3,076 | 2,651 | 425 | 1,483,372 |
| `aes_ff1_radix32_test.json` | list | 152 | 2,868 | 2,461 | 407 | 1,365,765 |
| `aes_ff1_radix36_test.json` | list | 155 | 2,854 | 2,465 | 389 | 1,350,095 |
| `aes_ff1_radix45_test.json` | list | 152 | 2,421 | 2,050 | 371 | 1,146,359 |
| `aes_ff1_radix62_test.json` | list | 146 | 2,474 | 2,139 | 335 | 1,156,254 |
| `aes_ff1_radix64_test.json` | list | 146 | 2,417 | 2,082 | 335 | 1,133,393 |
| `aes_ff1_radix85_test.json` | list | 149 | 1,852 | 1,553 | 299 | 860,376 |
| `aes_ff1_radix255_test.json` | list | 137 | 1,853 | 1,590 | 263 | 859,088 |
| `aes_ff1_radix256_test.json` | list | 137 | 2,021 | 1,758 | 263 | 938,183 |
| `aes_ff1_radix65535_test.json` | list | 122 | 965 | 834 | 131 | 463,971 |
| `aes_ff1_radix65536_test.json` | list | 122 | 1,049 | 918 | 131 | 501,792 |
| **Total** | | **3,230** | **57,246** | **49,240** | **8,006** | **25,333,937** |

Schema fields (verified):

- Top level: `algorithm` (`AES-FF1`), `numberOfTests`, `header`, `notes`,
  `schema`, `testGroups`. No `generatorVersion` (replaced by per-group
  `source`), no `acceptable` cases.
- Group: `type` (`FpeStrTest` / `FpeListTest`), `source`
  (`{"name":"google-wycheproof","version":"0.9rc5"}`), `keySize` (bits),
  `msgSize`, `radix`, `alphabet` (str files only), `tests`.
- Test: `tcId`, `comment`, `flags`, `key` (hex), `tweak` (hex), `msg`, `ct`,
  `result` (`valid` / `invalid`). No `tweakSize`; tweak length is implicit in
  the hex length. Result values are only `valid` and `invalid`.

Result breakdown:

| Result | Count | Composition |
|---|---:|---|
| valid | 49,240 | 49,102 strict-conformant (`radix^n >= 1,000,000`, including empty-domain check) + 138 `SmallMessageSize` |
| invalid | 8,006 | 110 `InvalidKeySize` + 132 `InvalidMessageSize` + 5,577 representable `InvalidPlaintext` + 2,187 unrepresentable-in-uint16 `InvalidPlaintext` |

Flags breakdown (every test has exactly one flag; 8 distinct flags):

| Flag | Result | Count |
|---|---|---:|
| `EdgeCasePrf` | valid | 25,516 |
| `EdgeCaseState` | valid | 20,736 |
| `LargeMessageSize` | valid | 1,554 |
| `NormalMessageSize` | valid | 1,296 |
| `SmallMessageSize` | valid (2016 floor; rejected in v1) | 138 |
| `InvalidPlaintext` | invalid | 7,764 |
| `InvalidMessageSize` | invalid | 132 |
| `InvalidKeySize` | invalid | 110 |
| **Total** | | **57,246** |

Invalid taxonomy (8,006 cases):

| Class | Count | Details |
|---|---:|---|
| `InvalidKeySize` | 110 | 5 per file: key sizes 0, 8, 64, 160, 320 bits (22 cases each). Must be rejected at construction. |
| `InvalidMessageSize` | 132 | Message length n = 0 or n = 1 only (6 of each per radix 10-85 file, 3 of each for radices 255-65536). Rejected by the n < 2 rule as `ErrInputTooShort` (length precedes domain). |
| `InvalidPlaintext`, str files | 3,510 | Contains a character outside the group alphabet (522+504+414+396+378+360+324+324+288). |
| `InvalidPlaintext`, list files, representable | 2,067 | Digit in 0..65535 but outside 0..radix-1; in these files the bad value is exactly `radix` (e.g. 10, 16, ..., 65535; radix-65536 has none). |
| `InvalidPlaintext`, list files, unrepresentable in uint16 | 2,187 | Digit `< 0` (always `-1`: 2,127 cases) or `> 65535` (value `65536` in radix-65536 files: 60 cases). Cannot be expressed as `[]uint16`. |
| **Total invalid** | **8,006** | |

Additional verified facts:

- 7,734 of the 7,764 `InvalidPlaintext` cases carry a non-empty `ct`; 30 have
  empty `ct` (25 unrepresentable-digit cases, 1 str-file case, and 4
  list-representable cases).
- Every `InvalidPlaintext` case has `radix^n >= 1,000,000` with n >= 2, so the
  domain rule does not mask plaintext validation.
- `InvalidKeySize` cases have valid-looking messages; key hex is empty for
  keySize 0.
- Key sizes across all tests: 128 (19,168), 192 (19,020), 256 (18,948); among
  valid-only cases: 128 (16,536), 192 (16,388), 256 (16,316). Invalid key
  sizes are 0, 8, 64, 160, 320 bits (22 each; 110 total).
- Valid message lengths: 2..260 digits; distinct lengths 37-50 per radix;
  maximum domain 4,161 bits (radix 65536, n = 260); minimum domain 100
  (radix 10, n = 2).
- Tweak lengths (bytes) across all cases: 7 (3,228), 8 (35,102), 9 (4,170),
  10 (3,808), 11 (3,694), 12 (3,940), 13 (2,942), 22 (362). **No empty tweak**
  in Wycheproof (shortest tweak is 7 bytes).
- **362 cases with 22-byte tweaks**: valid `EdgeCasePrf` cases at radices 26,
  32, 45, 62, 64, 85 (both encodings). A 176-bit tweak exceeds the 128-bit
  registration cap used by ACVP but SP 800-38G leaves `maxTlen` to the
  implementation; the library default must accept tweaks of at least 22 bytes
  (see `docs/SPEC_COMPLIANCE.md` V4).
- **138 `SmallMessageSize` cases**: valid under SP 800-38G (2016) because
  `radix^n >= 100`, but below the Rev.1 2PD `radix^n >= 1,000,000` floor:
  radix 10 n=2..5 (12 cases), radix 16 n=2..4 and radix 26 n=2..4 (9 each),
  radix 32/36/45/62/64/85 n=2..3 (6 each), radix 255 and 256 n=2 (3 each);
  counts per file mirror the base and radix encodings (12, 9, 9, 6, 6, 6, 6,
  6, 6, 3, 3 per encoding family). All have flag exactly `["SmallMessageSize"]`
  and all have n >= 2. In v1 these are expected to return
  `ErrDomainTooSmall` through the public strict API (both directions); no
  legacy mode exists and no case is skipped.
- **Duplicates**: the 9 base/radix pairs (radices 10, 16, 26, 32, 36, 45, 62,
  64, 85) encode the same 25,679 cases twice (same `tcId`, key, tweak, result,
  flags, comment, length; digit-list twin only for valid and non-plaintext-
  invalid cases). 57,246 - 25,679 = **31,567 unique cases** (the 13 radix*
  files: 9 paired radices + radix 255, 256, 65535, 65536). Both encodings are
  imported (verified) because they exercise the string/alphabet path and the
  numeral path; `[file][tcId]` is the test key (a duplicate set, not a
  duplicate suite).

Treatment in `fpe/wycheproof_test.go` (harness; data imported and
verified at `fpe/testdata/wycheproof/`):

| Case class | Count | Expected behavior |
|---|---:|---|
| `valid`, `radix^n >= 1,000,000` | 49,102 | Encrypt(msg, tweak) == ct and Decrypt(ct, tweak) == msg (both directions) |
| `valid`, `SmallMessageSize` | 138 | Public strict API only: `ErrDomainTooSmall` from both `Encrypt` and `Decrypt` (all n >= 2). No legacy mode; not skipped; recorded `ct`/`msg` are not used as expected KAT outputs because the public API rejects these inputs |
| `invalid`, `InvalidKeySize` | 110 | Constructor rejects with `ErrInvalidKeySize` |
| `invalid`, `InvalidMessageSize` | 132 | `Encrypt(msg)` rejected with `ErrInputTooShort` (n = 0 or 1); `ct` is empty in all 132 cases, so `Decrypt` is not called |
| `invalid`, `InvalidPlaintext`, representable | 5,577 (3,510 str + 2,067 list) | Rejected as invalid input: `ErrSymbolNotInAlphabet` for string files, `ErrSymbolOutOfRange` for list cases (exact sentinel per `docs/ARCHITECTURE.md` §10.3). Decrypt(ct) where `ct` is non-empty/representable must not yield the invalid plaintext or panic |
| `invalid`, `InvalidPlaintext`, unrepresentable in uint16 | 2,187 | Rejected at the JSON/type boundary before the cipher is called (digit `-1` or `65536`); counted explicitly and asserted via a tally table (see section 5.2) |

Also: per-file tally assertions matching the table above, SHA-256
integrity check against the vendored `fpe/testdata/wycheproof/SHA256SUMS`, and
rejection of any unknown result value. Cases with empty `ct` (30) are not
passed to decrypt.

Executed 2026-12-27: `TestWycheproofV2` and `TestWycheproofV2Integrity` pass
(22 file subtests, 26 PASS lines total; 0 fail/skip). The harness log records
tested=57,246, executed=55,059, unrepresentable=2,187,
executed+unrepresentable=57,246; valid-small=138 encrypt and 138 decrypt
`ErrDomainTooSmall` assertions; invalid-key=110, invalid-msg-size=132
(len0=66, len1=66), invalid-plaintext-str=3,510,
invalid-plaintext-list-rep=2,067; SHA256SUMS verified 22/22.

### 3.4 Third-party cross-implementation vectors (69 cases)

- File: scrambler `ff1/testdata/thirdparty_vectors.json` (91,389 bytes);
  imported local copy `fpe/testdata/thirdparty/thirdparty_vectors.json`
  (unmodified, 91,389 bytes, SHA-256
  `6c3107beaf3f95919298db40976302afc78557e53291551dcf05c5d8595525ca`,
  verified 2026-12-27).
- Derived by scrambler's `tools/extract_vectors/extract.py` (stdlib-only
  Python): it fetches four pinned upstream raw files, records each file's
  SHA-256, parses FF1 vectors (regex/brace matching, not hand-typed; FF3
  vectors in the same files are skipped), normalizes keys/tweaks to uppercase
  hex and messages to `[]uint16` numerals (preserving `alphabet`/`pt_str`/
  `ct_str` where available), classifies each vector, and writes the JSON.
- Per-vector provenance is embedded: `provenance.source_url` (GitHub blob URL
  containing the pinned commit), `commit`, `locator`, `license`; top-level
  `sources[]` repeats the four pins with source-file SHA-256.
- Classification rules (from the file's `description`): `match` =
  encrypt(pt) = ct and decrypt(ct) = pt; `roundtrip` = source only checks
  decrypt(encrypt(pt)) = pt; `error` = must be rejected with the named sentinel.
  Any vector violating `radix^n >= 1,000,000` is reclassified as
  `expect=error`, `error=ErrDomainTooSmall`, with `ct` removed and a note added.
- Reclassified under strict mode (4 vectors): `bc/testFF1/too-short`,
  `bc/testFF1Bounds/ABCDEFGHI`, `bc/testFF1Bounds/ABCD`, and
  `capitalone/TestIssue14`. Under the v1 validation order, the three vectors
  with n >= 2 (`ABCDEFGHI`, `ABCD`, `TestIssue14`) expect `ErrDomainTooSmall`,
  while `bc/testFF1/too-short` has n = 1 and expects `ErrInputTooShort`
  (length precedes domain). The two out-of-radix vectors
  (`bc/testFF1w/out-of-radix`, `bc/testFF1/outside-radix`) expect
  `ErrSymbolOutOfRange`.

| Source project (commit) | License | Vectors | match | roundtrip | error | Notes |
|---|---|---:|---:|---:|---:|---|
| Bouncy Castle `bcgit/bc-java` `SP80038GTest.java` (`6d7d611b9dcb20c59b2172975ba2a863f17705dc`) | MIT (Bouncy Castle licence) | 17 | 11 | 1 | 5 (2 `ErrDomainTooSmall`, 1 `ErrInputTooShort`, 2 `ErrSymbolOutOfRange`) | Includes 9 NIST samples, radix 1024 (`testFF1w`), radix 256 n=57 rounding, bounds cases, `testUtility` roundtrip |
| Rust `str4d/fpe` `src/ff1/test_vectors.rs` (`913e533c9345d5c8e11aac42318fc5743d6f58e9`) | MIT OR Apache-2.0 (fpe 0.6.1) | 15 | 15 | 0 | 0 | All 15 `TestVector` entries; radices 2, 10, 36 |
| `capitalone/fpe` `ff1/ff1_test.go` (`b7dcc90b924e240eac5af5ff2d4d913fbf9985f0`) | Apache-2.0 | 14 | 11 | 2 | 1 (`ErrDomainTooSmall`) | `testVectors` 9, `TestLong` roundtrip, `TestIssue14` domain error, 2 Examples, `BenchmarkEncryptLong` roundtrip input |
| `ubiqsecurity/ubiq-fpe-go` `ff1_test.go` (`f0d5bc065c59a766b5e7f69e6eecd895d2112659`) | MIT | 23 | 23 | 0 | 0 | All 17 `TestFF1*` functions + 6 benchmark known answers; includes UTF-8/radix-33 cases and NIST samples |
| **Total** | | **69** | **60** | **3** | **6** | 3 `ErrDomainTooSmall`, 1 `ErrInputTooShort`, 2 `ErrSymbolOutOfRange` |

Other verified properties: key lengths across the 69 vectors: 16 bytes (21),
24 bytes (18), 32 bytes (30). Radices: BC {4, 9, 10, 24, 36, 256, 1024};
capitalone {2, 10, 36}; str4d/fpe {2, 10, 36}; ubiq {2, 10, 33, 36}. All 60
`match` vectors have `ct`; 49 have `alphabet`, 47 have `pt_str`, 60 have `ct`.

Imported: `fpe/testdata/thirdparty/thirdparty_vectors.json` (verified
byte-identical, 69 vectors); tests in `fpe/thirdparty_test.go` .
Asserts: provenance fields present and valid (4 sources, 40-hex commits, 69
total, 60/3/6 mix); `match` both directions; `roundtrip`
decrypt(encrypt(pt)) = pt; `error` -> expected sentinel (`errors.Is`): 3
`ErrDomainTooSmall`, `bc/testFF1/too-short` -> `ErrInputTooShort` (n = 1), and
2 out-of-radix -> `ErrSymbolOutOfRange`. The JSON `error` field records labels
from extraction time; the harness maps them to the v1 sentinels without
modifying the JSON. Note that the 69 vectors repeat the 9 NIST samples (BC and
capitalone) and overlap built-in suites; they are counted as a separate named
suite, not deduplicated.

Executed 2026-12-27: `TestV1ThirdPartyFF1Vectors` passes all 69 leaf subtests;
the harness asserts expect counts 60/3/6, error-sentinel counts (3
`ErrDomainTooSmall`, 1 `ErrInputTooShort`, 2 `ErrSymbolOutOfRange`), and
per-source counts 17/15/14/23. `capitalone/TestLong`,
`capitalone/TestIssue14`, `capitalone/ExampleCipher_Encrypt`,
`capitalone/ExampleCipher_Decrypt`, and `capitalone/BenchmarkEncryptLong` are
all executed as vectors in this suite; there are no separate Go `TestLong` or
`TestIssue14` functions.

### 3.5 Differential vectors (1,480 cases; imported)

- Files (scrambler):
  `ff1/testdata/differential_fpe-rs.json` (606,597 bytes; 846 vectors) and
  `ff1/testdata/differential_bouncycastle.json` (404,386 bytes; 634 vectors).
  Imported local: `fpe/testdata/differential/differential_fpe-rs.json` and
  `fpe/testdata/differential/differential_bouncycastle.json` (verified
  byte-identical, 1,480 vectors); tests in `fpe/differential_test.go`
  .
- Generated by scrambler's `tools/differential/` generators against two
  independent FF1 implementations: Rust `fpe` 0.6.1 (str4d/fpe; `aes` 0.8.4)
  and Bouncy Castle `org.bouncycastle:bcprov-jdk18on` 1.86 (jar SHA-256 pinned
  in the generator script, prefix `2af190b3...5b4cb371f`). SplitMix64 seeds:
  fpe-rs `0x5343524d424c4552`, Bouncy Castle `0x424346463147454e`. Toolchains
  recorded: rustc 1.98.1 and Temurin OpenJDK 21.0.12.1.
- Inputs cover edge radices (2, 3, 10, 16, 36, 62, 64, 255-257, 999, 1000,
  1023-1025, 32767-32769, 65535, and 65536 for Rust) at minimum lengths with
  all-zero and all-maximum numerals; radix 2 with v = 232; radix 10 with
  d = 20; radix 256 with n = 57; every tweak length 0-40 plus 255, 256, 1000;
  pseudorandom parameters from the fixed seed. Each generator checks its
  library against NIST sample 1 and decryption invertibility before writing.
  Radix ranges: fpe-rs 2..65536, Bouncy Castle 2..65535.
- Bouncy Castle radix-65536 bug (excluded): `SP80038G.calculateP_FF1`
  hardcodes `P[3] = 0`, encoding radix 65536 as `00 00 00`. The Java generator
  emits no radix-65536 vectors (top-level `max_radix`: 65535) and records one
  offending case in `radix65536_excluded` (BC output `[6653, 42184]` vs the
  correct answer `[18476, 48157]`). Radix 65536 is covered by fpe-rs, ACVP,
  Wycheproof and third-party vectors.
- Rust `fpe` floating-point `b`: the generator compares the crate's float
  formula with exact `ceil(BITLEN(radix^v - 1) / 8)` and records any mismatch
  under `skipped_float_b_mismatch`; the committed value is 0.
- Attribution: generated using Bouncy Castle (MIT / Bouncy Castle licence) and
  `fpe` 0.6.1 (MIT OR Apache-2.0); JSON metadata fields (`generator`,
  `library`, `library_version`, `seed`, `pinned`) are preserved.
- Executed 2026-12-27: `TestV1DifferentialFpeRS` (846 leaf subtests),
  `TestV1DifferentialBouncyCastle` (634 leaf subtests), and
  `TestV1DifferentialRadix65536Exclusion` (1 test) all pass; every vector in
  the pinned files satisfies `radix^n >= 1,000,000` (strict-rejected count 0).

### 3.6 Capital One FPE FF1 tests (`capitalone/fpe`)

- File: `ff1/ff1_test.go` (434 lines), package `ff1`; commit `b7dcc90b...`;
  Apache-2.0, Copyright (c) Capital One Services, LLC (2017), no NOTICE.
- Function inventory (line numbers from the clone):

| Function | Lines | Kind | Cases | Vector origin |
|---|---|---|---:|---|
| `TestEncrypt` | 114-144 | unit test, subtests `Sample1`..`Sample9` | 9 | NIST `FF1samples.pdf` |
| `TestDecrypt` | 146-176 | unit test, subtests `Sample1`..`Sample9` | 9 | NIST (same table) |
| `TestLong` | 179-205 | roundtrip | 1 | Custom: radix 36, maxTLen 16, AES-256, empty tweak, 128-char plaintext |
| `TestIssue14` | 208-233 | roundtrip | 1 | Custom regression: radix 2, maxTLen 8, AES-128 key `EF4359D8D580AA4F7F036D6F04FC6A94`, tweak `D8E7920AFA330A73`, plaintext `11111010` |
| `ExampleCipher_Encrypt` | 236-265 | Example (output-checked) | 1 | NIST Sample 1 |
| `ExampleCipher_Decrypt` | 268-296 | Example (output-checked) | 1 | NIST Sample 1 |
| `BenchmarkNewCipher` | 298-320 | benchmark, 9 sub-benchmarks | 9 | NIST vectors |
| `BenchmarkEncrypt` | 322-349 | benchmark, 9 sub-benchmarks | 9 | NIST vectors |
| `BenchmarkDecrypt` | 351-378 | benchmark, 9 sub-benchmarks | 9 | NIST vectors |
| `BenchmarkE2ESample7` | 382-415 | benchmark | 1 | NIST Sample 7 |
| `BenchmarkEncryptLong` | 418-434 | benchmark | 1 | Custom: radix 36, AES-256, empty tweak, 133-char plaintext |

Concrete test totals: 9 + 9 + 1 + 1 = 20 cases (plus 2 output-checked
examples); benchmark configurations 9 + 9 + 9 + 1 + 1 = 29.

- Vector origin: only the 9 NIST samples (`testVectors`, table at lines
  43-112) have expected outputs. `TestLong` and `TestIssue14` are
  roundtrip-only with no expected ciphertext. There are **no negative tests**:
  no test references `ErrStringNotInRadix`, `ErrTweakLengthInvalid`, key
  lengths, radix bounds, tweak bounds, or input length bounds.
- Worth inheriting/adapting:
  1. The 9 NIST samples: already covered by the inline NIST KAT; use the
     NIST document as the transcription source (identical values).
  2. `TestLong` parameter set (radix 36, AES-256 key
     `2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94`,
     empty tweak, 128-char plaintext) as a roundtrip/stress test, with
     attribution if literals are copied.
  3. `TestIssue14` parameter set (radix 2, AES-128 key
     `EF4359D8D580AA4F7F036D6F04FC6A94`, tweak `D8E7920AFA330A73`, plaintext
     `11111010`); note that `2^8 = 256 < 1,000,000`, so under the v1
     strict-only policy this input is an `ErrDomainTooSmall` rejection case
     (recorded as an error entry in `thirdparty_vectors.json`), not an
     encryption roundtrip. No legacy mode exists in v1.
  4. (Not separately imported) The 5 benchmarks (29 configurations) could be
     adapted to the new API; `fpe/benchmark_test.go` is instead an original
     7-function `BenchmarkV3*` suite.
- Actual import in this repository (verified 2026-12-27): all 14 Capital One
  entries are present as data in
  `fpe/testdata/thirdparty/thirdparty_vectors.json` (9 NIST `testVectors`,
  `TestLong` roundtrip, `TestIssue14` expected `ErrDomainTooSmall`, the two
  `ExampleCipher_*` match vectors, and `BenchmarkEncryptLong` roundtrip) and
  are executed by `TestV1ThirdPartyFF1Vectors` in `fpe/thirdparty_test.go`.
  There are no separate Go `TestLong`/`TestIssue14` functions in
  `fpe/*_test.go`; `fpe/benchmark_test.go` is an original suite of 7
  `BenchmarkV3*` functions (not an adaptation of Capital One's 5 benchmarks;
  benchmarks are compiled but not run by `go test`).
- Do not inherit: any implementation or test Go code; FF3 tests
  (`ff3/ff3_test.go`, 15 NIST FF3 vectors x encrypt/decrypt) are out of scope.
- Implementation caveat recorded during research (not a test-data issue):
  Capital One's implementation accepts radix up to `math/big.MaxBase` (62) and
  reports 2..36 in its error text, uses `feistelMin = 100`, and shares a
  mutable CBC encryptor across copies. Its behavior is not a reference for our
  validation policy.

### 3.7 Tensai75/go-fpe-bytes

- Commit `01cd5042edf94c228c75aa85bd4244f0ba3073ce` (tag v1.0.0,
  2025-10-22), shallow clone of a fork of vdparikhrh/fpe (itself derived from
  capitalone/fpe); FF3 removed; byte-only API over an ordered `[]byte` alphabet
  (radix 2..256; legacy constructor caps at 62). Apache-2.0 `LICENSE` is the
  unfilled template; every `.go` file header keeps
  `SPDX-Copyright: Copyright (c) Capital One Services, LLC`,
  `SPDX-License-Identifier: Apache-2.0`, `Copyright 2017 Capital One Services, LLC`.
  No NOTICE.
- Test inventory:
  - `ff1/ff1_test.go` (512 lines): 6 Test funcs: `TestEncrypt` 9 subtests,
    `TestDecrypt` 9 subtests (both NIST-derived, matching `FF1samples.pdf`),
    `TestLong` 1 roundtrip (radix 36, AES-256, empty tweak, 126-byte plaintext
    = 7 repeats of the radix-36 sample string), `TestIssue14` 1 roundtrip
    (capitalone/fpe issue 14 input), `TestByteValues` 1 roundtrip (16-byte
    alphabet including 0x00), `TestAlphabetSizes` 1 loop over 8 alphabet sizes
    (2..256). 2 Examples (NIST Sample 1, output-checked). 5 Benchmarks
    (`BenchmarkNewCipher` 9, `BenchmarkEncrypt` 9, `BenchmarkDecrypt` 9,
    `BenchmarkE2ESample7` 1, `BenchmarkEncryptLong` 1 = 29 sub-benchmarks).
  - `fpeUtils/codec_test.go`: 5 Test funcs (3+2+1+1+1 cases); 4 of these are
    error/boundary tests for the codec.
  - `fpeUtils/numeral_test.go`: 3 Test funcs (2+2+2 cases).
  - Totals: 14 Test funcs, 2 Examples, 5 Benchmarks; 29 `t.Run` subtest
    instances + 7 standalone tests + 2 examples = 38 leaf results; 45 distinct
    parameterized inputs.
  - External-source KATs: 18 subtest executions (9 NIST samples x
    encrypt/decrypt) + 2 examples duplicating Sample 1; everything else is
    roundtrip or self-authored unit checks. There are **no** vector files
    (`fpe/testdata/` absent), no ACVP/Wycheproof vectors, no independent
    known-answer data for the byte/radix-256 path.
  - Error-asserting cases: 6, all in `fpeUtils` (`TestEncoder` 2,
    `TestEncodeError` 2, `TestDecodeError` 2). Zero error/validation tests in
    `ff1`.
- Import decision: **none**. It adds no KAT beyond the NIST 9 (already
  imported inline from NIST) and its roundtrip inputs are self-generated.
- Design lessons worth adopting (from the byte-API report; no code copied):
  `[]byte` end to end with no string/rune conversion on the data path; an
  ordered alphabet with O(1) lookup tables; positional, length-preserving
  encode/decode; explicit handling of NUL and leading zero numerals; fixed-width
  numeral conversion; per-call tweak override; typed errors with context;
  exact integer arithmetic instead of floats; rejecting duplicate alphabet
  symbols; distinct numeral type wider than `uint8`; concurrency-safe cipher.
  Pitfalls observed: no `minlen >= 2` floor (radix >= 100 accepts 1-byte
  messages), shared mutable CBC encryptor (not concurrency-safe), legacy
  alphabet S/T transposition, silent alphabet dedup, retained tweak alias.
  These are lessons for our own tests and design (Phase 2/4), not imported data.

### 3.8 Small repositories (none imported)

| Repo (commit) | Findings | Import decision |
|---|---|---|
| `vdparikhrh/fpe` (`c59d8ffd...`), Apache-2.0 | Fork of capitalone/fpe with `fpeUtils` UTF-8 codec and radix up to 65536. FF1 tests: `TestEncrypt` 9, `TestDecrypt` 9 (same NIST table), `TestLong` 1, `TestIssue14` 1, `TestUnicode` 1 roundtrip, `TestAlphabetSizes` 16 roundtrips; 2 Examples; 5 Benchmarks. FF3: 15 + 15 NIST vectors. `fpeUtils`: 12 unit cases (codec 3+2+1, numeral 2+2+2). No new KATs. Defect: FF1 `P` encodes radix as 16-bit at `P[4:6]` with `P[3]=0`, so radix 65536 encodes as 0 (roundtrip still passes); legacy `NewCipher` panics on negative radix; alphabet typo (`OPQRTSUVWXYZ`). | None |
| `ac999/go-fpe` (`b1c5a711...`), **GPL-3.0** | Independent FF1-only implementation (no FF3), custom AES and helpers. 21 Test funcs, 0 Examples, 0 Benchmarks. 5 FF1 cases: NIST Samples 1, 2, 6 + 2 custom KATs (credit-card radix 10: key ASCII `creditcardnumber`, `4557534296728436` -> `5055966384254029`; vehicle-plate radix 36: key ASCII `politiatrecenino`, `is01mai` -> `y8u7ykm`) whose provenance is unpublished/unverified; plus 3 AES KATs and 1 PRF KAT; 18 helper/primitive test funcs; no negative FF1 tests; no `go.mod` (`.gitignore` ignores `*.mod`). `LICENSE` is GNU GPL v3 (README incorrectly claims MIT). | **None**: do not copy code or tests (GPL-3.0), and the 2 custom KATs are unverified |
| `bbqbyte/go-farm` (`6bcf8dd4...`), root MIT but FPE files Apache-2.0 (Capital One headers) | `security/fpe/ff1/ff1.go` and `ff3/ff3.go` are copies of Capital One's files (no functional change). `ff1_test.go` (44 lines) has one function `TestFF1`: constructs a cipher (radix 10, AES-128, tweak `D8E7920AFA330A73`), encrypts/decrypts `"10000"`, prints results; no assertions, no expected ciphertext; no FF3 test. | None |

### 3.9 Scrambler-authored data not imported

Scrambler has 19 test files (53 `Test*`, 2 `Fuzz*`, 4 `Benchmark*`,
5 `Example*`) including a literal reference implementation, a full-domain
bijection test (`TestFullPermutationRadix10Len6`, 1,000,000 inputs),
boundary/property/error tests, and 16 pinned golden outputs
(`goldenStrings` 15, `goldenNumerals` 1 in `ff1/golden_test.go`). The golden
outputs are produced by scrambler's own implementation, so they are not an
independent oracle; they are **not imported**. Scrambler's Go test code is
not copied either (only its derived vector JSON files). Its test designs
(reference oracle, boundary tables, tally tables, integrity checks, fuzz
seeds) are optional inspiration for Phase 4 tests and are listed in the
research report.

## 4. Licensing inventory and attribution obligations

"Vendored material" = material already imported under `fpe/testdata/` (or
inline in test files). Full attribution text, exact copyright lines,
and the full license texts are in `docs/THIRD_PARTY_NOTICES.md`.

| Material (local location) | Origin (pinned revision) | License / notice | Exact attribution line(s) | Obligations |
|---|---|---|---|---|
| `fpe/testdata/acvp/internalProjection.json` + `fpe/testdata/acvp/README.md` | usnistgov/ACVP-Server `975de31e...`, `gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json` | NIST-developed software notice (ACVP-Server README.md; repo has no LICENSE/NOTICE file) | NIST notice (full text in docs/THIRD_PARTY_NOTICES.md); file is unmodified | Keep the entire notice intact; acknowledge NIST as source; if modified, state date and nature of change (we do not modify the JSON). Do not describe as Apache/CC0. |
| `fpe/testdata/wycheproof/aes_ff1_*_test.json` (22 files) + `SHA256SUMS` + provenance README | C2SP/wycheproof `3fa63dd0...`, `testvectors_v1/` | Apache-2.0; "Copyright 2016-2026 The Wycheproof Authors"; no NOTICE file | Copyright 2016-2026 The Wycheproof Authors; Apache License 2.0 | Include a copy of the Apache-2.0 license; retain attribution; files unmodified (no change notice needed) |
| `fpe/testdata/thirdparty/thirdparty_vectors.json` (69 vectors) | scrambler `edf0d1c3...` derived from bc-java `6d7d611b...`, str4d/fpe `913e533c...`, capitalone/fpe `b7dcc90b...`, ubiq-fpe-go `f0d5bc06...` | Apache-2.0 (scrambler, Copyright 2026 Joshua Jorel Lee); vectors: BC MIT, str4d MIT OR Apache-2.0, Capital One Apache-2.0, Ubiq MIT | See docs/THIRD_PARTY_NOTICES.md entries for all five; per-vector `provenance` metadata preserved in the JSON | Keep `sources[]`/`provenance` metadata; include license texts and copyright lines for all sources; no modification to the JSON copy |
| `fpe/testdata/differential/differential_fpe-rs.json`, `differential_bouncycastle.json` (1,480 vectors) | Generated by scrambler `edf0d1c3...` generators using Rust `fpe` 0.6.1 (`913e533c...`) and Bouncy Castle 1.86 (`6d7d611b...`) | scrambler Apache-2.0; BC MIT; str4d MIT OR Apache-2.0 | Copyright 2026 Joshua Jorel Lee (Apache-2.0); Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc.; str4d/fpe license (no copyright line in license files) | Preserve JSON metadata and attribution; include license texts |
| `fpe/kat_test.go` inline NIST 9 samples | NIST `FF1samples.pdf` (SP 800-38G App. D) | U.S. Government publication; not subject to copyright in the US | Cite NIST SP 800-38G / FF1samples.pdf | Cite NIST as source; data facts only |
| Capital One vectors (`TestLong`, `TestIssue14`, examples, `BenchmarkEncryptLong`) inside `fpe/testdata/thirdparty/thirdparty_vectors.json` | capitalone/fpe `b7dcc90b...`, `ff1/ff1_test.go` | Apache-2.0; Copyright (c) Capital One Services, LLC (2017); no NOTICE file | "Copyright (c) Capital One Services, LLC" / "Copyright 2017 Capital One Services, LLC", Apache-2.0 | Preserve per-vector `provenance` metadata; include Apache-2.0 copy and copyright notice; no Capital One Go code or benchmark file is copied. (If any test literals are later adapted: retain notice, include license copy, mark modified files.) |
| Capital One / vdparikhrh / bbqbyte / go-fpe-bytes / ac999 code and tests | see sections 2-3 | not redistributed | n/a | Not imported; in particular no GPL-3.0 material from ac999/go-fpe |

Notes:

- Apache-2.0 repositories verified to have **no** `NOTICE` file: capitalone/fpe,
  vdparikhrh/fpe, C2SP/wycheproof, joshuajorel/scrambler. The NIST ACVP-Server
  repository has no LICENSE or NOTICE file, only the notice in README.md.
- Capital One's `LICENSE` contains the unmodified template placeholder
  `Copyright [yyyy] [name of copyright owner]`; the actual copyright line
  appears in the Go file headers (quoted above).
- No `NOTICE` propagation is required under Apache-2.0 section 4(d) for the
  repositories verified to lack one.
- Our own test harness code (`fpe/*_test.go` files) is original; only
  vector data and provenance metadata are copied/derived.

## 5. Traceability matrix

### 5.1 Imported suites

Vendored data under `fpe/testdata/` is **imported and verified** (byte-identical
to upstream; hashes/counts re-verified 2026-12-27). Go test files live in `fpe/`
(`fpe/*_test.go`, external `package fpe_test` except white-box tests in
`package fpe`): API, white-box, vector-suite, property, fuzz, benchmark,
example, reference-oracle, and internal-scan harnesses are implemented and
were executed on 2026-12-27 on the initial-release tree (section 5.3).
"Upstream-verified" means the case count was checked against the
actual upstream/vendored file.
Paths are relative to the repository root (the `fpe` package is in `fpe/`).

| # | Suite | Upstream provenance (source, commit, path) | Local testdata | Local test file (under `fpe/`) | Imported cases | Count status |
|---|---|---|---|---|---|---|
| 1 | NIST official FF1 samples | NIST SP 800-38G App. D, `FF1samples.pdf`; SHA-256 `1159f0e1...0f2c39` | none (inline KAT constants) | `fpe/kat_test.go` | 9 (encrypt + decrypt) | Upstream-verified (9, values match NIST extraction); executed 2026-12-27, 9/9 leaf subtests pass |
| 2 | NIST ACVP | ACVP-Server `975de31e...`, `gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json`; SHA-256 `63cd6642...3668ee` | `fpe/testdata/acvp/internalProjection.json` + `fpe/testdata/acvp/README.md` | `fpe/acvp_test.go` | 750 (375 enc + 375 dec; both directions checked) | Imported and verified (750, 30 x 25; SHA-256 matches); executed 2026-12-27, 750/750 leaf subtests pass |
| 3 | Project Wycheproof | C2SP/wycheproof `3fa63dd0...`, `testvectors_v1/aes_ff1_*_test.json` (22) | `fpe/testdata/wycheproof/` (22 JSON + `SHA256SUMS` + README) | `fpe/wycheproof_test.go` | 57,246 total (31,567 unique): 49,102 match, 138 strict-domain rejections (`ErrDomainTooSmall`), 8,006 invalid (5,819 cipher-level + 2,187 type-boundary) | Imported and verified (57,246 / 3,230 groups / 22 files; `SHA256SUMS` pass); executed 2026-12-27, 55,059 executed + 2,187 type-boundary = 57,246 accounted, all pass |
| 4 | Third-party cross-implementation | scrambler `edf0d1c3...` `ff1/testdata/thirdparty_vectors.json`; sources BC `6d7d611b...`, str4d `913e533c...`, capitalone `b7dcc90b...`, ubiq `f0d5bc06...` | `fpe/testdata/thirdparty/thirdparty_vectors.json` | `fpe/thirdparty_test.go` | 69 (60 match, 3 roundtrip, 6 error: 3 `ErrDomainTooSmall`, 1 `ErrInputTooShort`, 2 `ErrSymbolOutOfRange`) | Imported and verified (69; 60/3/6; SHA-256 matches); executed 2026-12-27, 69/69 leaf subtests pass |
| 5 | Differential vectors (imported) | scrambler `edf0d1c3...` `ff1/testdata/differential_*.json`; generators against fpe 0.6.1 and BC 1.86 | `fpe/testdata/differential/` (2 JSON) | `fpe/differential_test.go` | 1,480 (846 fpe-rs + 634 bouncycastle) | Imported and verified (1,480); executed 2026-12-27, 846 + 634 leaf subtests pass (+1 radix-65536 exclusion test) |
| 6 | Capital One vectors (inside third-party suite) | capitalone/fpe `b7dcc90b...` `ff1/ff1_test.go` | `fpe/testdata/thirdparty/thirdparty_vectors.json` (14 Capital One vectors) | `fpe/thirdparty_test.go` (`TestV1ThirdPartyFF1Vectors`) | 14: 9 NIST samples, `TestLong` roundtrip, `TestIssue14` expected `ErrDomainTooSmall`, 2 `ExampleCipher_*` matches, `BenchmarkEncryptLong` roundtrip | Upstream-verified counts; executed 2026-12-27 as part of 69-vector suite; no separate `TestLong`/`TestIssue14` Go functions and `fpe/benchmark_test.go` is an original 7-function `BenchmarkV3*` suite (compiled, not run by `go test`) |
| 7 | Integrity checks | ACVP-Server, Wycheproof `SHA256SUMS`, scrambler provenance metadata | `fpe/testdata/acvp/README.md`, `fpe/testdata/wycheproof/SHA256SUMS`, JSON `sources[]` | `fpe/kat_test.go`, `fpe/wycheproof_test.go`, `fpe/thirdparty_test.go` | 1 ACVP file + 22 Wycheproof files + 2 differential JSONs | Testdata imported; hashes/counts re-verified 2026-12-27; integrity checks passed pre-manifest (2026-12-27); with `fpe/testdata/manifest.json` present, `TestTestdataIntegrity` passes with `manifest.json` allowlisted; `TestWycheproofV2Integrity` passes |
| 8 | API contract, negative, property, and oracle tests | none (original test harness) | `fpe/testdata/` for vector-backed assertions only | `fpe/api_test.go`, `fpe/arithmetic_test.go`, `fpe/codec_test.go`, `fpe/validate_test.go`, `fpe/core_test.go`, `fpe/property_test.go`, `fpe/fuzz_test.go`, `fpe/internal_scan_test.go`, `fpe/reference_test.go`, `fpe/benchmark_test.go`, `fpe/example_test.go` | own cases covering all 11 sentinels, validation precedence, Unicode/byte rules, concurrency, reference-oracle cross-checks | executed 2026-12-27: full suite 3,797 PASS lines, 146 top-level PASS items (139 Test + 4 Example + 3 Fuzz seed targets), 3,651 leaf subtests, 0 FAIL, 0 SKIP (with `manifest.json` allowlisted) |

Raw case count across imported suites 1-5 (before deduplication and before
type-boundary cases): 9 + 750 + 57,246 + 69 + 1,480 = 59,554; after removing
the 25,679 Wycheproof base/radix duplicates: 33,875. Classic KAT suites 1-3
alone: 9 + 750 + 57,246 = 58,005 (32,326 unique).

### 5.2 Exclusions (no silent skips)

| Excluded / special item | Source | Count | Handling / reason |
|---|---|---:|---|
| Wycheproof list cases with digit `-1` or `65536` | Wycheproof `radix*` files | 2,187 | Not representable as `[]uint16`; rejected at the JSON/type boundary and counted in the Wycheproof tally table; never passed to the cipher. Not a silent skip. |
| Wycheproof `SmallMessageSize` | Wycheproof all files | 138 | Not skipped: public strict API returns `ErrDomainTooSmall` from both `Encrypt` and `Decrypt` (all n >= 2); no legacy mode exists and recorded `ct` is not used as an expected KAT output |
| Third-party reclassified small-domain / too-short error vectors | `fpe/testdata/thirdparty/thirdparty_vectors.json` | 4 | Not skipped: `bc/testFF1Bounds/ABCDEFGHI`, `bc/testFF1Bounds/ABCD`, `capitalone/TestIssue14` expect `ErrDomainTooSmall`; `bc/testFF1/too-short` (n = 1) expects `ErrInputTooShort`; no legacy mode (2 are 2016-valid small domains: `ABCDEFGHI` 9^3=729, `TestIssue14` 2^8=256) |
| Wycheproof invalid-plaintext cases with empty `ct` | Wycheproof | 30 of 7,764 | Encrypt-side rejection still tested; decrypt is not called on empty `ct` |
| Wycheproof 9 duplicate base/radix pairs | Wycheproof | 25,679 duplicated (31,567 unique) | Kept (both encodings exercise different API paths); not skipped; deduplication only in coverage reporting |
| ACVP `prompt.json`, `expectedResults.json`, `registration.json`, `validation.json` | ACVP-Server | 4 sibling files | Not imported; `internalProjection.json` is canonical and has both `pt` and `ct` |
| Capital One FF3 vectors and other FF3 vectors | capitalone/fpe, vdparikhrh/fpe | 15 + 15 (FF3) | FF3 removed in Rev.1 2PD; v1 implements FF1 only (future FPE implementations may add other modes as new types/files) |
| `ac999/go-fpe` tests/vectors | ac999/go-fpe | 5 FF1 cases (2 custom) | Not imported: GPL-3.0 LICENSE (README claim of MIT is contradicted by LICENSE); no go.mod; custom KATs have unverified provenance |
| `vdparikhrh/fpe` test table | vdparikhrh/fpe | 9 NIST + roundtrip extras | Not imported: same NIST table as Capital One; no new KATs; radix-65536 bug; roundtrip-only additions |
| `bbqbyte/go-farm` smoke test | bbqbyte/go-farm | 1 | Not imported: copied Capital One code; assertion-free print test |
| `Tensai75/go-fpe-bytes` tests | Tensai75/go-fpe-bytes | 9 NIST-derived + 4 roundtrip + 12 helper | Not imported: no vector beyond NIST 9; self-generated roundtrips; design lessons only |
| Scrambler golden outputs | joshuajorel/scrambler | 16 | Not imported: outputs generated by scrambler's own implementation (not an independent oracle) |
| Scrambler Go test code | joshuajorel/scrambler | 19 files | Not copied; our harness is original |
| NIST `FF1samples.pdf` intermediate values | NIST | 9 sets | Not imported; optional debugging oracles only; not fixtures |
| Inverse-AES (`CIPH_K`) vectors | any | 0 | None exist in the researched sources; inverse AES is out of scope per `docs/SPEC_COMPLIANCE.md` |

### 5.3 Execution record (2026-12-27)

Environment: Go `go1.27.5`, repository commit
All commands were run from the
repository root with `-count=1` (test cache disabled). Results below were
captured before adding `fpe/testdata/manifest.json`; the post-manifest status
is stated separately.

| Command | Exit | Wall time | Package result(s) | Observed execution |
|---|---:|---:|---|---|
| `go test -count=1 ./...` | 0 | 3.22s | `cmd/fpe` 0.096s; `fpe` 2.735s; `internal/cli` 0.195s | all packages ok |
| `go test -count=1 -run 'TestV1\|TestTestdataIntegrity' ./fpe` | 0 | 0.40s | `fpe` 0.206s | 2,310 leaf PASS lines: NIST 9, ACVP 750, third-party 69, differential fpe-rs 846 + Bouncy Castle 634, radix-65536 exclusion 1, `TestTestdataIntegrity` 1 |
| `go test -count=1 -run 'TestWycheproof' ./fpe` | 0 | 1.00s | `fpe` 0.815s | 26 PASS lines (2 top-level, 22 file subtests, 2 integrity subtests); harness log: tested=57,246, executed=55,059, unrepresentable=2,187, executed+unrepresentable=57,246; `SmallMessageSize` 138 encrypt + 138 decrypt `ErrDomainTooSmall` assertions; `SHA256SUMS` 22/22 |
| `go test -count=1 -run 'TestV3\|ExampleV3' ./fpe` | 0 | 1.23s | `fpe` 1.040s | 106 PASS lines: 23 top-level items (19 `TestV3*` + 4 `ExampleV3*`) plus 83 subtests; 0 fail/skip |
| `go test -count=1 ./cmd/fpe ./internal/cli` | 0 | 0.36s | `cmd/fpe` 0.097s; `internal/cli` 0.206s | both ok |
| `go test -race -count=1 ./...` | 0 | — | `cmd/fpe` 1.122s; `fpe` 24.821s; `internal/cli` 1.303s | all packages ok |
| `go test -v -count=1 ./...` | 0 | — | all packages ok | 3,797 PASS lines; 146 top-level PASS items (139 Test + 4 Example + 3 Fuzz seed targets); 3,651 leaf subtests; 0 FAIL, 0 SKIP |

The imported suites are not merely registered: harnesses assert exact counts
and the observed leaf counts match the imported totals (NIST 9, ACVP 750,
third-party 69, differential 846 + 634, Wycheproof 55,059 executed + 2,187
type-boundary = 57,246; 138 `SmallMessageSize` cases assert `ErrDomainTooSmall`
from both directions).

Fuzz targets: `FuzzV3CipherRoundTrip`, `FuzzV3StringCipher`,
`FuzzV3ByteCipher` exist in `fpe/fuzz_test.go`; `go test -list 'Fuzz.*' ./fpe`
lists all three, and their seed corpora execute and pass under `go test`
(no long fuzz run was performed here; acceptance QA owns fuzz smoke).

Manifest status: `fpe/testdata/manifest.json` is present; `fpe/kat_test.go`
`TestTestdataIntegrity` allowlists `manifest.json` in the exact directory
layout check. Re-running `go test -count=1 ./...` passes all packages
(`cmd/fpe`, `fpe`, `internal/cli`), and the manifest's `verification` block
records the re-run results.

### 5.4 Machine-readable manifest

`fpe/testdata/manifest.json` (generated 2026-12-27; valid JSON, 2-space
indent, trailing newline, sorted by path/id) records schema metadata, upstream
pins (URLs/commits/licenses), all 32 vendored files with path/bytes/SHA-256
(plus git blob SHA-1), suites with raw/imported/executed/rejected/
type-boundary/dedup/result counts and execution status/commands, the inline
NIST samples, exclusions, and notes. It excludes itself from `files[]`
(self-hash not possible); `testdata_file_count` remains 32. Validated with
`python3 -m json.tool`.

## 6. Known limitations of the test data

1. **Rev.1 is a draft.** The strict policy follows SP 800-38G Rev.1 Second
   Public Draft (February 2025; no final Rev.1 found on the CSRC site as of
   2026-12-27). If the final revision changes the domain floor or validation
   wording, the 138 Wycheproof `SmallMessageSize` cases and the strict floor
   may need re-review. ACVP-Server's FF1 set was generated under the Rev.1
   draft validator; Wycheproof still carries 2016-era small-domain cases.
2. **2016 vs Rev.1 domain floor.** 138 Wycheproof `SmallMessageSize` cases
   and 2 of the 4 reclassified third-party vectors
   (`bc/testFF1Bounds/ABCDEFGHI`, `9^3 = 729`; `capitalone/TestIssue14`,
   `2^8 = 256`) are valid only under the 2016 domain floor
   (`radix^n >= 100`) and below the Rev.1 2PD floor (`radix^n >= 1,000,000`).
   The other two reclassified third-party vectors violate even the 2016 floor:
   `bc/testFF1Bounds/ABCD` (`4^3 = 64`) and `bc/testFF1/too-short` (n = 1).
   v1 exposes no legacy mode. All are exercised as expected rejections through
   the public strict API: 138 Wycheproof cases plus 3 third-party vectors with
   n >= 2 expect `ErrDomainTooSmall`, and `bc/testFF1/too-short` (n = 1)
   expects `ErrInputTooShort`. No case is skipped.
3. **No empty tweak in Wycheproof** (shortest tweak 7 bytes). Empty tweaks are
   covered by ACVP (90 cases) and the 3 NIST samples. Odd/short tweak lengths
   between 1 and 6 bytes are not covered by the KAT suites
   (NIST/ACVP/Wycheproof/third-party); the differential sets cover every tweak
   length 0-40, fixed lengths 255/256/1000, and additional pseudorandom
   lengths up to 545 bytes (plus 1000).
4. **Radix coverage differs by source.** ACVP: radices 2, 4, 16, 32, 64 only
   (no radix 10, no 256, no 65536). Wycheproof: radices 10, 16, 26, 32, 36, 45,
   62, 64, 85, 255, 256, 65535, 65536 (no radix 2 or 4, no small radices other
   than 10). Third-party/differential add radices 2, 3, 4, 9, 24, 33, 256,
   1024, 65536 (and differential edge radices). Radices such as 5, 6, 7, 8, 100
   are not systematically covered by published KATs; own reference/boundary
   tests are needed.
5. **Negative coverage is thin.** Only Wycheproof (key size, message size,
   plaintext) and 6 third-party error vectors are negative. There are no
   vectors for invalid tweak length, invalid radix, invalid alphabet / UTF-8,
   oversized `n` (near 2^32), error precedence, nil/zero receiver, or API
   misuse. Those tests are written by this project in `fpe/api_test.go`,
   `fpe/property_test.go`, `fpe/fuzz_test.go`, `fpe/internal_scan_test.go`,
   and white-box tests.
6. **Type-boundary cases.** 2,187 Wycheproof cases contain digits outside
   `uint16` (`-1` or `65536`) and cannot be passed through a `[]uint16`
   numeral API; they are verified as type-boundary rejections, not cipher
   behavior. An API with a wider numeral type would need different handling.
7. **22-byte tweaks.** 362 Wycheproof `EdgeCasePrf` cases use 176-bit tweaks,
   exceeding ACVP's 128-bit registration cap. The library's fixed `maxTlen` is
   `2^32 − 1` (see V5 in `docs/SPEC_COMPLIANCE.md`), so all 22-byte tweaks are
   accepted; there is no configuration that caps tweaks below 22 bytes.
8. **Alphabet and case differences.** ACVP hex alphabets are lowercase and
   radix 64 uses `+/`; Wycheproof base16/base26 are uppercase and base64 uses
   `-_`; Wycheproof base45/base85 have specific symbol order. Alphabet order
   defines numeral values; tests must build each alphabet from the source
   metadata, not assume a shared alphabet.
9. **Overlapping data.** The third-party file repeats the NIST samples (BC,
   capitalone) and ubiq includes NIST samples; Wycheproof base/radix pairs
   duplicate 25,679 cases; third-party ubiq includes radix-33 UTF-8 cases.
   Counts in this document are per suite, not deduplicated across suites.
10. **Reference-implementation quirks.** Bouncy Castle mis-encodes radix 65536
    in `P`; its 634 differential vectors stop at radix 65535 and the excluded
    case is recorded (`[6653, 42184]` vs correct `[18476, 48157]`). Rust
    `fpe` computes `b` with floating point for non-power-of-two radices; the
    generator's mismatch count is 0 for the committed seed. Differential
    vectors are generated outputs, not official vectors; they are optional
    extra coverage.
11. **NIST samples are narrow.** The 9 samples cover only radix 10 (n=10) and
    radix 36 (n=19), key sizes 128/192/256, tweak lengths 0/10/11 bytes. They
    do not exercise radix 2, high radices, short/long messages, or validation
    errors.
12. **ACVP set identity.** The 750-case file is the ACVP-Server repository's
    `gen-val/json-files` integration set (upstream README calls these sample
    JSON files; `isSample` is false), not a CAVP validation suite. It has no
    negative cases and no radix 10.
13. **Wycheproof provenance.** Generated by `google-wycheproof` 0.9rc5; no
    `acceptable` cases and no per-file license headers (attribution is via the
    README/LICENSE copy). tcIds restart per file; unknown `result` values must
    be treated as test failures.
14. **Verification scope.** Testdata under `fpe/testdata/` is imported and
    verified byte-identical (hashes/counts re-verified 2026-12-27; manifest in
    `fpe/testdata/manifest.json`). No reference repository's test suite was
    executed; all counts are parsed from files. No runtime pass/fail is
    claimed for any external reference repository. This library's own Go test
    harnesses were executed on 2026-12-27 on the initial-release tree: pre-manifest,
    `go test -count=1 ./...` (three packages ok) and
    `go test -race -count=1 ./...` passed; with
    `fpe/testdata/manifest.json` present, all suite tests and CLI packages
    pass, while `TestTestdataIntegrity` fails its exact directory-entry
    assertion until the harness allowlist includes `manifest.json` (section
    5.3). No vector data or hash changed.
15. **Pin currency.** Both upstream repositories have moved since the pinned
    commits; the FF1 files are byte-identical at the current heads as of
    2026-12-27. Keep commits pinned and verify hashes in tests.
