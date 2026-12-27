#!/usr/bin/env bash
#
# verify.sh — offline integrity and count verification of vendored FF1 test data.
#
# Verifies the data under fpe/testdata (read-only, no network access):
#   * Wycheproof SHA256SUMS via `shasum -a 256 -c` (or `sha256sum -c`)
#   * if fpe/testdata/manifest.json is present: every files[] entry (SHA-256,
#     bytes, exact file set) and the suite/upstream counts and pins
#   * built-in checks (always, and as the fallback when manifest.json is absent):
#       - exact file set: 32 vendored files besides manifest.json
#       - ACVP: 30 groups x 25 = 750 tests, SHA-256 63cd6642...368ee
#       - Wycheproof: 22 files, 3,230 groups, 57,246 tests
#         (valid 49,240 = 49,102 strict + 138 SmallMessageSize; invalid 8,006;
#          2,187 digits unrepresentable as []uint16), SHA256SUMS 22/22
#       - thirdparty: 69 vectors = 60 match / 3 roundtrip / 6 error, 4 sources
#         with pinned commits, JSON error labels 4 ErrDomainTooSmall + 2
#         ErrInvalidNumeral (mapped to 3/1/2 v1 sentinels by the harness)
#       - differential: 846 (fpe-rs) + 634 (Bouncy Castle) = 1,480 vectors
#
# Usage:
#   tools/testdata/verify.sh [--data DIR] [DIR]
#
# Exit status: 0 on full PASS, non-zero on any mismatch or missing file.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
DATA="$REPO_ROOT/fpe/testdata"
DATA_SET=0

usage() {
	cat <<'EOF'
Usage: tools/testdata/verify.sh [--data DIR] [DIR]

Offline verification of the vendored FF1 test data (default: <repo>/fpe/testdata).

  --data DIR    Directory containing acvp/, wycheproof/, thirdparty/,
                differential/ (and optionally manifest.json)
  -h, --help    Show this help

The script is read-only and makes no network requests. It exits 0 only if all
checks pass.
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--data)
			[ "$#" -ge 2 ] || { echo "verify.sh: --data requires a directory" >&2; exit 2; }
			DATA="$2"
			DATA_SET=1
			shift 2
			;;
		--data=*)
			DATA="${1#*=}"
			DATA_SET=1
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		-*)
			echo "verify.sh: unknown option: $1" >&2
			usage >&2
			exit 2
			;;
		*)
			if [ "$DATA_SET" -eq 1 ]; then
				echo "verify.sh: unexpected extra argument: $1" >&2
				exit 2
			fi
			DATA="$1"
			DATA_SET=1
			shift
			;;
	esac
done

[ -d "$DATA" ] || { echo "FAIL: testdata directory not found: $DATA" >&2; exit 1; }

echo "Verifying vendored FF1 test data offline in: $DATA"

# ---------------------------------------------------------------------------
# 1. Wycheproof SHA256SUMS via shasum/sha256sum (22/22).
# ---------------------------------------------------------------------------
if [ -f "$DATA/wycheproof/SHA256SUMS" ]; then
	if command -v sha256sum >/dev/null 2>&1; then
		(cd "$DATA/wycheproof" && sha256sum -c SHA256SUMS)
	elif command -v shasum >/dev/null 2>&1; then
		(cd "$DATA/wycheproof" && shasum -a 256 -c SHA256SUMS)
	else
		echo "FAIL: neither sha256sum nor shasum found in PATH" >&2
		exit 1
	fi
else
	echo "FAIL: missing wycheproof/SHA256SUMS" >&2
	exit 1
fi

# ---------------------------------------------------------------------------
# 2. Built-in hashes/counts + manifest.json validation (if present).
# ---------------------------------------------------------------------------
python3 -I - "$DATA" <<'PY'
import glob
import hashlib
import json
import os
import sys
from collections import Counter

DATA = os.path.abspath(sys.argv[1])
errors = []

ACVP_SHA256 = "63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee"
ACVP_BLOB = "39faea241274305417050ac2b75f599d89ff1334"
ACVP_BYTES = 245988
WYCH_SUMS_SHA256 = "4eef4a56f30d2ff624ad610792cbbef3498407d3d26b5b2fbe041e3597b7531e"
THIRDPARTY_SHA256 = "6c3107beaf3f95919298db40976302afc78557e53291551dcf05c5d8595525ca"
DIFF_FPERS_SHA256 = "b8ba7eff980feb93f7ec6b4fcad38e83631cf0e10abb9486271d93b617e4a7ec"
DIFF_BC_SHA256 = "d1a4e4d75ae13e0cf40bbbd3bc252dd585070aea2b4d6198862a93a94cb3abe4"

EXPECTED_FILES = [
    "README.md",
    "acvp/README.md",
    "acvp/internalProjection.json",
    "differential/README.md",
    "differential/differential_bouncycastle.json",
    "differential/differential_fpe-rs.json",
    "thirdparty/README.md",
    "thirdparty/thirdparty_vectors.json",
    "wycheproof/README.md",
    "wycheproof/SHA256SUMS",
    "wycheproof/aes_ff1_base10_test.json",
    "wycheproof/aes_ff1_base16_test.json",
    "wycheproof/aes_ff1_base26_test.json",
    "wycheproof/aes_ff1_base32_test.json",
    "wycheproof/aes_ff1_base36_test.json",
    "wycheproof/aes_ff1_base45_test.json",
    "wycheproof/aes_ff1_base62_test.json",
    "wycheproof/aes_ff1_base64_test.json",
    "wycheproof/aes_ff1_base85_test.json",
    "wycheproof/aes_ff1_radix10_test.json",
    "wycheproof/aes_ff1_radix16_test.json",
    "wycheproof/aes_ff1_radix255_test.json",
    "wycheproof/aes_ff1_radix256_test.json",
    "wycheproof/aes_ff1_radix26_test.json",
    "wycheproof/aes_ff1_radix32_test.json",
    "wycheproof/aes_ff1_radix36_test.json",
    "wycheproof/aes_ff1_radix45_test.json",
    "wycheproof/aes_ff1_radix62_test.json",
    "wycheproof/aes_ff1_radix64_test.json",
    "wycheproof/aes_ff1_radix65535_test.json",
    "wycheproof/aes_ff1_radix65536_test.json",
    "wycheproof/aes_ff1_radix85_test.json",
]

WYCHEPROOF_HASHES = {
    "aes_ff1_base10_test.json": "d6672f96b9adb5cd811a5ea9b362aa874d18174653b6a17887ff43058855df7f",
    "aes_ff1_base16_test.json": "dd8023410ca39e7131edcac136b897987ac7649d8354c4aa548830e209c12f3f",
    "aes_ff1_base26_test.json": "c5f6a0cd5d3c62158884fd411efe764559412b3a539afeda0dfdee78b6586bbb",
    "aes_ff1_base32_test.json": "6313c9e74ace1570a10cdb80cb755a6a31f513fe408d357060f846b70b009561",
    "aes_ff1_base36_test.json": "92f72b703466bb436b55449653892ea27c62834fba1126b3a50235ff252f51be",
    "aes_ff1_base45_test.json": "390a92e3e83d7e8c39c15ad14d58fc96e56ea6e30bfc7da886b6bd802e68ea86",
    "aes_ff1_base62_test.json": "755ca7147d72ccf6acc914a6d30c641939e029bb5be70f7ff7652720b6d4a687",
    "aes_ff1_base64_test.json": "7a1cebeb51e5431ff853fe513cb607e0334549d84a3d71a1039a50f65213c483",
    "aes_ff1_base85_test.json": "deb06b0eb7beb54f36a907e94902f2b500eebffb51ea74b22f84eebb40d49fdd",
    "aes_ff1_radix10_test.json": "1f27701ec6df162ecc4eb303a95910d4b05fb5eebbca74c9b0738ec107446803",
    "aes_ff1_radix16_test.json": "1253aee52a34df033f8eb3a2e0018573a5fa63410bb23e51d85de5a61adfff47",
    "aes_ff1_radix26_test.json": "aaa3d7f671b29fe6d1c5ccf47bd58efc5fd57b321272e4cbc3273fe8a986da4b",
    "aes_ff1_radix32_test.json": "521afdf75faceac09d719c673f8e0d768ecb450f69680420bcfcedfb8aeed5cd",
    "aes_ff1_radix36_test.json": "a7361dd6b212dc5020bcd1851277e47706dc7ce68865a8260f42920440484044",
    "aes_ff1_radix45_test.json": "2ef76a90ad2ea09c3da2bb196951df2154b17bee1048276c4a72a5501f15df5e",
    "aes_ff1_radix62_test.json": "fd6db9c9a87a00019be3eb66410c26125f8ecb1ec9d456bb2e3d66f562fbfc25",
    "aes_ff1_radix64_test.json": "d2adf6c23541b3657b920d655f123851214235439748becce1a06e96c1c4f517",
    "aes_ff1_radix85_test.json": "4860f42ddd838ac9bc079332215f9d55a5acf283f05e48e284800d8b301cb89d",
    "aes_ff1_radix255_test.json": "ee0e68abaefe0cbadeca6878d1934f3b20e05f8b09c977851ffcac9fb32de648",
    "aes_ff1_radix256_test.json": "b6b5eca8d9d3e53c32dc9d404885bd82a4d28747c5813b43f0f307762d593501",
    "aes_ff1_radix65535_test.json": "80b3ab8dfc0e8d5e6b7cc9be587e79035a84511ea4bb2cc25a16398aef7df82d",
    "aes_ff1_radix65536_test.json": "4c431776f89add4e4198a8d4b80f52daa9482d77c02a420b61e1027d88878078",
}


def add_error(msg):
    errors.append(msg)


def check(cond, msg):
    if not cond:
        errors.append(msg)
    return bool(cond)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(rel):
    path = os.path.join(DATA, rel)
    try:
        with open(path, "rb") as f:
            return json.load(f)
    except Exception as exc:  # noqa: BLE001
        add_error("cannot parse %s: %s" % (rel, exc))
        return None


# --- Exact file set --------------------------------------------------------

actual_files = set()
for root, _dirs, files in os.walk(DATA):
    for fn in files:
        rel = os.path.relpath(os.path.join(root, fn), DATA).replace(os.sep, "/")
        actual_files.add(rel)
counted_files = actual_files - {"manifest.json"}

check(len(counted_files) == 32,
      "expected 32 vendored files besides manifest.json, found %d" % len(counted_files))
expected_set = set(EXPECTED_FILES)
if counted_files != expected_set:
    missing = sorted(expected_set - counted_files)
    extra = sorted(counted_files - expected_set)
    if missing:
        add_error("missing expected file(s): " + ", ".join(missing))
    if extra:
        add_error("unexpected file(s): " + ", ".join(extra))

total_bytes_all = sum(os.path.getsize(os.path.join(DATA, f)) for f in counted_files)

# --- ACVP ------------------------------------------------------------------

acvp_path = os.path.join(DATA, "acvp", "internalProjection.json")
acvp_groups = acvp_tests = 0
if not os.path.isfile(acvp_path):
    add_error("missing acvp/internalProjection.json")
else:
    acvp_sha = sha256(acvp_path)
    check(acvp_sha == ACVP_SHA256,
          "acvp/internalProjection.json SHA-256 is %s, expected %s" % (acvp_sha, ACVP_SHA256))
    acvp_bytes = os.path.getsize(acvp_path)
    check(acvp_bytes == ACVP_BYTES,
          "acvp/internalProjection.json size is %d, expected %d" % (acvp_bytes, ACVP_BYTES))
    acvp = load_json("acvp/internalProjection.json")
    if isinstance(acvp, dict):
        groups = acvp.get("testGroups", [])
        if not isinstance(groups, list):
            add_error("acvp testGroups is not a list")
            groups = []
        acvp_groups = len(groups)
        acvp_tests = sum(len(g.get("tests", [])) for g in groups if isinstance(g, dict))
        check(acvp_groups == 30, "ACVP groups is %d, expected 30" % acvp_groups)
        check(acvp_tests == 750, "ACVP tests is %d, expected 750" % acvp_tests)
        check(all(isinstance(g, dict) and len(g.get("tests", [])) == 25 for g in groups),
              "ACVP does not have exactly 25 tests in every group")
        if "algorithm" in acvp:
            check(acvp.get("algorithm") == "ACVP-AES-FF1",
                  "ACVP algorithm is %r, expected ACVP-AES-FF1" % (acvp.get("algorithm"),))

# --- Wycheproof ------------------------------------------------------------

wych_sums_path = os.path.join(DATA, "wycheproof", "SHA256SUMS")
wych_files = 0
wych_bytes = wych_groups = wych_tests = 0
wych_valid = wych_invalid = wych_small = wych_unrep = 0
wych_invkey = wych_invsize = wych_invplain = wych_other = 0
wych_sources = set()
wych_schemas = set()

if not os.path.isfile(wych_sums_path):
    add_error("missing wycheproof/SHA256SUMS")
else:
    sums_sha = sha256(wych_sums_path)
    check(sums_sha == WYCH_SUMS_SHA256,
          "wycheproof/SHA256SUMS SHA-256 is %s, expected %s" % (sums_sha, WYCH_SUMS_SHA256))
    parsed_sums = {}
    with open(wych_sums_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                parsed_sums[parts[1].lstrip("*")] = parts[0].lower()
    check(parsed_sums == WYCHEPROOF_HASHES,
          "wycheproof/SHA256SUMS entries do not match the embedded pinned list")

for name in sorted(WYCHEPROOF_HASHES):
    path = os.path.join(DATA, "wycheproof", name)
    if not os.path.isfile(path):
        add_error("missing wycheproof/" + name)
        continue
    wych_files += 1
    wych_bytes += os.path.getsize(path)
    got = sha256(path)
    check(got == WYCHEPROOF_HASHES[name],
          "wycheproof/%s SHA-256 is %s, expected %s" % (name, got, WYCHEPROOF_HASHES[name]))
    data = load_json("wycheproof/" + name)
    if not isinstance(data, dict):
        continue
    schema = data.get("schema")
    wych_schemas.add(schema)
    for group in data.get("testGroups", []):
        if not isinstance(group, dict):
            continue
        wych_groups += 1
        source = group.get("source")
        if isinstance(source, dict) and "name" in source:
            wych_sources.add((source.get("name"), source.get("version")))
        for case in group.get("tests", []):
            if not isinstance(case, dict):
                continue
            wych_tests += 1
            result = case.get("result")
            flags = case.get("flags") or []
            if result == "valid":
                wych_valid += 1
                if "SmallMessageSize" in flags:
                    wych_small += 1
            elif result == "invalid":
                wych_invalid += 1
                if "InvalidKeySize" in flags:
                    wych_invkey += 1
                if "InvalidMessageSize" in flags:
                    wych_invsize += 1
                if "InvalidPlaintext" in flags:
                    wych_invplain += 1
                    if schema == "fpe_list_test_schema.json":
                        msg = case.get("msg")
                        if isinstance(msg, list) and any(
                            (not isinstance(x, int)) or x < 0 or x > 65535 for x in msg
                        ):
                            wych_unrep += 1
            else:
                wych_other += 1

check(wych_files == 22, "Wycheproof file count is %d, expected 22" % wych_files)
check(wych_bytes == 25333937,
      "Wycheproof total bytes is %d, expected 25333937" % wych_bytes)
check(wych_groups == 3230, "Wycheproof groups is %d, expected 3230" % wych_groups)
check(wych_tests == 57246, "Wycheproof tests is %d, expected 57246" % wych_tests)
check(wych_valid == 49240, "Wycheproof valid is %d, expected 49240" % wych_valid)
check(wych_invalid == 8006, "Wycheproof invalid is %d, expected 8006" % wych_invalid)
check(wych_small == 138,
      "Wycheproof SmallMessageSize (valid, strict-rejected) is %d, expected 138" % wych_small)
check(wych_unrep == 2187,
      "Wycheproof []uint16-unrepresentable digits is %d, expected 2187" % wych_unrep)
check(wych_invkey == 110, "Wycheproof InvalidKeySize is %d, expected 110" % wych_invkey)
check(wych_invsize == 132, "Wycheproof InvalidMessageSize is %d, expected 132" % wych_invsize)
check(wych_invplain == 7764, "Wycheproof InvalidPlaintext is %d, expected 7764" % wych_invplain)
check(wych_other == 0, "Wycheproof has %d tests with unknown result" % wych_other)
check(wych_sources == {("google-wycheproof", "0.9rc5")},
      "Wycheproof group source is %r, expected google-wycheproof 0.9rc5" % (wych_sources,))
check(wych_schemas == {"fpe_str_test_schema.json", "fpe_list_test_schema.json"},
      "Wycheproof schemas are %r" % (wych_schemas,))

# --- Third-party vectors ---------------------------------------------------

THIRDPARTY_COMMITS = {
    "bcgit/bc-java": ("6d7d611b9dcb20c59b2172975ba2a863f17705dc", 17),
    "str4d/fpe": ("913e533c9345d5c8e11aac42318fc5743d6f58e9", 15),
    "capitalone/fpe": ("b7dcc90b924e240eac5af5ff2d4d913fbf9985f0", 14),
    "ubiqsecurity/ubiq-fpe-go": ("f0d5bc065c59a766b5e7f69e6eecd895d2112659", 23),
}
tp_path = os.path.join(DATA, "thirdparty", "thirdparty_vectors.json")
tp_expect = {}
tp_errors = {}
tp_sources = 0
tp_vectors = 0
if not os.path.isfile(tp_path):
    add_error("missing thirdparty/thirdparty_vectors.json")
else:
    tp_sha = sha256(tp_path)
    check(tp_sha == THIRDPARTY_SHA256,
          "thirdparty_vectors.json SHA-256 is %s, expected %s" % (tp_sha, THIRDPARTY_SHA256))
    tp_bytes = os.path.getsize(tp_path)
    check(tp_bytes == 91389,
          "thirdparty_vectors.json size is %d, expected 91389" % tp_bytes)
    tp = load_json("thirdparty/thirdparty_vectors.json")
    if isinstance(tp, dict):
        vectors = tp.get("vectors", [])
        sources = tp.get("sources", [])
        if not isinstance(vectors, list):
            add_error("thirdparty vectors is not a list")
            vectors = []
        if not isinstance(sources, list):
            add_error("thirdparty sources is not a list")
            sources = []
        tp_vectors = len(vectors)
        tp_sources = len(sources)
        tp_expect = dict(Counter(v.get("expect") for v in vectors if isinstance(v, dict)))
        tp_errors = dict(Counter(v.get("error") for v in vectors
                                 if isinstance(v, dict) and v.get("expect") == "error"))
        check(tp_vectors == 69, "thirdparty vector count is %d, expected 69" % tp_vectors)
        check(tp_expect == {"match": 60, "roundtrip": 3, "error": 6},
              "thirdparty expect mix is %r, expected {match:60, roundtrip:3, error:6}" % (tp_expect,))
        check(tp_errors == {"ErrDomainTooSmall": 4, "ErrInvalidNumeral": 2},
              "thirdparty JSON error labels are %r, expected 4 ErrDomainTooSmall + 2 ErrInvalidNumeral" % (tp_errors,))
        check(tp_sources == 4, "thirdparty source count is %d, expected 4" % tp_sources)
        expected_commits = {v[0] for v in THIRDPARTY_COMMITS.values()}
        found_commits = set()
        for source in sources:
            if not isinstance(source, dict):
                add_error("thirdparty sources[] contains a non-object entry")
                continue
            commit = source.get("commit", "")
            url = source.get("url", "")
            sha = source.get("sha256", "")
            check(isinstance(commit, str) and len(commit) == 40,
                  "thirdparty source %r has invalid commit %r" % (source.get("name"), commit))
            check(isinstance(url, str) and commit in url,
                  "thirdparty source %r URL does not contain its pinned commit" % (source.get("name"),))
            check(isinstance(sha, str) and len(sha) == 64,
                  "thirdparty source %r has invalid source-file SHA-256" % (source.get("name"),))
            if isinstance(commit, str):
                found_commits.add(commit)
        check(found_commits == expected_commits,
              "thirdparty sources[] commits do not match the four pinned commits")
        by_commit = Counter()
        for vector in vectors:
            if not isinstance(vector, dict):
                continue
            prov = vector.get("provenance") or {}
            c = prov.get("commit")
            by_commit[c] += 1
            if c not in expected_commits:
                add_error("thirdparty vector %r has unexpected commit %r" % (vector.get("name"), c))
        want_counts = {v[0]: v[1] for v in THIRDPARTY_COMMITS.values()}
        check(dict(by_commit) == want_counts,
              "thirdparty per-source vector counts are %r, expected %r" % (dict(by_commit), want_counts))

# --- Differential vectors --------------------------------------------------

diff_stats = {}
for rel, want_sha, want_bytes, want_n in [
    ("differential/differential_fpe-rs.json", DIFF_FPERS_SHA256, 606597, 846),
    ("differential/differential_bouncycastle.json", DIFF_BC_SHA256, 404386, 634),
]:
    path = os.path.join(DATA, rel)
    if not os.path.isfile(path):
        add_error("missing " + rel)
        continue
    got_sha = sha256(path)
    check(got_sha == want_sha, "%s SHA-256 is %s, expected %s" % (rel, got_sha, want_sha))
    got_bytes = os.path.getsize(path)
    check(got_bytes == want_bytes, "%s size is %d, expected %d" % (rel, got_bytes, want_bytes))
    data = load_json(rel)
    if isinstance(data, dict):
        vectors = data.get("vectors", [])
        n = len(vectors) if isinstance(vectors, list) else -1
        diff_stats[rel] = n
        check(n == want_n, "%s vector count is %d, expected %d" % (rel, n, want_n))
        if rel.endswith("fpe-rs.json"):
            check(data.get("skipped_float_b_mismatch") == 0,
                  "differential_fpe-rs skipped_float_b_mismatch is %r, expected 0"
                  % (data.get("skipped_float_b_mismatch"),))
        else:
            check(data.get("max_radix") == 65535,
                  "differential_bouncycastle max_radix is %r, expected 65535"
                  % (data.get("max_radix"),))
            check("radix65536_excluded" in data,
                  "differential_bouncycastle is missing radix65536_excluded")

# --- manifest.json (optional, schema tolerant) -----------------------------

manifest_state = "absent (built-in checks used)"
manifest_path = os.path.join(DATA, "manifest.json")
if os.path.exists(manifest_path):
    manifest = None
    try:
        with open(manifest_path, "rb") as f:
            manifest = json.load(f)
    except Exception as exc:  # noqa: BLE001
        add_error("manifest.json parse error: %s" % exc)
    if isinstance(manifest, dict):
        mfiles = manifest.get("files")
        entries = []
        if isinstance(mfiles, list):
            for entry in mfiles:
                if isinstance(entry, dict):
                    entries.append((
                        entry.get("path") or entry.get("local_path") or entry.get("file"),
                        entry.get("sha256") or entry.get("hash"),
                        entry.get("bytes") if "bytes" in entry else entry.get("size"),
                    ))
                else:
                    add_error("manifest files[] contains a non-object entry")
        elif isinstance(mfiles, dict):
            for key, val in mfiles.items():
                if isinstance(val, dict):
                    entries.append((key, val.get("sha256") or val.get("hash"),
                                    val.get("bytes") if "bytes" in val else val.get("size")))
                elif isinstance(val, str):
                    entries.append((key, val, None))
                else:
                    add_error("manifest files{} contains an unsupported entry")
        else:
            add_error("manifest.json has no recognisable files[] list/dict")

        mpaths = set()
        mfile_count = 0
        for mpath, msha, msize in entries:
            if not isinstance(mpath, str) or not mpath:
                add_error("manifest files[] entry missing path")
                continue
            rel = mpath.replace("\\", "/")
            while rel.startswith("./"):
                rel = rel[2:]
            if rel.startswith("fpe/testdata/"):
                rel = rel[len("fpe/testdata/"):]
            if rel == "manifest.json":
                continue
            mfile_count += 1
            mpaths.add(rel)
            fp = os.path.join(DATA, rel)
            if not os.path.isfile(fp):
                add_error("manifest lists missing file: " + rel)
                continue
            if msha is not None:
                got = sha256(fp)
                if str(msha).lower() != got:
                    add_error("manifest sha256 mismatch for %s: manifest %s, disk %s"
                              % (rel, msha, got))
            if msize is not None:
                try:
                    if int(msize) != os.path.getsize(fp):
                        add_error("manifest size mismatch for %s: manifest %s, disk %d"
                                  % (rel, msize, os.path.getsize(fp)))
                except (TypeError, ValueError):
                    add_error("manifest size for %s is not an integer" % rel)

        if entries:
            check(mfile_count == 32,
                  "manifest files[] describes %d files, expected 32" % mfile_count)
            if mpaths and mpaths != counted_files:
                missing = sorted(counted_files - mpaths)
                extra = sorted(mpaths - counted_files)
                if missing:
                    add_error("manifest files[] missing file(s) present on disk: " + ", ".join(missing))
                if extra:
                    add_error("manifest files[] lists unexpected file(s): " + ", ".join(extra))

        if "testdata_file_count" in manifest:
            try:
                check(int(manifest["testdata_file_count"]) == 32,
                      "manifest testdata_file_count is %r, expected 32"
                      % (manifest["testdata_file_count"],))
            except (TypeError, ValueError):
                add_error("manifest testdata_file_count is not an integer")

        if "testdata_total_bytes" in manifest:
            try:
                check(int(manifest["testdata_total_bytes"]) == total_bytes_all,
                      "manifest testdata_total_bytes is %r, disk total is %d"
                      % (manifest["testdata_total_bytes"], total_bytes_all))
            except (TypeError, ValueError):
                add_error("manifest testdata_total_bytes is not an integer")

        suites = manifest.get("suites")
        if isinstance(suites, list):
            by_id = {s.get("id"): s for s in suites
                     if isinstance(s, dict) and isinstance(s.get("id"), str)}
            suite_expect = {
                "nist_acvp_ff1": ("acvp", 750, "975de31eb83d87039ec88934fdc47d8c312b892d"),
                "wycheproof_ff1": ("wycheproof", 57246, "3fa63dd0344abb611f1fb1d77e119938603ea230"),
                "thirdparty_ff1": ("thirdparty", 69, "edf0d1c318fb86f57a118ba5c0d6215e7c38f66e"),
                "differential_fpe_rs": ("differential_fpe_rs", 846, "edf0d1c318fb86f57a118ba5c0d6215e7c38f66e"),
                "differential_bouncycastle": ("differential_bouncycastle", 634, "edf0d1c318fb86f57a118ba5c0d6215e7c38f66e"),
                "nist_ff1_samples": ("nist_ff1_samples", 9, None),
            }
            for sid, (needle, want, commit_pin) in suite_expect.items():
                suite = by_id.get(sid)
                if suite is None:
                    for key, cand in by_id.items():
                        if needle in key:
                            suite = cand
                            break
                if suite is None:
                    continue
                for field in ("raw_case_count", "imported_count"):
                    if field in suite:
                        try:
                            check(int(suite[field]) == want,
                                  "manifest suite %r %s is %r, expected %d"
                                  % (suite.get("id"), field, suite[field], want))
                        except (TypeError, ValueError):
                            add_error("manifest suite %r %s is not an integer"
                                      % (suite.get("id"), field))
                if commit_pin and "source_commit" in suite:
                    check(suite.get("source_commit") == commit_pin,
                          "manifest suite %r source_commit is %r, expected %s"
                          % (suite.get("id"), suite.get("source_commit"), commit_pin))
        elif "suites" in manifest:
            add_error("manifest suites is not a list")

        upstreams = manifest.get("upstreams")
        if isinstance(upstreams, list):
            pins = {
                "nist_acvp_server": "975de31eb83d87039ec88934fdc47d8c312b892d",
                "c2sp_wycheproof": "3fa63dd0344abb611f1fb1d77e119938603ea230",
                "joshuajorel_scrambler": "edf0d1c318fb86f57a118ba5c0d6215e7c38f66e",
                "bcgit_bc_java": "6d7d611b9dcb20c59b2172975ba2a863f17705dc",
                "str4d_fpe": "913e533c9345d5c8e11aac42318fc5743d6f58e9",
                "capitalone_fpe": "b7dcc90b924e240eac5af5ff2d4d913fbf9985f0",
                "ubiqsecurity_ubiq_fpe_go": "f0d5bc065c59a766b5e7f69e6eecd895d2112659",
            }
            for upstream in upstreams:
                if isinstance(upstream, dict):
                    uid = upstream.get("id")
                    if uid in pins and upstream.get("commit"):
                        check(upstream.get("commit") == pins[uid],
                              "manifest upstream %r commit is %r, expected %s"
                              % (uid, upstream.get("commit"), pins[uid]))
        elif "upstreams" in manifest:
            add_error("manifest upstreams is not a list")

        manifest_state = "validated (files[], SHA-256, bytes, suite counts, upstream pins)"
    elif manifest is not None:
        add_error("manifest.json top-level is not an object")

# --- Result ----------------------------------------------------------------

if errors:
    for err in errors:
        print("FAIL: " + err)
    print("FAILED: %d verification error(s) for %s" % (len(errors), DATA))
    sys.exit(1)

print("  ACVP:       %d groups x 25 = %d tests; SHA-256 %s; git blob %s; %d bytes"
      % (acvp_groups, acvp_tests, ACVP_SHA256, ACVP_BLOB, ACVP_BYTES))
print("  Wycheproof: %d files, %d bytes, %d groups, %d tests; valid %d (%d strict + %d SmallMessageSize); invalid %d; %d uint16-unrepresentable digits; SHA256SUMS 22/22 OK"
      % (wych_files, wych_bytes, wych_groups, wych_tests, wych_valid,
         wych_valid - wych_small, wych_small, wych_invalid, wych_unrep))
print("  Thirdparty: %d vectors (%d match / %d roundtrip / %d error); %d sources with pinned commits; JSON error labels %r"
      % (tp_vectors, tp_expect.get("match", 0), tp_expect.get("roundtrip", 0),
         tp_expect.get("error", 0), tp_sources, tp_errors))
print("  Differential: %s (fpe-rs) + %s (Bouncy Castle) = %d vectors"
      % (diff_stats.get("differential/differential_fpe-rs.json", "?"),
         diff_stats.get("differential/differential_bouncycastle.json", "?"),
         sum(v for v in diff_stats.values() if isinstance(v, int))))
print("  Files:      %d vendored files excluding manifest.json (%d bytes)"
      % (len(counted_files), total_bytes_all))
print("  Manifest:   manifest.json %s" % manifest_state)
print("PASS: FF1 test data verification succeeded for %s" % DATA)
PY
