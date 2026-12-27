#!/usr/bin/env bash
#
# fetch.sh — re-fetch the pinned FF1 test data into a target directory.
#
# Reproducible network fetch of:
#   * NIST ACVP-AES-FF1-1.0 internalProjection.json (usnistgov/ACVP-Server)
#   * Project Wycheproof AES-FF1 vectors, 22 files (C2SP/wycheproof)
#   * scrambler-derived thirdparty_vectors.json and two differential JSON files
#     (joshuajorel/scrambler)
#
# Every downloaded file is checked against an embedded SHA-256 before anything
# is written to the target directory. Provenance READMEs (local documentation)
# are never fetched or overwritten.
#
# Usage:
#   tools/testdata/fetch.sh [--out DIR] [--force]
#
# Options:
#   --out DIR     Target directory (default: <repo>/fpe/testdata).
#   --force       Overwrite existing vector files (default: refuse).
#   -h, --help    Show this help.
#
# Environment:
#   HTTPS_PROXY / https_proxy / ALL_PROXY   Honoured by curl for network access.
#   FETCH_BASE_URL                          Raw-content base URL override
#                                           (default: https://raw.githubusercontent.com).
#                                           May be a mirror or file:///path for
#                                           offline testing; commit/path layout is
#                                           identical to raw.githubusercontent.com.
#
# Offline verification of already-vendored data is done by verify.sh; nothing
# in this script runs during `go test`.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"

OUT="$REPO_ROOT/fpe/testdata"
FORCE=0
BASE_URL="${FETCH_BASE_URL:-https://raw.githubusercontent.com}"
BASE_URL="${BASE_URL%/}"

usage() {
	cat <<'EOF'
Usage: tools/testdata/fetch.sh [--out DIR] [--force]

Fetch the pinned FF1 test data (ACVP, Wycheproof, scrambler-derived thirdparty
and differential JSON) into DIR (default: <repo>/fpe/testdata), verifying the
pinned SHA-256 of every file before installing it.

  --out DIR     Target directory (default: <repo>/fpe/testdata)
  --force       Overwrite existing vector files (default: refuse to overwrite)
  -h, --help    Show this help

Environment:
  HTTPS_PROXY / https_proxy / ALL_PROXY   Proxy for curl (optional)
  FETCH_BASE_URL                          Base URL for raw files (default:
                                          https://raw.githubusercontent.com)

Requires: bash, curl, python3, coreutils (plus git for an optional blob check).
Provenance READMEs are maintained in the repository and are not modified.
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--out)
			[ "$#" -ge 2 ] || { echo "fetch.sh: --out requires a directory" >&2; exit 2; }
			OUT="$2"
			shift 2
			;;
		--out=*)
			OUT="${1#*=}"
			shift
			;;
		--force)
			FORCE=1
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "fetch.sh: unknown argument: $1" >&2
			usage >&2
			exit 2
			;;
	esac
done

[ -n "$OUT" ] || { echo "fetch.sh: --out must not be empty" >&2; exit 2; }

# --- Pinned upstream revisions and digests --------------------------------

ACVP_REPO="usnistgov/ACVP-Server"
ACVP_COMMIT="975de31eb83d87039ec88934fdc47d8c312b892d" # tag v1.1.0.43
ACVP_PATH="gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json"
ACVP_SHA256="63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee"
ACVP_BLOB="39faea241274305417050ac2b75f599d89ff1334"

WYCHEPROOF_REPO="C2SP/wycheproof"
WYCHEPROOF_COMMIT="3fa63dd0344abb611f1fb1d77e119938603ea230"
WYCHEPROOF_DIR="testvectors_v1"
WYCHEPROOF_SUMS_SHA256="4eef4a56f30d2ff624ad610792cbbef3498407d3d26b5b2fbe041e3597b7531e"

SCRAMBLER_REPO="joshuajorel/scrambler"
SCRAMBLER_COMMIT="edf0d1c318fb86f57a118ba5c0d6215e7c38f66e"
THIRDPARTY_SHA256="6c3107beaf3f95919298db40976302afc78557e53291551dcf05c5d8595525ca"
DIFF_FPERS_SHA256="b8ba7eff980feb93f7ec6b4fcad38e83631cf0e10abb9486271d93b617e4a7ec"
DIFF_BC_SHA256="d1a4e4d75ae13e0cf40bbbd3bc252dd585070aea2b4d6198862a93a94cb3abe4"

# Wycheproof files in the exact order of fpe/testdata/wycheproof/SHA256SUMS.
# Each entry is "<sha256> <basename>".
WYCHEPROOF_ENTRIES=(
	"d6672f96b9adb5cd811a5ea9b362aa874d18174653b6a17887ff43058855df7f aes_ff1_base10_test.json"
	"dd8023410ca39e7131edcac136b897987ac7649d8354c4aa548830e209c12f3f aes_ff1_base16_test.json"
	"c5f6a0cd5d3c62158884fd411efe764559412b3a539afeda0dfdee78b6586bbb aes_ff1_base26_test.json"
	"6313c9e74ace1570a10cdb80cb755a6a31f513fe408d357060f846b70b009561 aes_ff1_base32_test.json"
	"92f72b703466bb436b55449653892ea27c62834fba1126b3a50235ff252f51be aes_ff1_base36_test.json"
	"390a92e3e83d7e8c39c15ad14d58fc96e56ea6e30bfc7da886b6bd802e68ea86 aes_ff1_base45_test.json"
	"755ca7147d72ccf6acc914a6d30c641939e029bb5be70f7ff7652720b6d4a687 aes_ff1_base62_test.json"
	"7a1cebeb51e5431ff853fe513cb607e0334549d84a3d71a1039a50f65213c483 aes_ff1_base64_test.json"
	"deb06b0eb7beb54f36a907e94902f2b500eebffb51ea74b22f84eebb40d49fdd aes_ff1_base85_test.json"
	"1f27701ec6df162ecc4eb303a95910d4b05fb5eebbca74c9b0738ec107446803 aes_ff1_radix10_test.json"
	"1253aee52a34df033f8eb3a2e0018573a5fa63410bb23e51d85de5a61adfff47 aes_ff1_radix16_test.json"
	"ee0e68abaefe0cbadeca6878d1934f3b20e05f8b09c977851ffcac9fb32de648 aes_ff1_radix255_test.json"
	"b6b5eca8d9d3e53c32dc9d404885bd82a4d28747c5813b43f0f307762d593501 aes_ff1_radix256_test.json"
	"aaa3d7f671b29fe6d1c5ccf47bd58efc5fd57b321272e4cbc3273fe8a986da4b aes_ff1_radix26_test.json"
	"521afdf75faceac09d719c673f8e0d768ecb450f69680420bcfcedfb8aeed5cd aes_ff1_radix32_test.json"
	"a7361dd6b212dc5020bcd1851277e47706dc7ce68865a8260f42920440484044 aes_ff1_radix36_test.json"
	"2ef76a90ad2ea09c3da2bb196951df2154b17bee1048276c4a72a5501f15df5e aes_ff1_radix45_test.json"
	"fd6db9c9a87a00019be3eb66410c26125f8ecb1ec9d456bb2e3d66f562fbfc25 aes_ff1_radix62_test.json"
	"d2adf6c23541b3657b920d655f123851214235439748becce1a06e96c1c4f517 aes_ff1_radix64_test.json"
	"80b3ab8dfc0e8d5e6b7cc9be587e79035a84511ea4bb2cc25a16398aef7df82d aes_ff1_radix65535_test.json"
	"4c431776f89add4e4198a8d4b80f52daa9482d77c02a420b61e1027d88878078 aes_ff1_radix65536_test.json"
	"4860f42ddd838ac9bc079332215f9d55a5acf283f05e48e284800d8b301cb89d aes_ff1_radix85_test.json"
)

# Target relative paths written by this script (27 files). READMEs are not
# fetched: they are maintained locally with adapted provenance text.
TARGETS=(
	"acvp/internalProjection.json"
	"thirdparty/thirdparty_vectors.json"
	"differential/differential_fpe-rs.json"
	"differential/differential_bouncycastle.json"
	"wycheproof/SHA256SUMS"
)
for entry in "${WYCHEPROOF_ENTRIES[@]}"; do
	TARGETS+=("wycheproof/${entry#* }")
done

# --- Helpers ---------------------------------------------------------------

sha256_file() {
	python3 -I -c 'import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
print(h.hexdigest())' "$1"
}

fetch_url() {
	local url="$1" dest="$2"
	local attempt=1
	mkdir -p "$(dirname -- "$dest")"
	while [ "$attempt" -le 4 ]; do
		if curl -fsSL --retry 2 --retry-delay 2 --connect-timeout 20 --max-time 180 \
			-o "$dest" "$url"; then
			return 0
		fi
		attempt=$((attempt + 1))
		if [ "$attempt" -le 4 ]; then
			sleep 2
		fi
	done
	echo "fetch.sh: error: failed to download $url" >&2
	return 1
}

verify_sha256() {
	local file="$1" expected="$2" label="$3" got
	got="$(sha256_file "$file")"
	if [ "$got" != "$expected" ]; then
		echo "fetch.sh: SHA-256 mismatch for $label" >&2
		echo "  got:  $got" >&2
		echo "  want: $expected" >&2
		return 1
	fi
}

# Refuse to overwrite without --force, before doing any network I/O.
if [ "$FORCE" -ne 1 ]; then
	existing=()
	for rel in "${TARGETS[@]}"; do
		if [ -e "$OUT/$rel" ]; then
			existing+=("$OUT/$rel")
		fi
	done
	if [ "${#existing[@]}" -gt 0 ]; then
		echo "fetch.sh: refusing to overwrite existing file(s); pass --force to replace:" >&2
		printf '  %s\n' "${existing[@]}" >&2
		exit 1
	fi
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/fpe-fetch.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# --- ACVP ------------------------------------------------------------------

echo "Fetching NIST ACVP-AES-FF1 internalProjection.json @ ${ACVP_COMMIT} ..."
fetch_url "${BASE_URL}/${ACVP_REPO}/${ACVP_COMMIT}/${ACVP_PATH}" \
	"$TMP/acvp/internalProjection.json"
verify_sha256 "$TMP/acvp/internalProjection.json" "$ACVP_SHA256" \
	"acvp/internalProjection.json"
if command -v git >/dev/null 2>&1; then
	got_blob="$(git hash-object "$TMP/acvp/internalProjection.json")"
	if [ "$got_blob" != "$ACVP_BLOB" ]; then
		echo "fetch.sh: git blob mismatch for acvp/internalProjection.json: got $got_blob, want $ACVP_BLOB" >&2
		exit 1
	fi
fi
echo "  ok acvp/internalProjection.json"

# --- Wycheproof ------------------------------------------------------------

echo "Fetching Project Wycheproof AES-FF1 vectors @ ${WYCHEPROOF_COMMIT} ..."
mkdir -p "$TMP/wycheproof"
: > "$TMP/wycheproof/SHA256SUMS"
for entry in "${WYCHEPROOF_ENTRIES[@]}"; do
	sum="${entry%% *}"
	name="${entry#* }"
	fetch_url "${BASE_URL}/${WYCHEPROOF_REPO}/${WYCHEPROOF_COMMIT}/${WYCHEPROOF_DIR}/${name}" \
		"$TMP/wycheproof/${name}"
	verify_sha256 "$TMP/wycheproof/${name}" "$sum" "wycheproof/${name}"
	printf '%s  %s\n' "$sum" "$name" >> "$TMP/wycheproof/SHA256SUMS"
done
verify_sha256 "$TMP/wycheproof/SHA256SUMS" "$WYCHEPROOF_SUMS_SHA256" \
	"wycheproof/SHA256SUMS"
echo "  ok wycheproof/ (22 vector files + SHA256SUMS)"

# --- scrambler-derived JSON ------------------------------------------------

echo "Fetching scrambler-derived vectors @ ${SCRAMBLER_COMMIT} ..."
fetch_url "${BASE_URL}/${SCRAMBLER_REPO}/${SCRAMBLER_COMMIT}/ff1/testdata/thirdparty_vectors.json" \
	"$TMP/thirdparty/thirdparty_vectors.json"
verify_sha256 "$TMP/thirdparty/thirdparty_vectors.json" "$THIRDPARTY_SHA256" \
	"thirdparty/thirdparty_vectors.json"
fetch_url "${BASE_URL}/${SCRAMBLER_REPO}/${SCRAMBLER_COMMIT}/ff1/testdata/differential_fpe-rs.json" \
	"$TMP/differential/differential_fpe-rs.json"
verify_sha256 "$TMP/differential/differential_fpe-rs.json" "$DIFF_FPERS_SHA256" \
	"differential/differential_fpe-rs.json"
fetch_url "${BASE_URL}/${SCRAMBLER_REPO}/${SCRAMBLER_COMMIT}/ff1/testdata/differential_bouncycastle.json" \
	"$TMP/differential/differential_bouncycastle.json"
verify_sha256 "$TMP/differential/differential_bouncycastle.json" "$DIFF_BC_SHA256" \
	"differential/differential_bouncycastle.json"
echo "  ok thirdparty/ and differential/ JSON"

# --- Install (all files verified) ------------------------------------------

for rel in "${TARGETS[@]}"; do
	mkdir -p "$OUT/$(dirname -- "$rel")"
	cp "$TMP/$rel" "$OUT/$rel"
done

echo "Done: fetched, verified, and wrote ${#TARGETS[@]} files into $OUT"
echo "Provenance READMEs were left untouched (they are maintained in the repository)."
echo "Next: run tools/testdata/verify.sh --data \"$OUT\" (after updating manifest.json if the pin changed)."
