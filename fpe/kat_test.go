package fpe_test

// kat_test.go: official NIST FF1 known-answer tests and vendored testdata
// integrity verification.
//
// The nine FF1 sample vectors below are the worked examples published by NIST
// with SP 800-38G, "Recommendation for Block Cipher Modes of Operation:
// Methods for Format-Preserving Encryption" (FF1 Method for Format-Preserving
// Encryption, companion document FF1samples.pdf). They cover AES-128, AES-192,
// and AES-256, each with three parameter sets:
//   - radix 10, n = 10, empty tweak
//   - radix 10, n = 10, 10-byte tweak 30 38...
//   - radix 36, n = 19, 11-byte tweak 37 37 37 37 70 71 72 73 37 37 37
//
// Values were transcribed from the NIST publication (verified against
// NIST FF1samples.pdf (NIST CSRC example values); they also appear verbatim in
// testdata/thirdparty/thirdparty_vectors.json as bc/ff1Samples[0..8]).
// Source: NIST SP 800-38G / FF1samples.pdf (U.S. Government publication).

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	fpe "github.com/FachengG/fpe/fpe"
)

const (
	v1NISTAlphabet10 = "0123456789"
	v1NISTAlphabet36 = "0123456789abcdefghijklmnopqrstuvwxyz"
)

type v1NISTSample struct {
	sample     int
	keyHex     string
	tweakHex   string
	radix      int
	alphabet   string
	plaintext  string
	ciphertext string
}

// v1NISTFF1Samples is the nine-sample NIST SP 800-38G / FF1samples.pdf table.
var v1NISTFF1Samples = []v1NISTSample{
	{
		sample:   1,
		keyHex:   "2B7E151628AED2A6ABF7158809CF4F3C",
		tweakHex: "",
		radix:    10, alphabet: v1NISTAlphabet10,
		plaintext: "0123456789", ciphertext: "2433477484",
	},
	{
		sample:   2,
		keyHex:   "2B7E151628AED2A6ABF7158809CF4F3C",
		tweakHex: "39383736353433323130",
		radix:    10, alphabet: v1NISTAlphabet10,
		plaintext: "0123456789", ciphertext: "6124200773",
	},
	{
		sample:   3,
		keyHex:   "2B7E151628AED2A6ABF7158809CF4F3C",
		tweakHex: "3737373770717273373737",
		radix:    36, alphabet: v1NISTAlphabet36,
		plaintext: "0123456789abcdefghi", ciphertext: "a9tv40mll9kdu509eum",
	},
	{
		sample:   4,
		keyHex:   "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F",
		tweakHex: "",
		radix:    10, alphabet: v1NISTAlphabet10,
		plaintext: "0123456789", ciphertext: "2830668132",
	},
	{
		sample:   5,
		keyHex:   "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F",
		tweakHex: "39383736353433323130",
		radix:    10, alphabet: v1NISTAlphabet10,
		plaintext: "0123456789", ciphertext: "2496655549",
	},
	{
		sample:   6,
		keyHex:   "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F",
		tweakHex: "3737373770717273373737",
		radix:    36, alphabet: v1NISTAlphabet36,
		plaintext: "0123456789abcdefghi", ciphertext: "xbj3kv35jrawxv32ysr",
	},
	{
		sample:   7,
		keyHex:   "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94",
		tweakHex: "",
		radix:    10, alphabet: v1NISTAlphabet10,
		plaintext: "0123456789", ciphertext: "6657667009",
	},
	{
		sample:   8,
		keyHex:   "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94",
		tweakHex: "39383736353433323130",
		radix:    10, alphabet: v1NISTAlphabet10,
		plaintext: "0123456789", ciphertext: "1001623463",
	},
	{
		sample:   9,
		keyHex:   "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94",
		tweakHex: "3737373770717273373737",
		radix:    36, alphabet: v1NISTAlphabet36,
		plaintext: "0123456789abcdefghi", ciphertext: "xs8a0azh2avyalyzuwd",
	},
}

// TestV1NISTFF1Samples checks all nine official NIST FF1 sample vectors via
// both the StringCipher API and the Cipher (numeral) API, in both directions,
// and checks nil/empty tweak equivalence for the three empty-tweak samples.
func TestV1NISTFF1Samples(t *testing.T) {
	if len(v1NISTFF1Samples) != 9 {
		t.Fatalf("NIST FF1 sample table has %d entries, want 9", len(v1NISTFF1Samples))
	}
	executed := 0
	for i := range v1NISTFF1Samples {
		s := v1NISTFF1Samples[i]
		t.Run(fmt.Sprintf("sample%d", s.sample), func(t *testing.T) {
			if s.sample != i+1 {
				t.Errorf("table entry %d has sample number %d", i, s.sample)
			}
			key := v1MustHex(t, s.keyHex)
			var tweak []byte
			if s.tweakHex != "" {
				tweak = v1MustHex(t, s.tweakHex)
			}
			runes := []rune(s.alphabet)
			if len(runes) != s.radix {
				t.Fatalf("alphabet has %d runes, want radix %d", len(runes), s.radix)
			}
			if len([]rune(s.plaintext)) != len([]rune(s.ciphertext)) {
				t.Fatalf("plaintext runes %d != ciphertext runes %d",
					len([]rune(s.plaintext)), len([]rune(s.ciphertext)))
			}
			ptNums, err := v1DecodeUsingAlphabet(s.alphabet, s.plaintext)
			if err != nil {
				t.Fatalf("decode plaintext: %v", err)
			}
			ctNums, err := v1DecodeUsingAlphabet(s.alphabet, s.ciphertext)
			if err != nil {
				t.Fatalf("decode ciphertext: %v", err)
			}

			// String API: exact known-answer encrypt and decrypt.
			sc, err := fpe.NewStringCipher(key, s.alphabet)
			if err != nil {
				t.Fatalf("NewStringCipher: %v", err)
			}
			gotCT, err := sc.Encrypt(s.plaintext, tweak)
			if err != nil {
				t.Fatalf("StringCipher.Encrypt: %v", err)
			}
			if gotCT != s.ciphertext {
				t.Errorf("StringCipher.Encrypt(%q, tweak) = %q, want %q", s.plaintext, gotCT, s.ciphertext)
			}
			gotPT, err := sc.Decrypt(s.ciphertext, tweak)
			if err != nil {
				t.Fatalf("StringCipher.Decrypt: %v", err)
			}
			if gotPT != s.plaintext {
				t.Errorf("StringCipher.Decrypt(%q, tweak) = %q, want %q", s.ciphertext, gotPT, s.plaintext)
			}

			// Numeral API using the same alphabet-to-numeral mapping.
			c, err := fpe.NewCipher(s.radix, key)
			if err != nil {
				t.Fatalf("NewCipher(%d, key): %v", s.radix, err)
			}
			gotCTNums, err := c.Encrypt(ptNums, tweak)
			if err != nil {
				t.Fatalf("Cipher.Encrypt: %v", err)
			}
			if !slices.Equal(gotCTNums, ctNums) {
				t.Errorf("Cipher.Encrypt(%v, tweak) = %v, want %v", ptNums, gotCTNums, ctNums)
			}
			gotPTNums, err := c.Decrypt(ctNums, tweak)
			if err != nil {
				t.Fatalf("Cipher.Decrypt: %v", err)
			}
			if !slices.Equal(gotPTNums, ptNums) {
				t.Errorf("Cipher.Decrypt(%v, tweak) = %v, want %v", ctNums, gotPTNums, ptNums)
			}

			// The transform must not be the identity on any sample.
			if s.ciphertext == s.plaintext {
				t.Errorf("sample %d: ciphertext equals plaintext (%q)", s.sample, s.ciphertext)
			}
			if slices.Equal(ctNums, ptNums) {
				t.Errorf("sample %d: ciphertext numerals equal plaintext numerals (%v)", s.sample, ptNums)
			}

			// For the three empty-tweak samples, nil and []byte{} tweaks must
			// produce identical results across both APIs and both directions.
			if s.tweakHex == "" {
				if tweak != nil {
					t.Fatalf("internal: empty tweak should be nil, got %v", tweak)
				}
				strNil, err := sc.Encrypt(s.plaintext, nil)
				if err != nil {
					t.Fatalf("StringCipher.Encrypt(nil tweak): %v", err)
				}
				strEmpty, err := sc.Encrypt(s.plaintext, []byte{})
				if err != nil {
					t.Fatalf("StringCipher.Encrypt(empty tweak): %v", err)
				}
				if strNil != strEmpty || strNil != s.ciphertext {
					t.Errorf("StringCipher.Encrypt nil/empty tweak = %q/%q, want %q",
						strNil, strEmpty, s.ciphertext)
				}
				strDecNil, err := sc.Decrypt(s.ciphertext, nil)
				if err != nil {
					t.Fatalf("StringCipher.Decrypt(nil tweak): %v", err)
				}
				strDecEmpty, err := sc.Decrypt(s.ciphertext, []byte{})
				if err != nil {
					t.Fatalf("StringCipher.Decrypt(empty tweak): %v", err)
				}
				if strDecNil != strDecEmpty || strDecNil != s.plaintext {
					t.Errorf("StringCipher.Decrypt nil/empty tweak = %q/%q, want %q",
						strDecNil, strDecEmpty, s.plaintext)
				}

				numNil, err := c.Encrypt(ptNums, nil)
				if err != nil {
					t.Fatalf("Cipher.Encrypt(nil tweak): %v", err)
				}
				numEmpty, err := c.Encrypt(ptNums, []byte{})
				if err != nil {
					t.Fatalf("Cipher.Encrypt(empty tweak): %v", err)
				}
				if !slices.Equal(numNil, numEmpty) || !slices.Equal(numNil, ctNums) {
					t.Errorf("Cipher.Encrypt nil/empty tweak = %v/%v, want %v", numNil, numEmpty, ctNums)
				}
				numDecNil, err := c.Decrypt(ctNums, nil)
				if err != nil {
					t.Fatalf("Cipher.Decrypt(nil tweak): %v", err)
				}
				numDecEmpty, err := c.Decrypt(ctNums, []byte{})
				if err != nil {
					t.Fatalf("Cipher.Decrypt(empty tweak): %v", err)
				}
				if !slices.Equal(numDecNil, numDecEmpty) || !slices.Equal(numDecNil, ptNums) {
					t.Errorf("Cipher.Decrypt nil/empty tweak = %v/%v, want %v", numDecNil, numDecEmpty, ptNums)
				}
			}
		})
		executed++
	}
	if executed != 9 {
		t.Fatalf("executed %d NIST samples, want 9", executed)
	}
}

// TestTestdataIntegrity verifies that the vendored test vector files are
// byte-identical to the pinned upstream copies: SHA-256 and sizes for the
// ACVP, third-party, and differential JSON files; the ACVP git blob SHA-1;
// the Wycheproof SHA256SUMS manifest; exact vector counts; and that no
// unexpected files are present in testdata/.
func TestTestdataIntegrity(t *testing.T) {
	const (
		acvpPath     = "testdata/acvp/internalProjection.json"
		thirdPath    = "testdata/thirdparty/thirdparty_vectors.json"
		diffRSPath   = "testdata/differential/differential_fpe-rs.json"
		diffBCPath   = "testdata/differential/differential_bouncycastle.json"
		wycheDir     = "testdata/wycheproof"
		wycheSums    = "testdata/wycheproof/SHA256SUMS"
		wycheTotal   = 25333937
		acvpBlobSHA1 = "39faea241274305417050ac2b75f599d89ff1334"
	)

	type fileCheck struct {
		path   string
		sha256 string
		size   int64
	}
	checks := []fileCheck{
		{acvpPath, "63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee", 245988},
		{thirdPath, "6c3107beaf3f95919298db40976302afc78557e53291551dcf05c5d8595525ca", 91389},
		{diffRSPath, "b8ba7eff980feb93f7ec6b4fcad38e83631cf0e10abb9486271d93b617e4a7ec", 606597},
		{diffBCPath, "d1a4e4d75ae13e0cf40bbbd3bc252dd585070aea2b4d6198862a93a94cb3abe4", 404386},
	}
	contents := make(map[string][]byte, len(checks))
	for _, fc := range checks {
		data, err := os.ReadFile(fc.path)
		if err != nil {
			t.Fatalf("read %s: %v", fc.path, err)
		}
		contents[fc.path] = data
		if int64(len(data)) != fc.size {
			t.Errorf("%s: size %d bytes, want %d", fc.path, len(data), fc.size)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != fc.sha256 {
			t.Errorf("%s: SHA-256 %s, want %s", fc.path, got, fc.sha256)
		}
	}

	// Git blob SHA-1 of the ACVP file (SHA-1 over "blob <len>\x00" + content).
	{
		data := contents[acvpPath]
		h := sha1.New()
		fmt.Fprintf(h, "blob %d\x00", len(data))
		h.Write(data)
		if got := hex.EncodeToString(h.Sum(nil)); got != acvpBlobSHA1 {
			t.Errorf("%s: git blob SHA-1 %s, want %s", acvpPath, got, acvpBlobSHA1)
		}
	}

	// Hard-coded vector counts.
	var acvp struct {
		TestGroups []struct {
			Tests []json.RawMessage `json:"tests"`
		} `json:"testGroups"`
	}
	if err := json.Unmarshal(contents[acvpPath], &acvp); err != nil {
		t.Fatalf("parse %s: %v", acvpPath, err)
	}
	acvpTests := 0
	for _, g := range acvp.TestGroups {
		acvpTests += len(g.Tests)
	}
	if len(acvp.TestGroups) != 30 || acvpTests != 750 {
		t.Errorf("ACVP: %d groups / %d tests, want 30 / 750", len(acvp.TestGroups), acvpTests)
	}

	var third struct {
		Vectors []json.RawMessage `json:"vectors"`
	}
	if err := json.Unmarshal(contents[thirdPath], &third); err != nil {
		t.Fatalf("parse %s: %v", thirdPath, err)
	}
	if len(third.Vectors) != 69 {
		t.Errorf("third-party: %d vectors, want 69", len(third.Vectors))
	}

	var diffRS struct {
		Vectors []json.RawMessage `json:"vectors"`
	}
	if err := json.Unmarshal(contents[diffRSPath], &diffRS); err != nil {
		t.Fatalf("parse %s: %v", diffRSPath, err)
	}
	if len(diffRS.Vectors) != 846 {
		t.Errorf("differential fpe-rs: %d vectors, want 846", len(diffRS.Vectors))
	}

	var diffBC struct {
		Vectors []json.RawMessage `json:"vectors"`
	}
	if err := json.Unmarshal(contents[diffBCPath], &diffBC); err != nil {
		t.Fatalf("parse %s: %v", diffBCPath, err)
	}
	if len(diffBC.Vectors) != 634 {
		t.Errorf("differential bouncycastle: %d vectors, want 634", len(diffBC.Vectors))
	}

	// Wycheproof manifest: every listed file must exist with the listed hash,
	// and the directory must contain exactly the manifest files plus
	// README.md and SHA256SUMS.
	sumsData, err := os.ReadFile(wycheSums)
	if err != nil {
		t.Fatalf("read %s: %v", wycheSums, err)
	}
	lines := strings.Split(strings.TrimSpace(string(sumsData)), "\n")
	if len(lines) != 22 {
		t.Errorf("%s: %d entries, want 22", wycheSums, len(lines))
	}
	expectedWyche := map[string]bool{"README.md": true, "SHA256SUMS": true}
	var wycheBytes int64
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Errorf("%s: malformed line %q", wycheSums, line)
			continue
		}
		hash, name := fields[0], fields[1]
		if !v1IsLowerHex(hash, 64) {
			t.Errorf("%s: malformed SHA-256 %q for %q", wycheSums, hash, name)
		}
		if name == "" || name == "." || name == ".." ||
			strings.ContainsAny(name, "/\\") {
			t.Errorf("%s: invalid file name %q", wycheSums, name)
			continue
		}
		if expectedWyche[name] {
			t.Errorf("%s: duplicate entry for %q", wycheSums, name)
		}
		expectedWyche[name] = true
		path := filepath.Join(wycheDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("read %s: %v", path, err)
			continue
		}
		wycheBytes += int64(len(data))
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != hash {
			t.Errorf("%s: SHA-256 %s, want %s", path, got, hash)
		}
	}
	if wycheBytes != wycheTotal {
		t.Errorf("wycheproof: total size %d bytes, want %d", wycheBytes, wycheTotal)
	}
	entries, err := os.ReadDir(wycheDir)
	if err != nil {
		t.Fatalf("read dir %s: %v", wycheDir, err)
	}
	if len(entries) != len(expectedWyche) {
		t.Errorf("%s: %d entries, want %d", wycheDir, len(entries), len(expectedWyche))
	}
	for _, e := range entries {
		if e.IsDir() {
			t.Errorf("%s: unexpected directory %q", wycheDir, e.Name())
		}
		if !expectedWyche[e.Name()] {
			t.Errorf("%s: unexpected entry %q", wycheDir, e.Name())
		}
	}

	// Exact directory layout of testdata/.
	v1AssertDirEntries(t, "testdata", []string{
		"README.md", "acvp", "differential", "manifest.json", "thirdparty", "wycheproof",
	})
	v1AssertDirEntries(t, "testdata/acvp", []string{
		"README.md", "internalProjection.json",
	})
	v1AssertDirEntries(t, "testdata/differential", []string{
		"README.md", "differential_bouncycastle.json", "differential_fpe-rs.json",
	})
	v1AssertDirEntries(t, "testdata/thirdparty", []string{
		"README.md", "thirdparty_vectors.json",
	})
}

// v1AssertDirEntries fails if dir's immediate entries (excluding nothing) do
// not exactly equal want. os.ReadDir returns entries sorted by name.
func v1AssertDirEntries(t *testing.T, dir string, want []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	got := make([]string, len(entries))
	for i, e := range entries {
		got[i] = e.Name()
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s entries = %v, want %v", dir, got, want)
	}
}

// ---------------------------------------------------------------------------
// Shared v1 test helpers (all prefixed v1 to avoid collisions with other test
// files in package fpe_test).

// v1MustHex decodes s as hexadecimal, failing the test on invalid input.
func v1MustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

// v1DecodeStrict decodes JSON into dst rejecting unknown fields, wrong JSON
// types, and trailing data after the single top-level value.
func v1DecodeStrict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	switch err := dec.Decode(&extra); err {
	case io.EOF:
		return nil
	case nil:
		return errors.New("unexpected trailing JSON value")
	default:
		return err
	}
}

// v1ReqStr returns *p, failing the test if the required JSON field was absent
// or null.
func v1ReqStr(t *testing.T, p *string, field string) string {
	t.Helper()
	if p == nil {
		t.Fatalf("missing required JSON field %q", field)
	}
	return *p
}

// v1ReqInt returns *p, failing the test if the required JSON field was absent
// or null.
func v1ReqInt(t *testing.T, p *int, field string) int {
	t.Helper()
	if p == nil {
		t.Fatalf("missing required JSON field %q", field)
	}
	return *p
}

// v1IsLowerHex reports whether s has length n and consists only of lowercase
// hexadecimal digits.
func v1IsLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// v1EncodeUsingAlphabet maps numerals to runes using alphabet position.
func v1EncodeUsingAlphabet(alphabet string, nums []uint16) (string, error) {
	runes := []rune(alphabet)
	var b strings.Builder
	for i, n := range nums {
		if int(n) >= len(runes) {
			return "", fmt.Errorf("numeral %d at index %d outside alphabet of %d runes",
				n, i, len(runes))
		}
		b.WriteRune(runes[n])
	}
	return b.String(), nil
}

// v1DecodeUsingAlphabet maps runes to numeral indices in alphabet, rejecting
// duplicate or unknown runes.
func v1DecodeUsingAlphabet(alphabet string, s string) ([]uint16, error) {
	runes := []rune(alphabet)
	if len(runes) < 1 || len(runes) > 65536 {
		return nil, fmt.Errorf("alphabet has %d runes, want 1..65536", len(runes))
	}
	index := make(map[rune]uint16, len(runes))
	for i, r := range runes {
		if _, ok := index[r]; ok {
			return nil, fmt.Errorf("duplicate rune %q in alphabet", r)
		}
		index[r] = uint16(i)
	}
	in := []rune(s)
	out := make([]uint16, len(in))
	for i, r := range in {
		n, ok := index[r]
		if !ok {
			return nil, fmt.Errorf("rune %q at index %d is not in the alphabet", r, i)
		}
		out[i] = n
	}
	return out, nil
}

// v1DomainAtLeastMillion reports whether radix^n >= 1,000,000 (exact integer
// arithmetic; radix must be at least 2).
func v1DomainAtLeastMillion(radix, n int) bool {
	if radix < 2 || n < 1 {
		return false
	}
	if n >= 20 {
		// 2^20 = 1,048,576 > 1,000,000, so every radix >= 2 with n >= 20
		// satisfies the strict domain floor.
		return true
	}
	d := new(big.Int).Exp(big.NewInt(int64(radix)), big.NewInt(int64(n)), nil)
	return d.Cmp(big.NewInt(1_000_000)) >= 0
}
