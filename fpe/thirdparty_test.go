package fpe_test

// thirdparty_test.go executes the 69 cross-implementation FF1 vectors in
// testdata/thirdparty/thirdparty_vectors.json (60 match, 3 roundtrip, 6
// error), derived by joshuajorel/scrambler from Bouncy Castle, str4d/fpe,
// capitalone/fpe, and ubiq-fpe-go at the pinned commits checked below.
// See testdata/thirdparty/README.md.
//
// Error-vector mapping for the strict v1 API (mandated validation order:
// length -> tweak -> symbols -> domain):
//   - input length < 2                       -> ErrInputTooShort
//   - any numeral >= radix                   -> ErrSymbolOutOfRange
//     (JSON error label "ErrInvalidNumeral")
//   - radix^n < 1,000,000 (JSON "ErrDomainTooSmall") -> ErrDomainTooSmall
//
// The JSON "error" field records labels from extraction time; it is never
// modified. Unknown labels, unknown expect values, and inconsistent records
// fail the test.

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	fpe "github.com/FachengG/fpe/fpe"
)

type v1ThirdPartyFile struct {
	Description string               `json:"description"`
	Sources     []v1ThirdPartySource `json:"sources"`
	Vectors     []v1ThirdPartyVector `json:"vectors"`
}

type v1ThirdPartySource struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Commit  string `json:"commit"`
	SHA256  string `json:"sha256"`
	License string `json:"license"`
}

type v1ThirdPartyProvenance struct {
	SourceURL string `json:"source_url"`
	Commit    string `json:"commit"`
	Locator   string `json:"locator"`
	License   string `json:"license"`
}

type v1ThirdPartyVector struct {
	Name       string                 `json:"name"`
	Provenance v1ThirdPartyProvenance `json:"provenance"`
	Key        string                 `json:"key"`
	Radix      int                    `json:"radix"`
	Tweak      string                 `json:"tweak"`
	PT         []uint16               `json:"pt"`
	CT         []uint16               `json:"ct"`
	Alphabet   string                 `json:"alphabet"`
	PTStr      string                 `json:"pt_str"`
	CTStr      string                 `json:"ct_str"`
	Expect     string                 `json:"expect"`
	Error      string                 `json:"error"`
	Note       string                 `json:"note"`
}

// v1ThirdPartyPins are the four pinned upstream source commits.
var v1ThirdPartyPins = map[string]string{
	"bcgit/bc-java":            "6d7d611b9dcb20c59b2172975ba2a863f17705dc",
	"str4d/fpe":                "913e533c9345d5c8e11aac42318fc5743d6f58e9",
	"capitalone/fpe":           "b7dcc90b924e240eac5af5ff2d4d913fbf9985f0",
	"ubiqsecurity/ubiq-fpe-go": "f0d5bc065c59a766b5e7f69e6eecd895d2112659",
}

// v1ThirdPartyCommitCounts is the per-source vector count from the
// authoritative README (17 + 15 + 14 + 23 = 69).
var v1ThirdPartyCommitCounts = map[string]int{
	"6d7d611b9dcb20c59b2172975ba2a863f17705dc": 17,
	"913e533c9345d5c8e11aac42318fc5743d6f58e9": 15,
	"b7dcc90b924e240eac5af5ff2d4d913fbf9985f0": 14,
	"f0d5bc065c59a766b5e7f69e6eecd895d2112659": 23,
}

// TestV1ThirdPartyFF1Vectors executes all 69 third-party vectors and checks
// provenance metadata, expect counts, error sentinel mapping, and string API
// behavior where alphabet/string fields are present.
func TestV1ThirdPartyFF1Vectors(t *testing.T) {
	const path = "testdata/thirdparty/thirdparty_vectors.json"
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var f v1ThirdPartyFile
	if err := v1DecodeStrict(data, &f); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if f.Description == "" {
		t.Errorf("top-level description is empty")
	}
	if len(f.Sources) != 4 {
		t.Fatalf("got %d sources, want 4", len(f.Sources))
	}
	seenSources := map[string]bool{}
	for i := range f.Sources {
		src := &f.Sources[i]
		wantCommit, ok := v1ThirdPartyPins[src.Name]
		if !ok {
			t.Errorf("sources[%d]: unknown source name %q", i, src.Name)
			continue
		}
		if seenSources[src.Name] {
			t.Errorf("sources[%d]: duplicate source %q", i, src.Name)
		}
		seenSources[src.Name] = true
		if src.Commit != wantCommit {
			t.Errorf("source %q: commit %s, want %s", src.Name, src.Commit, wantCommit)
		}
		if !strings.Contains(src.URL, wantCommit) {
			t.Errorf("source %q: url %q does not contain pinned commit %s", src.Name, src.URL, wantCommit)
		}
		if !strings.Contains(src.URL, src.Name) {
			t.Errorf("source %q: url %q does not name the source", src.Name, src.URL)
		}
		if !v1IsLowerHex(src.SHA256, 64) {
			t.Errorf("source %q: sha256 %q is not 64 lowercase hex digits", src.Name, src.SHA256)
		}
		if src.License == "" {
			t.Errorf("source %q: empty license", src.Name)
		}
	}
	if len(seenSources) != 4 {
		t.Errorf("saw %d distinct pinned sources, want 4", len(seenSources))
	}

	if len(f.Vectors) != 69 {
		t.Fatalf("got %d vectors, want 69", len(f.Vectors))
	}

	var (
		executed       int
		expectCounts   = map[string]int{}
		sentinelCounts = map[string]int{}
		commitCounts   = map[string]int{}
	)

	for i := range f.Vectors {
		v := &f.Vectors[i]
		t.Run(fmt.Sprintf("v%02d/%s", i, v.Name), func(t *testing.T) {
			if v.Name == "" {
				t.Fatalf("empty vector name")
			}
			// Provenance checks.
			p := &v.Provenance
			if !v1IsLowerHex(p.Commit, 40) {
				t.Errorf("provenance.commit %q is not 40 lowercase hex digits", p.Commit)
			}
			if _, ok := v1ThirdPartyCommitCounts[p.Commit]; !ok {
				t.Errorf("provenance.commit %s is not one of the four pinned commits", p.Commit)
			}
			if !strings.Contains(p.SourceURL, p.Commit) {
				t.Errorf("provenance.source_url %q does not contain commit %s", p.SourceURL, p.Commit)
			}
			if p.Locator == "" {
				t.Errorf("provenance.locator is empty")
			}
			if p.License == "" {
				t.Errorf("provenance.license is empty")
			}
			commitCounts[p.Commit]++

			// Key / tweak / radix decoding.
			key := v1MustHex(t, v.Key)
			switch len(key) {
			case 16, 24, 32:
			default:
				t.Fatalf("key length %d bytes, want 16/24/32", len(key))
			}
			if v.Radix < 2 || v.Radix > 65536 {
				t.Fatalf("radix %d outside [2, 65536]", v.Radix)
			}
			tweak := v1MustHex(t, v.Tweak)
			if len(v.PT) == 0 {
				t.Fatalf("empty pt")
			}
			if v.Alphabet != "" {
				if !utf8.ValidString(v.Alphabet) {
					t.Fatalf("alphabet is not valid UTF-8")
				}
				if len([]rune(v.Alphabet)) != v.Radix {
					t.Fatalf("alphabet has %d runes, want radix %d", len([]rune(v.Alphabet)), v.Radix)
				}
			}
			if v.Error != "" && v.Expect != "error" {
				t.Errorf("unexpected error field %q on expect=%q vector", v.Error, v.Expect)
			}

			expectCounts[v.Expect]++
			switch v.Expect {
			case "match":
				if len(v.CT) == 0 {
					t.Fatalf("match vector has no ct")
				}
				if len(v.PT) != len(v.CT) {
					t.Fatalf("len(pt)=%d != len(ct)=%d", len(v.PT), len(v.CT))
				}
				for j, n := range v.PT {
					if int(n) >= v.Radix {
						t.Fatalf("pt[%d]=%d outside radix %d", j, n, v.Radix)
					}
				}
				for j, n := range v.CT {
					if int(n) >= v.Radix {
						t.Fatalf("ct[%d]=%d outside radix %d", j, n, v.Radix)
					}
				}
				c, err := fpe.NewCipher(v.Radix, key)
				if err != nil {
					t.Fatalf("NewCipher(%d, key): %v", v.Radix, err)
				}
				gotEnc, err := c.Encrypt(v.PT, tweak)
				if err != nil {
					t.Fatalf("Encrypt: %v", err)
				}
				if !slices.Equal(gotEnc, v.CT) {
					t.Errorf("Encrypt(pt, tweak) = %v, want %v", gotEnc, v.CT)
				}
				gotDec, err := c.Decrypt(v.CT, tweak)
				if err != nil {
					t.Fatalf("Decrypt: %v", err)
				}
				if !slices.Equal(gotDec, v.PT) {
					t.Errorf("Decrypt(ct, tweak) = %v, want %v", gotDec, v.PT)
				}

				// String API where the vector carries alphabet + strings.
				if v.Alphabet != "" {
					if v.PTStr == "" || v.CTStr == "" {
						t.Fatalf("match vector with alphabet is missing pt_str/ct_str")
					}
					checkPT, err := v1DecodeUsingAlphabet(v.Alphabet, v.PTStr)
					if err != nil {
						t.Fatalf("pt_str does not pair with alphabet: %v", err)
					}
					if !slices.Equal(checkPT, v.PT) {
						t.Errorf("pt_str maps to %v, but pt is %v", checkPT, v.PT)
					}
					checkCT, err := v1DecodeUsingAlphabet(v.Alphabet, v.CTStr)
					if err != nil {
						t.Fatalf("ct_str does not pair with alphabet: %v", err)
					}
					if !slices.Equal(checkCT, v.CT) {
						t.Errorf("ct_str maps to %v, but ct is %v", checkCT, v.CT)
					}
					sc, err := fpe.NewStringCipher(key, v.Alphabet)
					if err != nil {
						t.Fatalf("NewStringCipher: %v", err)
					}
					gotStrCT, err := sc.Encrypt(v.PTStr, tweak)
					if err != nil {
						t.Fatalf("StringCipher.Encrypt: %v", err)
					}
					if gotStrCT != v.CTStr {
						t.Errorf("Encrypt(%q, tweak) = %q, want %q", v.PTStr, gotStrCT, v.CTStr)
					}
					gotStrPT, err := sc.Decrypt(v.CTStr, tweak)
					if err != nil {
						t.Fatalf("StringCipher.Decrypt: %v", err)
					}
					if gotStrPT != v.PTStr {
						t.Errorf("Decrypt(%q, tweak) = %q, want %q", v.CTStr, gotStrPT, v.PTStr)
					}
				} else if v.PTStr != "" || v.CTStr != "" {
					t.Errorf("string fields present without alphabet")
				}

			case "roundtrip":
				for j, n := range v.PT {
					if int(n) >= v.Radix {
						t.Fatalf("pt[%d]=%d outside radix %d", j, n, v.Radix)
					}
				}
				c, err := fpe.NewCipher(v.Radix, key)
				if err != nil {
					t.Fatalf("NewCipher(%d, key): %v", v.Radix, err)
				}
				enc, err := c.Encrypt(v.PT, tweak)
				if err != nil {
					t.Fatalf("Encrypt: %v", err)
				}
				dec, err := c.Decrypt(enc, tweak)
				if err != nil {
					t.Fatalf("Decrypt(Encrypt(pt)): %v", err)
				}
				if !slices.Equal(dec, v.PT) {
					t.Errorf("Decrypt(Encrypt(pt)) = %v, want %v", dec, v.PT)
				}
				decIn, err := c.Decrypt(v.PT, tweak)
				if err != nil {
					t.Fatalf("Decrypt(pt): %v", err)
				}
				enc2, err := c.Encrypt(decIn, tweak)
				if err != nil {
					t.Fatalf("Encrypt(Decrypt(pt)): %v", err)
				}
				if !slices.Equal(enc2, v.PT) {
					t.Errorf("Encrypt(Decrypt(pt)) = %v, want %v", enc2, v.PT)
				}
				// A roundtrip vector may optionally carry a recorded ct; if
				// present, it must agree with our encryption.
				if len(v.CT) > 0 {
					if len(v.CT) != len(v.PT) {
						t.Fatalf("len(ct)=%d != len(pt)=%d", len(v.CT), len(v.PT))
					}
					if !slices.Equal(enc, v.CT) {
						t.Errorf("Encrypt(pt, tweak) = %v, want recorded ct %v", enc, v.CT)
					}
					fromCT, err := c.Decrypt(v.CT, tweak)
					if err != nil {
						t.Fatalf("Decrypt(ct): %v", err)
					}
					if !slices.Equal(fromCT, v.PT) {
						t.Errorf("Decrypt(ct, tweak) = %v, want %v", fromCT, v.PT)
					}
				}
				if v.Alphabet != "" {
					if v.PTStr == "" {
						t.Fatalf("roundtrip vector with alphabet is missing pt_str")
					}
					checkPT, err := v1DecodeUsingAlphabet(v.Alphabet, v.PTStr)
					if err != nil {
						t.Fatalf("pt_str does not pair with alphabet: %v", err)
					}
					if !slices.Equal(checkPT, v.PT) {
						t.Errorf("pt_str maps to %v, but pt is %v", checkPT, v.PT)
					}
					sc, err := fpe.NewStringCipher(key, v.Alphabet)
					if err != nil {
						t.Fatalf("NewStringCipher: %v", err)
					}
					encStr, err := sc.Encrypt(v.PTStr, tweak)
					if err != nil {
						t.Fatalf("StringCipher.Encrypt: %v", err)
					}
					decStr, err := sc.Decrypt(encStr, tweak)
					if err != nil {
						t.Fatalf("StringCipher.Decrypt(Encrypt): %v", err)
					}
					if decStr != v.PTStr {
						t.Errorf("StringCipher Decrypt(Encrypt(%q)) = %q, want %q", v.PTStr, decStr, v.PTStr)
					}
					decStr2, err := sc.Decrypt(v.PTStr, tweak)
					if err != nil {
						t.Fatalf("StringCipher.Decrypt(pt_str): %v", err)
					}
					encStr2, err := sc.Encrypt(decStr2, tweak)
					if err != nil {
						t.Fatalf("StringCipher.Encrypt(Decrypt): %v", err)
					}
					if encStr2 != v.PTStr {
						t.Errorf("StringCipher Encrypt(Decrypt(%q)) = %q, want %q", v.PTStr, encStr2, v.PTStr)
					}
					if v.CTStr != "" {
						if _, err := sc.Decrypt(v.CTStr, tweak); err != nil {
							t.Fatalf("StringCipher.Decrypt(ct_str): %v", err)
						}
					}
				} else if v.PTStr != "" || v.CTStr != "" {
					t.Errorf("string fields present without alphabet")
				}

			case "error":
				if v.Error == "" {
					t.Fatalf("error vector has empty error field")
				}
				switch v.Error {
				case "ErrDomainTooSmall", "ErrInvalidNumeral":
				default:
					t.Fatalf("unknown error name %q", v.Error)
				}
				invalidNumeral := false
				for _, n := range v.PT {
					if int(n) >= v.Radix {
						invalidNumeral = true
					}
				}
				var (
					want  error
					label string
				)
				switch {
				case len(v.PT) < 2:
					// Validation order: input length is checked before the
					// domain check, so n=1 yields ErrInputTooShort.
					want, label = fpe.ErrInputTooShort, "ErrInputTooShort"
				case invalidNumeral:
					// JSON label "ErrInvalidNumeral" corresponds to
					// ErrSymbolOutOfRange in this package.
					want, label = fpe.ErrSymbolOutOfRange, "ErrSymbolOutOfRange"
				case v.Error == "ErrDomainTooSmall":
					if v1DomainAtLeastMillion(v.Radix, len(v.PT)) {
						t.Fatalf("expected ErrDomainTooSmall but radix^%d >= 1,000,000", len(v.PT))
					}
					want, label = fpe.ErrDomainTooSmall, "ErrDomainTooSmall"
				default:
					t.Fatalf("JSON error %q (ErrInvalidNumeral) but all numerals are within radix %d",
						v.Error, v.Radix)
				}
				sentinelCounts[label]++

				c, err := fpe.NewCipher(v.Radix, key)
				if err != nil {
					t.Fatalf("NewCipher(%d, key): %v", v.Radix, err)
				}
				gotEnc, errEnc := c.Encrypt(v.PT, tweak)
				if !errors.Is(errEnc, want) {
					t.Errorf("Encrypt(pt, tweak) error = %v, want errors.Is(_, %s)", errEnc, label)
				}
				if gotEnc != nil {
					t.Errorf("Encrypt(pt, tweak) result = %v, want nil on error", gotEnc)
				}
				// The same validation order applies to Decrypt, and pt is an
				// input of the same shape, so the sentinel must match too.
				gotDec, errDec := c.Decrypt(v.PT, tweak)
				if !errors.Is(errDec, want) {
					t.Errorf("Decrypt(pt, tweak) error = %v, want errors.Is(_, %s)", errDec, label)
				}
				if gotDec != nil {
					t.Errorf("Decrypt(pt, tweak) result = %v, want nil on error", gotDec)
				}
				if len(v.CT) > 0 {
					// Defensive: no error vector in the pinned JSON carries ct.
					if _, err := c.Decrypt(v.CT, tweak); !errors.Is(err, want) {
						t.Errorf("Decrypt(ct, tweak) error = %v, want errors.Is(_, %s)", err, label)
					}
				}

				// String API error check. The string layer reports unknown
				// symbols as ErrSymbolNotInAlphabet (rather than
				// ErrSymbolOutOfRange), so we compute the expected string-layer
				// sentinel from the validated input: derive pt_str from pt when
				// the vector does not carry one.
				if v.Alphabet != "" {
					input := v.PTStr
					if input == "" {
						mapped, err := v1EncodeUsingAlphabet(v.Alphabet, v.PT)
						if err == nil {
							input = mapped
						}
					}
					if input != "" {
						n := utf8.RuneCountInString(input)
						alphaRunes := []rune(v.Alphabet)
						inAlpha := make(map[rune]bool, len(alphaRunes))
						for _, r := range alphaRunes {
							inAlpha[r] = true
						}
						var wantStr error
						switch {
						case n < 2:
							wantStr = fpe.ErrInputTooShort
						case func() bool {
							for _, r := range input {
								if !inAlpha[r] {
									return true
								}
							}
							return false
						}():
							wantStr = fpe.ErrSymbolNotInAlphabet
						case !v1DomainAtLeastMillion(len(alphaRunes), n):
							wantStr = fpe.ErrDomainTooSmall
						default:
							t.Fatalf("error vector with alphabet produced string input %q that is not rejected", input)
						}
						sc, err := fpe.NewStringCipher(key, v.Alphabet)
						if err != nil {
							t.Fatalf("NewStringCipher: %v", err)
						}
						if _, err := sc.Encrypt(input, tweak); !errors.Is(err, wantStr) {
							t.Errorf("StringCipher.Encrypt(%q) error = %v, want %v", input, err, wantStr)
						}
						if _, err := sc.Decrypt(input, tweak); !errors.Is(err, wantStr) {
							t.Errorf("StringCipher.Decrypt(%q) error = %v, want %v", input, err, wantStr)
						}
					}
				}

			default:
				t.Fatalf("unknown expect value %q", v.Expect)
			}
		})
		executed++
	}

	if executed != 69 {
		t.Errorf("executed %d third-party vectors, want 69", executed)
	}
	wantExpect := map[string]int{"match": 60, "roundtrip": 3, "error": 6}
	if !maps.Equal(expectCounts, wantExpect) {
		t.Errorf("expect counts = %v, want %v", expectCounts, wantExpect)
	}
	wantSentinels := map[string]int{
		"ErrInputTooShort":    1,
		"ErrSymbolOutOfRange": 2,
		"ErrDomainTooSmall":   3,
	}
	if !maps.Equal(sentinelCounts, wantSentinels) {
		t.Errorf("error sentinel counts = %v, want %v", sentinelCounts, wantSentinels)
	}
	if !maps.Equal(commitCounts, v1ThirdPartyCommitCounts) {
		t.Errorf("per-source vector counts = %v, want %v", commitCounts, v1ThirdPartyCommitCounts)
	}
}
