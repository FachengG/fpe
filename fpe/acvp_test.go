package fpe_test

// acvp_test.go executes the NIST ACVP-AES-FF1 1.0 vector set vendored at
// testdata/acvp/internalProjection.json (750 cases in 30 test groups, 25 per
// group; AES-128/192/256 across radices 2, 4, 16, 32, 64, encrypt and
// decrypt directions).
//
// Source: usnistgov/ACVP-Server commit
// 975de31eb83d87039ec88934fdc47d8c312b892d (tag v1.1.0.43), path
// gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json, SHA-256
// 63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee,
// 245,988 bytes. See testdata/acvp/README.md.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"unicode/utf8"

	fpe "github.com/FachengG/fpe/fpe"
)

// The ACVP JSON schema is decoded strictly (unknown fields, wrong types, and
// missing required fields all fail the test). Pointers distinguish a missing
// field from a zero value; the group-level "tweakLen" is an array of
// {min,max,increment} objects, not a scalar, and is parsed as such.

type v1ACVPTop struct {
	VSID       *int          `json:"vsId"`
	Algorithm  *string       `json:"algorithm"`
	Revision   *string       `json:"revision"`
	IsSample   *bool         `json:"isSample"`
	TestGroups []v1ACVPGroup `json:"testGroups"`
}

type v1ACVPGroup struct {
	TGID      *int             `json:"tgId"`
	TestType  *string          `json:"testType"`
	Direction *string          `json:"direction"`
	KeyLen    *int             `json:"keyLen"`
	Alphabet  *string          `json:"alphabet"`
	Radix     *int             `json:"radix"`
	TweakLen  []v1ACVPTweakLen `json:"tweakLen"`
	Tests     []v1ACVPTest     `json:"tests"`
}

type v1ACVPTweakLen struct {
	Min       *int `json:"min"`
	Max       *int `json:"max"`
	Increment *int `json:"increment"`
}

type v1ACVPTest struct {
	TCID     *int    `json:"tcId"`
	Key      *string `json:"key"`
	Tweak    *string `json:"tweak"`
	TweakLen *int    `json:"tweakLen"`
	PT       *string `json:"pt"`
	CT       *string `json:"ct"`
}

// TestV1ACVPFF1Vectors verifies the pinned ACVP file and executes all 750
// cases with StringCipher, checking Encrypt(pt, tweak) == ct and
// Decrypt(ct, tweak) == pt regardless of the group direction.
func TestV1ACVPFF1Vectors(t *testing.T) {
	const (
		path     = "testdata/acvp/internalProjection.json"
		wantSHA  = "63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee"
		wantSize = 245988
	)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(data) != wantSize {
		t.Fatalf("%s: size %d bytes, want %d", path, len(data), wantSize)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != wantSHA {
		t.Fatalf("%s: SHA-256 %s, want %s", path, got, wantSHA)
	}

	var top v1ACVPTop
	if err := v1DecodeStrict(data, &top); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if got := v1ReqInt(t, top.VSID, "vsId"); got != 42 {
		t.Errorf("vsId = %d, want 42", got)
	}
	if got := v1ReqStr(t, top.Algorithm, "algorithm"); got != "ACVP-AES-FF1" {
		t.Errorf("algorithm = %q, want %q", got, "ACVP-AES-FF1")
	}
	if got := v1ReqStr(t, top.Revision, "revision"); got != "1.0" {
		t.Errorf("revision = %q, want %q", got, "1.0")
	}
	if top.IsSample == nil {
		t.Fatalf("missing required JSON field %q", "isSample")
	}
	if *top.IsSample {
		t.Errorf("isSample = true, want false")
	}
	if len(top.TestGroups) != 30 {
		t.Fatalf("got %d test groups, want 30", len(top.TestGroups))
	}

	var (
		executed      int
		encryptGroups int
		decryptGroups int
		keyLenGroups  = map[int]int{}
		radixGroups   = map[int]int{}
		tcIDs         = map[int]bool{}
	)

	for gi := range top.TestGroups {
		g := &top.TestGroups[gi]
		tgID := v1ReqInt(t, g.TGID, "tgId")
		if tgID != gi+1 {
			t.Errorf("testGroups[%d]: tgId = %d, want %d", gi, tgID, gi+1)
		}
		if got := v1ReqStr(t, g.TestType, "testType"); got != "AFT" {
			t.Errorf("tg%d: testType = %q, want %q", tgID, got, "AFT")
		}
		dir := v1ReqStr(t, g.Direction, "direction")
		switch dir {
		case "encrypt":
			encryptGroups++
		case "decrypt":
			decryptGroups++
		default:
			t.Errorf("tg%d: unknown direction %q", tgID, dir)
		}
		keyLen := v1ReqInt(t, g.KeyLen, "keyLen")
		switch keyLen {
		case 128, 192, 256:
		default:
			t.Errorf("tg%d: keyLen = %d bits, want 128/192/256", tgID, keyLen)
		}
		keyLenGroups[keyLen]++

		radix := v1ReqInt(t, g.Radix, "radix")
		switch radix {
		case 2, 4, 16, 32, 64:
		default:
			t.Errorf("tg%d: radix = %d, want one of 2, 4, 16, 32, 64", tgID, radix)
		}
		radixGroups[radix]++

		alphabet := v1ReqStr(t, g.Alphabet, "alphabet")
		if !utf8.ValidString(alphabet) {
			t.Errorf("tg%d: alphabet is not valid UTF-8", tgID)
		}
		alphaRunes := []rune(alphabet)
		if len(alphaRunes) != radix {
			t.Errorf("tg%d: alphabet has %d runes, want radix %d", tgID, len(alphaRunes), radix)
		}
		seenRune := make(map[rune]bool, len(alphaRunes))
		for _, r := range alphaRunes {
			if seenRune[r] {
				t.Errorf("tg%d: duplicate rune %q in alphabet", tgID, r)
			}
			seenRune[r] = true
		}

		// Group-level tweakLen is a schema domain array, not a scalar; parse
		// and validate it structurally (and against the pinned domain).
		if len(g.TweakLen) != 1 {
			t.Errorf("tg%d: tweakLen has %d domain entries, want 1", tgID, len(g.TweakLen))
		}
		for ti := range g.TweakLen {
			tw := &g.TweakLen[ti]
			minBits := v1ReqInt(t, tw.Min, "tweakLen.min")
			maxBits := v1ReqInt(t, tw.Max, "tweakLen.max")
			incBits := v1ReqInt(t, tw.Increment, "tweakLen.increment")
			if minBits != 0 || maxBits != 128 || incBits != 8 {
				t.Errorf("tg%d: tweakLen domain = {min:%d max:%d increment:%d}, want {0 128 8}",
					tgID, minBits, maxBits, incBits)
			}
		}

		if len(g.Tests) != 25 {
			t.Errorf("tg%d: %d tests, want 25", tgID, len(g.Tests))
		}

		t.Run(fmt.Sprintf("tg%d", tgID), func(t *testing.T) {
			for ti := range g.Tests {
				tc := &g.Tests[ti]
				tcID := v1ReqInt(t, tc.TCID, "tcId")
				if tcID < 1 || tcID > 750 {
					t.Errorf("tg%d: tcId = %d outside [1, 750]", tgID, tcID)
				}
				if tcIDs[tcID] {
					t.Errorf("duplicate tcId %d", tcID)
				}
				tcIDs[tcID] = true

				t.Run(fmt.Sprintf("tc%d", tcID), func(t *testing.T) {
					keyHex := v1ReqStr(t, tc.Key, "key")
					tweakHex := v1ReqStr(t, tc.Tweak, "tweak")
					wantTweakBits := v1ReqInt(t, tc.TweakLen, "tweakLen")
					pt := v1ReqStr(t, tc.PT, "pt")
					ct := v1ReqStr(t, tc.CT, "ct")

					keyBytes, err := hex.DecodeString(keyHex)
					if err != nil {
						t.Fatalf("invalid key hex: %v", err)
					}
					if len(keyBytes)*8 != keyLen {
						t.Errorf("key is %d bits, want keyLen %d", len(keyBytes)*8, keyLen)
					}
					tweakBytes, err := hex.DecodeString(tweakHex)
					if err != nil {
						t.Fatalf("invalid tweak hex: %v", err)
					}
					if len(tweakBytes)*8 != wantTweakBits {
						t.Errorf("tweak is %d bits, want tweakLen %d", len(tweakBytes)*8, wantTweakBits)
					}

					n := utf8.RuneCountInString(pt)
					if n != utf8.RuneCountInString(ct) {
						t.Fatalf("pt has %d runes, ct has %d", n, utf8.RuneCountInString(ct))
					}
					if n < 2 {
						t.Errorf("input has %d runes, must be at least 2", n)
					}
					if !v1DomainAtLeastMillion(radix, n) {
						t.Errorf("domain radix^n = %d^%d is below 1,000,000", radix, n)
					}
					for i, r := range pt {
						if !seenRune[r] {
							t.Errorf("pt rune %q at index %d is not in the group alphabet", r, i)
						}
					}
					for i, r := range ct {
						if !seenRune[r] {
							t.Errorf("ct rune %q at index %d is not in the group alphabet", r, i)
						}
					}

					sc, err := fpe.NewStringCipher(keyBytes, alphabet)
					if err != nil {
						t.Fatalf("NewStringCipher: %v", err)
					}

					// Call the group-direction operation first, then the
					// inverse; both directions must match the recorded pair.
					var gotEnc, gotDec string
					if dir == "encrypt" {
						gotEnc, err = sc.Encrypt(pt, tweakBytes)
						if err != nil {
							t.Fatalf("Encrypt: %v", err)
						}
						gotDec, err = sc.Decrypt(ct, tweakBytes)
						if err != nil {
							t.Fatalf("Decrypt: %v", err)
						}
					} else {
						gotDec, err = sc.Decrypt(ct, tweakBytes)
						if err != nil {
							t.Fatalf("Decrypt: %v", err)
						}
						gotEnc, err = sc.Encrypt(pt, tweakBytes)
						if err != nil {
							t.Fatalf("Encrypt: %v", err)
						}
					}
					if gotEnc != ct {
						t.Errorf("Encrypt(pt, tweak) = %q, want ct %q", gotEnc, ct)
					}
					if gotDec != pt {
						t.Errorf("Decrypt(ct, tweak) = %q, want pt %q", gotDec, pt)
					}
				})
				executed++
			}
		})
	}

	if executed != 750 {
		t.Errorf("executed %d ACVP cases, want 750", executed)
	}
	if len(tcIDs) != 750 {
		t.Errorf("saw %d unique tcIds, want 750", len(tcIDs))
	}
	for id := 1; id <= 750; id++ {
		if !tcIDs[id] {
			t.Errorf("missing tcId %d", id)
		}
	}
	if encryptGroups != 15 || decryptGroups != 15 {
		t.Errorf("groups: %d encrypt / %d decrypt, want 15 / 15", encryptGroups, decryptGroups)
	}
	for _, kl := range []int{128, 192, 256} {
		if keyLenGroups[kl] != 10 {
			t.Errorf("%d groups with keyLen %d, want 10", keyLenGroups[kl], kl)
		}
	}
	if len(keyLenGroups) != 3 {
		t.Errorf("saw %d distinct key lengths, want 3", len(keyLenGroups))
	}
	for _, r := range []int{2, 4, 16, 32, 64} {
		if radixGroups[r] != 6 {
			t.Errorf("%d groups with radix %d, want 6", radixGroups[r], r)
		}
	}
	if len(radixGroups) != 5 {
		t.Errorf("saw %d distinct radices, want 5", len(radixGroups))
	}
}
