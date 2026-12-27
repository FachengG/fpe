package fpe_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	fpe "github.com/FachengG/fpe/fpe"
)

// apiSentinels lists all eleven exported sentinel errors. Every error returned
// by the public API must wrap exactly one of them.
var apiSentinels = []error{
	fpe.ErrInvalidKeySize,
	fpe.ErrInvalidRadix,
	fpe.ErrInputTooShort,
	fpe.ErrInputTooLong,
	fpe.ErrDomainTooSmall,
	fpe.ErrSymbolOutOfRange,
	fpe.ErrSymbolNotInAlphabet,
	fpe.ErrInvalidAlphabet,
	fpe.ErrInvalidUTF8,
	fpe.ErrTweakTooLong,
	fpe.ErrUninitializedCipher,
}

// requireErr asserts that err is non-nil, matches want with errors.Is, and
// matches exactly one exported sentinel.
func requireErr(t *testing.T, err error, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want error matching %v", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("error %q does not match %v", err, want)
	}
	matches := 0
	for _, s := range apiSentinels {
		if errors.Is(err, s) {
			matches++
		}
	}
	if matches != 1 {
		t.Fatalf("error %q matches %d sentinels, want exactly 1", err, matches)
	}
}

// requireOK fails the test if err is non-nil.
func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// nistKey is the public NIST FF1 sample key (SP 800-38G Appendix D).
var nistKey = []byte{
	0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
	0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
}

func nistKeyCopy() []byte { return append([]byte(nil), nistKey...) }

// keyOfLen returns a deterministic key of length n with distinct bytes for
// the AES key lengths 16, 24, and 32.
func keyOfLen(n int) []byte {
	k := make([]byte, n)
	for i := range k {
		k[i] = byte(0x10 + 7*i)
	}
	return k
}

// detRNG is a deterministic splitmix64 generator so test inputs are stable
// across runs and Go versions.
type detRNG struct{ state uint64 }

func newDetRNG(seed uint64) *detRNG { return &detRNG{state: seed} }

func (r *detRNG) next() uint64 {
	r.state += 0x9e3779b97f4a7c15
	z := r.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (r *detRNG) intn(n int) int { return int(r.next() % uint64(n)) }

func (r *detRNG) numerals(radix, n int) []uint16 {
	out := make([]uint16, n)
	for i := range out {
		out[i] = uint16(r.next() % uint64(radix))
	}
	return out
}

func (r *detRNG) bytes(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(r.next())
	}
	return out
}

func (r *detRNG) chars(runes []rune, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteRune(runes[r.intn(len(runes))])
	}
	return b.String()
}

// largeAlphabet returns n distinct valid Unicode runes, starting above
// U+00FF and skipping the surrogate range and U+FFFD.
func largeAlphabet(n int) string {
	var b strings.Builder
	b.Grow(n * 2)
	count := 0
	for r := rune(0x100); count < n && r <= utf8.MaxRune; r++ {
		if (r >= 0xD800 && r <= 0xDFFF) || r == utf8.RuneError {
			continue
		}
		b.WriteRune(r)
		count++
	}
	if count != n {
		panic(fmt.Sprintf("test helper: could only build %d of %d runes", count, n))
	}
	return b.String()
}

// encodeDigits maps numerals to runes using alphabet order.
func encodeDigits(alphabet string, nums []uint16) string {
	rs := []rune(alphabet)
	var b strings.Builder
	for _, d := range nums {
		b.WriteRune(rs[int(d)])
	}
	return b.String()
}

func reverseRunes(s string) string {
	rs := []rune(s)
	for i, j := 0, len(rs)-1; i < j; i, j = i+1, j-1 {
		rs[i], rs[j] = rs[j], rs[i]
	}
	return string(rs)
}

func u16ToBytes(nums []uint16) []byte {
	out := make([]byte, len(nums))
	for i, d := range nums {
		out[i] = byte(d)
	}
	return out
}

// greekAlphabet is 10 distinct two-byte UTF-8 runes.
const greekAlphabet = "αβγδεζηθικ"

// mixedAlphabet is 8 distinct runes with UTF-8 lengths 1..4.
const mixedAlphabet = "aé中😀bß日🚀"

// multibyteAlphabet is 10 distinct runes, each 2-4 bytes in UTF-8.
const multibyteAlphabet = "é中😀ß日🚀αωλЖ"

func TestAPINewCipher(t *testing.T) {
	// Valid radices with valid key lengths.
	for _, radix := range []int{2, 10, 65536} {
		for _, kl := range []int{16, 24, 32} {
			c, err := fpe.NewCipher(radix, keyOfLen(kl))
			if err != nil {
				t.Errorf("NewCipher(%d, key[%d]) error = %v", radix, kl, err)
			}
			if c == nil {
				t.Errorf("NewCipher(%d, key[%d]) returned nil cipher", radix, kl)
			}
		}
	}

	// Invalid radices, with valid keys.
	for _, radix := range []int{-1, 0, 1, 65537} {
		for _, kl := range []int{16, 24, 32} {
			c, err := fpe.NewCipher(radix, keyOfLen(kl))
			requireErr(t, err, fpe.ErrInvalidRadix)
			if c != nil {
				t.Errorf("NewCipher(%d, key[%d]) returned non-nil cipher on error", radix, kl)
			}
		}
	}

	// Invalid key lengths, including nil and empty, with valid radices.
	badKeys := []struct {
		name string
		key  []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
	}
	for _, n := range []int{1, 15, 17, 23, 25, 31, 33, 64} {
		badKeys = append(badKeys, struct {
			name string
			key  []byte
		}{fmt.Sprintf("len%d", n), make([]byte, n)})
	}
	for _, tc := range badKeys {
		for _, radix := range []int{2, 10, 65536} {
			c, err := fpe.NewCipher(radix, tc.key)
			requireErr(t, err, fpe.ErrInvalidKeySize)
			if c != nil {
				t.Errorf("NewCipher(%d, %s) returned non-nil cipher on error", radix, tc.name)
			}
		}
	}

	// A valid key with an invalid radix reports the radix error.
	for _, radix := range []int{-1, 0, 1, 65537} {
		c, err := fpe.NewCipher(radix, keyOfLen(16))
		requireErr(t, err, fpe.ErrInvalidRadix)
		if c != nil {
			t.Errorf("NewCipher(%d, valid key) returned non-nil cipher on error", radix)
		}
	}

	// The key is validated before the radix: when both are invalid the key
	// sentinel wins (docs/API.md §5.1 "key first, then radix").
	badKeySamples := [][]byte{nil, {}, make([]byte, 15), make([]byte, 33)}
	for _, radix := range []int{-1, 0, 1, 65537} {
		for _, badKey := range badKeySamples {
			c, err := fpe.NewCipher(radix, badKey)
			requireErr(t, err, fpe.ErrInvalidKeySize)
			if c != nil {
				t.Errorf("NewCipher(%d, key len %d) returned non-nil cipher on error", radix, len(badKey))
			}
		}
	}
}

func TestAPIConstructorsDoNotRetainKey(t *testing.T) {
	orig := nistKeyCopy()

	// Cipher.
	key := nistKeyCopy()
	c1, err := fpe.NewCipher(10, key)
	requireOK(t, err)
	for i := range key {
		key[i] = 0xAA
	}
	c2, err := fpe.NewCipher(10, orig)
	requireOK(t, err)
	in := []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9, 0}
	ct1, err := c1.Encrypt(in, nil)
	requireOK(t, err)
	ct2, err := c2.Encrypt(in, nil)
	requireOK(t, err)
	if !slices.Equal(ct1, ct2) {
		t.Error("Cipher retained or was affected by mutation of the caller's key slice")
	}

	// StringCipher.
	key = nistKeyCopy()
	sc1, err := fpe.NewStringCipher(key, "0123456789")
	requireOK(t, err)
	for i := range key {
		key[i] = 0x55
	}
	sc2, err := fpe.NewStringCipher(orig, "0123456789")
	requireOK(t, err)
	cts1, err := sc1.Encrypt("123456", nil)
	requireOK(t, err)
	cts2, err := sc2.Encrypt("123456", nil)
	requireOK(t, err)
	if cts1 != cts2 {
		t.Error("StringCipher retained or was affected by mutation of the caller's key slice")
	}

	// ByteCipher.
	key = nistKeyCopy()
	bc1, err := fpe.NewByteCipher(key)
	requireOK(t, err)
	for i := range key {
		key[i] = 0x55
	}
	bc2, err := fpe.NewByteCipher(orig)
	requireOK(t, err)
	ctb1, err := bc1.Encrypt([]byte{0, 1, 2, 3, 4}, nil)
	requireOK(t, err)
	ctb2, err := bc2.Encrypt([]byte{0, 1, 2, 3, 4}, nil)
	requireOK(t, err)
	if !bytes.Equal(ctb1, ctb2) {
		t.Error("ByteCipher retained or was affected by mutation of the caller's key slice")
	}
}

func TestAPINewStringCipher(t *testing.T) {
	key := nistKeyCopy()

	// Key is validated before the alphabet.
	for _, badKey := range [][]byte{nil, {}, make([]byte, 15), make([]byte, 17), make([]byte, 33)} {
		c, err := fpe.NewStringCipher(badKey, "\xff")
		requireErr(t, err, fpe.ErrInvalidKeySize)
		if c != nil {
			t.Errorf("NewStringCipher(bad key, invalid alphabet) returned non-nil cipher")
		}
	}

	// Valid alphabets: 2 runes, ASCII, Unicode, and 65536 distinct runes.
	large := largeAlphabet(65536)
	if got := utf8.RuneCountInString(large); got != 65536 {
		t.Fatalf("test setup: large alphabet has %d runes, want 65536", got)
	}
	validAlphabets := []struct {
		name     string
		alphabet string
	}{
		{"two-ascii", "01"},
		{"two-unicode", "αβ"},
		{"digits", "0123456789"},
		{"greek", greekAlphabet},
		{"mixed", mixedAlphabet},
		{"multibyte", multibyteAlphabet},
		{"65536", large},
		{"combining", "e\u0301"}, // two runes; no normalization to one
	}
	for _, tc := range validAlphabets {
		for _, kl := range []int{16, 24, 32} {
			c, err := fpe.NewStringCipher(keyOfLen(kl), tc.alphabet)
			if err != nil {
				t.Errorf("NewStringCipher(key[%d], %s) error = %v", kl, tc.name, err)
			}
			if c == nil {
				t.Errorf("NewStringCipher(key[%d], %s) returned nil cipher", kl, tc.name)
			}
		}
	}

	invalidAlphabets := []struct {
		name     string
		alphabet string
	}{
		{"empty", ""},
		{"one-ascii", "0"},
		{"one-unicode", "α"},
		{"one-composed", "\u00e9"}, // single rune; must not be decomposed
		{"dup-ascii", "00"},
		{"dup-mixed", "012340"},
		{"dup-unicode", "αβα"},
		{"invalid-utf8-ff", "\xff\xfe"},
		{"invalid-utf8-tail", "0123456789\xff"},
		{"invalid-utf8-cont", "0123456789\x80\x80"},
		{"invalid-utf8-truncated", "0123456789\xc3"},
		{"invalid-utf8-surrogate", "0123456789\xed\xa0\x80"},
		{"invalid-utf8-overlong", "0123456789\xc0\xaf"},
	}
	for _, tc := range invalidAlphabets {
		c, err := fpe.NewStringCipher(key, tc.alphabet)
		requireErr(t, err, fpe.ErrInvalidAlphabet)
		if c != nil {
			t.Errorf("NewStringCipher(key, %s) returned non-nil cipher on error", tc.name)
		}
	}

	// 65537 distinct runes are rejected.
	c, err := fpe.NewStringCipher(key, largeAlphabet(65537))
	requireErr(t, err, fpe.ErrInvalidAlphabet)
	if c != nil {
		t.Error("NewStringCipher with 65537-rune alphabet returned non-nil cipher")
	}

	// A duplicate in the final rune of a larger alphabet is rejected.
	dupTail := largeAlphabet(100)
	dupTail += string([]rune(dupTail)[0])
	c, err = fpe.NewStringCipher(key, dupTail)
	requireErr(t, err, fpe.ErrInvalidAlphabet)
	if c != nil {
		t.Error("NewStringCipher with duplicate final rune returned non-nil cipher")
	}
}

func TestAPINewByteCipher(t *testing.T) {
	for _, kl := range []int{16, 24, 32} {
		c, err := fpe.NewByteCipher(keyOfLen(kl))
		if err != nil {
			t.Errorf("NewByteCipher(key[%d]) error = %v", kl, err)
		}
		if c == nil {
			t.Errorf("NewByteCipher(key[%d]) returned nil cipher", kl)
		}
	}

	badKeys := []struct {
		name string
		key  []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
	}
	for _, n := range []int{1, 15, 17, 23, 25, 31, 33, 64} {
		badKeys = append(badKeys, struct {
			name string
			key  []byte
		}{fmt.Sprintf("len%d", n), make([]byte, n)})
	}
	for _, tc := range badKeys {
		c, err := fpe.NewByteCipher(tc.key)
		requireErr(t, err, fpe.ErrInvalidKeySize)
		if c != nil {
			t.Errorf("NewByteCipher(%s) returned non-nil cipher on error", tc.name)
		}
	}
}

func TestAPIUninitializedCiphers(t *testing.T) {
	var zeroCipher fpe.Cipher
	var zeroString fpe.StringCipher
	var zeroByte fpe.ByteCipher

	// Cipher: nil receiver and zero value. Step 1 precedes length errors, so
	// nil/short inputs are also used.
	cipherReceivers := []struct {
		name string
		c    *fpe.Cipher
	}{
		{"nil", nil},
		{"zero-value", &zeroCipher},
		{"zero-value-literal", &fpe.Cipher{}},
	}
	for _, r := range cipherReceivers {
		for _, op := range []string{"Encrypt", "Decrypt"} {
			for _, in := range [][]uint16{{0, 1, 2, 3, 4, 5}, nil, {1}} {
				var out []uint16
				var err error
				if op == "Encrypt" {
					out, err = r.c.Encrypt(in, []byte("tweak"))
				} else {
					out, err = r.c.Decrypt(in, []byte("tweak"))
				}
				requireErr(t, err, fpe.ErrUninitializedCipher)
				if out != nil {
					t.Errorf("%s.%s(%v) returned non-nil output on error", r.name, op, in)
				}
			}
		}
	}

	// StringCipher: nil receiver and zero value.
	stringReceivers := []struct {
		name string
		c    *fpe.StringCipher
	}{
		{"nil", nil},
		{"zero-value", &zeroString},
		{"zero-value-literal", &fpe.StringCipher{}},
	}
	for _, r := range stringReceivers {
		for _, op := range []string{"Encrypt", "Decrypt"} {
			for _, in := range []string{"123456", "", "1"} {
				var out string
				var err error
				if op == "Encrypt" {
					out, err = r.c.Encrypt(in, []byte("tweak"))
				} else {
					out, err = r.c.Decrypt(in, []byte("tweak"))
				}
				requireErr(t, err, fpe.ErrUninitializedCipher)
				if out != "" {
					t.Errorf("%s.%s(%q) returned %q on error, want empty string", r.name, op, in, out)
				}
			}
		}
	}

	// ByteCipher: nil receiver and zero value.
	byteReceivers := []struct {
		name string
		c    *fpe.ByteCipher
	}{
		{"nil", nil},
		{"zero-value", &zeroByte},
		{"zero-value-literal", &fpe.ByteCipher{}},
	}
	for _, r := range byteReceivers {
		for _, op := range []string{"Encrypt", "Decrypt"} {
			for _, in := range [][]byte{{0, 1, 2, 3, 4, 5}, nil, {1}} {
				var out []byte
				var err error
				if op == "Encrypt" {
					out, err = r.c.Encrypt(in, []byte("tweak"))
				} else {
					out, err = r.c.Decrypt(in, []byte("tweak"))
				}
				requireErr(t, err, fpe.ErrUninitializedCipher)
				if out != nil {
					t.Errorf("%s.%s(%v) returned non-nil output on error", r.name, op, in)
				}
			}
		}
	}
}

func TestAPICipherValidationOrder(t *testing.T) {
	c, err := fpe.NewCipher(10, nistKeyCopy())
	requireOK(t, err)

	cases := []struct {
		name string
		in   []uint16
		want error
	}{
		{"nil", nil, fpe.ErrInputTooShort},
		{"empty", []uint16{}, fpe.ErrInputTooShort},
		{"len1", []uint16{5}, fpe.ErrInputTooShort},
		{"len2-valid", []uint16{1, 2}, fpe.ErrDomainTooSmall},
		{"len5-valid", []uint16{0, 1, 2, 3, 4}, fpe.ErrDomainTooSmall},
		{"len2-invalid-symbol", []uint16{0, 99}, fpe.ErrSymbolOutOfRange},
		{"len5-invalid-symbol", []uint16{1, 2, 3, 4, 10}, fpe.ErrSymbolOutOfRange},
		{"len6-invalid-index0", []uint16{10, 1, 2, 3, 4, 5}, fpe.ErrSymbolOutOfRange},
		{"len6-invalid-index4", []uint16{0, 1, 2, 3, 10, 5}, fpe.ErrSymbolOutOfRange},
		{"len6-symbol-65535", []uint16{0, 1, 2, 3, 4, 65535}, fpe.ErrSymbolOutOfRange},
		{"len6-valid", []uint16{0, 1, 2, 3, 4, 5}, nil},
	}
	for _, tc := range cases {
		for _, op := range []string{"Encrypt", "Decrypt"} {
			var out []uint16
			var err error
			if op == "Encrypt" {
				out, err = c.Encrypt(tc.in, []byte("validation"))
			} else {
				out, err = c.Decrypt(tc.in, []byte("validation"))
			}
			if tc.want == nil {
				if err != nil {
					t.Errorf("%s(%s): unexpected error %v", op, tc.name, err)
					continue
				}
				if len(out) != 6 {
					t.Errorf("%s(%s): output length = %d, want 6", op, tc.name, len(out))
				}
				continue
			}
			requireErr(t, err, tc.want)
			if out != nil {
				t.Errorf("%s(%s): output = %v, want nil on error", op, tc.name, out)
			}
		}
	}

	// The offending symbol index is reported, and the first one wins.
	_, err = c.Encrypt([]uint16{0, 1, 2, 3, 10, 5}, nil)
	requireErr(t, err, fpe.ErrSymbolOutOfRange)
	if !strings.Contains(err.Error(), "4") {
		t.Errorf("ErrSymbolOutOfRange message %q does not mention offending index 4", err)
	}
	_, err = c.Encrypt([]uint16{10, 1, 2, 3, 4, 5}, nil)
	requireErr(t, err, fpe.ErrSymbolOutOfRange)
	if !strings.Contains(err.Error(), "0") {
		t.Errorf("ErrSymbolOutOfRange message %q does not mention offending index 0", err)
	}
	_, err = c.Encrypt([]uint16{0, 1, 2, 10, 10, 10}, nil)
	requireErr(t, err, fpe.ErrSymbolOutOfRange)
	if !strings.Contains(err.Error(), "3") {
		t.Errorf("ErrSymbolOutOfRange message %q does not mention first offending index 3", err)
	}

	// Tweak lengths 0, 1, 100, and 1000 are accepted.
	in6 := []uint16{0, 1, 2, 3, 4, 5}
	for _, tl := range []int{0, 1, 100, 1000} {
		tw := make([]byte, tl)
		for i := range tw {
			tw[i] = byte(i*31 + 7)
		}
		twCopy := append([]byte(nil), tw...)
		ct, err := c.Encrypt(in6, tw)
		if err != nil {
			t.Errorf("Encrypt with tweak len %d: %v", tl, err)
			continue
		}
		if len(ct) != len(in6) {
			t.Errorf("Encrypt with tweak len %d: ciphertext length %d, want %d", tl, len(ct), len(in6))
		}
		if !bytes.Equal(tw, twCopy) {
			t.Errorf("Encrypt with tweak len %d mutated tweak", tl)
		}
		pt, err := c.Decrypt(ct, tw)
		if err != nil || !slices.Equal(pt, in6) {
			t.Errorf("Decrypt with tweak len %d: pt=%v err=%v", tl, pt, err)
		}
	}

	// nil and empty tweaks are equivalent.
	ctNil, err := c.Encrypt(in6, nil)
	requireOK(t, err)
	ctEmpty, err := c.Encrypt(in6, []byte{})
	requireOK(t, err)
	if !slices.Equal(ctNil, ctEmpty) {
		t.Error("nil and empty tweaks produced different ciphertexts")
	}
	ptNil, err := c.Decrypt(ctNil, nil)
	requireOK(t, err)
	ptEmpty, err := c.Decrypt(ctNil, []byte{})
	requireOK(t, err)
	if !slices.Equal(ptNil, in6) || !slices.Equal(ptEmpty, in6) {
		t.Error("nil and empty tweaks produced different decryptions")
	}

	// ErrInputTooLong (n >= 2^32 symbols) and ErrTweakTooLong (tweak length
	// >= 2^32 bytes) would require gigabyte-scale slices to trigger through
	// the public API, so they are intentionally not allocated or tested here.
}

func TestAPICipherDomainBoundaries(t *testing.T) {
	key := nistKeyCopy()
	// Strict minimum n with radix^n >= 1,000,000 (SP 800-38G Rev.1 2PD).
	cases := []struct {
		radix  int
		minLen int
	}{
		{2, 20}, {3, 13}, {8, 7}, {10, 6}, {16, 5}, {26, 5},
		{36, 4}, {62, 4}, {256, 3}, {1000, 2}, {65536, 2},
	}
	for _, tc := range cases {
		c, err := fpe.NewCipher(tc.radix, key)
		requireOK(t, err)

		in := make([]uint16, tc.minLen) // all zero numerals are valid
		ct, err := c.Encrypt(in, nil)
		if err != nil {
			t.Errorf("radix %d len %d: unexpected error %v", tc.radix, tc.minLen, err)
			continue
		}
		if len(ct) != tc.minLen {
			t.Errorf("radix %d len %d: ciphertext length = %d", tc.radix, tc.minLen, len(ct))
		}
		pt, err := c.Decrypt(ct, nil)
		if err != nil || !slices.Equal(pt, in) {
			t.Errorf("radix %d len %d: round-trip failed (err=%v)", tc.radix, tc.minLen, err)
		}

		// One symbol shorter is rejected. For radix 65536 the shorter length
		// is 1, which fails the length check before the domain check.
		short := make([]uint16, tc.minLen-1)
		_, err = c.Encrypt(short, nil)
		want := fpe.ErrDomainTooSmall
		if tc.minLen-1 < 2 {
			want = fpe.ErrInputTooShort
		}
		requireErr(t, err, want)
	}
}

func TestAPIStringCipherValidationOrder(t *testing.T) {
	c, err := fpe.NewStringCipher(nistKeyCopy(), "0123456789")
	requireOK(t, err)

	cases := []struct {
		name string
		in   string
		want error
	}{
		{"empty", "", fpe.ErrInputTooShort},
		{"len1", "1", fpe.ErrInputTooShort},
		{"len1-invalid-rune", "a", fpe.ErrInputTooShort},
		{"len2-invalid-rune", "ab", fpe.ErrSymbolNotInAlphabet},
		{"len5-valid", "12345", fpe.ErrDomainTooSmall},
		{"len5-invalid-rune", "12a45", fpe.ErrSymbolNotInAlphabet},
		{"len6-invalid-rune", "12a456", fpe.ErrSymbolNotInAlphabet},
		{"len6-valid", "123456", nil},
		{"invalid-utf8-short", "\xff", fpe.ErrInputTooShort},
		{"invalid-utf8-len6", "\xff\xff\xff\xff\xff\xff", fpe.ErrInvalidUTF8},
		{"invalid-utf8-tail", "12345\xff", fpe.ErrInvalidUTF8},
		// Whole-input UTF-8 validation precedes alphabet membership.
		{"invalid-utf8-before-membership", "12a4\xff6", fpe.ErrInvalidUTF8},
	}
	for _, tc := range cases {
		for _, op := range []string{"Encrypt", "Decrypt"} {
			var out string
			var err error
			if op == "Encrypt" {
				out, err = c.Encrypt(tc.in, nil)
			} else {
				out, err = c.Decrypt(tc.in, nil)
			}
			if tc.want == nil {
				if err != nil {
					t.Errorf("%s(%s): unexpected error %v", op, tc.name, err)
					continue
				}
				if got := utf8.RuneCountInString(out); got != 6 {
					t.Errorf("%s(%s): output rune count = %d, want 6", op, tc.name, got)
				}
				continue
			}
			requireErr(t, err, tc.want)
			if out != "" {
				t.Errorf("%s(%s): output = %q, want empty string on error", op, tc.name, out)
			}
		}
	}

	// The offending rune index is reported.
	_, err = c.Encrypt("1234a6", nil)
	requireErr(t, err, fpe.ErrSymbolNotInAlphabet)
	if !strings.Contains(err.Error(), "4") {
		t.Errorf("ErrSymbolNotInAlphabet message %q does not mention offending rune index 4", err)
	}

	// Tweak lengths 0, 1, 100, and 1000 are accepted.
	in := "123456"
	for _, tl := range []int{0, 1, 100, 1000} {
		tw := make([]byte, tl)
		for i := range tw {
			tw[i] = byte(i*17 + 3)
		}
		twCopy := append([]byte(nil), tw...)
		ct, err := c.Encrypt(in, tw)
		if err != nil {
			t.Errorf("Encrypt with tweak len %d: %v", tl, err)
			continue
		}
		if got := utf8.RuneCountInString(ct); got != len(in) {
			t.Errorf("Encrypt with tweak len %d: ciphertext rune count %d, want %d", tl, got, len(in))
		}
		if !bytes.Equal(tw, twCopy) {
			t.Errorf("Encrypt with tweak len %d mutated tweak", tl)
		}
		pt, err := c.Decrypt(ct, tw)
		if err != nil || pt != in {
			t.Errorf("Decrypt with tweak len %d: pt=%q err=%v", tl, pt, err)
		}
	}

	// nil and empty tweaks are equivalent.
	ctNil, err := c.Encrypt(in, nil)
	requireOK(t, err)
	ctEmpty, err := c.Encrypt(in, []byte{})
	requireOK(t, err)
	if ctNil != ctEmpty {
		t.Error("nil and empty tweaks produced different ciphertexts")
	}
	ptNil, err := c.Decrypt(ctNil, nil)
	requireOK(t, err)
	ptEmpty, err := c.Decrypt(ctNil, []byte{})
	requireOK(t, err)
	if ptNil != in || ptEmpty != in {
		t.Error("nil and empty tweaks produced different decryptions")
	}

	// Radix 2 domain boundary: 2^19 < 1,000,000 <= 2^20.
	c2, err := fpe.NewStringCipher(nistKeyCopy(), "01")
	requireOK(t, err)
	_, err = c2.Encrypt(strings.Repeat("01", 9)+"0", nil) // 19 runes
	requireErr(t, err, fpe.ErrDomainTooSmall)
	ct20, err := c2.Encrypt(strings.Repeat("01", 10), nil) // 20 runes
	requireOK(t, err)
	if got := utf8.RuneCountInString(ct20); got != 20 {
		t.Errorf("radix-2 Encrypt output rune count = %d, want 20", got)
	}
}

func TestAPIByteCipherValidationOrder(t *testing.T) {
	c, err := fpe.NewByteCipher(nistKeyCopy())
	requireOK(t, err)

	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"nil", nil, fpe.ErrInputTooShort},
		{"empty", []byte{}, fpe.ErrInputTooShort},
		{"len1", []byte{0x00}, fpe.ErrInputTooShort},
		{"len2", []byte{0x00, 0xFF}, fpe.ErrDomainTooSmall},
		{"len3", []byte{0x00, 0x7F, 0xFF}, nil},
		{"len3-high", []byte{0xFF, 0x80, 0xFF}, nil},
	}
	for _, tc := range cases {
		for _, op := range []string{"Encrypt", "Decrypt"} {
			var out []byte
			var err error
			if op == "Encrypt" {
				out, err = c.Encrypt(tc.in, nil)
			} else {
				out, err = c.Decrypt(tc.in, nil)
			}
			if tc.want == nil {
				if err != nil {
					t.Errorf("%s(%s): unexpected error %v", op, tc.name, err)
					continue
				}
				if len(out) != len(tc.in) {
					t.Errorf("%s(%s): output length = %d, want %d", op, tc.name, len(out), len(tc.in))
				}
				continue
			}
			requireErr(t, err, tc.want)
			if out != nil {
				t.Errorf("%s(%s): output = %v, want nil on error", op, tc.name, out)
			}
		}
	}

	// Tweak lengths 0, 1, 100, and 1000 are accepted.
	in := []byte{0x00, 0x01, 0xFE, 0xFF, 0x80, 0x00}
	for _, tl := range []int{0, 1, 100, 1000} {
		tw := make([]byte, tl)
		for i := range tw {
			tw[i] = byte(i*13 + 5)
		}
		twCopy := append([]byte(nil), tw...)
		ct, err := c.Encrypt(in, tw)
		if err != nil {
			t.Errorf("Encrypt with tweak len %d: %v", tl, err)
			continue
		}
		if len(ct) != len(in) {
			t.Errorf("Encrypt with tweak len %d: ciphertext length %d, want %d", tl, len(ct), len(in))
		}
		if !bytes.Equal(tw, twCopy) {
			t.Errorf("Encrypt with tweak len %d mutated tweak", tl)
		}
		pt, err := c.Decrypt(ct, tw)
		if err != nil || !bytes.Equal(pt, in) {
			t.Errorf("Decrypt with tweak len %d: pt=%x err=%v", tl, pt, err)
		}
	}

	// nil and empty tweaks are equivalent.
	ctNil, err := c.Encrypt(in, nil)
	requireOK(t, err)
	ctEmpty, err := c.Encrypt(in, []byte{})
	requireOK(t, err)
	if !bytes.Equal(ctNil, ctEmpty) {
		t.Error("nil and empty tweaks produced different ciphertexts")
	}
	ptNil, err := c.Decrypt(ctNil, nil)
	requireOK(t, err)
	ptEmpty, err := c.Decrypt(ctNil, []byte{})
	requireOK(t, err)
	if !bytes.Equal(ptNil, in) || !bytes.Equal(ptEmpty, in) {
		t.Error("nil and empty tweaks produced different decryptions")
	}
}

func TestAPIRoundTripsCipher(t *testing.T) {
	key := nistKeyCopy()
	rng := newDetRNG(0xC1F3)
	cases := []struct {
		radix int
		n     int
	}{
		{2, 20},
		{10, 6},
		{36, 4},
		{256, 3},
		{65536, 2},
		{10, 32},
	}
	tweaks := [][]byte{
		nil,
		{},
		[]byte("tweak"),
		bytes.Repeat([]byte{0x5A}, 64),
	}
	for _, tc := range cases {
		c, err := fpe.NewCipher(tc.radix, key)
		requireOK(t, err)
		for ti, tw := range tweaks {
			in := rng.numerals(tc.radix, tc.n)
			if ti == 0 {
				// Leading zeros must survive the round trip.
				in[0] = 0
				in[1] = 0
			}
			inCopy := append([]uint16(nil), in...)
			twCopy := append([]byte(nil), tw...)
			ct, err := c.Encrypt(in, tw)
			if err != nil {
				t.Errorf("radix %d n %d tweak#%d: Encrypt error: %v", tc.radix, tc.n, ti, err)
				continue
			}
			if len(ct) != tc.n {
				t.Errorf("radix %d n %d tweak#%d: ciphertext length = %d, want %d", tc.radix, tc.n, ti, len(ct), tc.n)
			}
			if !slices.Equal(in, inCopy) {
				t.Errorf("radix %d n %d tweak#%d: Encrypt mutated input", tc.radix, tc.n, ti)
			}
			if !bytes.Equal(tw, twCopy) {
				t.Errorf("radix %d n %d tweak#%d: Encrypt mutated tweak", tc.radix, tc.n, ti)
			}
			pt, err := c.Decrypt(ct, tw)
			if err != nil {
				t.Errorf("radix %d n %d tweak#%d: Decrypt error: %v", tc.radix, tc.n, ti, err)
				continue
			}
			if !slices.Equal(pt, inCopy) {
				t.Errorf("radix %d n %d tweak#%d: round-trip mismatch", tc.radix, tc.n, ti)
			}
			if !slices.Equal(pt, inCopy) {
				continue
			}
			ct2, err := c.Encrypt(in, tw)
			if err != nil || !slices.Equal(ct2, ct) {
				t.Errorf("radix %d n %d tweak#%d: Encrypt not deterministic (err=%v)", tc.radix, tc.n, ti, err)
			}
		}
	}

	// A typical sample does not map to itself.
	c10, err := fpe.NewCipher(10, key)
	requireOK(t, err)
	sample := []uint16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	ct, err := c10.Encrypt(sample, nil)
	requireOK(t, err)
	if slices.Equal(ct, sample) {
		t.Error("Cipher output equals input for the NIST sample plaintext")
	}
}

func TestAPIRoundTripsString(t *testing.T) {
	key := nistKeyCopy()
	rng := newDetRNG(0x5721)
	alphabets := []struct {
		name     string
		alphabet string
		n        int
	}{
		{"digits", "0123456789", 6},
		{"digits-long", "0123456789", 20},
		{"lower36", "0123456789abcdefghijklmnopqrstuvwxyz", 4},
		{"greek", greekAlphabet, 6},
		{"mixed", mixedAlphabet, 8},
		{"multibyte", multibyteAlphabet, 6},
	}
	tweaks := [][]byte{
		nil,
		{},
		[]byte("tweak"),
		bytes.Repeat([]byte{0xA5}, 64),
	}
	for _, tc := range alphabets {
		rs := []rune(tc.alphabet)
		member := make(map[rune]bool, len(rs))
		for _, r := range rs {
			member[r] = true
		}
		sc, err := fpe.NewStringCipher(key, tc.alphabet)
		requireOK(t, err)
		for ti, tw := range tweaks {
			in := rng.chars(rs, tc.n)
			if ti == 0 {
				// Exercise leading zero-alphabet symbols.
				ir := []rune(in)
				ir[0] = rs[0]
				ir[1] = rs[0]
				in = string(ir)
			}
			if got := utf8.RuneCountInString(in); got != tc.n {
				t.Fatalf("test setup: input has %d runes, want %d", got, tc.n)
			}
			twCopy := append([]byte(nil), tw...)
			ct, err := sc.Encrypt(in, tw)
			if err != nil {
				t.Errorf("%s tweak#%d: Encrypt error: %v", tc.name, ti, err)
				continue
			}
			if got := utf8.RuneCountInString(ct); got != tc.n {
				t.Errorf("%s tweak#%d: ciphertext rune count = %d, want %d", tc.name, ti, got, tc.n)
			}
			if !utf8.ValidString(ct) {
				t.Errorf("%s tweak#%d: ciphertext is not valid UTF-8", tc.name, ti)
			}
			for _, r := range ct {
				if !member[r] {
					t.Errorf("%s tweak#%d: ciphertext contains rune %q outside alphabet", tc.name, ti, r)
					break
				}
			}
			if !bytes.Equal(tw, twCopy) {
				t.Errorf("%s tweak#%d: Encrypt mutated tweak", tc.name, ti)
			}
			pt, err := sc.Decrypt(ct, tw)
			if err != nil {
				t.Errorf("%s tweak#%d: Decrypt error: %v", tc.name, ti, err)
				continue
			}
			if pt != in {
				t.Errorf("%s tweak#%d: round-trip mismatch: got %q, want %q", tc.name, ti, pt, in)
			}
			ct2, err := sc.Encrypt(in, tw)
			if err != nil || ct2 != ct {
				t.Errorf("%s tweak#%d: Encrypt not deterministic (err=%v)", tc.name, ti, err)
			}
		}
	}
}

// TestAPIUnicodeByteLengthMayDiffer checks that StringCipher length is the
// rune count, not the UTF-8 byte length.
func TestAPIUnicodeByteLengthMayDiffer(t *testing.T) {
	sc, err := fpe.NewStringCipher(nistKeyCopy(), multibyteAlphabet)
	requireOK(t, err)
	in := "😀🚀😀🚀😀🚀" // 6 runes, 24 UTF-8 bytes
	if utf8.RuneCountInString(in) != 6 || len(in) != 24 {
		t.Fatalf("test setup: runes=%d bytes=%d", utf8.RuneCountInString(in), len(in))
	}
	ct, err := sc.Encrypt(in, nil)
	requireOK(t, err)
	if got := utf8.RuneCountInString(ct); got != 6 {
		t.Errorf("ciphertext rune count = %d, want 6", got)
	}
	if !utf8.ValidString(ct) {
		t.Error("ciphertext is not valid UTF-8")
	}
	pt, err := sc.Decrypt(ct, nil)
	requireOK(t, err)
	if pt != in {
		t.Errorf("round-trip mismatch: got %q, want %q", pt, in)
	}
}

func TestAPIRoundTripsByte(t *testing.T) {
	c, err := fpe.NewByteCipher(nistKeyCopy())
	requireOK(t, err)
	rng := newDetRNG(0xBEEF)
	payload32 := rng.bytes(32)
	payload32[0], payload32[1], payload32[2] = 0x00, 0xFF, 0x00
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	inputs := [][]byte{
		{0x00, 0x00, 0x01},
		{0x00, 0xFF, 0x00, 0x7F},
		make([]byte, 8), // all zero bytes
		payload32,
		rng.bytes(33),
		all,
	}
	tweaks := [][]byte{
		nil,
		{},
		[]byte("tweak"),
		bytes.Repeat([]byte{0x3C}, 64),
	}
	for ii, in := range inputs {
		inCopy := append([]byte(nil), in...)
		for ti, tw := range tweaks {
			twCopy := append([]byte(nil), tw...)
			ct, err := c.Encrypt(in, tw)
			if err != nil {
				t.Errorf("input#%d tweak#%d: Encrypt error: %v", ii, ti, err)
				continue
			}
			if len(ct) != len(inCopy) {
				t.Errorf("input#%d tweak#%d: ciphertext length = %d, want %d", ii, ti, len(ct), len(inCopy))
			}
			if !bytes.Equal(in, inCopy) {
				t.Errorf("input#%d tweak#%d: Encrypt mutated input", ii, ti)
			}
			if !bytes.Equal(tw, twCopy) {
				t.Errorf("input#%d tweak#%d: Encrypt mutated tweak", ii, ti)
			}
			if ti == 0 && ii == len(inputs)-1 && bytes.Equal(ct, in) {
				t.Error("ByteCipher ciphertext equals plaintext for the all-bytes sample")
			}
			pt, err := c.Decrypt(ct, tw)
			if err != nil {
				t.Errorf("input#%d tweak#%d: Decrypt error: %v", ii, ti, err)
				continue
			}
			if !bytes.Equal(pt, inCopy) {
				t.Errorf("input#%d tweak#%d: round-trip mismatch", ii, ti)
			}
			ct2, err := c.Encrypt(in, tw)
			if err != nil || !bytes.Equal(ct2, ct) {
				t.Errorf("input#%d tweak#%d: Encrypt not deterministic (err=%v)", ii, ti, err)
			}
		}
	}
}

func TestAPITweakSemantics(t *testing.T) {
	key := nistKeyCopy()
	twA := []byte("tweak-A")
	twB := []byte("tweak-B")

	t.Run("Cipher", func(t *testing.T) {
		c, err := fpe.NewCipher(10, key)
		requireOK(t, err)
		in := []uint16{1, 2, 3, 4, 5, 6}
		ctNil, err := c.Encrypt(in, nil)
		requireOK(t, err)
		ctEmpty, err := c.Encrypt(in, []byte{})
		requireOK(t, err)
		if !slices.Equal(ctNil, ctEmpty) {
			t.Error("nil and empty tweaks differ")
		}
		ctA, err := c.Encrypt(in, twA)
		requireOK(t, err)
		ctB, err := c.Encrypt(in, twB)
		requireOK(t, err)
		if slices.Equal(ctA, ctB) || slices.Equal(ctA, ctNil) {
			t.Error("different tweaks produced equal ciphertexts")
		}
		backA, err := c.Decrypt(ctA, twA)
		requireOK(t, err)
		backB, err := c.Decrypt(ctB, twB)
		requireOK(t, err)
		if !slices.Equal(backA, in) || !slices.Equal(backB, in) {
			t.Error("tweaks did not round-trip independently")
		}
		// Decryption under the wrong tweak succeeds with wrong plaintext.
		wrong, err := c.Decrypt(ctA, twB)
		requireOK(t, err)
		if slices.Equal(wrong, in) {
			t.Error("decrypting under the wrong tweak recovered the plaintext")
		}
		re, err := c.Encrypt(wrong, twB)
		requireOK(t, err)
		if !slices.Equal(re, ctA) {
			t.Error("Encrypt(Decrypt(ctA, twB), twB) != ctA")
		}
		// Results do not depend on call order.
		ctB2, err := c.Encrypt(in, twB)
		requireOK(t, err)
		if !slices.Equal(ctB, ctB2) {
			t.Error("tweak B result changed after using tweak A")
		}
	})

	t.Run("StringCipher", func(t *testing.T) {
		c, err := fpe.NewStringCipher(key, "0123456789")
		requireOK(t, err)
		in := "123456"
		ctNil, err := c.Encrypt(in, nil)
		requireOK(t, err)
		ctEmpty, err := c.Encrypt(in, []byte{})
		requireOK(t, err)
		if ctNil != ctEmpty {
			t.Error("nil and empty tweaks differ")
		}
		ctA, err := c.Encrypt(in, twA)
		requireOK(t, err)
		ctB, err := c.Encrypt(in, twB)
		requireOK(t, err)
		if ctA == ctB || ctA == ctNil {
			t.Error("different tweaks produced equal ciphertexts")
		}
		backA, err := c.Decrypt(ctA, twA)
		requireOK(t, err)
		backB, err := c.Decrypt(ctB, twB)
		requireOK(t, err)
		if backA != in || backB != in {
			t.Error("tweaks did not round-trip independently")
		}
		wrong, err := c.Decrypt(ctA, twB)
		requireOK(t, err)
		if wrong == in {
			t.Error("decrypting under the wrong tweak recovered the plaintext")
		}
		re, err := c.Encrypt(wrong, twB)
		requireOK(t, err)
		if re != ctA {
			t.Error("Encrypt(Decrypt(ctA, twB), twB) != ctA")
		}
		ctB2, err := c.Encrypt(in, twB)
		requireOK(t, err)
		if ctB2 != ctB {
			t.Error("tweak B result changed after using tweak A")
		}
	})

	t.Run("ByteCipher", func(t *testing.T) {
		c, err := fpe.NewByteCipher(key)
		requireOK(t, err)
		in := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}
		ctNil, err := c.Encrypt(in, nil)
		requireOK(t, err)
		ctEmpty, err := c.Encrypt(in, []byte{})
		requireOK(t, err)
		if !bytes.Equal(ctNil, ctEmpty) {
			t.Error("nil and empty tweaks differ")
		}
		ctA, err := c.Encrypt(in, twA)
		requireOK(t, err)
		ctB, err := c.Encrypt(in, twB)
		requireOK(t, err)
		if bytes.Equal(ctA, ctB) || bytes.Equal(ctA, ctNil) {
			t.Error("different tweaks produced equal ciphertexts")
		}
		backA, err := c.Decrypt(ctA, twA)
		requireOK(t, err)
		backB, err := c.Decrypt(ctB, twB)
		requireOK(t, err)
		if !bytes.Equal(backA, in) || !bytes.Equal(backB, in) {
			t.Error("tweaks did not round-trip independently")
		}
		wrong, err := c.Decrypt(ctA, twB)
		requireOK(t, err)
		if bytes.Equal(wrong, in) {
			t.Error("decrypting under the wrong tweak recovered the plaintext")
		}
		re, err := c.Encrypt(wrong, twB)
		requireOK(t, err)
		if !bytes.Equal(re, ctA) {
			t.Error("Encrypt(Decrypt(ctA, twB), twB) != ctA")
		}
		ctB2, err := c.Encrypt(in, twB)
		requireOK(t, err)
		if !bytes.Equal(ctB2, ctB) {
			t.Error("tweak B result changed after using tweak A")
		}
	})
}

func TestAPITweakNotRetained(t *testing.T) {
	key := nistKeyCopy()
	tweak := []byte("tweak-marker-123")
	twCopy := append([]byte(nil), tweak...)

	c, err := fpe.NewCipher(10, key)
	requireOK(t, err)
	nums := []uint16{0, 1, 2, 3, 4, 5}
	ctNum, err := c.Encrypt(nums, tweak)
	requireOK(t, err)

	sc, err := fpe.NewStringCipher(key, "0123456789")
	requireOK(t, err)
	ptStr := "012345"
	ctStr, err := sc.Encrypt(ptStr, tweak)
	requireOK(t, err)

	bc, err := fpe.NewByteCipher(key)
	requireOK(t, err)
	ptByte := []byte{0, 1, 2, 3}
	ctByte, err := bc.Encrypt(ptByte, tweak)
	requireOK(t, err)

	// Mutate the caller's tweak; prior ciphertexts must be unaffected and a
	// fresh copy of the original tweak must reproduce them.
	for i := range tweak {
		tweak[i] = 0xFF
	}
	ctNum2, err := c.Encrypt(nums, twCopy)
	requireOK(t, err)
	if !slices.Equal(ctNum, ctNum2) {
		t.Error("Cipher ciphertext changed after mutating the caller's tweak")
	}
	ptNum, err := c.Decrypt(ctNum, twCopy)
	requireOK(t, err)
	if !slices.Equal(ptNum, nums) {
		t.Error("Cipher Decrypt with a fresh copy of the tweak failed")
	}

	ctStr2, err := sc.Encrypt(ptStr, twCopy)
	requireOK(t, err)
	if ctStr != ctStr2 {
		t.Error("StringCipher ciphertext changed after mutating the caller's tweak")
	}
	backStr, err := sc.Decrypt(ctStr, twCopy)
	requireOK(t, err)
	if backStr != ptStr {
		t.Error("StringCipher Decrypt with a fresh copy of the tweak failed")
	}

	ctByte2, err := bc.Encrypt(ptByte, twCopy)
	requireOK(t, err)
	if !bytes.Equal(ctByte, ctByte2) {
		t.Error("ByteCipher ciphertext changed after mutating the caller's tweak")
	}
	backByte, err := bc.Decrypt(ctByte, twCopy)
	requireOK(t, err)
	if !bytes.Equal(backByte, ptByte) {
		t.Error("ByteCipher Decrypt with a fresh copy of the tweak failed")
	}
}

func TestAPIInputAndOutputIsolation(t *testing.T) {
	t.Run("Cipher", func(t *testing.T) {
		c, err := fpe.NewCipher(10, nistKeyCopy())
		requireOK(t, err)
		in := []uint16{0, 1, 2, 3, 4, 5}
		inCopy := append([]uint16(nil), in...)
		ct, err := c.Encrypt(in, nil)
		requireOK(t, err)
		if !slices.Equal(in, inCopy) {
			t.Fatal("Encrypt mutated input")
		}
		ctCopy := append([]uint16(nil), ct...)
		ctAgain, err := c.Encrypt(in, nil)
		requireOK(t, err)

		// Mutating one output must not affect another call's output or input.
		ct[0] = (ct[0] + 1) % 10
		if !slices.Equal(ctAgain, ctCopy) {
			t.Error("outputs from separate Encrypt calls alias each other")
		}
		if !slices.Equal(in, inCopy) {
			t.Error("mutating an output affected the input")
		}

		// Decrypting the saved ciphertext yields the original input.
		pt, err := c.Decrypt(ctCopy, nil)
		requireOK(t, err)
		if !slices.Equal(pt, inCopy) {
			t.Error("Decrypt of saved ciphertext mismatch")
		}
		ptCopy := append([]uint16(nil), pt...)

		// Mutate input; saved ciphertext and decryption are unaffected.
		in[0] = 9
		if !slices.Equal(ctAgain, ctCopy) {
			t.Error("mutating input affected a previously returned ciphertext")
		}
		pt2, err := c.Decrypt(ctCopy, nil)
		requireOK(t, err)
		if !slices.Equal(pt2, inCopy) {
			t.Error("mutating input affected decryption of a saved ciphertext")
		}

		// Mutate a decrypted output; its source ciphertext and other outputs
		// are unaffected.
		pt[0] = (pt[0] + 1) % 10
		pt3, err := c.Decrypt(ctCopy, nil)
		requireOK(t, err)
		if !slices.Equal(pt3, inCopy) {
			t.Error("mutating a Decrypt output affected a later Decrypt")
		}
		pt4, err := c.Decrypt(ctCopy, nil)
		requireOK(t, err)
		pt3[0] = (pt3[0] + 1) % 10
		if !slices.Equal(pt4, inCopy) || !slices.Equal(ptCopy, inCopy) {
			t.Error("Decrypt outputs from separate calls alias each other")
		}
	})

	t.Run("StringCipher", func(t *testing.T) {
		c, err := fpe.NewStringCipher(nistKeyCopy(), "0123456789")
		requireOK(t, err)
		in := "012345"
		ct1, err := c.Encrypt(in, nil)
		requireOK(t, err)
		ct2, err := c.Encrypt(in, nil)
		requireOK(t, err)
		if ct1 != ct2 {
			t.Error("fresh outputs differ for identical calls")
		}
		pt, err := c.Decrypt(ct1, nil)
		requireOK(t, err)
		if pt != in {
			t.Errorf("decrypt mismatch: got %q, want %q", pt, in)
		}
	})

	t.Run("ByteCipher", func(t *testing.T) {
		c, err := fpe.NewByteCipher(nistKeyCopy())
		requireOK(t, err)
		in := []byte{0x00, 0x00, 0x01, 0x02, 0xFF}
		inCopy := append([]byte(nil), in...)
		ct, err := c.Encrypt(in, nil)
		requireOK(t, err)
		if !bytes.Equal(in, inCopy) {
			t.Fatal("Encrypt mutated input")
		}
		ctCopy := append([]byte(nil), ct...)
		ctAgain, err := c.Encrypt(in, nil)
		requireOK(t, err)

		ct[0] ^= 0xFF
		if !bytes.Equal(ctAgain, ctCopy) {
			t.Error("outputs from separate Encrypt calls alias each other")
		}
		if !bytes.Equal(in, inCopy) {
			t.Error("mutating an output affected the input")
		}

		pt, err := c.Decrypt(ctCopy, nil)
		requireOK(t, err)
		if !bytes.Equal(pt, inCopy) {
			t.Error("Decrypt of saved ciphertext mismatch")
		}

		in[0] = 0xAA
		if !bytes.Equal(ctAgain, ctCopy) {
			t.Error("mutating input affected a previously returned ciphertext")
		}
		pt2, err := c.Decrypt(ctCopy, nil)
		requireOK(t, err)
		if !bytes.Equal(pt2, inCopy) {
			t.Error("mutating input affected decryption of a saved ciphertext")
		}

		pt[0] ^= 0xFF
		pt3, err := c.Decrypt(ctCopy, nil)
		requireOK(t, err)
		if !bytes.Equal(pt3, inCopy) {
			t.Error("mutating a Decrypt output affected a later Decrypt")
		}
		pt4, err := c.Decrypt(ctCopy, nil)
		requireOK(t, err)
		pt3[0] ^= 0xFF
		if !bytes.Equal(pt4, inCopy) {
			t.Error("Decrypt outputs from separate calls alias each other")
		}
	})
}

func TestAPICrossAPIEquivalence(t *testing.T) {
	key := nistKeyCopy()
	tweak := []byte("cross-api")
	c10, err := fpe.NewCipher(10, key)
	requireOK(t, err)

	// ASCII digits: StringCipher(key, "0123456789") matches Cipher(10, key).
	sc10, err := fpe.NewStringCipher(key, "0123456789")
	requireOK(t, err)
	nums := []uint16{1, 2, 3, 4, 5, 6}
	ctNum, err := c10.Encrypt(nums, tweak)
	requireOK(t, err)
	ctStr, err := sc10.Encrypt("123456", tweak)
	requireOK(t, err)
	if ctStr != encodeDigits("0123456789", ctNum) {
		t.Errorf("StringCipher ciphertext %q != Cipher ciphertext %q", ctStr, encodeDigits("0123456789", ctNum))
	}
	ptNum, err := c10.Decrypt(ctNum, tweak)
	requireOK(t, err)
	ptStr, err := sc10.Decrypt(ctStr, tweak)
	requireOK(t, err)
	if !slices.Equal(ptNum, nums) || ptStr != "123456" {
		t.Errorf("decrypt mismatch: numerals=%v string=%q", ptNum, ptStr)
	}

	// Reversed alphabet order changes the numeral mapping and ciphertext.
	scRev, err := fpe.NewStringCipher(key, "9876543210")
	requireOK(t, err)
	ctRevLow, err := scRev.Encrypt("987654", tweak) // numerals {0,1,2,3,4,5}
	requireOK(t, err)
	ctNumLow, err := c10.Encrypt([]uint16{0, 1, 2, 3, 4, 5}, tweak)
	requireOK(t, err)
	if ctRevLow != encodeDigits("9876543210", ctNumLow) {
		t.Error("reversed alphabet: '987654' does not match numerals {0..5}")
	}
	ctRevHigh, err := scRev.Encrypt("123456", tweak) // numerals {8,7,6,5,4,3}
	requireOK(t, err)
	ctNumHigh, err := c10.Encrypt([]uint16{8, 7, 6, 5, 4, 3}, tweak)
	requireOK(t, err)
	if ctRevHigh != encodeDigits("9876543210", ctNumHigh) {
		t.Error("reversed alphabet: '123456' does not match numerals {8,7,6,5,4,3}")
	}
	if ctStr == ctRevHigh {
		t.Error("alphabet order had no effect on ciphertext")
	}

	// Unicode rune-alphabet order maps runes to numerals by position.
	scGreek, err := fpe.NewStringCipher(key, greekAlphabet)
	requireOK(t, err)
	numsU := []uint16{5, 4, 3, 2, 1, 0}
	ptU := encodeDigits(greekAlphabet, numsU)
	if ptU != "ζεδγβα" {
		t.Fatalf("test setup: got %q, want ζεδγβα", ptU)
	}
	ctNumU, err := c10.Encrypt(numsU, tweak)
	requireOK(t, err)
	ctStrU, err := scGreek.Encrypt(ptU, tweak)
	requireOK(t, err)
	if ctStrU != encodeDigits(greekAlphabet, ctNumU) {
		t.Error("Unicode alphabet ciphertext does not match Cipher(10) on mapped numerals")
	}
	backU, err := scGreek.Decrypt(ctStrU, tweak)
	requireOK(t, err)
	if backU != ptU {
		t.Errorf("Unicode decrypt = %q, want %q", backU, ptU)
	}

	// Reversed Unicode alphabet: each original alphabet index i maps to
	// numeral 9-i.
	revGreek := reverseRunes(greekAlphabet)
	scGreekRev, err := fpe.NewStringCipher(key, revGreek)
	requireOK(t, err)
	mappedRev := make([]uint16, len(numsU))
	for i, d := range numsU {
		mappedRev[i] = 9 - d
	}
	ctNumRev, err := c10.Encrypt(mappedRev, tweak)
	requireOK(t, err)
	ctStrRev, err := scGreekRev.Encrypt(ptU, tweak)
	requireOK(t, err)
	if ctStrRev != encodeDigits(revGreek, ctNumRev) {
		t.Error("reversed Unicode alphabet ciphertext does not match mapped numerals")
	}

	// ByteCipher matches Cipher(256) byte-for-byte.
	bc, err := fpe.NewByteCipher(key)
	requireOK(t, err)
	c256, err := fpe.NewCipher(256, key)
	requireOK(t, err)
	rng := newDetRNG(0x256)
	payloads := [][]byte{
		{0x00, 0x01, 0x02},
		{0x00, 0xFF, 0x80, 0x00, 0x7F, 0x01, 0xFE, 0x00},
		rng.bytes(32),
	}
	for pi, payload := range payloads {
		numsB := make([]uint16, len(payload))
		for i, b := range payload {
			numsB[i] = uint16(b)
		}
		ctB, err := bc.Encrypt(payload, tweak)
		requireOK(t, err)
		ct256, err := c256.Encrypt(numsB, tweak)
		requireOK(t, err)
		if !bytes.Equal(ctB, u16ToBytes(ct256)) {
			t.Errorf("payload#%d: ByteCipher ciphertext %x != Cipher(256) mapped ciphertext %x", pi, ctB, u16ToBytes(ct256))
		}
		ptB, err := bc.Decrypt(ctB, tweak)
		requireOK(t, err)
		if !bytes.Equal(ptB, payload) {
			t.Errorf("payload#%d: ByteCipher decrypt mismatch", pi)
		}
		pt256, err := c256.Decrypt(ct256, tweak)
		requireOK(t, err)
		if !slices.Equal(pt256, numsB) {
			t.Errorf("payload#%d: Cipher(256) decrypt mismatch", pi)
		}
	}
}

func TestAPILargeAlphabetEquivalence(t *testing.T) {
	alpha := largeAlphabet(65536)
	if got := utf8.RuneCountInString(alpha); got != 65536 {
		t.Fatalf("test setup: alphabet has %d runes, want 65536", got)
	}
	sc, err := fpe.NewStringCipher(nistKeyCopy(), alpha)
	requireOK(t, err)
	c, err := fpe.NewCipher(65536, nistKeyCopy())
	requireOK(t, err)

	// Two runes exercise the radix-65536 domain boundary (65536^2 = 2^32).
	rs := []rune(alpha)
	ptStr := string([]rune{rs[0], rs[65535]})
	ptNums := []uint16{0, 65535}
	tweak := []byte("max-radix")
	ctStr, err := sc.Encrypt(ptStr, tweak)
	requireOK(t, err)
	ctNums, err := c.Encrypt(ptNums, tweak)
	requireOK(t, err)
	if ctStr != encodeDigits(alpha, ctNums) {
		t.Error("65536-rune alphabet ciphertext does not match Cipher(65536) on {0, 65535}")
	}
	back, err := sc.Decrypt(ctStr, tweak)
	requireOK(t, err)
	if back != ptStr {
		t.Error("65536-rune alphabet round-trip mismatch")
	}
}

func TestAPINISTSampleWiring(t *testing.T) {
	key := nistKeyCopy()
	wantPT := []uint16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	wantCT := []uint16{2, 4, 3, 3, 4, 7, 7, 4, 8, 4}

	c, err := fpe.NewCipher(10, key)
	requireOK(t, err)
	ct, err := c.Encrypt(wantPT, nil)
	requireOK(t, err)
	if !slices.Equal(ct, wantCT) {
		t.Errorf("Cipher NIST sample ciphertext = %v, want %v", ct, wantCT)
	}
	back, err := c.Decrypt(wantCT, nil)
	requireOK(t, err)
	if !slices.Equal(back, wantPT) {
		t.Errorf("Cipher NIST sample decrypted = %v, want %v", back, wantPT)
	}

	sc, err := fpe.NewStringCipher(key, "0123456789")
	requireOK(t, err)
	ctStr, err := sc.Encrypt("0123456789", nil)
	requireOK(t, err)
	if ctStr != "2433477484" {
		t.Errorf("StringCipher NIST sample ciphertext = %q, want %q", ctStr, "2433477484")
	}
	ptStr, err := sc.Decrypt("2433477484", nil)
	requireOK(t, err)
	if ptStr != "0123456789" {
		t.Errorf("StringCipher NIST sample decrypted = %q, want %q", ptStr, "0123456789")
	}
}

func TestAPIConcurrencySharedCipher(t *testing.T) {
	key := nistKeyCopy()
	c, err := fpe.NewCipher(10, key)
	requireOK(t, err)
	sc, err := fpe.NewStringCipher(key, "0123456789")
	requireOK(t, err)
	bc, err := fpe.NewByteCipher(key)
	requireOK(t, err)
	c256, err := fpe.NewCipher(256, key)
	requireOK(t, err)

	const workers = 8
	const iters = 20

	type job struct {
		nums     []uint16
		str      string
		bytes    []byte
		tweak    []byte
		wantNum  []uint16
		wantStr  string
		wantByte []byte
	}
	rng := newDetRNG(0xC0C0)
	jobs := make([]job, workers)
	for g := 0; g < workers; g++ {
		nums := rng.numerals(10, 6)
		if g%2 == 0 {
			nums[0] = 0
		}
		tweak := []byte{byte('t'), byte('0' + g), byte('k')}
		wantNum, err := c.Encrypt(nums, tweak)
		requireOK(t, err)
		str := encodeDigits("0123456789", nums)
		wantStr, err := sc.Encrypt(str, tweak)
		requireOK(t, err)
		payload := rng.bytes(8)
		wantByte, err := bc.Encrypt(payload, tweak)
		requireOK(t, err)
		numsB := make([]uint16, len(payload))
		for i, b := range payload {
			numsB[i] = uint16(b)
		}
		want256, err := c256.Encrypt(numsB, tweak)
		requireOK(t, err)
		if !bytes.Equal(wantByte, u16ToBytes(want256)) {
			t.Fatalf("test setup: ByteCipher and Cipher(256) disagree for worker %d", g)
		}
		jobs[g] = job{
			nums:     nums,
			str:      str,
			bytes:    payload,
			tweak:    tweak,
			wantNum:  wantNum,
			wantStr:  wantStr,
			wantByte: wantByte,
		}
	}

	errs := make([]error, workers)
	var wg sync.WaitGroup
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			j := jobs[g]
			for i := 0; i < iters; i++ {
				gotNum, err := c.Encrypt(j.nums, j.tweak)
				if err != nil {
					errs[g] = fmt.Errorf("worker %d iter %d: Cipher.Encrypt: %w", g, i, err)
					return
				}
				if !slices.Equal(gotNum, j.wantNum) {
					errs[g] = fmt.Errorf("worker %d iter %d: Cipher.Encrypt ciphertext mismatch", g, i)
					return
				}
				backNum, err := c.Decrypt(gotNum, j.tweak)
				if err != nil {
					errs[g] = fmt.Errorf("worker %d iter %d: Cipher.Decrypt: %w", g, i, err)
					return
				}
				if !slices.Equal(backNum, j.nums) {
					errs[g] = fmt.Errorf("worker %d iter %d: Cipher.Decrypt plaintext mismatch", g, i)
					return
				}

				gotStr, err := sc.Encrypt(j.str, j.tweak)
				if err != nil {
					errs[g] = fmt.Errorf("worker %d iter %d: StringCipher.Encrypt: %w", g, i, err)
					return
				}
				if gotStr != j.wantStr {
					errs[g] = fmt.Errorf("worker %d iter %d: StringCipher.Encrypt ciphertext mismatch", g, i)
					return
				}
				backStr, err := sc.Decrypt(gotStr, j.tweak)
				if err != nil {
					errs[g] = fmt.Errorf("worker %d iter %d: StringCipher.Decrypt: %w", g, i, err)
					return
				}
				if backStr != j.str {
					errs[g] = fmt.Errorf("worker %d iter %d: StringCipher.Decrypt plaintext mismatch", g, i)
					return
				}

				gotByte, err := bc.Encrypt(j.bytes, j.tweak)
				if err != nil {
					errs[g] = fmt.Errorf("worker %d iter %d: ByteCipher.Encrypt: %w", g, i, err)
					return
				}
				if !bytes.Equal(gotByte, j.wantByte) {
					errs[g] = fmt.Errorf("worker %d iter %d: ByteCipher.Encrypt ciphertext mismatch", g, i)
					return
				}
				backByte, err := bc.Decrypt(gotByte, j.tweak)
				if err != nil {
					errs[g] = fmt.Errorf("worker %d iter %d: ByteCipher.Decrypt: %w", g, i, err)
					return
				}
				if !bytes.Equal(backByte, j.bytes) {
					errs[g] = fmt.Errorf("worker %d iter %d: ByteCipher.Decrypt plaintext mismatch", g, i)
					return
				}

				// Interleave nil-tweak calls on the same shared cipher.
				if i%5 == 0 {
					if _, err := c.Encrypt(j.nums, nil); err != nil {
						errs[g] = fmt.Errorf("worker %d iter %d: Cipher.Encrypt(nil tweak): %w", g, i, err)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	for g, err := range errs {
		if err != nil {
			t.Errorf("goroutine %d: %v", g, err)
		}
	}
}

func TestAPIErrorHygiene(t *testing.T) {
	for i, s := range apiSentinels {
		if s == nil {
			t.Fatalf("sentinel %d is nil", i)
		}
		for j, o := range apiSentinels {
			if i != j && errors.Is(s, o) {
				t.Errorf("sentinel %d unexpectedly matches sentinel %d", i, j)
			}
		}
	}

	key := []byte("KEYSECRETMARKER!") // exactly 16 bytes
	if len(key) != 16 {
		t.Fatalf("test setup: key length = %d, want 16", len(key))
	}
	tweak := []byte("TWEAKSECRETMARKER")
	keyHex := fmt.Sprintf("%x", key)
	tweakHex := fmt.Sprintf("%x", tweak)
	forbidden := []string{
		"KEYSECRETMARKER",
		keyHex, strings.ToUpper(keyHex),
		"TWEAKSECRETMARKER",
		tweakHex, strings.ToUpper(tweakHex),
	}
	checkClean := func(err error, want error, extra ...string) {
		t.Helper()
		requireErr(t, err, want)
		msg := err.Error()
		for _, s := range forbidden {
			if s != "" && strings.Contains(msg, s) {
				t.Errorf("error message %q contains forbidden marker %q", msg, s)
			}
		}
		for _, s := range extra {
			if s != "" && strings.Contains(msg, s) {
				t.Errorf("error message %q contains forbidden marker %q", msg, s)
			}
		}
	}

	// Constructor errors never echo key or alphabet material.
	_, err := fpe.NewCipher(1, key)
	checkClean(err, fpe.ErrInvalidRadix)

	shortKey := []byte("SHORTKEYMARKER") // 14 bytes
	shortHex := fmt.Sprintf("%x", shortKey)
	shortExtra := []string{"SHORTKEYMARKER", shortHex, strings.ToUpper(shortHex)}
	_, err = fpe.NewCipher(10, shortKey)
	checkClean(err, fpe.ErrInvalidKeySize, shortExtra...)
	_, err = fpe.NewStringCipher(shortKey, "0123456789")
	checkClean(err, fpe.ErrInvalidKeySize, shortExtra...)
	_, err = fpe.NewByteCipher(shortKey)
	checkClean(err, fpe.ErrInvalidKeySize, shortExtra...)

	badAlphabet := "0123456789SECRETMARKER0" // duplicate '0'
	_, err = fpe.NewStringCipher(key, badAlphabet)
	checkClean(err, fpe.ErrInvalidAlphabet, "SECRETMARKER", fmt.Sprintf("%x", badAlphabet))
	badUTF8Alpha := "\xffSECRETMARKER"
	_, err = fpe.NewStringCipher(key, badUTF8Alpha)
	checkClean(err, fpe.ErrInvalidAlphabet, "SECRETMARKER", fmt.Sprintf("%x", badUTF8Alpha))
	_, err = fpe.NewStringCipher(key, "0")
	checkClean(err, fpe.ErrInvalidAlphabet)

	// Cipher per-call errors.
	c10, err := fpe.NewCipher(10, key)
	requireOK(t, err)
	ct, err := c10.Encrypt([]uint16{1}, tweak)
	checkClean(err, fpe.ErrInputTooShort)
	if ct != nil {
		t.Error("Cipher.Encrypt returned non-nil output on error")
	}
	ct, err = c10.Encrypt([]uint16{1, 2, 3, 4, 5}, tweak)
	checkClean(err, fpe.ErrDomainTooSmall, "12345")
	if ct != nil {
		t.Error("Cipher.Encrypt returned non-nil output on error")
	}
	ct, err = c10.Encrypt([]uint16{0, 1, 2, 3, 4, 4242}, tweak)
	checkClean(err, fpe.ErrSymbolOutOfRange, "4242")
	if ct != nil {
		t.Error("Cipher.Encrypt returned non-nil output on error")
	}
	ct, err = c10.Decrypt([]uint16{0, 1, 2, 3, 4, 4242}, tweak)
	checkClean(err, fpe.ErrSymbolOutOfRange, "4242")
	if ct != nil {
		t.Error("Cipher.Decrypt returned non-nil output on error")
	}

	// StringCipher per-call errors.
	sc10, err := fpe.NewStringCipher(key, "0123456789")
	requireOK(t, err)
	s, err := sc10.Encrypt("12345", tweak)
	checkClean(err, fpe.ErrDomainTooSmall, "12345")
	if s != "" {
		t.Errorf("StringCipher.Encrypt returned %q on error, want empty string", s)
	}
	snowman := "12345☃"
	s, err = sc10.Encrypt(snowman, tweak)
	checkClean(err, fpe.ErrSymbolNotInAlphabet, "☃", snowman, fmt.Sprintf("%x", snowman))
	if s != "" {
		t.Errorf("StringCipher.Encrypt returned %q on error, want empty string", s)
	}
	badUTF8 := "\xffPLAINTEXTSECRET\xff"
	s, err = sc10.Encrypt(badUTF8, tweak)
	checkClean(err, fpe.ErrInvalidUTF8, "PLAINTEXTSECRET", fmt.Sprintf("%x", badUTF8))
	if s != "" {
		t.Errorf("StringCipher.Encrypt returned %q on error, want empty string", s)
	}

	// ByteCipher per-call errors.
	bc, err := fpe.NewByteCipher(key)
	requireOK(t, err)
	pl := []byte{0x50, 0x4C}
	b, err := bc.Encrypt(pl, tweak)
	checkClean(err, fpe.ErrDomainTooSmall, fmt.Sprintf("%x", pl))
	if b != nil {
		t.Error("ByteCipher.Encrypt returned non-nil output on error")
	}
	b, err = bc.Encrypt([]byte{0xAB}, tweak)
	checkClean(err, fpe.ErrInputTooShort)
	if b != nil {
		t.Error("ByteCipher.Encrypt returned non-nil output on error")
	}

	// Uninitialized receivers never echo inputs.
	var zeroC fpe.Cipher
	ct, err = zeroC.Encrypt([]uint16{0, 1, 2, 3, 4, 5}, tweak)
	checkClean(err, fpe.ErrUninitializedCipher)
	if ct != nil {
		t.Error("zero-value Cipher.Encrypt returned non-nil output on error")
	}
	var zeroS fpe.StringCipher
	s, err = zeroS.Encrypt("123456", tweak)
	checkClean(err, fpe.ErrUninitializedCipher)
	if s != "" {
		t.Errorf("zero-value StringCipher.Encrypt returned %q on error, want empty string", s)
	}
	var zeroB fpe.ByteCipher
	b, err = zeroB.Encrypt([]byte{0, 1, 2}, tweak)
	checkClean(err, fpe.ErrUninitializedCipher)
	if b != nil {
		t.Error("zero-value ByteCipher.Encrypt returned non-nil output on error")
	}
}
