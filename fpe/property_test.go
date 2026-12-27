package fpe_test

// Property, boundary, immutability, sensitivity, concurrency, and exhaustive
// permutation tests for the public fpe API. All randomness comes from a
// deterministic in-test splitmix64 generator; no clock or global RNG is used.

import (
	"bytes"
	"errors"
	"fmt"
	"math/bits"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	fpe "github.com/FachengG/fpe/fpe"
)

// ------------------------------- helpers ------------------------------------

// v3Sentinels lists all eleven exported sentinel errors for "exactly one
// wrapper" checks.
var v3Sentinels = []error{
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

// v3RNG is a deterministic splitmix64 generator (no floats, no globals).
type v3RNG struct{ state uint64 }

func v3NewRNG(seed uint64) *v3RNG { return &v3RNG{state: seed} }

func (r *v3RNG) next() uint64 {
	r.state += 0x9e3779b97f4a7c15
	z := r.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (r *v3RNG) intn(n int) int {
	if n <= 0 {
		panic("v3RNG.intn: non-positive bound")
	}
	return int(r.next() % uint64(n))
}

func (r *v3RNG) digits(radix, n int) []uint16 {
	out := make([]uint16, n)
	for i := range out {
		out[i] = uint16(r.intn(radix))
	}
	return out
}

func (r *v3RNG) bytes(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(r.next())
	}
	return out
}

// v3Key returns a deterministic key of length n (n in {16, 24, 32}).
func v3Key(n int) []byte {
	k := make([]byte, n)
	for i := range k {
		k[i] = byte(0x11 + 29*i)
	}
	return k
}

// v3Tweak returns a deterministic tweak of length n (nil for n == 0).
func v3Tweak(n int) []byte {
	if n == 0 {
		return nil
	}
	tw := make([]byte, n)
	for i := range tw {
		tw[i] = byte(0xa5 ^ (37*i + 11))
	}
	return tw
}

func v3RequireErr(t *testing.T, err error, want error, ctx string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected error wrapping %v, got nil", ctx, want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("%s: error %q does not wrap %v", ctx, err, want)
	}
	n := 0
	for _, s := range v3Sentinels {
		if errors.Is(err, s) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%s: error %q wraps %d sentinels, want exactly 1", ctx, err, n)
	}
}

func v3MustNoErr(t *testing.T, err error, ctx string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: unexpected error: %v", ctx, err)
	}
}

func v3ParseDigits(s string) []uint16 {
	out := make([]uint16, len(s))
	for i := 0; i < len(s); i++ {
		out[i] = uint16(s[i] - '0')
	}
	return out
}

func v3FormatDigits(d []uint16) string {
	b := make([]byte, len(d))
	for i, v := range d {
		b[i] = byte('0' + v)
	}
	return string(b)
}

func v3MapDigitsToRunes(runes []rune, d []uint16) string {
	var b strings.Builder
	for _, v := range d {
		b.WriteRune(runes[v])
	}
	return b.String()
}

func v3BytesToU16(b []byte) []uint16 {
	out := make([]uint16, len(b))
	for i, v := range b {
		out[i] = uint16(v)
	}
	return out
}

func v3U16ToBytes(d []uint16) []byte {
	out := make([]byte, len(d))
	for i, v := range d {
		out[i] = byte(v)
	}
	return out
}

func v3MakeDigits(rng *v3RNG, radix, n int, kind string) []uint16 {
	switch kind {
	case "zero":
		return make([]uint16, n)
	case "max":
		out := make([]uint16, n)
		for i := range out {
			out[i] = uint16(radix - 1)
		}
		return out
	case "random":
		return rng.digits(radix, n)
	case "leading-zero":
		out := rng.digits(radix, n)
		out[0] = 0
		if n >= 3 {
			out[1] = 0
		}
		return out
	default:
		panic("v3MakeDigits: unknown kind " + kind)
	}
}

func v3MakeString(rng *v3RNG, runes []rune, n int) string {
	out := make([]rune, n)
	for i := range out {
		out[i] = runes[rng.intn(len(runes))]
	}
	return string(out)
}

func v3AllRunesInAlpha(s, alpha string) bool {
	for _, r := range s {
		if !strings.ContainsRune(alpha, r) {
			return false
		}
	}
	return true
}

// v3RoundTripCipher exercises Encrypt/Decrypt, determinism, and non-mutation
// for one numeral input and tweak.
func v3RoundTripCipher(t *testing.T, enc, dec func([]uint16, []byte) ([]uint16, error), radix int, pt []uint16, tweak []byte, ctx string) {
	t.Helper()
	ptOrig := slices.Clone(pt)
	twOrig := slices.Clone(tweak)

	ct, err := enc(pt, tweak)
	v3MustNoErr(t, err, ctx+" Encrypt")
	if len(ct) != len(pt) {
		t.Fatalf("%s: ciphertext length %d, want %d", ctx, len(ct), len(pt))
	}
	for i, d := range ct {
		if int(d) >= radix {
			t.Fatalf("%s: ciphertext[%d]=%d is not < radix %d", ctx, i, d, radix)
		}
	}
	if !slices.Equal(pt, ptOrig) {
		t.Fatalf("%s: Encrypt mutated plaintext", ctx)
	}
	if !bytes.Equal(tweak, twOrig) {
		t.Fatalf("%s: Encrypt mutated tweak", ctx)
	}
	if len(ct) > 0 && len(pt) > 0 && &ct[0] == &pt[0] {
		t.Fatalf("%s: ciphertext aliases plaintext", ctx)
	}
	ctSnap := slices.Clone(ct)

	ct2, err := enc(pt, tweak)
	v3MustNoErr(t, err, ctx+" Encrypt repeat")
	if !slices.Equal(ct2, ctSnap) {
		t.Fatalf("%s: Encrypt is not deterministic: %v vs %v", ctx, ct2, ctSnap)
	}

	back, err := dec(ct, tweak)
	v3MustNoErr(t, err, ctx+" Decrypt")
	if !slices.Equal(ct, ctSnap) {
		t.Fatalf("%s: Decrypt mutated ciphertext", ctx)
	}
	if !bytes.Equal(tweak, twOrig) {
		t.Fatalf("%s: Decrypt mutated tweak", ctx)
	}
	if !slices.Equal(back, ptOrig) {
		t.Fatalf("%s: Decrypt(Encrypt(pt)) = %v, want %v", ctx, back, ptOrig)
	}
	if len(back) > 0 && len(ct) > 0 && &back[0] == &ct[0] {
		t.Fatalf("%s: decrypted output aliases ciphertext", ctx)
	}
	ct3, err := enc(back, tweak)
	v3MustNoErr(t, err, ctx+" Encrypt(Decrypt)")
	if !slices.Equal(ct3, ctSnap) {
		t.Fatalf("%s: Encrypt(Decrypt(ct)) = %v, want %v", ctx, ct3, ctSnap)
	}

	if len(tweak) == 0 {
		for _, tw := range [][]byte{nil, {}} {
			ctN, err := enc(pt, tw)
			v3MustNoErr(t, err, ctx+" Encrypt empty/nil tweak")
			if !slices.Equal(ctN, ctSnap) {
				t.Fatalf("%s: nil and empty tweak differ", ctx)
			}
			backN, err := dec(ctSnap, tw)
			v3MustNoErr(t, err, ctx+" Decrypt empty/nil tweak")
			if !slices.Equal(backN, ptOrig) {
				t.Fatalf("%s: nil/empty tweak decryption mismatch", ctx)
			}
		}
	}
}

// ------------------------- round-trip properties ----------------------------

func TestV3RoundTripCipher(t *testing.T) {
	key := v3Key(16)
	radices := []struct{ radix, minLen int }{
		{2, 20}, {3, 13}, {10, 6}, {16, 5}, {36, 4},
		{62, 4}, {256, 3}, {1000, 2}, {65535, 2}, {65536, 2},
	}
	tweakLens := []int{0, 1, 7, 15, 16, 17, 22, 31, 32, 40, 100}
	patterns := []string{"zero", "max", "random", "leading-zero"}

	for _, rc := range radices {
		c, err := fpe.NewCipher(rc.radix, key)
		v3MustNoErr(t, err, fmt.Sprintf("NewCipher(%d)", rc.radix))
		lengths := []int{rc.minLen, rc.minLen + 1, rc.minLen + 7, 64}
		for _, n := range lengths {
			t.Run(fmt.Sprintf("radix%d/n%d", rc.radix, n), func(t *testing.T) {
				for _, twLen := range tweakLens {
					tweak := v3Tweak(twLen)
					for pi, pat := range patterns {
						seed := uint64(rc.radix)*0x1000003 + uint64(n)*0x1009 + uint64(twLen)*0x31 + uint64(pi)
						pt := v3MakeDigits(v3NewRNG(seed), rc.radix, n, pat)
						ctx := fmt.Sprintf("radix=%d n=%d pattern=%s tweakLen=%d", rc.radix, n, pat, twLen)
						v3RoundTripCipher(t, c.Encrypt, c.Decrypt, rc.radix, pt, tweak, ctx)
					}
				}
			})
		}
	}
}

func TestV3RoundTripKeySizes(t *testing.T) {
	cases := []struct {
		radix, n int
	}{
		{10, 6}, {36, 4}, {65536, 2}, {2, 20},
	}
	keySizes := []int{16, 24, 32}
	for _, tc := range cases {
		fixed := v3NewRNG(uint64(tc.radix)*19+uint64(tc.n)).digits(tc.radix, tc.n)
		var seen [][]uint16
		for _, ks := range keySizes {
			c, err := fpe.NewCipher(tc.radix, v3Key(ks))
			v3MustNoErr(t, err, fmt.Sprintf("NewCipher radix=%d key=%d", tc.radix, ks))
			t.Run(fmt.Sprintf("radix%d/key%d", tc.radix, ks), func(t *testing.T) {
				for _, twLen := range []int{0, 16, 100} {
					tweak := v3Tweak(twLen)
					ctx := fmt.Sprintf("radix=%d key=%d n=%d tweakLen=%d", tc.radix, ks, tc.n, twLen)
					v3RoundTripCipher(t, c.Encrypt, c.Decrypt, tc.radix, fixed, tweak, ctx+" fixed")
					for seed := uint64(0); seed < 2; seed++ {
						pt2 := v3NewRNG(seed*77+uint64(tc.radix)+uint64(ks)*1000).digits(tc.radix, tc.n)
						v3RoundTripCipher(t, c.Encrypt, c.Decrypt, tc.radix, pt2, tweak, ctx+" random")
					}
				}
			})
			out, err := c.Encrypt(fixed, nil)
			v3MustNoErr(t, err, "key-size distinctness")
			for _, prev := range seen {
				if slices.Equal(prev, out) {
					t.Errorf("distinct key sizes produced identical ciphertext for radix %d n %d", tc.radix, tc.n)
				}
			}
			seen = append(seen, out)
		}
	}
}

func TestV3RoundTripStringAndByte(t *testing.T) {
	key := v3Key(16)
	alphabets := []struct {
		name, alpha string
		minLen      int
	}{
		{"binary", "01", 20},
		{"digits", "0123456789", 6},
		{"base36", "0123456789abcdefghijklmnopqrstuvwxyz", 4},
		{"greek", "αβγδεζηθικ", 6},
		{"mixed", "aé中😀bß日🚀αω", 6},
	}
	tweakLens := []int{0, 1, 16, 32, 100}
	for _, a := range alphabets {
		sc, err := fpe.NewStringCipher(key, a.alpha)
		v3MustNoErr(t, err, "NewStringCipher "+a.name)
		runes := []rune(a.alpha)
		for _, off := range []int{0, 1, 7, 40} {
			n := a.minLen + off
			t.Run(fmt.Sprintf("string/%s/n%d", a.name, n), func(t *testing.T) {
				for _, twLen := range tweakLens {
					rng := v3NewRNG(uint64(n)*131 + uint64(twLen)*17 + uint64(len(a.alpha)))
					pt := v3MakeString(rng, runes, n)
					tweak := v3Tweak(twLen)
					twSnap := slices.Clone(tweak)

					ct, err := sc.Encrypt(pt, tweak)
					v3MustNoErr(t, err, "StringCipher Encrypt")
					if utf8.RuneCountInString(ct) != n {
						t.Fatalf("ciphertext rune count %d, want %d", utf8.RuneCountInString(ct), n)
					}
					if !utf8.ValidString(ct) {
						t.Fatalf("ciphertext is not valid UTF-8")
					}
					if !v3AllRunesInAlpha(ct, a.alpha) {
						t.Fatalf("ciphertext %q contains a rune outside the alphabet", ct)
					}
					if !bytes.Equal(tweak, twSnap) {
						t.Fatalf("Encrypt mutated tweak")
					}
					ct2, err := sc.Encrypt(pt, tweak)
					v3MustNoErr(t, err, "StringCipher Encrypt repeat")
					if ct2 != ct {
						t.Fatalf("StringCipher Encrypt not deterministic")
					}
					back, err := sc.Decrypt(ct, tweak)
					v3MustNoErr(t, err, "StringCipher Decrypt")
					if back != pt {
						t.Fatalf("StringCipher round-trip mismatch: got %q want %q", back, pt)
					}
					if !bytes.Equal(tweak, twSnap) {
						t.Fatalf("Decrypt mutated tweak")
					}
					if twLen == 0 {
						ctNil, err := sc.Encrypt(pt, nil)
						v3MustNoErr(t, err, "StringCipher nil tweak")
						ctEmpty, err := sc.Encrypt(pt, []byte{})
						v3MustNoErr(t, err, "StringCipher empty tweak")
						if ctNil != ct || ctEmpty != ct {
							t.Fatalf("nil/empty tweak differ")
						}
					}
				}
			})
		}
	}

	bc, err := fpe.NewByteCipher(key)
	v3MustNoErr(t, err, "NewByteCipher")
	for _, n := range []int{3, 4, 10, 16, 64} {
		t.Run(fmt.Sprintf("byte/n%d", n), func(t *testing.T) {
			for _, twLen := range tweakLens {
				rng := v3NewRNG(uint64(n)*917 + uint64(twLen)*13)
				allFF := bytes.Repeat([]byte{0xff}, n)
				zero := make([]byte, n)
				leadZero := rng.bytes(n)
				leadZero[0] = 0
				if n >= 3 {
					leadZero[1] = 0
				}
				variants := [][]byte{rng.bytes(n), zero, allFF, leadZero}
				for vi, pt := range variants {
					tweak := v3Tweak(twLen)
					ptSnap := slices.Clone(pt)
					twSnap := slices.Clone(tweak)
					ct, err := bc.Encrypt(pt, tweak)
					v3MustNoErr(t, err, fmt.Sprintf("ByteCipher Encrypt n=%d variant=%d", n, vi))
					if len(ct) != n {
						t.Fatalf("ciphertext length %d, want %d", len(ct), n)
					}
					if !bytes.Equal(pt, ptSnap) || !bytes.Equal(tweak, twSnap) {
						t.Fatalf("Encrypt mutated input")
					}
					if len(ct) > 0 && &ct[0] == &pt[0] {
						t.Fatalf("ciphertext aliases plaintext")
					}
					ct2, err := bc.Encrypt(pt, tweak)
					v3MustNoErr(t, err, "ByteCipher Encrypt repeat")
					if !bytes.Equal(ct2, ct) {
						t.Fatalf("ByteCipher Encrypt not deterministic")
					}
					back, err := bc.Decrypt(ct, tweak)
					v3MustNoErr(t, err, "ByteCipher Decrypt")
					if !bytes.Equal(back, ptSnap) {
						t.Fatalf("ByteCipher round-trip mismatch")
					}
					if twLen == 0 {
						ctNil, err := bc.Encrypt(pt, nil)
						v3MustNoErr(t, err, "ByteCipher nil tweak")
						ctEmpty, err := bc.Encrypt(pt, []byte{})
						v3MustNoErr(t, err, "ByteCipher empty tweak")
						if !bytes.Equal(ctNil, ct) || !bytes.Equal(ctEmpty, ct) {
							t.Fatalf("nil/empty tweak differ")
						}
					}
				}
			}
		})
	}
}

func TestV3CiphertextDiffersFromPlaintext(t *testing.T) {
	key := v3Key(16)
	cases := []struct {
		radix, minLen int
	}{
		{2, 20}, {3, 13}, {10, 6}, {16, 5}, {36, 4},
		{62, 4}, {256, 3}, {1000, 2}, {65535, 2}, {65536, 2},
	}
	for _, tc := range cases {
		c, err := fpe.NewCipher(tc.radix, key)
		v3MustNoErr(t, err, "NewCipher")
		n := tc.minLen + 1
		pt := v3NewRNG(uint64(tc.radix)*31+7).digits(tc.radix, n)
		for _, tweak := range [][]byte{nil, v3Tweak(16)} {
			ct, err := c.Encrypt(pt, tweak)
			v3MustNoErr(t, err, "Encrypt")
			if slices.Equal(ct, pt) {
				t.Errorf("radix=%d n=%d tweakLen=%d: ciphertext equals plaintext %v", tc.radix, n, len(tweak), pt)
			}
		}
	}
}

// --------------------- boundaries and validation order ----------------------

func TestV3DomainBoundaries(t *testing.T) {
	key := v3Key(16)
	bounds := []struct {
		radix, minLen int
	}{
		{2, 20}, {10, 6}, {16, 5}, {36, 4}, {62, 4}, {256, 3},
	}
	for _, b := range bounds {
		c, err := fpe.NewCipher(b.radix, key)
		v3MustNoErr(t, err, fmt.Sprintf("NewCipher(%d)", b.radix))
		below := make([]uint16, b.minLen-1)
		out, err := c.Encrypt(below, nil)
		v3RequireErr(t, err, fpe.ErrDomainTooSmall, fmt.Sprintf("radix %d n=%d Encrypt", b.radix, b.minLen-1))
		if out != nil {
			t.Fatalf("radix %d n=%d: non-nil output on error", b.radix, b.minLen-1)
		}
		out, err = c.Decrypt(below, nil)
		v3RequireErr(t, err, fpe.ErrDomainTooSmall, fmt.Sprintf("radix %d n=%d Decrypt", b.radix, b.minLen-1))
		if out != nil {
			t.Fatalf("radix %d n=%d: non-nil Decrypt output on error", b.radix, b.minLen-1)
		}
		at := make([]uint16, b.minLen)
		v3RoundTripCipher(t, c.Encrypt, c.Decrypt, b.radix, at, nil,
			fmt.Sprintf("radix %d at min length %d", b.radix, b.minLen))
	}

	// Radices whose minimum strict length is 2 accept n == 2.
	for _, radix := range []int{1000, 65535, 65536} {
		c, err := fpe.NewCipher(radix, key)
		v3MustNoErr(t, err, fmt.Sprintf("NewCipher(%d)", radix))
		pt := []uint16{0, uint16(radix - 1)}
		v3RoundTripCipher(t, c.Encrypt, c.Decrypt, radix, pt, nil, fmt.Sprintf("radix %d n=2", radix))
	}

	// n = 0 and n = 1 are ErrInputTooShort for Cipher, StringCipher, ByteCipher.
	c10, err := fpe.NewCipher(10, key)
	v3MustNoErr(t, err, "NewCipher(10)")
	for _, n := range []int{0, 1} {
		for _, tw := range [][]byte{nil, v3Tweak(5), make([]byte, 1<<20)} {
			pt := make([]uint16, n)
			out, err := c10.Encrypt(pt, tw)
			v3RequireErr(t, err, fpe.ErrInputTooShort, fmt.Sprintf("Cipher Encrypt n=%d tweakLen=%d", n, len(tw)))
			if out != nil {
				t.Fatalf("Cipher n=%d: non-nil output on error", n)
			}
			out, err = c10.Decrypt(pt, tw)
			v3RequireErr(t, err, fpe.ErrInputTooShort, fmt.Sprintf("Cipher Decrypt n=%d tweakLen=%d", n, len(tw)))
			if out != nil {
				t.Fatalf("Cipher Decrypt n=%d: non-nil output on error", n)
			}
		}
	}
	sc, err := fpe.NewStringCipher(key, "0123456789")
	v3MustNoErr(t, err, "NewStringCipher")
	for _, pt := range []string{"", "1", "x"} {
		for _, tw := range [][]byte{nil, make([]byte, 1<<20)} {
			out, err := sc.Encrypt(pt, tw)
			v3RequireErr(t, err, fpe.ErrInputTooShort, fmt.Sprintf("StringCipher Encrypt %q tweakLen=%d", pt, len(tw)))
			if out != "" {
				t.Fatalf("StringCipher Encrypt %q: non-empty output on error", pt)
			}
			out, err = sc.Decrypt(pt, tw)
			v3RequireErr(t, err, fpe.ErrInputTooShort, fmt.Sprintf("StringCipher Decrypt %q tweakLen=%d", pt, len(tw)))
			if out != "" {
				t.Fatalf("StringCipher Decrypt %q: non-empty output on error", pt)
			}
		}
	}
	bc, err := fpe.NewByteCipher(key)
	v3MustNoErr(t, err, "NewByteCipher")
	for _, n := range []int{0, 1} {
		for _, tw := range [][]byte{nil, make([]byte, 1<<20)} {
			pt := make([]byte, n)
			out, err := bc.Encrypt(pt, tw)
			v3RequireErr(t, err, fpe.ErrInputTooShort, fmt.Sprintf("ByteCipher Encrypt n=%d tweakLen=%d", n, len(tw)))
			if out != nil {
				t.Fatalf("ByteCipher Encrypt n=%d: non-nil output on error", n)
			}
			out, err = bc.Decrypt(pt, tw)
			v3RequireErr(t, err, fpe.ErrInputTooShort, fmt.Sprintf("ByteCipher Decrypt n=%d tweakLen=%d", n, len(tw)))
			if out != nil {
				t.Fatalf("ByteCipher Decrypt n=%d: non-nil output on error", n)
			}
		}
	}

	// ByteCipher minimum length is 3 (256^2 < 1,000,000 <= 256^3).
	outB, err := bc.Encrypt([]byte{1, 2}, nil)
	v3RequireErr(t, err, fpe.ErrDomainTooSmall, "ByteCipher n=2")
	if outB != nil {
		t.Fatalf("ByteCipher n=2: non-nil output on error")
	}
	outB, err = bc.Decrypt([]byte{1, 2}, nil)
	v3RequireErr(t, err, fpe.ErrDomainTooSmall, "ByteCipher Decrypt n=2")
	if outB != nil {
		t.Fatalf("ByteCipher Decrypt n=2: non-nil output on error")
	}
	outB, err = bc.Encrypt([]byte{0, 0, 0}, nil)
	v3MustNoErr(t, err, "ByteCipher n=3")
	if len(outB) != 3 {
		t.Fatalf("ByteCipher n=3 output length %d", len(outB))
	}
}

func TestV3InvalidConstructors(t *testing.T) {
	goodKey := v3Key(16)
	// Bad key lengths for all three constructors.
	badKeys := [][]byte{nil, {}, make([]byte, 1), make([]byte, 15), make([]byte, 17),
		make([]byte, 23), make([]byte, 25), make([]byte, 31), make([]byte, 33), make([]byte, 64)}
	for _, k := range badKeys {
		c, err := fpe.NewCipher(10, k)
		v3RequireErr(t, err, fpe.ErrInvalidKeySize, fmt.Sprintf("NewCipher keyLen=%d", len(k)))
		if c != nil {
			t.Fatalf("NewCipher keyLen=%d returned non-nil cipher", len(k))
		}
		sc, err := fpe.NewStringCipher(k, "0123456789")
		v3RequireErr(t, err, fpe.ErrInvalidKeySize, fmt.Sprintf("NewStringCipher keyLen=%d", len(k)))
		if sc != nil {
			t.Fatalf("NewStringCipher keyLen=%d returned non-nil cipher", len(k))
		}
		bc, err := fpe.NewByteCipher(k)
		v3RequireErr(t, err, fpe.ErrInvalidKeySize, fmt.Sprintf("NewByteCipher keyLen=%d", len(k)))
		if bc != nil {
			t.Fatalf("NewByteCipher keyLen=%d returned non-nil cipher", len(k))
		}
	}
	// Valid key lengths accepted.
	for _, ks := range []int{16, 24, 32} {
		if c, err := fpe.NewCipher(10, v3Key(ks)); err != nil || c == nil {
			t.Fatalf("NewCipher keyLen=%d failed: %v", ks, err)
		}
		if sc, err := fpe.NewStringCipher(v3Key(ks), "0123456789"); err != nil || sc == nil {
			t.Fatalf("NewStringCipher keyLen=%d failed: %v", ks, err)
		}
		if bc, err := fpe.NewByteCipher(v3Key(ks)); err != nil || bc == nil {
			t.Fatalf("NewByteCipher keyLen=%d failed: %v", ks, err)
		}
	}

	// Bad radices.
	for _, r := range []int{-100, -1, 0, 1, 65537, 65538, 1 << 20} {
		c, err := fpe.NewCipher(r, goodKey)
		v3RequireErr(t, err, fpe.ErrInvalidRadix, fmt.Sprintf("NewCipher radix=%d", r))
		if c != nil {
			t.Fatalf("NewCipher radix=%d returned non-nil cipher", r)
		}
	}
	for _, r := range []int{2, 3, 10, 16, 36, 62, 256, 1000, 65535, 65536} {
		if c, err := fpe.NewCipher(r, goodKey); err != nil || c == nil {
			t.Fatalf("NewCipher radix=%d failed: %v", r, err)
		}
	}

	// Key is validated before radix and before alphabet.
	_, err := fpe.NewCipher(1, nil)
	v3RequireErr(t, err, fpe.ErrInvalidKeySize, "NewCipher bad key and bad radix")
	_, err = fpe.NewCipher(1, make([]byte, 15))
	v3RequireErr(t, err, fpe.ErrInvalidKeySize, "NewCipher bad key and bad radix 2")
	_, err = fpe.NewStringCipher(make([]byte, 15), "a")
	v3RequireErr(t, err, fpe.ErrInvalidKeySize, "NewStringCipher bad key and bad alphabet")
	_, err = fpe.NewStringCipher(goodKey, "a")
	v3RequireErr(t, err, fpe.ErrInvalidAlphabet, "NewStringCipher one-rune alphabet")
}

func TestV3AlphabetErrors(t *testing.T) {
	key := v3Key(16)
	bad := []struct {
		name  string
		alpha string
	}{
		{"empty", ""},
		{"one-rune", "a"},
		{"duplicate-ascii", "00123456789"},
		{"duplicate-adjacent", "aab"},
		{"duplicate-tail", "abcdea"},
		{"duplicate-multibyte", "αβγα"},
		{"invalid-utf8", string([]byte{0xff, 'a', 'b'})},
		{"truncated-utf8", string([]byte{'a', 'b', 0xc3})},
		{"invalid-utf8-only", string([]byte{0xff})},
	}
	for _, tc := range bad {
		sc, err := fpe.NewStringCipher(key, tc.alpha)
		v3RequireErr(t, err, fpe.ErrInvalidAlphabet, "NewStringCipher "+tc.name)
		if sc != nil {
			t.Fatalf("%s: non-nil cipher on error", tc.name)
		}
	}

	// Exactly 65536 distinct runes is valid; 65537 is rejected.
	var b65536, b65537 strings.Builder
	for i := 0; i < 65536; i++ {
		b65536.WriteRune(rune(0xE000 + i))
	}
	b65537.WriteString(b65536.String())
	b65537.WriteRune(rune(0xE000 + 65536))
	sc, err := fpe.NewStringCipher(key, b65536.String())
	v3MustNoErr(t, err, "NewStringCipher 65536 runes")
	if sc == nil {
		t.Fatalf("NewStringCipher 65536 runes returned nil cipher")
	}
	scBad, err := fpe.NewStringCipher(key, b65537.String())
	v3RequireErr(t, err, fpe.ErrInvalidAlphabet, "NewStringCipher 65537 runes")
	if scBad != nil {
		t.Fatalf("NewStringCipher 65537 runes returned non-nil cipher")
	}

	// Two distinct runes are valid (radix 2).
	if sc2, err := fpe.NewStringCipher(key, "01"); err != nil || sc2 == nil {
		t.Fatalf("NewStringCipher \"01\" failed: %v", err)
	}
	// U+FFFD is an ordinary rune in an alphabet.
	if sc3, err := fpe.NewStringCipher(key, "a\uFFFD"); err != nil || sc3 == nil {
		t.Fatalf("NewStringCipher with U+FFFD failed: %v", err)
	}
}

func TestV3ValidationAndPrecedence(t *testing.T) {
	key := v3Key(16)
	c10, err := fpe.NewCipher(10, key)
	v3MustNoErr(t, err, "NewCipher(10)")
	c2, err := fpe.NewCipher(2, key)
	v3MustNoErr(t, err, "NewCipher(2)")
	c65535, err := fpe.NewCipher(65535, key)
	v3MustNoErr(t, err, "NewCipher(65535)")
	c65536, err := fpe.NewCipher(65536, key)
	v3MustNoErr(t, err, "NewCipher(65536)")

	// Symbol out of range, with index information in the error text.
	symCases := []struct {
		name string
		c    *fpe.Cipher
		in   []uint16
		want string
	}{
		{"index2", c10, []uint16{1, 2, 10, 4, 5, 6}, "index 2"},
		{"index0", c10, []uint16{10, 2, 3, 4, 5, 6}, "index 0"},
		{"index5", c10, []uint16{1, 2, 3, 4, 5, 65535}, "index 5"},
		{"radix2", c2, []uint16{0, 1, 2, 0, 1}, "index 2"},
		{"radix65535", c65535, []uint16{0, 65535}, "index 1"},
		{"shortsymbol", c10, []uint16{10, 0}, "index 0"},
		{"domain-but-bad-symbol", c10, []uint16{1, 2, 3, 4, 10}, "index 4"},
	}
	for _, tc := range symCases {
		for _, tw := range [][]byte{nil, v3Tweak(100)} {
			out, err := tc.c.Encrypt(tc.in, tw)
			v3RequireErr(t, err, fpe.ErrSymbolOutOfRange, "Cipher Encrypt "+tc.name)
			if out != nil {
				t.Fatalf("%s: non-nil output on error", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: error %q does not contain %q", tc.name, err, tc.want)
			}
			out, err = tc.c.Decrypt(tc.in, tw)
			v3RequireErr(t, err, fpe.ErrSymbolOutOfRange, "Cipher Decrypt "+tc.name)
			if out != nil {
				t.Fatalf("%s: non-nil Decrypt output on error", tc.name)
			}
		}
	}

	// Input length is checked before symbols.
	out, err := c10.Encrypt([]uint16{10}, nil)
	v3RequireErr(t, err, fpe.ErrInputTooShort, "too-short with bad symbol")
	if out != nil {
		t.Fatalf("non-nil output on too-short error")
	}
	out, err = c10.Decrypt([]uint16{10}, nil)
	v3RequireErr(t, err, fpe.ErrInputTooShort, "Decrypt too-short with bad symbol")
	if out != nil {
		t.Fatalf("non-nil Decrypt output on too-short error")
	}

	// Symbols are checked before domain: radix 10, n = 5.
	out, err = c10.Encrypt([]uint16{1, 2, 3, 4, 5}, nil)
	v3RequireErr(t, err, fpe.ErrDomainTooSmall, "radix 10 n=5 valid symbols")
	if out != nil {
		t.Fatalf("non-nil output on domain error")
	}
	out, err = c10.Encrypt([]uint16{10, 2, 3, 4, 5}, nil)
	v3RequireErr(t, err, fpe.ErrSymbolOutOfRange, "radix 10 n=5 bad symbol at index 0")
	if out != nil {
		t.Fatalf("non-nil output on symbol error")
	}
	if !strings.Contains(err.Error(), "index 0") {
		t.Errorf("error %q does not mention index 0", err)
	}

	// radix 65536 accepts every uint16 numeral.
	allMax := []uint16{0xffff, 0xffff, 0x0000, 0xffff}
	v3RoundTripCipher(t, c65536.Encrypt, c65536.Decrypt, 65536, allMax, v3Tweak(16), "radix 65536 uint16 range")

	// StringCipher validation: UTF-8 before membership before domain.
	sc, err := fpe.NewStringCipher(key, "0123456789")
	v3MustNoErr(t, err, "NewStringCipher")
	strCases := []struct {
		name    string
		in      string
		want    error
		wantMsg string
	}{
		{"too-short", "1", fpe.ErrInputTooShort, ""},
		{"too-short-bad-symbol", "x", fpe.ErrInputTooShort, ""},
		{"domain-too-small", "12345", fpe.ErrDomainTooSmall, "minimum 6"},
		{"domain-too-small-n5-bad-symbol", "1234x", fpe.ErrSymbolNotInAlphabet, "index 4"},
		{"unknown-index0", "x23456", fpe.ErrSymbolNotInAlphabet, "index 0"},
		{"unknown-index2", "12x456", fpe.ErrSymbolNotInAlphabet, "index 2"},
		{"invalid-utf8", "12\xff34", fpe.ErrInvalidUTF8, "index 2"},
		{"invalid-utf8-n2", "1\xff", fpe.ErrInvalidUTF8, "index 1"},
		{"invalid-utf8-before-symbol", "12x\xff", fpe.ErrInvalidUTF8, "index 3"},
		{"invalid-utf8-n5-domain", "1234\xff", fpe.ErrInvalidUTF8, "index 4"},
		{"invalid-utf8-n6-domain-ok", "12345\xff", fpe.ErrInvalidUTF8, "index 5"},
	}
	for _, tc := range strCases {
		for _, tw := range [][]byte{nil, v3Tweak(100), make([]byte, 1<<20)} {
			outS, err := sc.Encrypt(tc.in, tw)
			v3RequireErr(t, err, tc.want, "StringCipher Encrypt "+tc.name)
			if outS != "" {
				t.Fatalf("%s: non-empty output %q on error", tc.name, outS)
			}
			if tc.wantMsg != "" && !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("%s: error %q does not contain %q", tc.name, err, tc.wantMsg)
			}
			outS, err = sc.Decrypt(tc.in, tw)
			v3RequireErr(t, err, tc.want, "StringCipher Decrypt "+tc.name)
			if outS != "" {
				t.Fatalf("%s: non-empty Decrypt output %q on error", tc.name, outS)
			}
		}
	}

	// ByteCipher domain check with an oversized tweak.
	bc, err := fpe.NewByteCipher(key)
	v3MustNoErr(t, err, "NewByteCipher")
	outB, err := bc.Encrypt([]byte{1, 2}, make([]byte, 1<<20))
	v3RequireErr(t, err, fpe.ErrDomainTooSmall, "ByteCipher n=2 large tweak")
	if outB != nil {
		t.Fatalf("ByteCipher n=2 non-nil output on error")
	}

	// Wrong key or tweak silently decrypts to a different value, never errors.
	ct, err := c10.Encrypt([]uint16{0, 1, 2, 3, 4, 5}, nil)
	v3MustNoErr(t, err, "Encrypt for wrong-tweak test")
	wrong, err := c10.Decrypt(ct, v3Tweak(16))
	v3MustNoErr(t, err, "Decrypt with wrong tweak")
	if slices.Equal(wrong, []uint16{0, 1, 2, 3, 4, 5}) {
		t.Errorf("decryption with a different tweak returned the original plaintext")
	}
	otherKeyCipher, err := fpe.NewCipher(10, v3Key(32))
	v3MustNoErr(t, err, "NewCipher other key")
	wrongKey, err := otherKeyCipher.Decrypt(ct, nil)
	v3MustNoErr(t, err, "Decrypt with wrong key")
	if slices.Equal(wrongKey, []uint16{0, 1, 2, 3, 4, 5}) {
		t.Errorf("decryption with a different key returned the original plaintext")
	}
}

func TestV3UninitializedReceivers(t *testing.T) {
	ptU := []uint16{0, 1, 2, 3, 4, 5}
	ptS := "123456"
	ptB := []byte{1, 2, 3}
	tw := v3Tweak(8)

	// Cipher: nil pointer and zero value.
	{
		var nilC *fpe.Cipher
		var zeroC fpe.Cipher
		recvs := []struct {
			name string
			c    *fpe.Cipher
		}{
			{"nil", nilC},
			{"zero-value", &zeroC},
		}
		for _, r := range recvs {
			out, err := r.c.Encrypt(ptU, tw)
			v3RequireErr(t, err, fpe.ErrUninitializedCipher, "Cipher "+r.name+" Encrypt")
			if out != nil {
				t.Fatalf("Cipher %s Encrypt: non-nil output", r.name)
			}
			out, err = r.c.Decrypt(ptU, tw)
			v3RequireErr(t, err, fpe.ErrUninitializedCipher, "Cipher "+r.name+" Decrypt")
			if out != nil {
				t.Fatalf("Cipher %s Decrypt: non-nil output", r.name)
			}
		}
		// Direct method calls on the zero value and nil pointer.
		out, err := zeroC.Encrypt(ptU, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "zeroC.Encrypt")
		if out != nil {
			t.Fatalf("zeroC.Encrypt: non-nil output")
		}
		out, err = zeroC.Decrypt(ptU, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "zeroC.Decrypt")
		if out != nil {
			t.Fatalf("zeroC.Decrypt: non-nil output")
		}
		out, err = nilC.Encrypt(ptU, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "nilC.Encrypt")
		if out != nil {
			t.Fatalf("nilC.Encrypt: non-nil output")
		}
		out, err = nilC.Decrypt(ptU, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "nilC.Decrypt")
		if out != nil {
			t.Fatalf("nilC.Decrypt: non-nil output")
		}
	}

	// StringCipher: nil pointer and zero value.
	{
		var nilS *fpe.StringCipher
		var zeroS fpe.StringCipher
		recvs := []struct {
			name string
			c    *fpe.StringCipher
		}{
			{"nil", nilS},
			{"zero-value", &zeroS},
		}
		for _, r := range recvs {
			out, err := r.c.Encrypt(ptS, tw)
			v3RequireErr(t, err, fpe.ErrUninitializedCipher, "StringCipher "+r.name+" Encrypt")
			if out != "" {
				t.Fatalf("StringCipher %s Encrypt: non-empty output %q", r.name, out)
			}
			out, err = r.c.Decrypt(ptS, tw)
			v3RequireErr(t, err, fpe.ErrUninitializedCipher, "StringCipher "+r.name+" Decrypt")
			if out != "" {
				t.Fatalf("StringCipher %s Decrypt: non-empty output %q", r.name, out)
			}
		}
		out, err := zeroS.Encrypt(ptS, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "zeroS.Encrypt")
		if out != "" {
			t.Fatalf("zeroS.Encrypt: non-empty output")
		}
		out, err = zeroS.Decrypt(ptS, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "zeroS.Decrypt")
		if out != "" {
			t.Fatalf("zeroS.Decrypt: non-empty output")
		}
		out, err = nilS.Encrypt(ptS, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "nilS.Encrypt")
		if out != "" {
			t.Fatalf("nilS.Encrypt: non-empty output")
		}
		out, err = nilS.Decrypt(ptS, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "nilS.Decrypt")
		if out != "" {
			t.Fatalf("nilS.Decrypt: non-empty output")
		}
	}

	// ByteCipher: nil pointer and zero value.
	{
		var nilB *fpe.ByteCipher
		var zeroB fpe.ByteCipher
		recvs := []struct {
			name string
			c    *fpe.ByteCipher
		}{
			{"nil", nilB},
			{"zero-value", &zeroB},
		}
		for _, r := range recvs {
			out, err := r.c.Encrypt(ptB, tw)
			v3RequireErr(t, err, fpe.ErrUninitializedCipher, "ByteCipher "+r.name+" Encrypt")
			if out != nil {
				t.Fatalf("ByteCipher %s Encrypt: non-nil output", r.name)
			}
			out, err = r.c.Decrypt(ptB, tw)
			v3RequireErr(t, err, fpe.ErrUninitializedCipher, "ByteCipher "+r.name+" Decrypt")
			if out != nil {
				t.Fatalf("ByteCipher %s Decrypt: non-nil output", r.name)
			}
		}
		out, err := zeroB.Encrypt(ptB, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "zeroB.Encrypt")
		if out != nil {
			t.Fatalf("zeroB.Encrypt: non-nil output")
		}
		out, err = zeroB.Decrypt(ptB, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "zeroB.Decrypt")
		if out != nil {
			t.Fatalf("zeroB.Decrypt: non-nil output")
		}
		out, err = nilB.Encrypt(ptB, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "nilB.Encrypt")
		if out != nil {
			t.Fatalf("nilB.Encrypt: non-nil output")
		}
		out, err = nilB.Decrypt(ptB, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "nilB.Decrypt")
		if out != nil {
			t.Fatalf("nilB.Decrypt: non-nil output")
		}
	}

	// Uninitialized errors take precedence over input-length errors.
	{
		var z fpe.Cipher
		out, err := z.Encrypt(nil, make([]byte, 1<<20))
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "zero Cipher with bad input")
		if out != nil {
			t.Fatalf("zero Cipher with bad input: non-nil output")
		}
		var zs fpe.StringCipher
		outS, err := zs.Encrypt("", nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "zero StringCipher with empty input")
		if outS != "" {
			t.Fatalf("zero StringCipher with empty input: non-empty output")
		}
		var zb fpe.ByteCipher
		outB, err := zb.Encrypt(nil, nil)
		v3RequireErr(t, err, fpe.ErrUninitializedCipher, "zero ByteCipher with empty input")
		if outB != nil {
			t.Fatalf("zero ByteCipher with empty input: non-nil output")
		}
	}
}

// ---------------------- exhaustive permutation test -------------------------

// TestV3ExhaustivePermutationRadix10Len6 encrypts every one of the 1,000,000
// six-digit inputs (domain radix 10, n = 6 is exactly the strict floor) and
// asserts the ciphertexts are all distinct six-digit numerals. A deterministic
// subset is then decrypted and compared with the original input.
func TestV3ExhaustivePermutationRadix10Len6(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping exhaustive 10^6 permutation test in -short mode")
	}
	const total = 1000000
	const n = 6
	start := time.Now()

	c, err := fpe.NewCipher(10, v3Key(16))
	v3MustNoErr(t, err, "NewCipher(10)")

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > total {
		workers = total
	}
	seen := make([]atomic.Uint64, total/64)
	var collisions, badShape, encErrors atomic.Int64
	chunk := (total + workers - 1) / workers

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		lo := w * chunk
		hi := lo + chunk
		if hi > total {
			hi = total
		}
		if lo >= hi {
			break
		}
		wg.Add(1)
		go func(lo, hi int) {
			defer wg.Done()
			var pt [n]uint16
			for x := lo; x < hi; x++ {
				v := x
				for i := n - 1; i >= 0; i-- {
					pt[i] = uint16(v % 10)
					v /= 10
				}
				ct, err := c.Encrypt(pt[:], nil)
				if err != nil {
					encErrors.Add(1)
					continue
				}
				if len(ct) != n {
					badShape.Add(1)
					continue
				}
				idx := 0
				ok := true
				for _, d := range ct {
					if d >= 10 {
						ok = false
						break
					}
					idx = idx*10 + int(d)
				}
				if !ok || idx < 0 || idx >= total {
					badShape.Add(1)
					continue
				}
				word := &seen[idx/64]
				mask := uint64(1) << uint(idx%64)
				for {
					old := word.Load()
					if old&mask != 0 {
						collisions.Add(1)
						break
					}
					if word.CompareAndSwap(old, old|mask) {
						break
					}
				}
			}
		}(lo, hi)
	}
	wg.Wait()

	if encErrors.Load() != 0 {
		t.Fatalf("%d Encrypt calls returned errors during exhaustive sweep", encErrors.Load())
	}
	if badShape.Load() != 0 {
		t.Fatalf("%d ciphertexts were not valid %d-digit base-10 numerals", badShape.Load(), n)
	}
	if collisions.Load() != 0 {
		t.Fatalf("%d ciphertext collisions detected; Encrypt is not injective on radix 10 n=6", collisions.Load())
	}
	count := 0
	for i := range seen {
		count += bits.OnesCount64(seen[i].Load())
	}
	if count != total {
		t.Fatalf("distinct ciphertexts = %d, want %d", count, total)
	}

	// Decrypt a deterministic subset, including all-zero, all-max, and
	// regular strides across the domain.
	decryptChecked := 0
	check := func(x int) {
		t.Helper()
		pt := make([]uint16, n)
		v := x
		for i := n - 1; i >= 0; i-- {
			pt[i] = uint16(v % 10)
			v /= 10
		}
		ct, err := c.Encrypt(pt, nil)
		v3MustNoErr(t, err, fmt.Sprintf("Encrypt(%d)", x))
		back, err := c.Decrypt(ct, nil)
		v3MustNoErr(t, err, fmt.Sprintf("Decrypt(Encrypt(%d))", x))
		if !slices.Equal(back, pt) {
			t.Fatalf("Decrypt(Encrypt(%d)) = %v, want %v", x, back, pt)
		}
		decryptChecked++
	}
	for _, x := range []int{0, 1, 9, 10, 99, 999, 1000, 9999, 100000, 123456, 543210, 999998, 999999} {
		check(x)
	}
	for x := 0; x < total; x += 1000 {
		check(x)
	}

	t.Logf("exhaustive permutation: %d inputs, %d workers, %d decrypt checks, elapsed %s",
		total, workers, decryptChecked, time.Since(start).Round(time.Millisecond))
}

// --------------------------- sensitivity tests ------------------------------

func TestV3KeyTweakSensitivity(t *testing.T) {
	pt := []uint16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}

	// AES-128: every single-bit key flip must change the ciphertext.
	baseKey := v3Key(16)
	baseC, err := fpe.NewCipher(10, baseKey)
	v3MustNoErr(t, err, "NewCipher AES-128")
	baseCT, err := baseC.Encrypt(pt, nil)
	v3MustNoErr(t, err, "Encrypt base")
	for bit := 0; bit < 128; bit++ {
		k := slices.Clone(baseKey)
		k[bit/8] ^= 1 << uint(bit%8)
		c, err := fpe.NewCipher(10, k)
		v3MustNoErr(t, err, fmt.Sprintf("NewCipher flipped bit %d", bit))
		ct, err := c.Encrypt(pt, nil)
		v3MustNoErr(t, err, fmt.Sprintf("Encrypt flipped bit %d", bit))
		if slices.Equal(ct, baseCT) {
			t.Errorf("flipping AES-128 key bit %d did not change the ciphertext", bit)
		}
		dec, err := c.Decrypt(baseCT, nil)
		v3MustNoErr(t, err, fmt.Sprintf("Decrypt flipped bit %d", bit))
		if slices.Equal(dec, pt) {
			t.Errorf("decrypting with flipped AES-128 key bit %d returned the original plaintext", bit)
		}
	}

	// AES-192 and AES-256: sampled bit flips also change the ciphertext.
	for _, ks := range []int{24, 32} {
		key := v3Key(ks)
		c, err := fpe.NewCipher(10, key)
		v3MustNoErr(t, err, fmt.Sprintf("NewCipher AES-%d", ks*8))
		base, err := c.Encrypt(pt, nil)
		v3MustNoErr(t, err, "Encrypt base")
		for bit := 0; bit < ks*8; bit += 7 {
			k := slices.Clone(key)
			k[bit/8] ^= 1 << uint(bit%8)
			c2, err := fpe.NewCipher(10, k)
			v3MustNoErr(t, err, fmt.Sprintf("NewCipher AES-%d flipped bit %d", ks*8, bit))
			ct, err := c2.Encrypt(pt, nil)
			v3MustNoErr(t, err, "Encrypt flipped")
			if slices.Equal(ct, base) {
				t.Errorf("flipping AES-%d key bit %d did not change the ciphertext", ks*8, bit)
			}
		}
		// Last bit of the key.
		k := slices.Clone(key)
		k[ks-1] ^= 0x80
		c2, err := fpe.NewCipher(10, k)
		v3MustNoErr(t, err, "NewCipher flipped last bit")
		ct, err := c2.Encrypt(pt, nil)
		v3MustNoErr(t, err, "Encrypt flipped last bit")
		if slices.Equal(ct, base) {
			t.Errorf("flipping AES-%d key last bit did not change the ciphertext", ks*8)
		}
	}

	// Tweak single-bit flips (16-byte tweak).
	tweak := v3Tweak(16)
	baseTW, err := baseC.Encrypt(pt, tweak)
	v3MustNoErr(t, err, "Encrypt base tweak")
	for bit := 0; bit < 128; bit++ {
		tw := slices.Clone(tweak)
		tw[bit/8] ^= 1 << uint(bit%8)
		ct, err := baseC.Encrypt(pt, tw)
		v3MustNoErr(t, err, fmt.Sprintf("Encrypt tweak bit %d", bit))
		if slices.Equal(ct, baseTW) {
			t.Errorf("flipping tweak bit %d did not change the ciphertext", bit)
		}
	}

	// Tweak length and content changes.
	for _, tw := range [][]byte{nil, v3Tweak(1), v3Tweak(15), v3Tweak(17), v3Tweak(32), v3Tweak(100)} {
		ct, err := baseC.Encrypt(pt, tw)
		v3MustNoErr(t, err, fmt.Sprintf("Encrypt tweakLen=%d", len(tw)))
		if slices.Equal(ct, baseTW) {
			t.Errorf("tweak length %d produced the same ciphertext as the 16-byte tweak", len(tw))
		}
	}

	// Plaintext change must change ciphertext (permutation property).
	pt2 := slices.Clone(pt)
	pt2[len(pt2)-1] = 8
	ct2, err := baseC.Encrypt(pt2, nil)
	v3MustNoErr(t, err, "Encrypt changed plaintext")
	if slices.Equal(ct2, baseCT) {
		t.Errorf("changing one plaintext symbol did not change the ciphertext")
	}

	// StringCipher and ByteCipher key sensitivity samples.
	sc, err := fpe.NewStringCipher(baseKey, "0123456789")
	v3MustNoErr(t, err, "NewStringCipher")
	scCT, err := sc.Encrypt("0123456789", nil)
	v3MustNoErr(t, err, "StringCipher Encrypt")
	for bit := 0; bit < 128; bit += 11 {
		k := slices.Clone(baseKey)
		k[bit/8] ^= 1 << uint(bit%8)
		sc2, err := fpe.NewStringCipher(k, "0123456789")
		v3MustNoErr(t, err, "NewStringCipher flipped key")
		ct, err := sc2.Encrypt("0123456789", nil)
		v3MustNoErr(t, err, "StringCipher Encrypt flipped key")
		if ct == scCT {
			t.Errorf("StringCipher: flipping key bit %d did not change ciphertext", bit)
		}
	}
	bc, err := fpe.NewByteCipher(baseKey)
	v3MustNoErr(t, err, "NewByteCipher")
	bcCT, err := bc.Encrypt([]byte{0, 1, 2, 3, 4}, nil)
	v3MustNoErr(t, err, "ByteCipher Encrypt")
	for bit := 0; bit < 128; bit += 11 {
		k := slices.Clone(baseKey)
		k[bit/8] ^= 1 << uint(bit%8)
		bc2, err := fpe.NewByteCipher(k)
		v3MustNoErr(t, err, "NewByteCipher flipped key")
		ct, err := bc2.Encrypt([]byte{0, 1, 2, 3, 4}, nil)
		v3MustNoErr(t, err, "ByteCipher Encrypt flipped key")
		if bytes.Equal(ct, bcCT) {
			t.Errorf("ByteCipher: flipping key bit %d did not change ciphertext", bit)
		}
	}
}

// ---------------------------- concurrency -----------------------------------

func v3RunConcurrent(t *testing.T, workers, loops, nJobs int, fn func(id, l, j int) error) {
	t.Helper()
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for l := 0; l < loops; l++ {
				for j := 0; j < nJobs; j++ {
					job := (j + id + l) % nJobs
					if err := fn(id, l, job); err != nil {
						select {
						case errCh <- fmt.Errorf("worker %d loop %d job %d: %w", id, l, job, err):
						default:
						}
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestV3Concurrency(t *testing.T) {
	const workers = 16
	const loops = 8
	key := v3Key(16)

	t.Run("Cipher", func(t *testing.T) {
		c, err := fpe.NewCipher(10, key)
		v3MustNoErr(t, err, "NewCipher")
		type job struct {
			pt, ct []uint16
			tweak  []byte
		}
		tweakLens := []int{0, 1, 16, 32, 100}
		jobs := make([]job, 8)
		for i := range jobs {
			n := 6 + i
			pt := v3NewRNG(uint64(i)*97+5).digits(10, n)
			pt[0] = 0 // include leading zero
			tw := v3Tweak(tweakLens[i%len(tweakLens)])
			ct, err := c.Encrypt(pt, tw)
			v3MustNoErr(t, err, "precompute Encrypt")
			jobs[i] = job{pt: pt, ct: ct, tweak: tw}
		}
		v3RunConcurrent(t, workers, loops, len(jobs), func(id, l, j int) error {
			jb := jobs[j]
			ct, err := c.Encrypt(jb.pt, jb.tweak)
			if err != nil {
				return fmt.Errorf("Encrypt: %w", err)
			}
			if !slices.Equal(ct, jb.ct) {
				return fmt.Errorf("Encrypt result differs from serial expected")
			}
			back, err := c.Decrypt(jb.ct, jb.tweak)
			if err != nil {
				return fmt.Errorf("Decrypt: %w", err)
			}
			if !slices.Equal(back, jb.pt) {
				return fmt.Errorf("Decrypt result differs from input")
			}
			return nil
		})
	})

	t.Run("StringCipher", func(t *testing.T) {
		alpha := "aé中😀bß日🚀αω"
		sc, err := fpe.NewStringCipher(key, alpha)
		v3MustNoErr(t, err, "NewStringCipher")
		runes := []rune(alpha)
		type job struct {
			pt, ct string
			tweak  []byte
		}
		tweakLens := []int{0, 1, 16, 32, 100}
		jobs := make([]job, 8)
		for i := range jobs {
			n := 6 + i
			ptRunes := []rune(v3MakeString(v3NewRNG(uint64(i)*131+9), runes, n))
			ptRunes[0] = runes[0] // leading zero-alphabet symbol
			pt := string(ptRunes)
			tw := v3Tweak(tweakLens[i%len(tweakLens)])
			ct, err := sc.Encrypt(pt, tw)
			v3MustNoErr(t, err, "precompute Encrypt")
			jobs[i] = job{pt: pt, ct: ct, tweak: tw}
		}
		v3RunConcurrent(t, workers, loops, len(jobs), func(id, l, j int) error {
			jb := jobs[j]
			ct, err := sc.Encrypt(jb.pt, jb.tweak)
			if err != nil {
				return fmt.Errorf("Encrypt: %w", err)
			}
			if ct != jb.ct {
				return fmt.Errorf("Encrypt result differs from serial expected")
			}
			back, err := sc.Decrypt(jb.ct, jb.tweak)
			if err != nil {
				return fmt.Errorf("Decrypt: %w", err)
			}
			if back != jb.pt {
				return fmt.Errorf("Decrypt result differs from input")
			}
			return nil
		})
	})

	t.Run("ByteCipher", func(t *testing.T) {
		bc, err := fpe.NewByteCipher(key)
		v3MustNoErr(t, err, "NewByteCipher")
		type job struct {
			pt, ct []byte
			tweak  []byte
		}
		tweakLens := []int{0, 1, 16, 32, 100}
		jobs := make([]job, 8)
		for i := range jobs {
			n := 3 + i*2
			pt := v3NewRNG(uint64(i)*57 + 3).bytes(n)
			pt[0] = 0
			tw := v3Tweak(tweakLens[i%len(tweakLens)])
			ct, err := bc.Encrypt(pt, tw)
			v3MustNoErr(t, err, "precompute Encrypt")
			jobs[i] = job{pt: pt, ct: ct, tweak: tw}
		}
		v3RunConcurrent(t, workers, loops, len(jobs), func(id, l, j int) error {
			jb := jobs[j]
			ct, err := bc.Encrypt(jb.pt, jb.tweak)
			if err != nil {
				return fmt.Errorf("Encrypt: %w", err)
			}
			if !bytes.Equal(ct, jb.ct) {
				return fmt.Errorf("Encrypt result differs from serial expected")
			}
			back, err := bc.Decrypt(jb.ct, jb.tweak)
			if err != nil {
				return fmt.Errorf("Decrypt: %w", err)
			}
			if !bytes.Equal(back, jb.pt) {
				return fmt.Errorf("Decrypt result differs from input")
			}
			return nil
		})
	})
}

// ------------------- input non-mutation and isolation -----------------------

func TestV3InputNonMutationAndOutputIsolation(t *testing.T) {
	key := v3Key(16)

	t.Run("Cipher", func(t *testing.T) {
		c, err := fpe.NewCipher(10, slices.Clone(key))
		v3MustNoErr(t, err, "NewCipher")
		pt := []uint16{0, 0, 1, 2, 3, 4, 5, 6, 7, 8}
		tweak := v3Tweak(16)
		ptSnap := slices.Clone(pt)
		twSnap := slices.Clone(tweak)

		ct1, err := c.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt")
		if !slices.Equal(pt, ptSnap) || !bytes.Equal(tweak, twSnap) {
			t.Fatalf("Encrypt mutated plaintext or tweak")
		}
		if &ct1[0] == &pt[0] {
			t.Fatalf("Encrypt output aliases plaintext")
		}
		ctSnap := slices.Clone(ct1)

		// Mutating the output must not affect the input or later calls.
		for i := range ct1 {
			ct1[i] ^= 1
		}
		if !slices.Equal(pt, ptSnap) {
			t.Fatalf("mutating ciphertext affected plaintext")
		}
		ct2, err := c.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt repeat")
		if !slices.Equal(ct2, ctSnap) {
			t.Fatalf("mutating an earlier output changed a later Encrypt result")
		}
		if &ct2[0] == &ct1[0] {
			t.Fatalf("separate Encrypt calls share backing storage")
		}

		// Mutating the plaintext after the call must not affect earlier output.
		pt[2] ^= 1
		if !slices.Equal(ct2, ctSnap) {
			t.Fatalf("mutating plaintext affected a previous ciphertext")
		}
		ct3, err := c.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt mutated plaintext")
		if slices.Equal(ct3, ctSnap) {
			t.Fatalf("changing plaintext did not change ciphertext")
		}
		copy(pt, ptSnap)

		// Tweak reuse and mutation after calls.
		tw2 := slices.Clone(tweak)
		ct4, err := c.Encrypt(pt, tw2)
		v3MustNoErr(t, err, "Encrypt reused tweak")
		if !slices.Equal(ct4, ctSnap) {
			t.Fatalf("reusing an equal tweak changed the ciphertext")
		}
		tw2[0] ^= 0xff
		if !slices.Equal(ct4, ctSnap) {
			t.Fatalf("mutating tweak after the call affected earlier output")
		}
		if !bytes.Equal(tweak, twSnap) {
			t.Fatalf("original tweak was mutated via another slice")
		}
		ct5, err := c.Encrypt(pt, tw2)
		v3MustNoErr(t, err, "Encrypt mutated tweak")
		if slices.Equal(ct5, ctSnap) {
			t.Fatalf("changing tweak did not change ciphertext")
		}

		// Decrypt output isolation.
		ctBefore := slices.Clone(ctSnap)
		back, err := c.Decrypt(ctSnap, tweak)
		v3MustNoErr(t, err, "Decrypt")
		if !slices.Equal(ctSnap, ctBefore) {
			t.Fatalf("Decrypt mutated ciphertext")
		}
		if !slices.Equal(back, ptSnap) {
			t.Fatalf("Decrypt result mismatch")
		}
		if &back[0] == &ctSnap[0] {
			t.Fatalf("Decrypt output aliases ciphertext")
		}
		backSnap := slices.Clone(back)
		back[0] = 9
		if !slices.Equal(ctSnap, ctBefore) {
			t.Fatalf("mutating Decrypt output affected ciphertext")
		}
		back2, err := c.Decrypt(ctSnap, tweak)
		v3MustNoErr(t, err, "Decrypt repeat")
		if !slices.Equal(back2, backSnap) {
			t.Fatalf("mutating an earlier Decrypt output changed a later result")
		}

		// Mutating the key slice after construction must not change behavior.
		k := v3Key(16)
		cKey, err := fpe.NewCipher(10, k)
		v3MustNoErr(t, err, "NewCipher for key mutation")
		before, err := cKey.Encrypt(ptSnap, nil)
		v3MustNoErr(t, err, "Encrypt before key mutation")
		for i := range k {
			k[i] = 0xff
		}
		after, err := cKey.Encrypt(ptSnap, nil)
		v3MustNoErr(t, err, "Encrypt after key mutation")
		if !slices.Equal(before, after) {
			t.Fatalf("mutating the key slice after NewCipher changed ciphertext")
		}
	})

	t.Run("StringCipher", func(t *testing.T) {
		k := v3Key(16)
		sc, err := fpe.NewStringCipher(k, "0123456789")
		v3MustNoErr(t, err, "NewStringCipher")
		pt := "000123456789"
		tweak := v3Tweak(16)
		twSnap := slices.Clone(tweak)

		ct1, err := sc.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt")
		if !bytes.Equal(tweak, twSnap) {
			t.Fatalf("Encrypt mutated tweak")
		}
		ct2, err := sc.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt repeat")
		if ct1 != ct2 {
			t.Fatalf("StringCipher outputs are not deterministic")
		}
		tw2 := slices.Clone(tweak)
		tw2[0] ^= 0xff
		if !bytes.Equal(tweak, twSnap) {
			t.Fatalf("tweak slice mutation leaked into original tweak")
		}
		ct3, err := sc.Encrypt(pt, tw2)
		v3MustNoErr(t, err, "Encrypt mutated tweak")
		if ct3 == ct1 {
			t.Fatalf("changing tweak did not change ciphertext")
		}
		// Original tweak still yields the original ciphertext.
		ct4, err := sc.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt original tweak")
		if ct4 != ct1 {
			t.Fatalf("original tweak output changed after unrelated tweak mutation")
		}

		// Mutating the key slice after construction must not change behavior.
		for i := range k {
			k[i] = 0
		}
		ct5, err := sc.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt after key mutation")
		if ct5 != ct1 {
			t.Fatalf("mutating the key slice after NewStringCipher changed ciphertext")
		}
	})

	t.Run("ByteCipher", func(t *testing.T) {
		k := v3Key(16)
		bc, err := fpe.NewByteCipher(k)
		v3MustNoErr(t, err, "NewByteCipher")
		pt := []byte{0, 0, 1, 2, 0xff, 3, 4, 5}
		tweak := v3Tweak(16)
		ptSnap := slices.Clone(pt)
		twSnap := slices.Clone(tweak)

		ct1, err := bc.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt")
		if !bytes.Equal(pt, ptSnap) || !bytes.Equal(tweak, twSnap) {
			t.Fatalf("Encrypt mutated input")
		}
		if &ct1[0] == &pt[0] {
			t.Fatalf("Encrypt output aliases plaintext")
		}
		ctSnap := slices.Clone(ct1)
		ct1[0] ^= 0xff
		if !bytes.Equal(pt, ptSnap) {
			t.Fatalf("mutating ciphertext affected plaintext")
		}
		ct2, err := bc.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt repeat")
		if !bytes.Equal(ct2, ctSnap) {
			t.Fatalf("mutating an earlier output changed a later Encrypt result")
		}
		if &ct2[0] == &ct1[0] {
			t.Fatalf("separate Encrypt calls share backing storage")
		}
		pt[2] ^= 0xff
		if !bytes.Equal(ct2, ctSnap) {
			t.Fatalf("mutating plaintext affected a previous ciphertext")
		}
		ct3, err := bc.Encrypt(pt, tweak)
		v3MustNoErr(t, err, "Encrypt mutated plaintext")
		if bytes.Equal(ct3, ctSnap) {
			t.Fatalf("changing plaintext did not change ciphertext")
		}
		copy(pt, ptSnap)

		tw2 := slices.Clone(tweak)
		ct4, err := bc.Encrypt(pt, tw2)
		v3MustNoErr(t, err, "Encrypt reused tweak")
		if !bytes.Equal(ct4, ctSnap) {
			t.Fatalf("reusing an equal tweak changed ciphertext")
		}
		tw2[0] ^= 0xff
		if !bytes.Equal(ct4, ctSnap) {
			t.Fatalf("mutating tweak affected earlier output")
		}
		ct5, err := bc.Encrypt(pt, tw2)
		v3MustNoErr(t, err, "Encrypt mutated tweak")
		if bytes.Equal(ct5, ctSnap) {
			t.Fatalf("changing tweak did not change ciphertext")
		}

		// Decrypt output isolation.
		ctBefore := slices.Clone(ctSnap)
		back, err := bc.Decrypt(ctSnap, tweak)
		v3MustNoErr(t, err, "Decrypt")
		if !bytes.Equal(ctSnap, ctBefore) || !bytes.Equal(back, ptSnap) {
			t.Fatalf("Decrypt mutated ciphertext or returned wrong plaintext")
		}
		if &back[0] == &ctSnap[0] {
			t.Fatalf("Decrypt output aliases ciphertext")
		}
		backSnap := slices.Clone(back)
		back[0] ^= 0xff
		back2, err := bc.Decrypt(ctSnap, tweak)
		v3MustNoErr(t, err, "Decrypt repeat")
		if !bytes.Equal(back2, backSnap) {
			t.Fatalf("mutating an earlier Decrypt output changed a later result")
		}

		// Mutating the key slice after construction must not change behavior.
		for i := range k {
			k[i] = 0
		}
		after, err := bc.Encrypt(ptSnap, nil)
		v3MustNoErr(t, err, "Encrypt after key mutation")
		bcKey, err := fpe.NewByteCipher(v3Key(16))
		v3MustNoErr(t, err, "NewByteCipher reference")
		want, err := bcKey.Encrypt(ptSnap, nil)
		v3MustNoErr(t, err, "Encrypt reference")
		if !bytes.Equal(after, want) {
			t.Fatalf("mutating the key slice after NewByteCipher changed ciphertext")
		}
	})
}

// --------------------------- cross-API equivalence --------------------------

func TestV3CrossAPIEquivalence(t *testing.T) {
	key := v3Key(16)
	c10, err := fpe.NewCipher(10, key)
	v3MustNoErr(t, err, "NewCipher(10)")
	sc10, err := fpe.NewStringCipher(key, "0123456789")
	v3MustNoErr(t, err, "NewStringCipher digits")

	inputs := []string{
		"0123456789", "000000", "100000", "999999", "123456",
		"9081726354", "00000000000000000000",
	}
	tweaks := [][]byte{nil, v3Tweak(1), v3Tweak(16), v3Tweak(100)}
	for _, in := range inputs {
		nums := v3ParseDigits(in)
		for _, tw := range tweaks {
			ctx := fmt.Sprintf("input=%q tweakLen=%d", in, len(tw))
			cct, err := c10.Encrypt(nums, tw)
			v3MustNoErr(t, err, "Cipher Encrypt "+ctx)
			sct, err := sc10.Encrypt(in, tw)
			v3MustNoErr(t, err, "StringCipher Encrypt "+ctx)
			if v3FormatDigits(cct) != sct {
				t.Fatalf("%s: StringCipher %q != Cipher digits %q", ctx, sct, v3FormatDigits(cct))
			}
			backC, err := c10.Decrypt(cct, tw)
			v3MustNoErr(t, err, "Cipher Decrypt "+ctx)
			if !slices.Equal(backC, nums) {
				t.Fatalf("%s: Cipher decrypt mismatch", ctx)
			}
			backS, err := sc10.Decrypt(sct, tw)
			v3MustNoErr(t, err, "StringCipher Decrypt "+ctx)
			if backS != in {
				t.Fatalf("%s: StringCipher decrypt mismatch", ctx)
			}
		}
	}

	// Alphabet order defines symbol values: a reversed digit alphabet must
	// match Cipher(10) on the mapped numerals.
	reversed := "9876543210"
	revRunes := []rune(reversed)
	scRev, err := fpe.NewStringCipher(key, reversed)
	v3MustNoErr(t, err, "NewStringCipher reversed")
	revPT := "0123456789"
	revNums := make([]uint16, len(revPT))
	for i := 0; i < len(revPT); i++ {
		revNums[i] = uint16(strings.IndexRune(reversed, rune(revPT[i])))
	}
	for _, tw := range [][]byte{nil, v3Tweak(16)} {
		wantNums, err := c10.Encrypt(revNums, tw)
		v3MustNoErr(t, err, "Cipher reversed input")
		want := v3MapDigitsToRunes(revRunes, wantNums)
		got, err := scRev.Encrypt(revPT, tw)
		v3MustNoErr(t, err, "StringCipher reversed alphabet")
		if got != want {
			t.Fatalf("reversed alphabet: got %q want %q", got, want)
		}
	}

	// Unicode alphabets: rune count is preserved, every output rune is in the
	// alphabet, and the output equals Cipher(10) mapped through the alphabet.
	alphabets := []string{
		"αβγδεζηθικ",
		"aé中😀bß日🚀αω",
	}
	rng := v3NewRNG(0x5eed)
	for _, alpha := range alphabets {
		runes := []rune(alpha)
		if len(runes) != 10 {
			t.Fatalf("test alphabet %q has %d runes, want 10", alpha, len(runes))
		}
		sc, err := fpe.NewStringCipher(key, alpha)
		v3MustNoErr(t, err, "NewStringCipher unicode")
		for _, n := range []int{6, 7, 15, 64} {
			nums := rng.digits(10, n)
			nums[0] = 0 // leading zero-alphabet symbol
			pt := v3MapDigitsToRunes(runes, nums)
			for _, tw := range [][]byte{nil, v3Tweak(16)} {
				ctx := fmt.Sprintf("alpha=%q n=%d tweakLen=%d", alpha, n, len(tw))
				wantNums, err := c10.Encrypt(nums, tw)
				v3MustNoErr(t, err, "Cipher Encrypt "+ctx)
				want := v3MapDigitsToRunes(runes, wantNums)
				got, err := sc.Encrypt(pt, tw)
				v3MustNoErr(t, err, "StringCipher Encrypt "+ctx)
				if !utf8.ValidString(got) {
					t.Fatalf("%s: output is not valid UTF-8", ctx)
				}
				if utf8.RuneCountInString(got) != n {
					t.Fatalf("%s: output rune count %d, want %d", ctx, utf8.RuneCountInString(got), n)
				}
				if utf8.RuneCountInString(pt) != n {
					t.Fatalf("%s: input rune count %d, want %d", ctx, utf8.RuneCountInString(pt), n)
				}
				if !v3AllRunesInAlpha(got, alpha) {
					t.Fatalf("%s: output %q has a rune outside alphabet", ctx, got)
				}
				if got != want {
					t.Fatalf("%s: StringCipher output %q != mapped Cipher output %q", ctx, got, want)
				}
				back, err := sc.Decrypt(got, tw)
				v3MustNoErr(t, err, "StringCipher Decrypt "+ctx)
				if back != pt {
					t.Fatalf("%s: decrypt mismatch: got %q want %q", ctx, back, pt)
				}
			}
		}
	}

	// Base-36 alphabet equivalence at the strict minimum length 4.
	alpha36 := "0123456789abcdefghijklmnopqrstuvwxyz"
	runes36 := []rune(alpha36)
	c36, err := fpe.NewCipher(36, key)
	v3MustNoErr(t, err, "NewCipher(36)")
	sc36, err := fpe.NewStringCipher(key, alpha36)
	v3MustNoErr(t, err, "NewStringCipher base36")
	for _, n := range []int{4, 7, 19} {
		nums := v3NewRNG(uint64(n)*13+1).digits(36, n)
		pt := v3MapDigitsToRunes(runes36, nums)
		tw := v3Tweak(11)
		wantNums, err := c36.Encrypt(nums, tw)
		v3MustNoErr(t, err, "Cipher(36) Encrypt")
		got, err := sc36.Encrypt(pt, tw)
		v3MustNoErr(t, err, "StringCipher base36 Encrypt")
		if got != v3MapDigitsToRunes(runes36, wantNums) {
			t.Fatalf("base36 n=%d: StringCipher output disagrees with Cipher(36)", n)
		}
		back, err := sc36.Decrypt(got, tw)
		v3MustNoErr(t, err, "StringCipher base36 Decrypt")
		if back != pt {
			t.Fatalf("base36 n=%d: round-trip mismatch", n)
		}
	}

	// ByteCipher must be exactly Cipher(radix 256) on the same byte values,
	// including NUL and 0xFF symbols and leading zero bytes.
	bc, err := fpe.NewByteCipher(key)
	v3MustNoErr(t, err, "NewByteCipher")
	c256, err := fpe.NewCipher(256, key)
	v3MustNoErr(t, err, "NewCipher(256)")
	byteInputs := [][]byte{
		{0x00, 0x00, 0x00},
		{0xff, 0xff, 0xff},
		{0x00, 0x01, 0x02},
		{0x00, 0x00, 0xff, 0x01, 0xfe, 0x02},
		v3NewRNG(99).bytes(16),
		v3NewRNG(199).bytes(64),
	}
	for bi, in := range byteInputs {
		for _, tw := range [][]byte{nil, v3Tweak(16), v3Tweak(100)} {
			ctx := fmt.Sprintf("byte input %d len=%d tweakLen=%d", bi, len(in), len(tw))
			outB, err := bc.Encrypt(in, tw)
			v3MustNoErr(t, err, "ByteCipher Encrypt "+ctx)
			outU, err := c256.Encrypt(v3BytesToU16(in), tw)
			v3MustNoErr(t, err, "Cipher(256) Encrypt "+ctx)
			if len(outB) != len(in) || !bytes.Equal(outB, v3U16ToBytes(outU)) {
				t.Fatalf("%s: ByteCipher output disagrees with Cipher(256)", ctx)
			}
			backB, err := bc.Decrypt(outB, tw)
			v3MustNoErr(t, err, "ByteCipher Decrypt "+ctx)
			if !bytes.Equal(backB, in) {
				t.Fatalf("%s: ByteCipher round-trip mismatch", ctx)
			}
			backU, err := c256.Decrypt(outU, tw)
			v3MustNoErr(t, err, "Cipher(256) Decrypt "+ctx)
			if !slices.Equal(backU, v3BytesToU16(in)) {
				t.Fatalf("%s: Cipher(256) round-trip mismatch", ctx)
			}
		}
	}

	// Minimum byte length is 3; 2 bytes is rejected by both APIs.
	if out, err := bc.Encrypt([]byte{1, 2}, nil); err == nil || out != nil {
		t.Fatalf("ByteCipher accepted 2-byte input")
	} else {
		v3RequireErr(t, err, fpe.ErrDomainTooSmall, "ByteCipher n=2")
	}
	if out, err := c256.Encrypt([]uint16{1, 2}, nil); err == nil || out != nil {
		t.Fatalf("Cipher(256) accepted 2-symbol input")
	} else {
		v3RequireErr(t, err, fpe.ErrDomainTooSmall, "Cipher(256) n=2")
	}
	if out, err := bc.Encrypt([]byte{0, 0, 0}, nil); err != nil || len(out) != 3 {
		t.Fatalf("ByteCipher rejected 3-byte input: len=%d err=%v", len(out), err)
	}
}
