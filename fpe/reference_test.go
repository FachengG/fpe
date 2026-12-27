// reference_test.go is an independent, test-only literal transcription of the
// FF1 numeral-string algorithms in NIST SP 800-38G Rev.1 (2nd Public Draft,
// February 2025), Algorithms 1-6. The FF1 transform is unchanged from the 2016
// publication (Algorithms 1-3 and 6-8).
//
// The oracle deliberately does not use the production package's integer-state
// optimization. A and B are kept as numeral strings and converted with
// NUM_radix / STR_radix in every round, exactly as the specification text
// reads. All arithmetic uses math/big, and AES is called only through the
// forward cipher function (cipher.Block.Encrypt).
//
// This file is package fpe_test and all top-level identifiers are prefixed
// with "ref" so it neither depends on production internals nor collides with
// other test files.
package fpe_test

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	fpe "github.com/FachengG/fpe/fpe"
)

// ---------------------------------------------------------------------------
// Literal specification oracle (SP 800-38G Rev.1 2PD, Algorithms 1-6)
// ---------------------------------------------------------------------------

// refNumRadix implements Algorithm 1 NUM_radix(X): x = 0; for i in 1..LEN(X),
// x = x*radix + X[i]. X is most-significant numeral first.
func refNumRadix(radix *big.Int, x []uint16) *big.Int {
	acc := new(big.Int)
	for _, d := range x {
		acc.Mul(acc, radix)
		acc.Add(acc, new(big.Int).SetUint64(uint64(d)))
	}
	return acc
}

// refStrRadix implements Algorithm 3 STR^m_radix(x): for i in 1..m,
// X[m+1-i] = x mod radix; x = floor(x/radix). It panics if x >= radix^m so the
// oracle never silently truncates high digits.
func refStrRadix(radix *big.Int, m int, x *big.Int) []uint16 {
	q := new(big.Int).Set(x)
	out := make([]uint16, m)
	rem := new(big.Int)
	for i := m; i >= 1; i-- {
		q.QuoRem(q, radix, rem)
		out[i-1] = uint16(rem.Uint64())
	}
	if q.Sign() != 0 {
		panic("ref oracle: STR_radix input out of range")
	}
	return out
}

// refNum implements Algorithm 2 NUM(X) for a big-endian byte string X.
func refNum(b []byte) *big.Int {
	return new(big.Int).SetBytes(b)
}

// refFixed returns the fixed-width big-endian s-byte encoding [x]_s of x. It
// panics if x does not fit in s bytes so the oracle never truncates.
func refFixed(x *big.Int, s int) []byte {
	if x.Sign() < 0 || x.BitLen() > 8*s {
		panic("ref oracle: value does not fit in fixed-width encoding")
	}
	b := make([]byte, s)
	x.FillBytes(b)
	return b
}

// refB computes step 3 of Algorithms 5/6:
//
//	b = ceil(BITLEN(radix^v - 1) / 8).
func refB(radix *big.Int, v int) int {
	p := new(big.Int).Exp(radix, big.NewInt(int64(v)), nil)
	p.Sub(p, big.NewInt(1))
	return (p.BitLen() + 7) / 8
}

// refD computes step 4 of Algorithms 5/6: d = 4*ceil(b/4) + 4.
func refD(b int) int {
	return 4*((b+3)/4) + 4
}

// refPad computes the number z of zero bytes in Q:
// (-t - b - 1) mod 16, reduced to the non-negative range [0, 15].
func refPad(t, b int) int {
	z := (-t - b - 1) % 16
	if z < 0 {
		z += 16
	}
	return z
}

// refP builds the 16-byte P block of step 5:
//
//	P = [1]_1 || [2]_1 || [1]_1 || [radix]_3 || [10]_1 ||
//	    [u mod 256]_1 || [n]_4 || [t]_4.
func refP(radix int64, u, n, t int) []byte {
	p := make([]byte, 16)
	p[0] = 1
	p[1] = 2
	p[2] = 1
	p[3] = byte(radix >> 16)
	p[4] = byte(radix >> 8)
	p[5] = byte(radix)
	p[6] = 10
	p[7] = byte(u % 256)
	binary.BigEndian.PutUint32(p[8:12], uint32(n))
	binary.BigEndian.PutUint32(p[12:16], uint32(t))
	return p
}

// refPRF implements Algorithm 4 PRF(X): CBC-MAC over the 16-byte blocks of X
// with Y_0 = 0^128 and the forward cipher function.
func refPRF(block cipher.Block, x []byte) []byte {
	if len(x)%16 != 0 {
		panic("ref oracle: PRF input is not block aligned")
	}
	y := make([]byte, 16) // Y_0 = 0^128
	for off := 0; off < len(x); off += 16 {
		in := make([]byte, 16)
		for k := 0; k < 16; k++ {
			in[k] = y[k] ^ x[off+k]
		}
		block.Encrypt(y, in)
	}
	return y
}

// refS implements step 6.iii: the first d bytes of
//
//	R || CIPH(R XOR [1]_16) || CIPH(R XOR [2]_16) || ...
func refS(block cipher.Block, r []byte, d int) []byte {
	blocks := (d + 15) / 16
	stream := make([]byte, 0, blocks*16)
	stream = append(stream, r...)
	for j := 1; j < blocks; j++ {
		ctr := make([]byte, 16)
		new(big.Int).SetUint64(uint64(j)).FillBytes(ctr) // [j]_16, big-endian
		in := make([]byte, 16)
		for k := 0; k < 16; k++ {
			in[k] = r[k] ^ ctr[k]
		}
		out := make([]byte, 16)
		block.Encrypt(out, in)
		stream = append(stream, out...)
	}
	return stream[:d]
}

// refRound executes steps 6.i-6.iv for round i:
//
//	Q = T || [0]^z || [i]_1 || [NUM_radix(num)]_b
//	R = PRF(P || Q)
//	S = first d bytes of R || CIPH(R XOR [1]_16) || ...
//	y = NUM(S)
func refRound(block cipher.Block, p, tweak []byte, b, i int, num *big.Int) *big.Int {
	z := refPad(len(tweak), b)
	q := make([]byte, 0, len(tweak)+z+1+b)
	q = append(q, tweak...)
	q = append(q, make([]byte, z)...)
	q = append(q, byte(i))
	q = append(q, refFixed(num, b)...)

	prfIn := make([]byte, 0, len(p)+len(q))
	prfIn = append(prfIn, p...)
	prfIn = append(prfIn, q...)

	r := refPRF(block, prfIn)
	s := refS(block, r, refD(b))
	return refNum(s)
}

// refEncrypt transcribes Algorithm 5 FF1.Encrypt literally, keeping A and B as
// numeral strings between rounds.
func refEncrypt(block cipher.Block, radixVal int64, x []uint16, tweak []byte) []uint16 {
	n := len(x)
	u := n / 2
	v := n - u
	radix := big.NewInt(radixVal)
	b := refB(radix, v)
	p := refP(radixVal, u, n, len(tweak))

	a := append([]uint16(nil), x[:u]...)
	bs := append([]uint16(nil), x[u:]...)

	for i := 0; i < 10; i++ {
		y := refRound(block, p, tweak, b, i, refNumRadix(radix, bs))
		m := u
		if i%2 == 1 {
			m = v
		}
		mod := new(big.Int).Exp(radix, big.NewInt(int64(m)), nil)
		c := new(big.Int).Add(refNumRadix(radix, a), y)
		c.Mod(c, mod)
		cs := refStrRadix(radix, m, c)
		a = bs
		bs = cs
	}

	out := make([]uint16, 0, n)
	out = append(out, a...)
	out = append(out, bs...)
	return out
}

// refDecrypt transcribes Algorithm 6 FF1.Decrypt literally, keeping A and B as
// numeral strings between rounds.
func refDecrypt(block cipher.Block, radixVal int64, x []uint16, tweak []byte) []uint16 {
	n := len(x)
	u := n / 2
	v := n - u
	radix := big.NewInt(radixVal)
	b := refB(radix, v)
	p := refP(radixVal, u, n, len(tweak))

	a := append([]uint16(nil), x[:u]...)
	bs := append([]uint16(nil), x[u:]...)

	for i := 9; i >= 0; i-- {
		y := refRound(block, p, tweak, b, i, refNumRadix(radix, a))
		m := u
		if i%2 == 1 {
			m = v
		}
		mod := new(big.Int).Exp(radix, big.NewInt(int64(m)), nil)
		c := new(big.Int).Sub(refNumRadix(radix, bs), y)
		c.Mod(c, mod) // Euclidean remainder: always in [0, mod)
		cs := refStrRadix(radix, m, c)
		bs = a
		a = cs
	}

	out := make([]uint16, 0, n)
	out = append(out, a...)
	out = append(out, bs...)
	return out
}

// refMinLen returns the smallest n >= 2 with radix^n >= 1,000,000.
func refMinLen(radix int64) int {
	floor := big.NewInt(1_000_000)
	r := big.NewInt(radix)
	p := big.NewInt(1)
	n := 0
	for p.Cmp(floor) < 0 {
		p.Mul(p, r)
		n++
	}
	if n < 2 {
		n = 2
	}
	return n
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

func refMustHex(t *testing.T, s string) []byte {
	t.Helper()
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func refMustBlock(t *testing.T, key []byte) cipher.Block {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher(%d-byte key): %v", len(key), err)
	}
	return block
}

func refKey(n int, seed byte) []byte {
	k := make([]byte, n)
	for i := range k {
		k[i] = seed + byte(i)*7
	}
	return k
}

func refRandKey(rng *rand.Rand, n int) []byte {
	k := make([]byte, n)
	for i := range k {
		k[i] = byte(rng.Intn(256))
	}
	return k
}

func refRandDigits(rng *rand.Rand, radix, n int) []uint16 {
	x := make([]uint16, n)
	for i := range x {
		x[i] = uint16(rng.Intn(radix))
	}
	return x
}

func refRandBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return b
}

func refDigitsToUint16(b []byte) []uint16 {
	out := make([]uint16, len(b))
	for i, v := range b {
		out[i] = uint16(v)
	}
	return out
}

func refUint16ToBytes(x []uint16) []byte {
	out := make([]byte, len(x))
	for i, v := range x {
		out[i] = byte(v)
	}
	return out
}

func refAlphabetRange(start rune, count int) string {
	var b strings.Builder
	for i := 0; i < count; i++ {
		b.WriteRune(start + rune(i))
	}
	return b.String()
}

func refNumeralsToString(alphabet string, nums []uint16) string {
	runes := []rune(alphabet)
	var b strings.Builder
	for _, d := range nums {
		b.WriteRune(runes[d])
	}
	return b.String()
}

func refAlphabetIndex(alphabet string) map[rune]uint16 {
	m := make(map[rune]uint16)
	for _, r := range alphabet {
		m[r] = uint16(len(m))
	}
	return m
}

func refStringToNumerals(alphabet, s string) ([]uint16, bool) {
	m := refAlphabetIndex(alphabet)
	out := make([]uint16, 0, utf8.RuneCountInString(s))
	for _, r := range s {
		d, ok := m[r]
		if !ok {
			return nil, false
		}
		out = append(out, d)
	}
	return out, true
}

// ---------------------------------------------------------------------------
// NIST official FF1 sample vectors (FF1samples.pdf, Samples 1-9)
// ---------------------------------------------------------------------------

var refNIST = []struct {
	name  string
	key   string
	radix int
	tweak string
	pt    string
	ct    string
}{
	{"Sample1", "2b7e151628aed2a6abf7158809cf4f3c", 10, "", "0123456789", "2433477484"},
	{"Sample2", "2b7e151628aed2a6abf7158809cf4f3c", 10, "39383736353433323130", "0123456789", "6124200773"},
	{"Sample3", "2b7e151628aed2a6abf7158809cf4f3c", 36, "3737373770717273373737", "0123456789abcdefghi", "a9tv40mll9kdu509eum"},
	{"Sample4", "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f", 10, "", "0123456789", "2830668132"},
	{"Sample5", "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f", 10, "39383736353433323130", "0123456789", "2496655549"},
	{"Sample6", "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f", 36, "3737373770717273373737", "0123456789abcdefghi", "xbj3kv35jrawxv32ysr"},
	{"Sample7", "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94", 10, "", "0123456789", "6657667009"},
	{"Sample8", "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94", 10, "39383736353433323130", "0123456789", "1001623463"},
	{"Sample9", "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94", 36, "3737373770717273373737", "0123456789abcdefghi", "xs8a0azh2avyalyzuwd"},
}

// TestRefOracleNIST validates the literal oracle against the nine official
// NIST samples and then cross-checks the public Cipher and StringCipher APIs
// against both the oracle and the published ciphertexts.
func TestRefOracleNIST(t *testing.T) {
	const alpha10 = "0123456789"
	const alpha36 = "0123456789abcdefghijklmnopqrstuvwxyz"
	alphabetFor := func(radix int) string {
		if radix == 10 {
			return alpha10
		}
		return alpha36
	}

	for _, tc := range refNIST {
		t.Run(tc.name, func(t *testing.T) {
			key := refMustHex(t, tc.key)
			tweak := refMustHex(t, tc.tweak)
			alpha := alphabetFor(tc.radix)
			ptNums, ok := refStringToNumerals(alpha, tc.pt)
			if !ok {
				t.Fatalf("plaintext %q not expressible in alphabet", tc.pt)
			}
			ctNums, ok := refStringToNumerals(alpha, tc.ct)
			if !ok {
				t.Fatalf("ciphertext %q not expressible in alphabet", tc.ct)
			}

			block := refMustBlock(t, key)
			if got := refEncrypt(block, int64(tc.radix), ptNums, tweak); !slices.Equal(got, ctNums) {
				t.Fatalf("oracle encrypt = %v, want %v", got, ctNums)
			}
			if got := refDecrypt(block, int64(tc.radix), ctNums, tweak); !slices.Equal(got, ptNums) {
				t.Fatalf("oracle decrypt = %v, want %v", got, ptNums)
			}

			c, err := fpe.NewCipher(tc.radix, key)
			if err != nil {
				t.Fatalf("NewCipher: %v", err)
			}
			gotCT, err := c.Encrypt(ptNums, tweak)
			if err != nil {
				t.Fatalf("Cipher.Encrypt: %v", err)
			}
			if !slices.Equal(gotCT, ctNums) {
				t.Fatalf("Cipher.Encrypt = %v, want %v", gotCT, ctNums)
			}
			gotPT, err := c.Decrypt(ctNums, tweak)
			if err != nil {
				t.Fatalf("Cipher.Decrypt: %v", err)
			}
			if !slices.Equal(gotPT, ptNums) {
				t.Fatalf("Cipher.Decrypt = %v, want %v", gotPT, ptNums)
			}

			sc, err := fpe.NewStringCipher(key, alpha)
			if err != nil {
				t.Fatalf("NewStringCipher: %v", err)
			}
			gotSCT, err := sc.Encrypt(tc.pt, tweak)
			if err != nil {
				t.Fatalf("StringCipher.Encrypt: %v", err)
			}
			if gotSCT != tc.ct {
				t.Fatalf("StringCipher.Encrypt = %q, want %q", gotSCT, tc.ct)
			}
			gotSPT, err := sc.Decrypt(tc.ct, tweak)
			if err != nil {
				t.Fatalf("StringCipher.Decrypt: %v", err)
			}
			if gotSPT != tc.pt {
				t.Fatalf("StringCipher.Decrypt = %q, want %q", gotSPT, tc.pt)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Deterministic cross-check of Cipher against the oracle
// ---------------------------------------------------------------------------

func TestRefCipherCrossCheck(t *testing.T) {
	radices := []int64{2, 3, 4, 5, 7, 8, 9, 10, 15, 16, 31, 32, 36, 62, 255, 256, 1000, 65535, 65536}
	keyLens := []int{16, 24, 32}
	tweakLens := []int{0, 1, 7, 15, 16, 17, 22, 31, 32, 40, 100, 257}
	lengths := map[int64][]int{
		2:     {20, 21, 33, 64},
		3:     {13, 14, 27, 50},
		4:     {10, 11, 20, 50},
		5:     {9, 10, 17, 40},
		7:     {8, 9, 15, 30},
		8:     {7, 8, 13, 32},
		9:     {7, 8, 13, 30},
		10:    {6, 7, 13, 61},
		15:    {6, 7, 11, 30},
		16:    {5, 6, 11, 32},
		31:    {5, 6, 9, 24},
		32:    {4, 5, 9, 24},
		36:    {4, 5, 9, 24},
		62:    {4, 5, 9, 24},
		255:   {3, 4, 8, 20},
		256:   {3, 4, 8, 20},
		1000:  {2, 3, 7},
		65535: {2, 3, 4, 10},
		65536: {2, 3, 4, 14},
	}

	caseIdx := 0
	for _, radix := range radices {
		for li, n := range lengths[radix] {
			if li == 0 && n != refMinLen(radix) {
				t.Fatalf("test table bug: min length for radix %d is %d, table has %d", radix, refMinLen(radix), n)
			}
			rng := rand.New(rand.NewSource(int64(1000 + int(radix)*31 + li)))
			for _, twLen := range tweakLens {
				caseIdx++
				key := refKey(keyLens[caseIdx%3], byte(caseIdx))
				tweak := refRandBytes(rng, twLen)
				pt := refRandDigits(rng, int(radix), n)

				block := refMustBlock(t, key)
				wantCT := refEncrypt(block, radix, pt, tweak)
				if got := refDecrypt(block, radix, wantCT, tweak); !slices.Equal(got, pt) {
					t.Fatalf("oracle roundtrip failed: radix=%d n=%d t=%d", radix, n, twLen)
				}

				c, err := fpe.NewCipher(int(radix), key)
				if err != nil {
					t.Fatalf("NewCipher(%d): %v", radix, err)
				}

				ptBefore := append([]uint16(nil), pt...)
				tweakBefore := append([]byte(nil), tweak...)

				gotCT, err := c.Encrypt(pt, tweak)
				if err != nil {
					t.Fatalf("Encrypt radix=%d n=%d t=%d: %v", radix, n, twLen, err)
				}
				if !slices.Equal(gotCT, wantCT) {
					t.Fatalf("Encrypt radix=%d n=%d t=%d: got %v want %v", radix, n, twLen, gotCT, wantCT)
				}
				if len(gotCT) != n {
					t.Fatalf("Encrypt radix=%d n=%d t=%d: length %d, want %d", radix, n, twLen, len(gotCT), n)
				}
				for k, d := range gotCT {
					if int(d) >= int(radix) {
						t.Fatalf("Encrypt radix=%d n=%d t=%d: output[%d]=%d out of range", radix, n, twLen, k, d)
					}
				}
				if !slices.Equal(pt, ptBefore) {
					t.Fatalf("Encrypt radix=%d n=%d t=%d: plaintext mutated", radix, n, twLen)
				}
				if !slices.Equal(tweak, tweakBefore) {
					t.Fatalf("Encrypt radix=%d n=%d t=%d: tweak mutated", radix, n, twLen)
				}
				if &gotCT[0] == &pt[0] {
					t.Fatalf("Encrypt radix=%d n=%d t=%d: output aliases plaintext", radix, n, twLen)
				}

				gotPT, err := c.Decrypt(gotCT, tweak)
				if err != nil {
					t.Fatalf("Decrypt radix=%d n=%d t=%d: %v", radix, n, twLen, err)
				}
				if !slices.Equal(gotPT, pt) {
					t.Fatalf("Decrypt radix=%d n=%d t=%d: got %v want %v", radix, n, twLen, gotPT, pt)
				}
				if !slices.Equal(tweak, tweakBefore) {
					t.Fatalf("Decrypt radix=%d n=%d t=%d: tweak mutated", radix, n, twLen)
				}
				if &gotPT[0] == &gotCT[0] {
					t.Fatalf("Decrypt radix=%d n=%d t=%d: output aliases input", radix, n, twLen)
				}

				// Outputs must be fresh, never shared or cached: corrupt the
				// returned slices and re-encrypt/decrypt.
				gotCT[0] ^= 1
				gotPT[0] ^= 1
				againCT, err := c.Encrypt(pt, tweak)
				if err != nil || !slices.Equal(againCT, wantCT) {
					t.Fatalf("Encrypt after output mutation radix=%d n=%d t=%d: err=%v got=%v want=%v", radix, n, twLen, err, againCT, wantCT)
				}
				againPT, err := c.Decrypt(wantCT, tweak)
				if err != nil || !slices.Equal(againPT, pt) {
					t.Fatalf("Decrypt after output mutation radix=%d n=%d t=%d: err=%v got=%v want=%v", radix, n, twLen, err, againPT, pt)
				}
			}
		}
	}
}

// TestRefDomainBoundarySweep independently recomputes the strict minimum length
// minLen(radix) for every radix in [2, 65536] and checks the exact public-API
// domain boundary for all radices below 1000 (where minLen >= 3) plus a
// deterministic sample of larger radices.
func TestRefDomainBoundarySweep(t *testing.T) {
	key := refKey(16, 0x17)
	floor := big.NewInt(1_000_000)
	for radix := 2; radix <= 65536; radix++ {
		r := big.NewInt(int64(radix))
		p := big.NewInt(1)
		minLen := 0
		for p.Cmp(floor) < 0 {
			p.Mul(p, r)
			minLen++
		}
		if minLen < 2 {
			minLen = 2
		}
		if radix >= 1000 && radix != 1000 && radix != 65535 && radix != 65536 && radix%257 != 0 {
			continue
		}

		c, err := fpe.NewCipher(radix, key)
		if err != nil {
			t.Fatalf("NewCipher(%d): %v", radix, err)
		}
		below := make([]uint16, minLen-1)
		if got, err := c.Encrypt(below, nil); got != nil {
			t.Fatalf("radix %d: n=%d below minimum returned non-nil result", radix, minLen-1)
		} else if minLen-1 >= 2 {
			refWantErr(t, err, fpe.ErrDomainTooSmall)
		} else {
			refWantErr(t, err, fpe.ErrInputTooShort)
		}
		if _, err := c.Encrypt(make([]uint16, minLen), nil); err != nil {
			t.Fatalf("radix %d: n=%d (exact minimum) rejected: %v", radix, minLen, err)
		}
	}
}

// TestRefLongInputsAndWideS targets inputs with odd/even lengths, v = 232 for
// radix 2, u >= 256 (P[7] = u mod 256), and values of b/d such that d is at
// most 16, in 17..32, and greater than 32.
func TestRefLongInputsAndWideS(t *testing.T) {
	type tc struct {
		radix int64
		n     int
	}
	cases := []tc{
		{2, 194}, {2, 195}, {2, 450}, {2, 451}, {2, 464}, {2, 465},
		{2, 512}, {2, 513}, {2, 514}, {2, 520},
		{3, 200}, {3, 400},
		{10, 61}, {10, 134}, {10, 136}, {10, 300},
		{16, 64}, {16, 98}, {16, 116},
		{256, 20}, {256, 26}, {256, 50},
		{65536, 14}, {65536, 26}, {65536, 30}, {65536, 60},
		{65535, 26}, {65535, 30},
		{1000, 12}, {1000, 24}, {1000, 50},
	}
	keyLens := []int{16, 24, 32}
	tweakLens := []int{0, 17}

	seenD := map[string]bool{}
	for i, cse := range cases {
		u := cse.n / 2
		v := cse.n - u
		b := refB(big.NewInt(cse.radix), v)
		d := refD(b)
		switch {
		case d <= 16:
			seenD["le16"] = true
		case d <= 32:
			seenD["17to32"] = true
		default:
			seenD["gt32"] = true
		}
		if cse.radix == 2 && v == 232 {
			seenD["v232"] = true
		}
		if u >= 256 {
			seenD["u256"] = true
		}

		for j, twLen := range tweakLens {
			rng := rand.New(rand.NewSource(int64(9000 + i*10 + j)))
			key := refRandKey(rng, keyLens[(i+j)%3])
			tweak := refRandBytes(rng, twLen)
			pt := refRandDigits(rng, int(cse.radix), cse.n)

			block := refMustBlock(t, key)
			wantCT := refEncrypt(block, cse.radix, pt, tweak)
			if got := refDecrypt(block, cse.radix, wantCT, tweak); !slices.Equal(got, pt) {
				t.Fatalf("oracle roundtrip failed: radix=%d n=%d t=%d", cse.radix, cse.n, twLen)
			}

			c, err := fpe.NewCipher(int(cse.radix), key)
			if err != nil {
				t.Fatalf("NewCipher(%d): %v", cse.radix, err)
			}
			gotCT, err := c.Encrypt(pt, tweak)
			if err != nil {
				t.Fatalf("Encrypt radix=%d n=%d t=%d: %v", cse.radix, cse.n, twLen, err)
			}
			if !slices.Equal(gotCT, wantCT) {
				t.Fatalf("Encrypt radix=%d n=%d t=%d (b=%d d=%d): mismatch\n got %v\nwant %v",
					cse.radix, cse.n, twLen, b, d, gotCT, wantCT)
			}
			gotPT, err := c.Decrypt(wantCT, tweak)
			if err != nil {
				t.Fatalf("Decrypt radix=%d n=%d t=%d: %v", cse.radix, cse.n, twLen, err)
			}
			if !slices.Equal(gotPT, pt) {
				t.Fatalf("Decrypt radix=%d n=%d t=%d: mismatch", cse.radix, cse.n, twLen)
			}
		}
	}
	for _, k := range []string{"le16", "17to32", "gt32", "v232", "u256"} {
		if !seenD[k] {
			t.Fatalf("test case table does not cover %s", k)
		}
	}
}

// TestRefLeadingZerosAndExtremes exercises all-zero, all-max, and
// leading/trailing-zero inputs at the strict domain boundaries.
func TestRefLeadingZerosAndExtremes(t *testing.T) {
	zeros := func(n int) []uint16 { return make([]uint16, n) }
	maxAll := func(radix, n int) []uint16 {
		x := make([]uint16, n)
		for i := range x {
			x[i] = uint16(radix - 1)
		}
		return x
	}
	alt := func(radix, n int) []uint16 {
		x := make([]uint16, n)
		for i := range x {
			if i%2 == 1 {
				x[i] = uint16(radix - 1)
			}
		}
		return x
	}
	with := func(n int, at map[int]uint16) []uint16 {
		x := make([]uint16, n)
		for i, v := range at {
			x[i] = v
		}
		return x
	}

	cases := []struct {
		radix int64
		nums  []uint16
	}{
		{2, zeros(20)},
		{2, maxAll(2, 20)},
		{2, with(20, map[int]uint16{19: 1})},
		{2, with(20, map[int]uint16{0: 1})},
		{2, alt(2, 20)},
		{10, zeros(6)},
		{10, maxAll(10, 6)},
		{10, with(6, map[int]uint16{5: 1})},
		{10, with(6, map[int]uint16{0: 1})},
		{10, with(6, map[int]uint16{0: 9})},
		{36, zeros(4)},
		{36, maxAll(36, 4)},
		{36, with(4, map[int]uint16{3: 1})},
		{36, with(4, map[int]uint16{0: 1})},
		{256, zeros(3)},
		{256, maxAll(256, 3)},
		{256, []uint16{0, 0, 255}},
		{256, []uint16{255, 0, 0}},
		{1000, zeros(2)},
		{1000, maxAll(1000, 2)},
		{1000, []uint16{0, 999}},
		{1000, []uint16{999, 0}},
		{1000, []uint16{0, 1}},
		{1000, []uint16{1, 0}},
		{65535, zeros(2)},
		{65535, maxAll(65535, 2)},
		{65535, []uint16{0, 65534}},
		{65535, []uint16{65534, 0}},
		{65536, zeros(2)},
		{65536, maxAll(65536, 2)},
		{65536, []uint16{0, 65535}},
		{65536, []uint16{65535, 0}},
		{65536, []uint16{0, 0, 65535}},
		{65536, []uint16{65535, 0, 0}},
		{65536, []uint16{65535, 0, 65535, 0}},
	}

	keyLens := []int{16, 24, 32}
	for i, tc := range cases {
		key := refKey(keyLens[i%3], byte(0x50+i))
		block := refMustBlock(t, key)
		c, err := fpe.NewCipher(int(tc.radix), key)
		if err != nil {
			t.Fatalf("case %d: NewCipher(%d): %v", i, tc.radix, err)
		}
		tweaks := [][]byte{nil, {}, refRandBytes(rand.New(rand.NewSource(int64(i))), 15)}
		var first []uint16
		for ti, tweak := range tweaks {
			wantCT := refEncrypt(block, tc.radix, tc.nums, tweak)
			gotCT, err := c.Encrypt(tc.nums, tweak)
			if err != nil {
				t.Fatalf("case %d tweak %d: Encrypt: %v", i, ti, err)
			}
			if !slices.Equal(gotCT, wantCT) {
				t.Fatalf("case %d (radix=%d) tweak %d: got %v want %v", i, tc.radix, ti, gotCT, wantCT)
			}
			if len(gotCT) != len(tc.nums) {
				t.Fatalf("case %d: output length %d, want %d", i, len(gotCT), len(tc.nums))
			}
			gotPT, err := c.Decrypt(gotCT, tweak)
			if err != nil {
				t.Fatalf("case %d tweak %d: Decrypt: %v", i, ti, err)
			}
			if !slices.Equal(gotPT, tc.nums) {
				t.Fatalf("case %d tweak %d: roundtrip mismatch", i, ti)
			}
			if ti == 0 {
				first = gotCT
			} else if ti == 1 && !slices.Equal(first, gotCT) {
				t.Fatalf("case %d: nil and empty tweak differ", i)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// StringCipher against the oracle and Cipher
// ---------------------------------------------------------------------------

func TestRefStringCipherOracle(t *testing.T) {
	const (
		alpha10 = "0123456789"
		alpha36 = "0123456789abcdefghijklmnopqrstuvwxyz"
		alpha62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	)

	alpha1000 := refAlphabetRange(0x4E00, 1000)
	alpha65536 := refAlphabetRange(0x10000, 65536)
	alpha256 := refAlphabetRange(0, 256)

	cases := []struct {
		name     string
		alphabet string
		lens     []int
	}{
		{"digits", alpha10, []int{6, 7, 13}},
		{"base36", alpha36, []int{4, 5, 9}},
		{"base62", alpha62, []int{4, 5, 9}},
		{"mixedwidth", "Aé中😀", []int{10, 11, 17}},
		{"greek", "αβγδεζηθικ", []int{6, 7}},
		{"fffd", "\uFFFD01234", []int{8, 9}},
		{"reverseorder", "zyxwvutsrq", []int{6, 7}},
		{"radix2", "ba", []int{20, 21, 33}},
		{"radix256", alpha256, []int{3, 4, 8}},
		{"radix1000", alpha1000, []int{2, 3, 5}},
		{"radix65536", alpha65536, []int{2, 3, 4, 14}},
	}
	tweakLens := []int{0, 1, 17, 40}
	keyLens := []int{16, 24, 32}

	for ci, tc := range cases {
		if tc.alphabet == "" || !utf8.ValidString(tc.alphabet) {
			t.Fatalf("case %s: bad test alphabet", tc.name)
		}
		radix := utf8.RuneCountInString(tc.alphabet)
		if radix != len([]rune(tc.alphabet)) {
			t.Fatalf("case %s: alphabet is not valid UTF-8", tc.name)
		}
		minLen := refMinLen(int64(radix))

		for li, n := range tc.lens {
			if li == 0 && n != minLen {
				t.Fatalf("test table bug: min length for %s (radix %d) is %d, table has %d", tc.name, radix, minLen, n)
			}
			for ti, twLen := range tweakLens {
				rng := rand.New(rand.NewSource(int64(50000 + ci*1000 + li*100 + ti)))
				key := refRandKey(rng, keyLens[(ci+li+ti)%3])
				tweak := refRandBytes(rng, twLen)
				nums := refRandDigits(rng, radix, n)
				if ti == 0 {
					nums[0] = 0 // exercise leading zero symbol
				}
				pt := refNumeralsToString(tc.alphabet, nums)
				if utf8.RuneCountInString(pt) != n {
					t.Fatalf("case %s: test plaintext rune count %d, want %d", tc.name, utf8.RuneCountInString(pt), n)
				}

				block := refMustBlock(t, key)
				wantCT := refEncrypt(block, int64(radix), nums, tweak)
				wantCTStr := refNumeralsToString(tc.alphabet, wantCT)
				if got := refDecrypt(block, int64(radix), wantCT, tweak); !slices.Equal(got, nums) {
					t.Fatalf("oracle roundtrip failed: %s n=%d t=%d", tc.name, n, twLen)
				}

				sc, err := fpe.NewStringCipher(key, tc.alphabet)
				if err != nil {
					t.Fatalf("NewStringCipher(%s): %v", tc.name, err)
				}
				gotCT, err := sc.Encrypt(pt, tweak)
				if err != nil {
					t.Fatalf("StringCipher.Encrypt %s n=%d t=%d: %v", tc.name, n, twLen, err)
				}
				if gotCT != wantCTStr {
					t.Fatalf("StringCipher.Encrypt %s n=%d t=%d: got %q want %q", tc.name, n, twLen, gotCT, wantCTStr)
				}
				if utf8.RuneCountInString(gotCT) != n {
					t.Fatalf("StringCipher.Encrypt %s n=%d t=%d: output rune count %d, want %d", tc.name, n, twLen, utf8.RuneCountInString(gotCT), n)
				}
				gotPT, err := sc.Decrypt(wantCTStr, tweak)
				if err != nil {
					t.Fatalf("StringCipher.Decrypt %s n=%d t=%d: %v", tc.name, n, twLen, err)
				}
				if gotPT != pt {
					t.Fatalf("StringCipher.Decrypt %s n=%d t=%d: got %q want %q", tc.name, n, twLen, gotPT, pt)
				}

				c, err := fpe.NewCipher(radix, key)
				if err != nil {
					t.Fatalf("NewCipher(%d): %v", radix, err)
				}
				gotNums, err := c.Encrypt(nums, tweak)
				if err != nil {
					t.Fatalf("Cipher.Encrypt radix=%d: %v", radix, err)
				}
				if !slices.Equal(gotNums, wantCT) {
					t.Fatalf("Cipher/StringCipher disagreement %s radix=%d n=%d t=%d", tc.name, radix, n, twLen)
				}
			}
		}
	}
}

// TestRefStringRuneLengthNotBytes verifies that StringCipher preserves the
// rune count (not the UTF-8 byte length) for multi-byte alphabets.
func TestRefStringRuneLengthNotBytes(t *testing.T) {
	const alphabet = "Aé中😀"
	key := refKey(16, 0x71)
	block := refMustBlock(t, key)
	sc, err := fpe.NewStringCipher(key, alphabet)
	if err != nil {
		t.Fatalf("NewStringCipher: %v", err)
	}

	in := strings.Repeat("A", 10) // 10 runes, 10 bytes
	inNums, ok := refStringToNumerals(alphabet, in)
	if !ok {
		t.Fatalf("input not expressible in alphabet")
	}
	if len(inNums) != 10 {
		t.Fatalf("test setup: got %d runes, want 10", len(inNums))
	}

	sawDifferentByteLen := false
	for tw := 0; tw < 256; tw++ {
		tweak := []byte{byte(tw), byte(tw >> 8)}
		out, err := sc.Encrypt(in, tweak)
		if err != nil {
			t.Fatalf("Encrypt tweak %d: %v", tw, err)
		}
		if rc := utf8.RuneCountInString(out); rc != 10 {
			t.Fatalf("tweak %d: output has %d runes, want 10 (output %q)", tw, rc, out)
		}
		wantNums := refEncrypt(block, 4, inNums, tweak)
		wantStr := refNumeralsToString(alphabet, wantNums)
		if out != wantStr {
			t.Fatalf("tweak %d: got %q want %q", tw, out, wantStr)
		}
		back, err := sc.Decrypt(out, tweak)
		if err != nil || back != in {
			t.Fatalf("tweak %d: Decrypt got %q err %v, want %q", tw, back, err, in)
		}
		if len(out) != len(in) {
			sawDifferentByteLen = true
		}
	}
	if !sawDifferentByteLen {
		t.Fatal("expected at least one ciphertext whose UTF-8 byte length differs from the 10-byte input")
	}

	// Multi-byte input (40 bytes, 10 runes) must also round-trip as 10 runes.
	multi := strings.Repeat("😀", 10)
	out, err := sc.Encrypt(multi, []byte("tw"))
	if err != nil {
		t.Fatalf("Encrypt multi-byte input: %v", err)
	}
	if rc := utf8.RuneCountInString(out); rc != 10 {
		t.Fatalf("multi-byte input: output rune count %d, want 10", rc)
	}
	back, err := sc.Decrypt(out, []byte("tw"))
	if err != nil || back != multi {
		t.Fatalf("multi-byte Decrypt: got %q err %v, want %q", back, err, multi)
	}
}

// ---------------------------------------------------------------------------
// ByteCipher against the oracle, Cipher(256), and StringCipher(256 runes)
// ---------------------------------------------------------------------------

func TestRefByteCipherOracle(t *testing.T) {
	keyLens := []int{16, 24, 32}
	tweakLens := []int{0, 1, 7, 15, 16, 17, 22, 31, 32, 40, 100, 257}
	lengths := []int{3, 4, 5, 8, 20, 40, 41, 60}
	alpha256 := refAlphabetRange(0, 256)

	extremes := [][]byte{
		{0, 0, 0},
		{255, 255, 255},
		{0, 0, 255},
		{255, 0, 0},
		{0, 1, 2, 3, 4, 5},
		{255, 254, 253, 252, 251, 250},
	}

	check := func(label string, key, tweak, pt []byte) {
		t.Helper()
		n := len(pt)
		block := refMustBlock(t, key)
		want := refEncrypt(block, 256, refDigitsToUint16(pt), tweak)
		if got := refDecrypt(block, 256, refDigitsToUint16(refUint16ToBytes(want)), tweak); !slices.Equal(got, refDigitsToUint16(pt)) {
			t.Fatalf("%s: oracle roundtrip failed", label)
		}
		wantBytes := refUint16ToBytes(want)

		bc, err := fpe.NewByteCipher(key)
		if err != nil {
			t.Fatalf("%s: NewByteCipher: %v", label, err)
		}
		ptCopy := append([]byte(nil), pt...)
		tweakCopy := append([]byte(nil), tweak...)
		gotCT, err := bc.Encrypt(pt, tweak)
		if err != nil {
			t.Fatalf("%s: ByteCipher.Encrypt: %v", label, err)
		}
		if !slices.Equal(gotCT, wantBytes) {
			t.Fatalf("%s: ByteCipher.Encrypt got %x want %x", label, gotCT, wantBytes)
		}
		if len(gotCT) != n {
			t.Fatalf("%s: output length %d, want %d", label, len(gotCT), n)
		}
		if !slices.Equal(pt, ptCopy) {
			t.Fatalf("%s: plaintext mutated", label)
		}
		if !slices.Equal(tweak, tweakCopy) {
			t.Fatalf("%s: tweak mutated", label)
		}
		if &gotCT[0] == &pt[0] {
			t.Fatalf("%s: output aliases input", label)
		}
		gotPT, err := bc.Decrypt(wantBytes, tweak)
		if err != nil {
			t.Fatalf("%s: ByteCipher.Decrypt: %v", label, err)
		}
		if !slices.Equal(gotPT, pt) {
			t.Fatalf("%s: ByteCipher.Decrypt got %x want %x", label, gotPT, pt)
		}
		if &gotPT[0] == &wantBytes[0] {
			t.Fatalf("%s: decrypt output aliases input", label)
		}

		// Cipher with radix 256 must agree numeral-for-numeral.
		c256, err := fpe.NewCipher(256, key)
		if err != nil {
			t.Fatalf("%s: NewCipher(256): %v", label, err)
		}
		gotNums, err := c256.Encrypt(refDigitsToUint16(pt), tweak)
		if err != nil {
			t.Fatalf("%s: Cipher(256).Encrypt: %v", label, err)
		}
		if !slices.Equal(gotNums, want) {
			t.Fatalf("%s: Cipher(256) disagreement", label)
		}

		// StringCipher over the 256-rune alphabet 0..255 must encode the same
		// numerals (one rune per byte value; the UTF-8 bytes differ).
		sc, err := fpe.NewStringCipher(key, alpha256)
		if err != nil {
			t.Fatalf("%s: NewStringCipher(256): %v", label, err)
		}
		ptStr := refNumeralsToString(alpha256, refDigitsToUint16(pt))
		gotStr, err := sc.Encrypt(ptStr, tweak)
		if err != nil {
			t.Fatalf("%s: StringCipher.Encrypt: %v", label, err)
		}
		if wantStr := refNumeralsToString(alpha256, want); gotStr != wantStr {
			t.Fatalf("%s: StringCipher disagreement", label)
		}
		if rc := utf8.RuneCountInString(gotStr); rc != n {
			t.Fatalf("%s: StringCipher output rune count %d, want %d", label, rc, n)
		}
	}

	for i, pt := range extremes {
		key := refKey(keyLens[i%3], byte(0x21+i))
		check("extreme-nil-tweak", key, nil, pt)
		check("extreme-empty-tweak", key, []byte{}, pt)
	}

	idx := 0
	for li, n := range lengths {
		for ti, twLen := range tweakLens {
			idx++
			rng := rand.New(rand.NewSource(int64(70000 + li*100 + ti)))
			key := refRandKey(rng, keyLens[idx%3])
			tweak := refRandBytes(rng, twLen)
			pt := refRandBytes(rng, n)
			check("random", key, tweak, pt)
		}
	}
}

// ---------------------------------------------------------------------------
// Validation, receiver, ordering, and hygiene semantics
// ---------------------------------------------------------------------------

var refAllSentinels = []error{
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

func refWantErr(t *testing.T, err error, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want %v", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("got error %q, want %v", err.Error(), want)
	}
	matches := 0
	for _, s := range refAllSentinels {
		if errors.Is(err, s) {
			matches++
		}
	}
	if matches != 1 {
		t.Fatalf("error %q matches %d sentinels, want exactly 1", err.Error(), matches)
	}
}

func TestRefReceiverAndConstructorSemantics(t *testing.T) {
	key16 := refKey(16, 1)
	key24 := refKey(24, 2)
	key32 := refKey(32, 3)

	// nil and zero-value receivers must fail with ErrUninitializedCipher,
	// return nil/"" and never panic.
	var nilC *fpe.Cipher
	var zeroC fpe.Cipher
	for _, c := range []*fpe.Cipher{nilC, &zeroC} {
		got, err := c.Encrypt([]uint16{0, 1, 2, 3, 4, 5}, nil)
		if got != nil {
			t.Fatalf("nil Cipher.Encrypt returned non-nil result on error")
		}
		refWantErr(t, err, fpe.ErrUninitializedCipher)
		got, err = c.Decrypt([]uint16{0, 1, 2, 3, 4, 5}, nil)
		if got != nil {
			t.Fatalf("nil Cipher.Decrypt returned non-nil result on error")
		}
		refWantErr(t, err, fpe.ErrUninitializedCipher)
	}
	var nilSC *fpe.StringCipher
	var zeroSC fpe.StringCipher
	for _, c := range []*fpe.StringCipher{nilSC, &zeroSC} {
		s, err := c.Encrypt("012345", nil)
		if s != "" {
			t.Fatalf("nil StringCipher.Encrypt returned %q on error", s)
		}
		refWantErr(t, err, fpe.ErrUninitializedCipher)
		s, err = c.Decrypt("012345", nil)
		if s != "" {
			t.Fatalf("nil StringCipher.Decrypt returned %q on error", s)
		}
		refWantErr(t, err, fpe.ErrUninitializedCipher)
	}
	var nilBC *fpe.ByteCipher
	var zeroBC fpe.ByteCipher
	for _, c := range []*fpe.ByteCipher{nilBC, &zeroBC} {
		b, err := c.Encrypt([]byte{1, 2, 3}, nil)
		if b != nil {
			t.Fatalf("nil ByteCipher.Encrypt returned non-nil result on error")
		}
		refWantErr(t, err, fpe.ErrUninitializedCipher)
		b, err = c.Decrypt([]byte{1, 2, 3}, nil)
		if b != nil {
			t.Fatalf("nil ByteCipher.Decrypt returned non-nil result on error")
		}
		refWantErr(t, err, fpe.ErrUninitializedCipher)
	}

	// NewCipher: key is validated before radix.
	badKeys := [][]byte{
		nil, {}, make([]byte, 1), make([]byte, 15), make([]byte, 17),
		make([]byte, 23), make([]byte, 25), make([]byte, 31), make([]byte, 33),
	}
	for _, k := range badKeys {
		c, err := fpe.NewCipher(10, k)
		if c != nil {
			t.Fatalf("NewCipher returned non-nil on bad key len %d", len(k))
		}
		refWantErr(t, err, fpe.ErrInvalidKeySize)
		c, err = fpe.NewCipher(1, k) // both invalid: key wins
		if c != nil {
			t.Fatalf("NewCipher returned non-nil on bad key len %d and bad radix", len(k))
		}
		refWantErr(t, err, fpe.ErrInvalidKeySize)
	}
	for _, k := range [][]byte{key16, key24, key32} {
		for _, r := range []int{-1, 0, 1, 65537, 1 << 20} {
			c, err := fpe.NewCipher(r, k)
			if c != nil {
				t.Fatalf("NewCipher(%d) returned non-nil", r)
			}
			refWantErr(t, err, fpe.ErrInvalidRadix)
		}
		for _, r := range []int{2, 3, 10, 255, 256, 65535, 65536} {
			if _, err := fpe.NewCipher(r, k); err != nil {
				t.Fatalf("NewCipher(%d, %d-byte key): %v", r, len(k), err)
			}
		}
	}

	// NewStringCipher: key validated before alphabet; alphabet bounds.
	badAlphas := []string{
		"",
		"a",
		"aa",
		"\xff0",
		"0\xff",
		"\xff\xfe",
		"aéa",
		refAlphabetRange(0x10000, 65537),
	}
	for _, a := range badAlphas {
		sc, err := fpe.NewStringCipher(key16, a)
		if sc != nil {
			t.Fatalf("NewStringCipher returned non-nil for bad alphabet (radix-runes=%d)", utf8.RuneCountInString(a))
		}
		refWantErr(t, err, fpe.ErrInvalidAlphabet)
	}
	for _, k := range badKeys {
		sc, err := fpe.NewStringCipher(k, "a") // both invalid: key wins
		if sc != nil {
			t.Fatalf("NewStringCipher returned non-nil on bad key len %d", len(k))
		}
		refWantErr(t, err, fpe.ErrInvalidKeySize)
	}
	for _, a := range []string{"ab", "01", refAlphabetRange(0x10000, 65536), "\uFFFD0"} {
		if _, err := fpe.NewStringCipher(key16, a); err != nil {
			t.Fatalf("NewStringCipher rejected valid %d-rune alphabet: %v", utf8.RuneCountInString(a), err)
		}
	}

	// NewByteCipher: only key validation.
	for _, k := range badKeys {
		bc, err := fpe.NewByteCipher(k)
		if bc != nil {
			t.Fatalf("NewByteCipher returned non-nil on bad key len %d", len(k))
		}
		refWantErr(t, err, fpe.ErrInvalidKeySize)
	}
	for _, k := range [][]byte{key16, key24, key32} {
		if _, err := fpe.NewByteCipher(k); err != nil {
			t.Fatalf("NewByteCipher(%d-byte key): %v", len(k), err)
		}
	}
}

func TestRefCallValidationOrder(t *testing.T) {
	key := refKey(16, 0x12)
	c, err := fpe.NewCipher(10, key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}

	// Length is checked before symbols and before domain.
	if got, err := c.Encrypt(nil, nil); got != nil {
		t.Fatalf("Encrypt(nil): non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrInputTooShort)
	}
	if got, err := c.Encrypt([]uint16{10}, nil); got != nil {
		t.Fatalf("Encrypt([10]): non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrInputTooShort)
	}
	if got, err := c.Decrypt([]uint16{10}, nil); got != nil {
		t.Fatalf("Decrypt([10]): non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrInputTooShort)
	}
	// Symbol validity is checked before domain: n=2 (< 10^6) with bad symbol.
	if got, err := c.Encrypt([]uint16{0, 10}, nil); got != nil {
		t.Fatalf("Encrypt bad symbol: non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrSymbolOutOfRange)
	}
	if got, err := c.Decrypt([]uint16{0, 10}, nil); got != nil {
		t.Fatalf("Decrypt bad symbol: non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrSymbolOutOfRange)
	}
	// Domain after valid symbols.
	if got, err := c.Encrypt([]uint16{0, 1, 2, 3, 4}, nil); got != nil {
		t.Fatalf("Encrypt small domain: non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrDomainTooSmall)
	}
	if got, err := c.Decrypt([]uint16{0, 1, 2, 3, 4}, nil); got != nil {
		t.Fatalf("Decrypt small domain: non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrDomainTooSmall)
	}
	if _, err := c.Encrypt([]uint16{0, 1, 2, 3, 4, 5}, nil); err != nil {
		t.Fatalf("radix 10 n=6 should be accepted: %v", err)
	}

	// Radix boundary symbol handling.
	c65535, err := fpe.NewCipher(65535, key)
	if err != nil {
		t.Fatalf("NewCipher(65535): %v", err)
	}
	if got, err := c65535.Encrypt([]uint16{0, 65535}, nil); got != nil {
		t.Fatalf("radix 65535 symbol 65535: non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrSymbolOutOfRange)
	}
	if _, err := c65535.Encrypt([]uint16{0, 65534}, nil); err != nil {
		t.Fatalf("radix 65535 symbol 65534 rejected: %v", err)
	}
	c65536, err := fpe.NewCipher(65536, key)
	if err != nil {
		t.Fatalf("NewCipher(65536): %v", err)
	}
	if _, err := c65536.Encrypt([]uint16{0, 65535}, nil); err != nil {
		t.Fatalf("radix 65536 symbol 65535 rejected: %v", err)
	}

	// StringCipher ordering: length, then UTF-8, then membership, then domain.
	sc, err := fpe.NewStringCipher(key, "0123456789")
	if err != nil {
		t.Fatalf("NewStringCipher: %v", err)
	}
	strCases := []struct {
		in   string
		want error
	}{
		{"", fpe.ErrInputTooShort},
		{"0", fpe.ErrInputTooShort},
		{"\xff", fpe.ErrInputTooShort},   // length precedes UTF-8
		{"\xff\xff", fpe.ErrInvalidUTF8}, // UTF-8 precedes membership
		{"Z9", fpe.ErrSymbolNotInAlphabet},
		{"Z\xff", fpe.ErrInvalidUTF8}, // whole-input UTF-8 check precedes membership
		{"Z0123", fpe.ErrSymbolNotInAlphabet},
		{"01234", fpe.ErrDomainTooSmall},
	}
	for _, tc := range strCases {
		if got, err := sc.Encrypt(tc.in, nil); got != "" {
			t.Fatalf("StringCipher.Encrypt(%q) returned %q on error", tc.in, got)
		} else {
			refWantErr(t, err, tc.want)
		}
		if got, err := sc.Decrypt(tc.in, nil); got != "" {
			t.Fatalf("StringCipher.Decrypt(%q) returned %q on error", tc.in, got)
		} else {
			refWantErr(t, err, tc.want)
		}
	}
	if _, err := sc.Encrypt("012345", nil); err != nil {
		t.Fatalf("StringCipher radix 10 n=6 should be accepted: %v", err)
	}
	// U+FFFD is an ordinary rune: rejected when absent from the alphabet and
	// accepted when present.
	if _, err := sc.Encrypt("01234\uFFFD", nil); err == nil {
		t.Fatalf("U+FFFD not in alphabet was accepted")
	} else {
		refWantErr(t, err, fpe.ErrSymbolNotInAlphabet)
	}
	scFFFD, err := fpe.NewStringCipher(key, "\uFFFD01234")
	if err != nil {
		t.Fatalf("NewStringCipher(U+FFFD alphabet): %v", err)
	}
	input := "\uFFFD01234\uFFFD0" // 8 runes; 6^8 >= 1,000,000
	if out, err := scFFFD.Encrypt(input, nil); err != nil {
		t.Fatalf("Encrypt with U+FFFD in alphabet: %v", err)
	} else if utf8.RuneCountInString(out) != 8 {
		t.Fatalf("U+FFFD Encrypt output rune count %d, want 8", utf8.RuneCountInString(out))
	} else if back, err := scFFFD.Decrypt(out, nil); err != nil || back != input {
		t.Fatalf("U+FFFD roundtrip: got %q err %v, want %q", back, err, input)
	}

	// ByteCipher ordering: length before domain.
	bc, err := fpe.NewByteCipher(key)
	if err != nil {
		t.Fatalf("NewByteCipher: %v", err)
	}
	if got, err := bc.Encrypt(nil, nil); got != nil {
		t.Fatalf("ByteCipher.Encrypt(nil): non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrInputTooShort)
	}
	if got, err := bc.Encrypt([]byte{1}, nil); got != nil {
		t.Fatalf("ByteCipher.Encrypt(1 byte): non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrInputTooShort)
	}
	if got, err := bc.Encrypt([]byte{1, 2}, nil); got != nil {
		t.Fatalf("ByteCipher.Encrypt(2 bytes): non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrDomainTooSmall)
	}
	if got, err := bc.Decrypt([]byte{1, 2}, nil); got != nil {
		t.Fatalf("ByteCipher.Decrypt(2 bytes): non-nil result")
	} else {
		refWantErr(t, err, fpe.ErrDomainTooSmall)
	}
	if _, err := bc.Encrypt([]byte{0, 0, 0}, nil); err != nil {
		t.Fatalf("ByteCipher n=3 should be accepted: %v", err)
	}
}

func TestRefErrorHygiene(t *testing.T) {
	// Constructor error must not echo key material.
	badKey := []byte("KEYMATERIAL-15") // 15 bytes
	if _, err := fpe.NewCipher(10, badKey); err == nil {
		t.Fatalf("expected error for 15-byte key")
	} else {
		refWantErr(t, err, fpe.ErrInvalidKeySize)
		if msg := err.Error(); strings.Contains(msg, "KEYMATERIAL") || strings.Contains(msg, string(badKey)) {
			t.Fatalf("ErrInvalidKeySize message leaks key bytes: %q", msg)
		}
	}
	if _, err := fpe.NewStringCipher(badKey, "0123456789"); err == nil {
		t.Fatalf("expected error for 15-byte key")
	} else {
		refWantErr(t, err, fpe.ErrInvalidKeySize)
		if msg := err.Error(); strings.Contains(msg, "KEYMATERIAL") {
			t.Fatalf("NewStringCipher key error leaks key bytes: %q", msg)
		}
	}

	key := refKey(16, 0x44)
	c, err := fpe.NewCipher(10, key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	// Offending numeral value must not appear in the error message.
	if _, err := c.Encrypt([]uint16{0, 1, 2, 3, 4, 12345}, nil); err == nil {
		t.Fatalf("expected ErrSymbolOutOfRange")
	} else {
		refWantErr(t, err, fpe.ErrSymbolOutOfRange)
		if msg := err.Error(); strings.Contains(msg, "12345") {
			t.Fatalf("ErrSymbolOutOfRange leaks offending symbol value: %q", msg)
		}
	}
	if _, err := c.Decrypt([]uint16{0, 1, 2, 3, 4, 54321}, nil); err == nil {
		t.Fatalf("expected ErrSymbolOutOfRange")
	} else {
		refWantErr(t, err, fpe.ErrSymbolOutOfRange)
		if msg := err.Error(); strings.Contains(msg, "54321") {
			t.Fatalf("Decrypt ErrSymbolOutOfRange leaks offending symbol value: %q", msg)
		}
	}

	sc, err := fpe.NewStringCipher(key, "0123456789")
	if err != nil {
		t.Fatalf("NewStringCipher: %v", err)
	}
	// Offending rune / plaintext must not appear in the error message.
	secretInput := "ZZZZZZ"
	if _, err := sc.Encrypt(secretInput, nil); err == nil {
		t.Fatalf("expected ErrSymbolNotInAlphabet")
	} else {
		refWantErr(t, err, fpe.ErrSymbolNotInAlphabet)
		if msg := err.Error(); strings.Contains(msg, secretInput) || strings.Contains(msg, "Z") {
			t.Fatalf("ErrSymbolNotInAlphabet leaks plaintext: %q", msg)
		}
	}
	secretCT := "99999Z"
	if _, err := sc.Decrypt(secretCT, []byte("TWEAKSECRET")); err == nil {
		t.Fatalf("expected ErrSymbolNotInAlphabet")
	} else {
		refWantErr(t, err, fpe.ErrSymbolNotInAlphabet)
		if msg := err.Error(); strings.Contains(msg, secretCT) || strings.Contains(msg, "TWEAKSECRET") {
			t.Fatalf("Decrypt error leaks ciphertext or tweak: %q", msg)
		}
	}
	if _, err := sc.Encrypt("0\xff\xff\xff", nil); err == nil {
		t.Fatalf("expected ErrInvalidUTF8")
	} else {
		refWantErr(t, err, fpe.ErrInvalidUTF8)
		if msg := err.Error(); strings.Contains(msg, "\xff") || strings.Contains(msg, "0\xff") {
			t.Fatalf("ErrInvalidUTF8 leaks input bytes: %q", msg)
		}
	}

	// Alphabet errors must not echo alphabet runes.
	if _, err := fpe.NewStringCipher(key, "aéa"); err == nil {
		t.Fatalf("expected ErrInvalidAlphabet")
	} else {
		refWantErr(t, err, fpe.ErrInvalidAlphabet)
		if msg := err.Error(); strings.Contains(msg, "aéa") || strings.Contains(msg, "é") {
			t.Fatalf("ErrInvalidAlphabet leaks alphabet runes: %q", msg)
		}
	}
}

// ---------------------------------------------------------------------------
// Immutability, non-retention, and concurrency
// ---------------------------------------------------------------------------

func TestRefKeyTweakAndOutputIsolation(t *testing.T) {
	alpha := "0123456789"
	for _, n := range []int{16, 24, 32} {
		key := refKey(n, 0x40)
		orig := append([]byte(nil), key...)
		c, err := fpe.NewCipher(10, key)
		if err != nil {
			t.Fatalf("NewCipher(%d): %v", n, err)
		}
		sc, err := fpe.NewStringCipher(key, alpha)
		if err != nil {
			t.Fatalf("NewStringCipher(%d): %v", n, err)
		}
		bc, err := fpe.NewByteCipher(key)
		if err != nil {
			t.Fatalf("NewByteCipher(%d): %v", n, err)
		}
		for i := range key {
			key[i] ^= 0xff
		}
		for i := range orig {
			key[i] = orig[i] ^ 0x5a // mutate again to a different key
		}

		block := refMustBlock(t, orig)
		pt := []uint16{0, 1, 2, 3, 4, 5}
		tweak := []byte("sensitive-tweak")
		wantCT := refEncrypt(block, 10, pt, tweak)
		gotCT, err := c.Encrypt(pt, tweak)
		if err != nil || !slices.Equal(gotCT, wantCT) {
			t.Fatalf("Cipher(%d) retained key or tweak: err=%v got=%v want=%v", n, err, gotCT, wantCT)
		}
		wantStr := refNumeralsToString(alpha, wantCT)
		gotStr, err := sc.Encrypt("012345", tweak)
		if err != nil || gotStr != wantStr {
			t.Fatalf("StringCipher(%d) retained key or tweak: err=%v got=%q want=%q", n, err, gotStr, wantStr)
		}
		ptBytes := []byte{0, 1, 2, 3, 4, 5}
		wantB := refUint16ToBytes(refEncrypt(block, 256, refDigitsToUint16(ptBytes), tweak))
		gotB, err := bc.Encrypt(ptBytes, tweak)
		if err != nil || !slices.Equal(gotB, wantB) {
			t.Fatalf("ByteCipher(%d) retained key or tweak: err=%v got=%x want=%x", n, err, gotB, wantB)
		}

		// Tweak slice mutation after the call must not affect later calls.
		tw := append([]byte(nil), tweak...)
		first, err := c.Encrypt(pt, tw)
		if err != nil {
			t.Fatalf("Cipher.Encrypt: %v", err)
		}
		for i := range tw {
			tw[i] = 0
		}
		second, err := c.Encrypt(pt, append([]byte(nil), tweak...))
		if err != nil {
			t.Fatalf("Cipher.Encrypt: %v", err)
		}
		if !slices.Equal(first, second) {
			t.Fatalf("tweak mutation or retention changed result")
		}
	}
}

func TestRefConcurrentSharedCiphers(t *testing.T) {
	const alpha36 = "0123456789abcdefghijklmnopqrstuvwxyz"
	key := refKey(24, 0x33)
	tweak := []byte("shared-tweak-012")
	block := refMustBlock(t, key)

	c, err := fpe.NewCipher(36, key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	sc, err := fpe.NewStringCipher(key, alpha36)
	if err != nil {
		t.Fatalf("NewStringCipher: %v", err)
	}
	bc, err := fpe.NewByteCipher(key)
	if err != nil {
		t.Fatalf("NewByteCipher: %v", err)
	}

	type job struct {
		nums []uint16
		data []byte
		ct   []uint16
		bct  []byte
		ctS  string
	}
	rng := rand.New(rand.NewSource(424242))
	jobs := make([]job, 12)
	for i := range jobs {
		n := 4 + i%5
		nums := refRandDigits(rng, 36, n)
		data := refRandBytes(rng, 3+i%8)
		ct := refEncrypt(block, 36, nums, tweak)
		bct := refUint16ToBytes(refEncrypt(block, 256, refDigitsToUint16(data), tweak))
		jobs[i] = job{
			nums: nums,
			data: data,
			ct:   ct,
			bct:  bct,
			ctS:  refNumeralsToString(alpha36, ct),
		}
	}

	const workers = 8
	const rounds = 15
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				jb := jobs[(w+r)%len(jobs)]
				gotCT, err := c.Encrypt(jb.nums, tweak)
				if err != nil || !slices.Equal(gotCT, jb.ct) {
					t.Errorf("worker %d round %d: Cipher.Encrypt mismatch: err=%v", w, r, err)
					return
				}
				gotPT, err := c.Decrypt(jb.ct, tweak)
				if err != nil || !slices.Equal(gotPT, jb.nums) {
					t.Errorf("worker %d round %d: Cipher.Decrypt mismatch: err=%v", w, r, err)
					return
				}
				gotS, err := sc.Encrypt(refNumeralsToString(alpha36, jb.nums), tweak)
				if err != nil || gotS != jb.ctS {
					t.Errorf("worker %d round %d: StringCipher.Encrypt mismatch: err=%v", w, r, err)
					return
				}
				gotB, err := bc.Encrypt(jb.data, tweak)
				if err != nil || !slices.Equal(gotB, jb.bct) {
					t.Errorf("worker %d round %d: ByteCipher.Encrypt mismatch: err=%v", w, r, err)
					return
				}
				gotBP, err := bc.Decrypt(jb.bct, tweak)
				if err != nil || !slices.Equal(gotBP, jb.data) {
					t.Errorf("worker %d round %d: ByteCipher.Decrypt mismatch: err=%v", w, r, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
