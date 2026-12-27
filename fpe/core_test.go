package fpe

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// ------------------------------- test helpers -------------------------------

// coreForwardOnlyBlock wraps a cipher.Block so that any use of inverse AES
// fails loudly, and counts forward AES calls for tests that assert exact
// call counts. The counter is atomic so the wrapper is safe to share across
// goroutines in the concurrency test.
type coreForwardOnlyBlock struct {
	block cipher.Block
	calls atomic.Int64
}

var _ cipher.Block = (*coreForwardOnlyBlock)(nil)

func (b *coreForwardOnlyBlock) BlockSize() int { return b.block.BlockSize() }

func (b *coreForwardOnlyBlock) Encrypt(dst, src []byte) {
	b.calls.Add(1)
	b.block.Encrypt(dst, src)
}

func (b *coreForwardOnlyBlock) Decrypt(dst, src []byte) {
	panic("core test: inverse AES (Decrypt) must never be called")
}

func coreMustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func coreMust16(t testing.TB, s string) [16]byte {
	t.Helper()
	b := coreMustHex(t, s)
	if len(b) != 16 {
		t.Fatalf("hex %q decodes to %d bytes, want 16", s, len(b))
	}
	var out [16]byte
	copy(out[:], b)
	return out
}

func coreEqualUint16(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func coreFirstDiff(a, b []uint16) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	if len(a) != len(b) {
		return n
	}
	return -1
}

// coreDigitsFromString maps each ASCII character of s to its index in
// alphabet (the conventional numeral value).
func coreDigitsFromString(t testing.TB, alphabet, s string) []uint16 {
	t.Helper()
	out := make([]uint16, len(s))
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(alphabet, s[i])
		if idx < 0 {
			t.Fatalf("symbol %q is not in alphabet %q", s[i], alphabet)
		}
		out[i] = uint16(idx)
	}
	return out
}

func coreStringFromDigits(alphabet string, d []uint16) string {
	var b strings.Builder
	for _, v := range d {
		b.WriteByte(alphabet[int(v)])
	}
	return b.String()
}

func coreNewBlock(t testing.TB, key []byte) cipher.Block {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher(%d-byte key): %v", len(key), err)
	}
	return block
}

// coreCBCMAC independently recomputes the FF1 PRF (zero-IV CBC-MAC) with raw
// AES calls, without using prf.
func coreCBCMAC(block cipher.Block, data []byte) [16]byte {
	if len(data)%16 != 0 {
		panic("core test: CBC-MAC input is not block aligned")
	}
	var y, in [16]byte
	for off := 0; off < len(data); off += 16 {
		for k := 0; k < 16; k++ {
			in[k] = y[k] ^ data[off+k]
		}
		block.Encrypt(y[:], in[:])
	}
	return y
}

// coreExpandSIndependent recomputes S with raw AES calls and an independently
// constructed big-endian block counter (byte shifts, not encoding/binary).
func coreExpandSIndependent(block cipher.Block, r [16]byte, d int) []byte {
	blocks := (d + 15) / 16
	out := make([]byte, 0, blocks*16)
	out = append(out, r[:]...)
	for j := 1; j < blocks; j++ {
		var ctr, in, enc [16]byte
		u := uint32(j)
		ctr[12] = byte(u >> 24)
		ctr[13] = byte(u >> 16)
		ctr[14] = byte(u >> 8)
		ctr[15] = byte(u)
		for k := 0; k < 16; k++ {
			in[k] = r[k] ^ ctr[k]
		}
		block.Encrypt(enc[:], in[:])
		out = append(out, enc[:]...)
	}
	return out[:d]
}

// coreTweak returns a deterministic n-byte tweak (nil for n == 0).
func coreTweak(n int) []byte {
	if n == 0 {
		return nil
	}
	tw := make([]byte, n)
	for i := range tw {
		tw[i] = byte(i*13 + 7)
	}
	return tw
}

// corePattern returns a deterministic length-n numeral slice in [0, radix).
// "zero" is all zeroes, "max" is all radix-1, and "mixed" starts with a
// leading zero and fills the rest with a deterministic mix.
func corePattern(radix, n int, kind string) []uint16 {
	x := make([]uint16, n)
	switch kind {
	case "zero":
		// already zero
	case "max":
		for i := range x {
			x[i] = uint16(radix - 1)
		}
	case "mixed":
		for i := 1; i < n; i++ {
			x[i] = uint16((i*31 + 7) % radix)
		}
	default:
		panic("core test: unknown pattern " + kind)
	}
	return x
}

// ------------------------------- buildP / qPad -------------------------------

func TestCoreBuildP(t *testing.T) {
	cases := []struct {
		name            string
		radix, u, n, tw int
		want            [16]byte
	}{
		{
			name: "nist sample 1", radix: 10, u: 5, n: 10, tw: 0,
			want: [16]byte{1, 2, 1, 0, 0, 10, 10, 5, 0, 0, 0, 10, 0, 0, 0, 0},
		},
		{
			name: "nist sample 3", radix: 36, u: 9, n: 19, tw: 11,
			want: [16]byte{1, 2, 1, 0, 0, 36, 10, 9, 0, 0, 0, 19, 0, 0, 0, 11},
		},
		{
			name: "radix 65536 uses all three radix bytes", radix: 65536, u: 5, n: 10, tw: 0,
			want: [16]byte{1, 2, 1, 1, 0, 0, 10, 5, 0, 0, 0, 10, 0, 0, 0, 0},
		},
		{
			name: "radix 65535", radix: 65535, u: 0, n: 2, tw: 0,
			want: [16]byte{1, 2, 1, 0, 255, 255, 10, 0, 0, 0, 0, 2, 0, 0, 0, 0},
		},
		{
			name: "radix 2", radix: 2, u: 1, n: 2, tw: 0,
			want: [16]byte{1, 2, 1, 0, 0, 2, 10, 1, 0, 0, 0, 2, 0, 0, 0, 0},
		},
		{
			name: "u keeps low byte", radix: 10, u: 0x1234, n: 10, tw: 0,
			want: [16]byte{1, 2, 1, 0, 0, 10, 10, 0x34, 0, 0, 0, 10, 0, 0, 0, 0},
		},
		{
			name: "n and t are 32-bit big-endian", radix: 256, u: 255, n: 0x01020304, tw: 0x0A0B0C0D,
			want: [16]byte{1, 2, 1, 0, 1, 0, 10, 255, 1, 2, 3, 4, 10, 11, 12, 13},
		},
		{
			name: "max signed 31-bit n and t fields with u truncation", radix: 1000, u: 256, n: 0x7FFFFFFF, tw: 0x7ABCDEF0,
			want: [16]byte{1, 2, 1, 0, 3, 0xE8, 10, 0, 0x7F, 0xFF, 0xFF, 0xFF, 0x7A, 0xBC, 0xDE, 0xF0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildP(tc.radix, tc.u, tc.n, tc.tw)
			if got != tc.want {
				t.Fatalf("buildP(%d, %d, %d, %d) = %v, want %v", tc.radix, tc.u, tc.n, tc.tw, got, tc.want)
			}
			// Cross-check the fields with independent big-endian decoding.
			if got[0] != 0x01 || got[1] != 0x02 || got[2] != 0x01 || got[6] != 0x0A {
				t.Fatalf("fixed header bytes wrong: %v", got)
			}
			radixField := uint32(got[3])<<16 | uint32(got[4])<<8 | uint32(got[5])
			if radixField != uint32(tc.radix) {
				t.Fatalf("radix field %d, want %d", radixField, tc.radix)
			}
			if got[7] != byte(tc.u&0xFF) {
				t.Fatalf("u field %d, want %d", got[7], byte(tc.u&0xFF))
			}
			nField := uint32(got[8])<<24 | uint32(got[9])<<16 | uint32(got[10])<<8 | uint32(got[11])
			if nField != uint32(tc.n) {
				t.Fatalf("n field %#x, want %#x", nField, uint32(tc.n))
			}
			tField := uint32(got[12])<<24 | uint32(got[13])<<16 | uint32(got[14])<<8 | uint32(got[15])
			if tField != uint32(tc.tw) {
				t.Fatalf("t field %#x, want %#x", tField, uint32(tc.tw))
			}
		})
	}

	// u >= 256 is reduced to its low 8 bits, never rejected or clamped.
	for _, u := range []int{0, 1, 255, 256, 257, 511, 512, 65535, 65536, 0x1234, 0xFF00, 0xFFFF} {
		got := buildP(10, u, 10, 0)
		if want := byte(u & 0xFF); got[7] != want {
			t.Errorf("buildP with u=%d: P[7] = %#02x, want %#02x", u, got[7], want)
		}
	}

	// Full 32-bit n and t fields can only be represented as int on 64-bit
	// platforms; the encoding itself must carry all 32 bits.
	maxU32 := int64(0xFFFFFFFF)
	if int64(int(maxU32)) == maxU32 {
		got := buildP(1000, 256, int(maxU32), int(maxU32))
		want := [16]byte{1, 2, 1, 0, 3, 0xE8, 10, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
		if got != want {
			t.Errorf("buildP with 0xFFFFFFFF fields = %v, want %v", got, want)
		}
	}

	// Boundary radix encodings.
	for _, tc := range []struct {
		radix      int
		b3, b4, b5 byte
	}{
		{2, 0, 0, 2},
		{255, 0, 0, 255},
		{256, 0, 1, 0},
		{257, 0, 1, 1},
		{65535, 0, 255, 255},
		{65536, 1, 0, 0},
	} {
		got := buildP(tc.radix, 0, 2, 0)
		if got[3] != tc.b3 || got[4] != tc.b4 || got[5] != tc.b5 {
			t.Errorf("buildP radix=%d: radix bytes = [%d %d %d], want [%d %d %d]",
				tc.radix, got[3], got[4], got[5], tc.b3, tc.b4, tc.b5)
		}
	}
}

func TestCoreQPad(t *testing.T) {
	cases := []struct{ tw, b, want int }{
		{0, 0, 15},
		{0, 1, 14},
		{0, 3, 12},
		{0, 7, 8},
		{0, 11, 4},
		{0, 15, 0},
		{0, 16, 15},
		{0, 17, 14},
		{1, 0, 14},
		{10, 3, 2},
		{11, 7, 13},
		{15, 0, 0},
		{16, 0, 15},
		{17, 0, 14},
		{22, 3, 6},
		{31, 0, 0},
		{32, 0, 15},
		{100, 0, 11},
		{100, 23, 4},
		{257, 30, 0},
	}
	for _, tc := range cases {
		got := qPad(tc.tw, tc.b)
		if got != tc.want {
			t.Errorf("qPad(%d, %d) = %d, want %d", tc.tw, tc.b, got, tc.want)
		}
		if got < 0 || got > 15 {
			t.Errorf("qPad(%d, %d) = %d is outside [0,15]", tc.tw, tc.b, got)
		}
		if (tc.tw+tc.b+1+got)%16 != 0 {
			t.Errorf("qPad(%d, %d) = %d does not align Q length", tc.tw, tc.b, got)
		}
	}

	// Exhaustive small grid: z in [0,15] and total Q length multiple of 16.
	for tw := 0; tw <= 64; tw++ {
		for b := 0; b <= 64; b++ {
			z := qPad(tw, b)
			if z < 0 || z > 15 {
				t.Fatalf("qPad(%d, %d) = %d outside [0,15]", tw, b, z)
			}
			if (tw+z+b+1)%16 != 0 {
				t.Fatalf("qPad(%d, %d) = %d: t+z+b+1 = %d not multiple of 16", tw, b, z, tw+z+b+1)
			}
		}
	}

	// Large values must not overflow the padding computation.
	big1 := 1<<31 - 1
	maxInt := int(^uint(0) >> 1)
	for _, tc := range []struct{ tw, b int }{
		{big1, big1},
		{big1, big1 - 1},
		{big1, 100},
		{maxInt, maxInt},
		{maxInt, 0},
		{maxInt - 1, 0},
	} {
		z := qPad(tc.tw, tc.b)
		if z < 0 || z > 15 {
			t.Fatalf("qPad(%d, %d) = %d outside [0,15]", tc.tw, tc.b, z)
		}
		// Reduce mod 16 before summing to avoid uint64 overflow in the check.
		sum := uint64(tc.tw%16) + uint64(tc.b%16) + 1 + uint64(z)
		if sum%16 != 0 {
			t.Fatalf("qPad(%d, %d) = %d does not align Q length", tc.tw, tc.b, z)
		}
	}
	// Exact values for the largest ints.
	if z := qPad(maxInt, maxInt); z != 1 {
		t.Errorf("qPad(maxInt, maxInt) = %d, want 1", z)
	}
	if z := qPad(maxInt, 0); z != 0 {
		t.Errorf("qPad(maxInt, 0) = %d, want 0", z)
	}
	if z := qPad(maxInt-1, 0); z != 1 {
		t.Errorf("qPad(maxInt-1, 0) = %d, want 1", z)
	}
}

// ---------------------------------- buildQ ----------------------------------

func TestCoreBuildQ(t *testing.T) {
	t.Run("tweak and zero padding and left padded number", func(t *testing.T) {
		tweak := []byte{0xAB}
		z := qPad(1, 5) // 1 + 5 + 1 = 7 -> z = 9, Q length 16
		if z != 9 {
			t.Fatalf("qPad(1, 5) = %d, want 9", z)
		}
		q := make([]byte, 1+z+1+5)
		val := big.NewInt(0x010203) // 3 bytes, left-padded to 5
		valBefore := new(big.Int).Set(val)
		tweakBefore := append([]byte(nil), tweak...)
		buildQ(q, tweak, 5, z, 7, val)
		want := []byte{
			0xAB,
			0, 0, 0, 0, 0, 0, 0, 0, 0,
			7,
			0, 0, 1, 2, 3,
		}
		if !bytes.Equal(q, want) {
			t.Fatalf("buildQ = %v, want %v", q, want)
		}
		if val.Cmp(valBefore) != 0 {
			t.Fatalf("buildQ mutated value: %v -> %v", valBefore, val)
		}
		if !bytes.Equal(tweak, tweakBefore) {
			t.Fatalf("buildQ mutated tweak: %v -> %v", tweakBefore, tweak)
		}
	})

	t.Run("no padding and maximum width number", func(t *testing.T) {
		z := qPad(0, 15) // 0 + 15 + 1 = 16 -> z = 0
		if z != 0 {
			t.Fatalf("qPad(0, 15) = %d, want 0", z)
		}
		q := make([]byte, 16)
		valBytes := bytes.Repeat([]byte{0xFF}, 15)
		val := new(big.Int).SetBytes(valBytes)
		buildQ(q, nil, 15, z, 9, val)
		if q[0] != 9 {
			t.Fatalf("counter byte = %d, want 9", q[0])
		}
		if !bytes.Equal(q[1:], valBytes) {
			t.Fatalf("number bytes = %x, want %x", q[1:], valBytes)
		}
	})

	t.Run("zero value is all zero bytes", func(t *testing.T) {
		z := qPad(16, 1) // 16 + 1 + 1 = 18 -> z = 14, Q length 32
		if z != 14 {
			t.Fatalf("qPad(16, 1) = %d, want 14", z)
		}
		tweak := coreMustHex(t, "000102030405060708090a0b0c0d0e0f")
		q := make([]byte, 32)
		for i := range q {
			q[i] = 0xEE // stale bytes must be overwritten
		}
		buildQ(q, tweak, 1, z, 3, big.NewInt(0))
		want := make([]byte, 32)
		copy(want, tweak)
		want[16+z] = 3
		// Number is one zero byte at index 16+14+1 = 31 (already zero).
		if !bytes.Equal(q, want) {
			t.Fatalf("buildQ = %x, want %x", q, want)
		}
	})

	t.Run("buildQ matches nist sample 3 Q", func(t *testing.T) {
		tweak := coreMustHex(t, "3737373770717273373737")
		q := make([]byte, 32)
		val := numRadix(36, []uint16{9, 10, 11, 12, 13, 14, 15, 16, 17, 18})
		buildQ(q, tweak, 7, 13, 0, val)
		want := make([]byte, 32)
		copy(want, tweak)
		copy(want[25:], coreMustHex(t, "0359c7cf9ba336"))
		if !bytes.Equal(q, want) {
			t.Fatalf("Q = %x, want %x", q, want)
		}
	})
}

// ----------------------------------- PRF -----------------------------------

func TestCorePRF(t *testing.T) {
	raw := coreNewBlock(t, coreMustHex(t, "2b7e151628aed2a6abf7158809cf4f3c"))

	t.Run("nist sample 1 round 0", func(t *testing.T) {
		p := buildP(10, 5, 10, 0)
		q := make([]byte, 16)
		q[14], q[15] = 0xDD, 0xD5 // NUM_radix(B) = 56789
		want := coreMust16(t, "c3b829a1e8642b78cc29947b3b93db63")

		fb := &coreForwardOnlyBlock{block: raw}
		var got [16]byte
		prf(fb, p, q, &got)
		if got != want {
			t.Fatalf("prf = %x, want %x", got, want)
		}
		if calls := fb.calls.Load(); calls != 2 {
			t.Fatalf("prf made %d AES calls for P||Q of 32 bytes, want 2", calls)
		}

		// Independently recompute CBC-MAC over P||Q with raw AES calls.
		data := append(append([]byte{}, p[:]...), q...)
		ind := coreCBCMAC(raw, data)
		if ind != want {
			t.Fatalf("independent CBC-MAC = %x, want %x", ind, want)
		}
		if ind != got {
			t.Fatalf("independent CBC-MAC = %x, prf = %x", ind, got)
		}
	})

	t.Run("nist sample 2 round 0", func(t *testing.T) {
		p := buildP(10, 5, 10, 10)
		q := make([]byte, 16)
		copy(q, coreMustHex(t, "39383736353433323130"))
		q[14], q[15] = 0xDD, 0xD5
		want := coreMust16(t, "b2175ee3eb6bf158ffe17c2371e5cc13")

		var got [16]byte
		prf(raw, p, q, &got)
		if got != want {
			t.Fatalf("prf = %x, want %x", got, want)
		}
		data := append(append([]byte{}, p[:]...), q...)
		if ind := coreCBCMAC(raw, data); ind != want {
			t.Fatalf("independent CBC-MAC = %x, want %x", ind, want)
		}
	})

	t.Run("nist sample 3 round 0", func(t *testing.T) {
		p := buildP(36, 9, 19, 11)
		q := make([]byte, 32)
		copy(q, coreMustHex(t, "3737373770717273373737"))
		copy(q[25:], coreMustHex(t, "0359c7cf9ba336"))
		want := coreMust16(t, "06fb876a75f84b55a7f72e8d517b6981")

		fb := &coreForwardOnlyBlock{block: raw}
		var got [16]byte
		prf(fb, p, q, &got)
		if got != want {
			t.Fatalf("prf = %x, want %x", got, want)
		}
		// P||Q is 48 bytes: 3 AES calls.
		if calls := fb.calls.Load(); calls != 3 {
			t.Fatalf("prf made %d AES calls for P||Q of 48 bytes, want 3", calls)
		}
		data := append(append([]byte{}, p[:]...), q...)
		if ind := coreCBCMAC(raw, data); ind != want {
			t.Fatalf("independent CBC-MAC = %x, want %x", ind, want)
		}
	})

	t.Run("long multi-block Q and zero-length Q", func(t *testing.T) {
		p := buildP(10, 6, 12, 40)
		q := coreTweak(48) // 48 bytes = 3 blocks
		fb := &coreForwardOnlyBlock{block: raw}
		var got [16]byte
		prf(fb, p, q, &got)
		data := append(append([]byte{}, p[:]...), q...)
		ind := coreCBCMAC(raw, data)
		if got != ind {
			t.Fatalf("prf = %x, independent CBC-MAC = %x", got, ind)
		}
		if calls := fb.calls.Load(); calls != 4 {
			t.Fatalf("prf made %d AES calls for P||Q of 64 bytes, want 4", calls)
		}

		// Empty Q: PRF is just AES(P) (zero IV XOR P).
		var gotEmpty [16]byte
		prf(raw, p, nil, &gotEmpty)
		if ind := coreCBCMAC(raw, p[:]); ind != gotEmpty {
			t.Fatalf("empty-Q prf = %x, independent CBC-MAC = %x", gotEmpty, ind)
		}
	})
}

// --------------------------------- expandS ---------------------------------

func TestCoreExpandS(t *testing.T) {
	raw := coreNewBlock(t, coreMustHex(t, "2b7e151628aed2a6abf7158809cf4f3c"))

	t.Run("nist sample S values", func(t *testing.T) {
		cases := []struct {
			name string
			r    [16]byte
			d    int
			want string
		}{
			{"sample 1 d=8", coreMust16(t, "c3b829a1e8642b78cc29947b3b93db63"), 8, "c3b829a1e8642b78"},
			{"sample 2 d=8", coreMust16(t, "b2175ee3eb6bf158ffe17c2371e5cc13"), 8, "b2175ee3eb6bf158"},
			{"sample 3 d=12", coreMust16(t, "06fb876a75f84b55a7f72e8d517b6981"), 12, "06fb876a75f84b55a7f72e8d"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fb := &coreForwardOnlyBlock{block: raw}
				dst := make([]byte, tc.d)
				expandS(fb, tc.r, tc.d, dst)
				want := coreMustHex(t, tc.want)
				if !bytes.Equal(dst, want) {
					t.Fatalf("expandS = %x, want %x", dst, want)
				}
				if calls := fb.calls.Load(); calls != 0 {
					t.Fatalf("expandS made %d AES calls for d=%d, want 0", calls, tc.d)
				}
				// Independent expansion must agree too.
				if ind := coreExpandSIndependent(raw, tc.r, tc.d); !bytes.Equal(ind, want) {
					t.Fatalf("independent expandS = %x, want %x", ind, want)
				}
			})
		}
	})

	t.Run("all lengths through independent AES and exact call counts", func(t *testing.T) {
		rs := [][16]byte{
			coreMust16(t, "c3b829a1e8642b78cc29947b3b93db63"),
			coreMust16(t, "00112233445566778899aabbccddeeff"),
			coreMust16(t, "ffffffffffffffffffffffffffffffff"),
		}
		lengths := make([]int, 0, 90)
		for d := 0; d <= 80; d++ {
			lengths = append(lengths, d)
		}
		lengths = append(lengths, 95, 96, 97, 100, 112, 113, 128, 257, 512)
		for _, d := range lengths {
			for ri, r := range rs {
				fb := &coreForwardOnlyBlock{block: raw}
				dst := make([]byte, d)
				expandS(fb, r, d, dst)
				want := coreExpandSIndependent(raw, r, d)
				if !bytes.Equal(dst, want) {
					t.Fatalf("expandS(d=%d, r#%d) = %x, want %x", d, ri, dst, want)
				}
				wantCalls := 0
				if d > 0 {
					wantCalls = (d - 1) / 16 // ceil(d/16) - 1
				}
				if calls := int(fb.calls.Load()); calls != wantCalls {
					t.Fatalf("expandS(d=%d) made %d AES calls, want %d", d, calls, wantCalls)
				}
			}
		}
	})

	t.Run("dst longer than d writes only d bytes", func(t *testing.T) {
		r := coreMust16(t, "c3b829a1e8642b78cc29947b3b93db63")
		const d = 37
		dst := bytes.Repeat([]byte{0xA5}, d+7)
		expandS(raw, r, d, dst)
		want := coreExpandSIndependent(raw, r, d)
		if !bytes.Equal(dst[:d], want) {
			t.Fatalf("expandS = %x, want %x", dst[:d], want)
		}
		for i := d; i < len(dst); i++ {
			if dst[i] != 0xA5 {
				t.Fatalf("expandS overwrote byte %d beyond d", i)
			}
		}
	})
}

// ---------------------------------- roundY ----------------------------------

func TestCoreRoundY(t *testing.T) {
	raw := coreNewBlock(t, coreMustHex(t, "2b7e151628aed2a6abf7158809cf4f3c"))

	t.Run("nist sample 1 rounds 0 and 1", func(t *testing.T) {
		p := buildP(10, 5, 10, 0)
		s := newCallScratch(0, 3, 8)
		if len(s.q) != 16 || len(s.s) != 8 {
			t.Fatalf("scratch sizes q=%d s=%d, want 16 and 8", len(s.q), len(s.s))
		}

		fb := &coreForwardOnlyBlock{block: raw}
		num := big.NewInt(56789)
		numBefore := new(big.Int).Set(num)
		y := s.roundY(fb, p, nil, 3, 0, num)
		if y.String() != "14103068008476060536" {
			t.Fatalf("round 0 y = %s, want 14103068008476060536", y.String())
		}
		if num.Cmp(numBefore) != 0 {
			t.Fatalf("roundY mutated num: %v -> %v", numBefore, num)
		}
		wantQ := make([]byte, 16)
		wantQ[14], wantQ[15] = 0xDD, 0xD5
		if !bytes.Equal(s.q, wantQ) {
			t.Fatalf("round 0 Q = %x, want %x", s.q, wantQ)
		}
		wantS := coreMustHex(t, "c3b829a1e8642b78")
		if !bytes.Equal(s.s, wantS) {
			t.Fatalf("round 0 S = %x, want %x", s.s, wantS)
		}
		// PRF: P + one Q block = 2 AES calls; S: d=8 <= 16 = 0 calls.
		if calls := fb.calls.Load(); calls != 2 {
			t.Fatalf("round 0 made %d AES calls, want 2", calls)
		}
		fb.calls.Store(0)

		// Round 1: B after round 0 is 61770.
		num1 := big.NewInt(61770)
		y1 := s.roundY(fb, p, []byte{}, 3, 1, num1)
		if y1.String() != "8747184128798655248" {
			t.Fatalf("round 1 y = %s, want 8747184128798655248", y1.String())
		}
		wantQ1 := make([]byte, 16)
		wantQ1[12] = 1
		wantQ1[14], wantQ1[15] = 241, 74
		if !bytes.Equal(s.q, wantQ1) {
			t.Fatalf("round 1 Q = %x, want %x", s.q, wantQ1)
		}
		wantS1 := coreMustHex(t, "79643d9eddfa8310")
		if !bytes.Equal(s.s, wantS1) {
			t.Fatalf("round 1 S = %x, want %x", s.s, wantS1)
		}

		// nil and empty tweaks are equivalent for t == 0.
		fb.calls.Store(0)
		y1nil := s.roundY(fb, p, nil, 3, 1, big.NewInt(61770))
		if y1nil.Cmp(y1) != 0 {
			t.Fatalf("nil tweak y = %s, empty tweak y = %s", y1nil.String(), y1.String())
		}
	})

	t.Run("nist sample 3 round 0", func(t *testing.T) {
		p := buildP(36, 9, 19, 11)
		tweak := coreMustHex(t, "3737373770717273373737")
		tweakBefore := append([]byte(nil), tweak...)
		s := newCallScratch(11, 7, 12)
		if len(s.q) != 32 || len(s.s) != 12 {
			t.Fatalf("scratch sizes q=%d s=%d, want 32 and 12", len(s.q), len(s.s))
		}
		fb := &coreForwardOnlyBlock{block: raw}
		num := numRadix(36, []uint16{9, 10, 11, 12, 13, 14, 15, 16, 17, 18})
		numBefore := new(big.Int).Set(num)
		y := s.roundY(fb, p, tweak, 7, 0, num)
		if y.String() != "2160989922982028678440365709" {
			t.Fatalf("round 0 y = %s, want 2160989922982028678440365709", y.String())
		}
		if num.Cmp(numBefore) != 0 {
			t.Fatalf("roundY mutated num: %v -> %v", numBefore, num)
		}
		if !bytes.Equal(tweak, tweakBefore) {
			t.Fatalf("roundY mutated tweak: %x -> %x", tweakBefore, tweak)
		}
		wantQ := make([]byte, 32)
		copy(wantQ, tweak)
		copy(wantQ[25:], coreMustHex(t, "0359c7cf9ba336"))
		if !bytes.Equal(s.q, wantQ) {
			t.Fatalf("Q = %x, want %x", s.q, wantQ)
		}
		wantS := coreMustHex(t, "06fb876a75f84b55a7f72e8d")
		if !bytes.Equal(s.s, wantS) {
			t.Fatalf("S = %x, want %x", s.s, wantS)
		}
		// PRF: P + two Q blocks = 3 AES calls; S: d=12 <= 16 = 0 calls.
		if calls := fb.calls.Load(); calls != 3 {
			t.Fatalf("made %d AES calls, want 3", calls)
		}
	})

	t.Run("scratch buffers are reused across rounds", func(t *testing.T) {
		p := buildP(10, 5, 10, 10)
		tweak := coreMustHex(t, "39383736353433323130")
		s := newCallScratch(10, 3, 8)
		for i := 0; i < 10; i++ {
			y := s.roundY(raw, p, tweak, 3, i, big.NewInt(12345))
			if y.Sign() <= 0 {
				t.Fatalf("round %d returned non-positive y", i)
			}
			if len(s.q) != 16 || len(s.s) != 8 {
				t.Fatalf("round %d changed scratch lengths", i)
			}
			if s.q[12] != byte(i) {
				t.Fatalf("round %d counter byte = %d", i, s.q[12])
			}
		}
	})
}

// ------------------------------ NIST KAT vectors ------------------------------

func TestCoreNISTVectors(t *testing.T) {
	const (
		key128  = "2b7e151628aed2a6abf7158809cf4f3c"
		key192  = "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f"
		key256  = "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94"
		tweak10 = "39383736353433323130"
		tweak11 = "3737373770717273373737"
	)
	vectors := []struct {
		name     string
		keyHex   string
		radix    int
		tweakHex string
		pt, ct   string
	}{
		{"sample 1 AES-128 radix 10 no tweak", key128, 10, "", "0123456789", "2433477484"},
		{"sample 2 AES-128 radix 10 10-byte tweak", key128, 10, tweak10, "0123456789", "6124200773"},
		{"sample 3 AES-128 radix 36 11-byte tweak", key128, 36, tweak11, "0123456789abcdefghi", "a9tv40mll9kdu509eum"},
		{"sample 4 AES-192 radix 10 no tweak", key192, 10, "", "0123456789", "2830668132"},
		{"sample 5 AES-192 radix 10 10-byte tweak", key192, 10, tweak10, "0123456789", "2496655549"},
		{"sample 6 AES-192 radix 36 11-byte tweak", key192, 36, tweak11, "0123456789abcdefghi", "xbj3kv35jrawxv32ysr"},
		{"sample 7 AES-256 radix 10 no tweak", key256, 10, "", "0123456789", "6657667009"},
		{"sample 8 AES-256 radix 10 10-byte tweak", key256, 10, tweak10, "0123456789", "1001623463"},
		{"sample 9 AES-256 radix 36 11-byte tweak", key256, 36, tweak11, "0123456789abcdefghi", "xs8a0azh2avyalyzuwd"},
	}
	alphabets := map[int]string{
		10: "0123456789",
		36: "0123456789abcdefghijklmnopqrstuvwxyz",
	}
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			key := coreMustHex(t, v.keyHex)
			if len(key) != 16 && len(key) != 24 && len(key) != 32 {
				t.Fatalf("bad key length %d", len(key))
			}
			raw := coreNewBlock(t, key)
			fb := &coreForwardOnlyBlock{block: raw}
			tweak := coreMustHex(t, v.tweakHex)
			alpha := alphabets[v.radix]
			pt := coreDigitsFromString(t, alpha, v.pt)
			ct := coreDigitsFromString(t, alpha, v.ct)
			if len(pt) != len(ct) {
				t.Fatalf("pt/ct lengths differ: %d vs %d", len(pt), len(ct))
			}
			ptBefore := append([]uint16(nil), pt...)
			ctBefore := append([]uint16(nil), ct...)

			got := encryptCore(fb, v.radix, len(pt), len(tweak), pt, tweak)
			if !coreEqualUint16(got, ct) {
				t.Fatalf("encryptCore = %s, want %s (first diff at %d)",
					coreStringFromDigits(alpha, got), v.ct, coreFirstDiff(got, ct))
			}
			if !coreEqualUint16(pt, ptBefore) {
				t.Fatalf("encryptCore mutated its input")
			}
			if len(got) > 0 && &got[0] == &pt[0] {
				t.Fatalf("encryptCore output aliases input")
			}
			if len(got) > 0 {
				got[0]++
				if !coreEqualUint16(pt, ptBefore) {
					t.Fatalf("mutating encryptCore output affected input")
				}
			}

			dec := decryptCore(fb, v.radix, len(ct), len(tweak), ct, tweak)
			if !coreEqualUint16(dec, pt) {
				t.Fatalf("decryptCore = %s, want %s (first diff at %d)",
					coreStringFromDigits(alpha, dec), v.pt, coreFirstDiff(dec, pt))
			}
			if !coreEqualUint16(ct, ctBefore) {
				t.Fatalf("decryptCore mutated its input")
			}
			if len(dec) > 0 && &dec[0] == &ct[0] {
				t.Fatalf("decryptCore output aliases input")
			}

			// For empty tweaks, nil and []byte{} must be equivalent.
			if len(tweak) == 0 {
				gotNil := encryptCore(fb, v.radix, len(pt), 0, pt, nil)
				if !coreEqualUint16(gotNil, ct) {
					t.Fatalf("encryptCore(nil tweak) = %s, want %s",
						coreStringFromDigits(alpha, gotNil), v.ct)
				}
				decNil := decryptCore(fb, v.radix, len(ct), 0, ct, nil)
				if !coreEqualUint16(decNil, pt) {
					t.Fatalf("decryptCore(nil tweak) = %s, want %s",
						coreStringFromDigits(alpha, decNil), v.pt)
				}
			}
		})
	}
}

// ----------------------- integer-state vs literal spec -----------------------

// coreLiteralEncrypt is a deliberately literal numeral-string implementation
// of SP 800-38G Rev.1 Alg. 5, used only to cross-check the integer-state
// optimization in ff1.go and the per-round A/B width invariants.
func coreLiteralEncrypt(t *testing.T, block cipher.Block, radix int, x []uint16, tweak []byte) []uint16 {
	t.Helper()
	n := len(x)
	u := n / 2
	v := n - u
	tw := len(tweak)
	b := bBytes(radix, v)
	d := dBytes(b)
	p := buildP(radix, u, n, tw)
	z := qPad(tw, b)
	q := make([]byte, tw+z+1+b)

	A := append([]uint16(nil), x[:u]...)
	B := append([]uint16(nil), x[u:]...)
	if len(A) != u || len(B) != v {
		t.Fatalf("literal encrypt: initial widths %d,%d want %d,%d", len(A), len(B), u, v)
	}
	for i := 0; i < 10; i++ {
		copy(q, tweak)
		// q is zero-initialized, so the padding region stays zero.
		q[tw+z] = byte(i)
		copy(q[tw+z+1:], fixedBytes(numRadix(radix, B), b))
		var r [16]byte
		prf(block, p, q, &r)
		S := make([]byte, d)
		expandS(block, r, d, S)
		y := new(big.Int).SetBytes(S)

		m := u
		wantA, wantB := v, u
		if i&1 == 1 {
			m = v
			wantA, wantB = u, v
		}
		c := modAdd(numRadix(radix, A), y, powRadix(radix, m))
		C := strRadix(radix, m, c)
		A, B = B, C
		if len(A) != wantA || len(B) != wantB {
			t.Fatalf("literal encrypt radix=%d n=%d round %d: widths A=%d B=%d, want %d,%d",
				radix, n, i, len(A), len(B), wantA, wantB)
		}
	}
	return append(A, B...)
}

// coreLiteralDecrypt is the literal numeral-string implementation of
// SP 800-38G Rev.1 Alg. 6, mirroring coreLiteralEncrypt.
func coreLiteralDecrypt(t *testing.T, block cipher.Block, radix int, x []uint16, tweak []byte) []uint16 {
	t.Helper()
	n := len(x)
	u := n / 2
	v := n - u
	tw := len(tweak)
	b := bBytes(radix, v)
	d := dBytes(b)
	p := buildP(radix, u, n, tw)
	z := qPad(tw, b)
	q := make([]byte, tw+z+1+b)

	A := append([]uint16(nil), x[:u]...)
	B := append([]uint16(nil), x[u:]...)
	if len(A) != u || len(B) != v {
		t.Fatalf("literal decrypt: initial widths %d,%d want %d,%d", len(A), len(B), u, v)
	}
	for i := 9; i >= 0; i-- {
		copy(q, tweak)
		q[tw+z] = byte(i)
		copy(q[tw+z+1:], fixedBytes(numRadix(radix, A), b))
		var r [16]byte
		prf(block, p, q, &r)
		S := make([]byte, d)
		expandS(block, r, d, S)
		y := new(big.Int).SetBytes(S)

		m := u
		wantA, wantB := u, v
		if i&1 == 1 {
			m = v
			wantA, wantB = v, u
		}
		c := modSub(numRadix(radix, B), y, powRadix(radix, m))
		C := strRadix(radix, m, c)
		A, B = C, A
		if len(A) != wantA || len(B) != wantB {
			t.Fatalf("literal decrypt radix=%d n=%d round %d: widths A=%d B=%d, want %d,%d",
				radix, n, i, len(A), len(B), wantA, wantB)
		}
	}
	return append(A, B...)
}

func TestCoreIntegerStateEquivalence(t *testing.T) {
	raw := coreNewBlock(t, coreMustHex(t, "2b7e151628aed2a6abf7158809cf4f3c"))
	fb := &coreForwardOnlyBlock{block: raw}
	configs := []struct{ radix, n int }{
		{2, 20}, {3, 13}, {10, 6}, {16, 5}, {36, 4}, {62, 4}, {256, 3}, {1000, 2}, {65536, 2},
		{10, 7}, {10, 142}, {2, 208}, {2, 464},
	}
	for _, rc := range configs {
		for _, tl := range []int{0, 1, 16, 17, 32} {
			t.Run(fmt.Sprintf("radix%d_n%d_t%d", rc.radix, rc.n, tl), func(t *testing.T) {
				x := corePattern(rc.radix, rc.n, "mixed")
				tw := coreTweak(tl)

				gotE := encryptCore(fb, rc.radix, rc.n, tl, x, tw)
				litE := coreLiteralEncrypt(t, fb, rc.radix, x, tw)
				if !coreEqualUint16(gotE, litE) {
					t.Fatalf("encryptCore differs from literal spec at index %d", coreFirstDiff(gotE, litE))
				}

				gotD := decryptCore(fb, rc.radix, rc.n, tl, litE, tw)
				litD := coreLiteralDecrypt(t, fb, rc.radix, litE, tw)
				if !coreEqualUint16(gotD, litD) {
					t.Fatalf("decryptCore differs from literal spec at index %d", coreFirstDiff(gotD, litD))
				}
				if !coreEqualUint16(litD, x) {
					t.Fatalf("literal decrypt(literal encrypt(x)) != x at index %d", coreFirstDiff(litD, x))
				}
			})
		}
	}
}

// ------------------------------- round trips -------------------------------

func TestCoreRoundTrip(t *testing.T) {
	key := make([]byte, 16)
	for i := range key {
		key[i] = byte(i)
	}
	raw := coreNewBlock(t, key)
	fb := &coreForwardOnlyBlock{block: raw}

	radices := []struct{ radix, minLen int }{
		{2, 20}, {3, 13}, {10, 6}, {16, 5}, {36, 4}, {62, 4}, {256, 3}, {1000, 2}, {65536, 2},
	}
	// Verify the strict-domain minimum lengths (radix^n >= 1,000,000).
	floor := big.NewInt(1_000_000)
	for _, rc := range radices {
		if p := powRadix(rc.radix, rc.minLen); p.Cmp(floor) < 0 {
			t.Fatalf("radix %d: radix^%d < 1,000,000", rc.radix, rc.minLen)
		}
		if rc.minLen > 2 {
			if p := powRadix(rc.radix, rc.minLen-1); p.Cmp(floor) >= 0 {
				t.Fatalf("radix %d: radix^%d >= 1,000,000; minLen too large", rc.radix, rc.minLen-1)
			}
		}
	}

	tweakLens := []int{0, 1, 7, 15, 16, 17, 22, 31, 32, 100, 257}
	for _, rc := range radices {
		for _, n := range []int{rc.minLen, rc.minLen + 1} { // opposite parities
			for _, pattern := range []string{"zero", "max", "mixed"} {
				x := corePattern(rc.radix, n, pattern)
				for _, tl := range tweakLens {
					name := fmt.Sprintf("radix%d_n%d_%s_t%d", rc.radix, n, pattern, tl)
					t.Run(name, func(t *testing.T) {
						tweak := coreTweak(tl)
						xBefore := append([]uint16(nil), x...)
						tweakBefore := append([]byte(nil), tweak...)

						out := encryptCore(fb, rc.radix, n, tl, x, tweak)
						if len(out) != n {
							t.Fatalf("encryptCore length = %d, want %d", len(out), n)
						}
						if !coreEqualUint16(x, xBefore) {
							t.Fatalf("encryptCore mutated input")
						}
						if !bytes.Equal(tweak, tweakBefore) {
							t.Fatalf("encryptCore mutated tweak")
						}
						for k, d := range out {
							if int(d) >= rc.radix {
								t.Fatalf("output numeral[%d] = %d out of range [0,%d)", k, d, rc.radix)
							}
						}
						if len(out) > 0 && &out[0] == &x[0] {
							t.Fatalf("encryptCore output aliases input")
						}

						// Determinism and fresh output slices.
						out2 := encryptCore(fb, rc.radix, n, tl, x, tweak)
						if !coreEqualUint16(out, out2) {
							t.Fatalf("encryption not deterministic (first diff at %d)", coreFirstDiff(out, out2))
						}
						if len(out) > 0 && &out[0] == &out2[0] {
							t.Fatalf("encryptCore reused output backing array between calls")
						}

						// Round trip (also checks leading-zero preservation: the
						// output has exactly length n and must match x exactly).
						back := decryptCore(fb, rc.radix, n, tl, out, tweak)
						if len(back) != n {
							t.Fatalf("decryptCore length = %d, want %d", len(back), n)
						}
						if !coreEqualUint16(back, x) {
							t.Fatalf("round trip mismatch at index %d", coreFirstDiff(back, x))
						}
						if len(back) > 0 && &back[0] == &out[0] {
							t.Fatalf("decryptCore output aliases input")
						}
						if !coreEqualUint16(out, out2) {
							t.Fatalf("decryptCore mutated its input")
						}
						if !bytes.Equal(tweak, tweakBefore) {
							t.Fatalf("decryptCore mutated tweak")
						}

						// Typical mixed input must not encrypt to itself.
						if pattern == "mixed" && tl == 16 {
							if coreEqualUint16(out, x) {
								t.Fatalf("ciphertext equals plaintext for mixed input")
							}
						}

						// Leading-zero inputs must decrypt back with leading zeros
						// restored (explicit check for the first numeral).
						if pattern == "mixed" && x[0] != 0 {
							t.Fatalf("test bug: mixed pattern should start with zero")
						}
						if pattern == "mixed" && back[0] != 0 {
							t.Fatalf("leading zero was not preserved")
						}
					})
				}
			}
		}
	}
}

// --------------------------------- large d ---------------------------------

func TestCoreLargeD(t *testing.T) {
	raw := coreNewBlock(t, coreMustHex(t, "000102030405060708090a0b0c0d0e0f"))
	fb := &coreForwardOnlyBlock{block: raw}

	cases := []struct {
		name         string
		radix, n     int
		wantB, wantD int
	}{
		{"radix 2 d=16 one S block boundary", 2, 192, 12, 16},
		{"radix 2 d=20 two S blocks", 2, 208, 13, 20},
		{"radix 2 d=20 odd n", 2, 207, 13, 20},
		{"radix 2 d=36 three S blocks", 2, 464, 29, 36},
		{"radix 2 d=36 odd n", 2, 463, 29, 36},
		{"radix 10 d=36 three S blocks", 10, 142, 30, 36},
		{"radix 10 d=36 odd n", 10, 143, 30, 36},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := tc.n / 2
			v := tc.n - u
			if got := bBytes(tc.radix, v); got != tc.wantB {
				t.Fatalf("bBytes(%d, %d) = %d, want %d", tc.radix, v, got, tc.wantB)
			}
			if got := dBytes(tc.wantB); got != tc.wantD {
				t.Fatalf("dBytes(%d) = %d, want %d", tc.wantB, got, tc.wantD)
			}
			// Expect ceil(d/16) S blocks (3 for d=36, 2 for d=20, 1 for d=16).
			if blocks := (tc.wantD + 15) / 16; blocks < 1 {
				t.Fatalf("unexpected block count %d", blocks)
			}

			x := make([]uint16, tc.n)
			for i := range x {
				x[i] = uint16((i*97 + 11) % tc.radix)
			}
			x[0] = 0 // include a leading zero

			for _, tl := range []int{0, 7, 15, 16, 17, 100} {
				tweak := coreTweak(tl)
				xBefore := append([]uint16(nil), x...)
				out := encryptCore(fb, tc.radix, tc.n, tl, x, tweak)
				if len(out) != tc.n {
					t.Fatalf("encryptCore length = %d, want %d", len(out), tc.n)
				}
				if !coreEqualUint16(x, xBefore) {
					t.Fatalf("encryptCore mutated input")
				}
				back := decryptCore(fb, tc.radix, tc.n, tl, out, tweak)
				if !coreEqualUint16(back, x) {
					t.Fatalf("tweak len %d: round trip mismatch at index %d", tl, coreFirstDiff(back, x))
				}
				if tl == 0 {
					out2 := encryptCore(fb, tc.radix, tc.n, tl, x, tweak)
					if !coreEqualUint16(out, out2) {
						t.Fatalf("encryption not deterministic")
					}
					if coreEqualUint16(out, x) {
						t.Fatalf("ciphertext equals plaintext")
					}
				}
			}
		})
	}
}

// -------------------------------- concurrency --------------------------------

func TestCoreConcurrency(t *testing.T) {
	const (
		key128 = "2b7e151628aed2a6abf7158809cf4f3c"
		key256 = "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94"
	)
	type vector struct {
		radix, n, tl int
		keyHex       string
		tweak        []byte
		x            []uint16
		ct           []uint16
	}
	mk := func(keyHex string, radix, n, tl int, pattern string) vector {
		return vector{
			radix: radix, n: n, tl: tl, keyHex: keyHex,
			tweak: coreTweak(tl),
			x:     corePattern(radix, n, pattern),
		}
	}
	vectors := []vector{
		mk(key128, 10, 10, 10, "mixed"),
		mk(key128, 36, 19, 11, "mixed"),
		mk(key256, 10, 142, 16, "mixed"),
		mk(key128, 2, 208, 0, "mixed"),
		mk(key256, 1000, 2, 31, "max"),
		mk(key128, 65536, 3, 7, "zero"),
	}

	// Serial expected ciphertexts, computed through a forward-only wrapper.
	sBlocks := make([]cipher.Block, len(vectors))
	for i := range vectors {
		v := &vectors[i]
		raw := coreNewBlock(t, coreMustHex(t, v.keyHex))
		sBlocks[i] = &coreForwardOnlyBlock{block: raw}
		v.ct = encryptCore(sBlocks[i], v.radix, v.n, v.tl, v.x, v.tweak)
	}

	const workers = 8
	const iters = 12
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for it := 0; it < iters; it++ {
				for i := range vectors {
					v := &vectors[i]
					// Each goroutine shares the same cipher.Block per vector.
					ct := encryptCore(sBlocks[i], v.radix, v.n, v.tl, v.x, v.tweak)
					if !coreEqualUint16(ct, v.ct) {
						t.Errorf("worker %d iter %d vector %d: encrypt mismatch at %d",
							w, it, i, coreFirstDiff(ct, v.ct))
						return
					}
					pt := decryptCore(sBlocks[i], v.radix, v.n, v.tl, ct, v.tweak)
					if !coreEqualUint16(pt, v.x) {
						t.Errorf("worker %d iter %d vector %d: decrypt mismatch at %d",
							w, it, i, coreFirstDiff(pt, v.x))
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()

	// Also hammer a single cipher.Block shared by all goroutines.
	shared := coreNewBlock(t, coreMustHex(t, key128))
	sharedVec := vectors[0]
	wantCT := encryptCore(shared, sharedVec.radix, sharedVec.n, sharedVec.tl, sharedVec.x, sharedVec.tweak)
	if !coreEqualUint16(wantCT, sharedVec.ct) {
		t.Fatalf("shared block serial encrypt mismatch")
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for it := 0; it < iters; it++ {
				ct := encryptCore(shared, sharedVec.radix, sharedVec.n, sharedVec.tl, sharedVec.x, sharedVec.tweak)
				if !coreEqualUint16(ct, wantCT) {
					t.Errorf("shared worker %d iter %d: encrypt mismatch", w, it)
					return
				}
				pt := decryptCore(shared, sharedVec.radix, sharedVec.n, sharedVec.tl, ct, sharedVec.tweak)
				if !coreEqualUint16(pt, sharedVec.x) {
					t.Errorf("shared worker %d iter %d: decrypt mismatch", w, it)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
