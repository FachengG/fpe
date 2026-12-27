package fpe

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

// --------------------------------------------------------------------------
// Deterministic test helpers. Names are prefixed with "arithTest" so they do
// not collide with helpers in other test files of package fpe.
// --------------------------------------------------------------------------

// arithTestBig parses a decimal string into a fresh *big.Int.
func arithTestBig(t *testing.T, dec string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(dec, 10)
	if !ok {
		t.Fatalf("arithTestBig: invalid decimal string %q", dec)
	}
	return v
}

// arithTestHex decodes a hex string into a fresh byte slice.
func arithTestHex(t *testing.T, h string) []byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatalf("arithTestHex: invalid hex string %q: %v", h, err)
	}
	return b
}

// arithTestSnapBig returns an independent copy of x for mutation checks.
func arithTestSnapBig(x *big.Int) *big.Int {
	return new(big.Int).Set(x)
}

// arithTestSnapU16 returns an independent copy of s for mutation checks.
func arithTestSnapU16(s []uint16) []uint16 {
	if s == nil {
		return nil
	}
	out := make([]uint16, len(s))
	copy(out, s)
	return out
}

// arithTestRepeatU16 returns n copies of v.
func arithTestRepeatU16(v uint16, n int) []uint16 {
	out := make([]uint16, n)
	for i := range out {
		out[i] = v
	}
	return out
}

// arithTestRefMinLen is an independent big.Int reference for minLenForDomain.
func arithTestRefMinLen(radix int, floor uint64) int {
	target := new(big.Int).SetUint64(floor)
	p := big.NewInt(1)
	r := big.NewInt(int64(radix))
	n := 0
	for p.Cmp(target) < 0 {
		p.Mul(p, r)
		n++
	}
	if n < 2 {
		n = 2
	}
	return n
}

// arithTestCheckMinLen verifies the minimality contract of minLenForDomain:
// n >= 2, radix^n >= floor, and (when n > 2) radix^(n-1) < floor.
func arithTestCheckMinLen(t *testing.T, radix int, floor uint64, n int) {
	t.Helper()
	if n < 2 {
		t.Fatalf("minLenForDomain(%d, %d) = %d; want >= 2", radix, floor, n)
	}
	target := new(big.Int).SetUint64(floor)
	if p := powRadix(radix, n); p.Cmp(target) < 0 {
		t.Fatalf("minLenForDomain(%d, %d) = %d; radix^%d = %s < floor %d", radix, floor, n, n, p, floor)
	}
	if n > 2 {
		if p := powRadix(radix, n-1); p.Cmp(target) >= 0 {
			t.Fatalf("minLenForDomain(%d, %d) = %d is not minimal; radix^%d = %s >= floor", radix, floor, n, n-1, p)
		}
	}
}

// arithTestRefNumRadix evaluates the numeral slice independently (Horner form).
func arithTestRefNumRadix(radix int, digits []uint16) *big.Int {
	acc := new(big.Int)
	mul := big.NewInt(int64(radix))
	var term big.Int
	for _, d := range digits {
		acc.Mul(acc, mul)
		term.SetUint64(uint64(d))
		acc.Add(acc, &term)
	}
	return acc
}

// arithTestRefStrRadix converts x to fixed-width numerals using big.Int
// Mod/Div instead of the implementation's QuoRem loop.
func arithTestRefStrRadix(radix, width int, x *big.Int) []uint16 {
	out := make([]uint16, width)
	work := new(big.Int).Set(x)
	base := big.NewInt(int64(radix))
	for i := width - 1; i >= 0; i-- {
		rem := new(big.Int).Mod(work, base)
		out[i] = uint16(rem.Uint64())
		work.Div(work, base)
	}
	return out
}

// arithTestRefFixedBytes encodes x big-endian in exactly width bytes by
// repeated division by 256, independent of big.Int.FillBytes.
func arithTestRefFixedBytes(x *big.Int, width int) []byte {
	out := make([]byte, width)
	work := new(big.Int).Set(x)
	base := big.NewInt(256)
	var rem big.Int
	for i := width - 1; i >= 0; i-- {
		work.QuoRem(work, base, &rem)
		out[i] = byte(rem.Uint64())
	}
	return out
}

// arithTestRandBelow returns a deterministic pseudo-random value in [0, limit).
// It consumes only integer randomness from rng.Read.
func arithTestRandBelow(rng *rand.Rand, limit *big.Int) *big.Int {
	bits := limit.BitLen()
	buf := make([]byte, (bits+7)/8+1)
	_, _ = rng.Read(buf)
	v := new(big.Int).SetBytes(buf)
	return v.Mod(v, limit)
}

// arithTestModAddCheck verifies modAdd(x, y, mod) against an independent
// big.Int computation and checks result range and input immutability.
func arithTestModAddCheck(t *testing.T, x, y, mod *big.Int) {
	t.Helper()
	xs := arithTestSnapBig(x)
	ys := arithTestSnapBig(y)
	ms := arithTestSnapBig(mod)
	got := modAdd(x, y, mod)
	if x.Cmp(xs) != 0 || y.Cmp(ys) != 0 || mod.Cmp(ms) != 0 {
		t.Fatalf("modAdd mutated an input: x=%s y=%s mod=%s", x, y, mod)
	}
	want := new(big.Int).Add(x, y)
	want.Mod(want, mod)
	if got.Cmp(want) != 0 {
		t.Fatalf("modAdd(%s, %s, %s) = %s; want %s", x, y, mod, got, want)
	}
	if got.Sign() < 0 || got.Cmp(mod) >= 0 {
		t.Fatalf("modAdd(%s, %s, %s) = %s; result outside [0, mod)", x, y, mod, got)
	}
}

// arithTestModSubCheck verifies modSub(x, y, mod) against an independent
// big.Int computation and checks result range and input immutability.
func arithTestModSubCheck(t *testing.T, x, y, mod *big.Int) {
	t.Helper()
	xs := arithTestSnapBig(x)
	ys := arithTestSnapBig(y)
	ms := arithTestSnapBig(mod)
	got := modSub(x, y, mod)
	if x.Cmp(xs) != 0 || y.Cmp(ys) != 0 || mod.Cmp(ms) != 0 {
		t.Fatalf("modSub mutated an input: x=%s y=%s mod=%s", x, y, mod)
	}
	want := new(big.Int).Sub(x, y)
	want.Mod(want, mod)
	if got.Cmp(want) != 0 {
		t.Fatalf("modSub(%s, %s, %s) = %s; want %s", x, y, mod, got, want)
	}
	if got.Sign() < 0 || got.Cmp(mod) >= 0 {
		t.Fatalf("modSub(%s, %s, %s) = %s; result outside [0, mod)", x, y, mod, got)
	}
}

// --------------------------------------------------------------------------
// minLenForDomain
// --------------------------------------------------------------------------

func TestArithMinLenForDomain(t *testing.T) {
	t.Run("BoundaryAndExact", func(t *testing.T) {
		cases := []struct {
			name  string
			radix int
			floor uint64
			want  int
		}{
			{"radix2_floor100", 2, 100, 7},
			{"radix2_floor1e6", 2, 1_000_000, 20},
			{"radix3_floor100", 3, 100, 5},
			{"radix3_floor1e6", 3, 1_000_000, 13},
			{"radix8_floor100", 8, 100, 3},
			{"radix8_floor1e6", 8, 1_000_000, 7},
			{"radix10_floor100_exact", 10, 100, 2},       // 10^2 == floor
			{"radix10_floor1e6_exact", 10, 1_000_000, 6}, // 10^6 == floor
			{"radix16_floor1e6", 16, 1_000_000, 5},
			{"radix26_floor1e6", 26, 1_000_000, 5},
			{"radix36_floor1e6", 36, 1_000_000, 4},
			{"radix62_floor1e6", 62, 1_000_000, 4},
			{"radix100_floor100_clamped", 100, 100, 2},     // raw exponent 1 clamped to 2
			{"radix100_floor10000_exact", 100, 10_000, 2},  // 100^2 == floor
			{"radix100_floor1e6_exact", 100, 1_000_000, 3}, // 100^3 == floor
			{"radix256_floor100_clamped", 256, 100, 2},     // raw exponent 1 clamped to 2
			{"radix256_floor1e6", 256, 1_000_000, 3},
			{"radix1000_floor100_clamped", 1000, 100, 2},     // raw exponent 1 clamped to 2
			{"radix1000_floor1e6_exact", 1000, 1_000_000, 2}, // 1000^2 == floor
			{"radix65536_floor100_clamped", 65536, 100, 2},
			{"radix65536_floor1e6", 65536, 1_000_000, 2},
			// Exact power-of-two boundaries and nearby values.
			{"radix2_floor128_exact", 2, 128, 7}, // 2^7 == floor
			{"radix2_floor1024_exact", 2, 1024, 10},
			{"radix4_floor256_exact", 4, 256, 4}, // 4^4 == floor
			{"radix4_floor100", 4, 100, 4},
			{"radix5_floor100", 5, 100, 3},
			{"radix9_floor100", 9, 100, 3},
			// floor <= 1 always clamps to 2.
			{"radix2_floor1", 2, 1, 2},
			{"radix65536_floor1", 65536, 1, 2},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := minLenForDomain(tc.radix, tc.floor)
				if got != tc.want {
					t.Fatalf("minLenForDomain(%d, %d) = %d; want %d", tc.radix, tc.floor, got, tc.want)
				}
				if ref := arithTestRefMinLen(tc.radix, tc.floor); got != ref {
					t.Fatalf("minLenForDomain(%d, %d) = %d; reference %d", tc.radix, tc.floor, got, ref)
				}
				arithTestCheckMinLen(t, tc.radix, tc.floor, got)
			})
		}
	})

	t.Run("ExtraFloors", func(t *testing.T) {
		radices := []int{2, 3, 4, 5, 9, 10, 16, 36, 62, 100, 256, 1000, 65535, 65536}
		floors := []uint64{1, 2, 50, 99, 101, 128, 1024, 1 << 20, 1 << 40}
		for _, floor := range floors {
			for _, radix := range radices {
				got := minLenForDomain(radix, floor)
				ref := arithTestRefMinLen(radix, floor)
				if got != ref {
					t.Fatalf("minLenForDomain(%d, %d) = %d; reference %d", radix, floor, got, ref)
				}
				arithTestCheckMinLen(t, radix, floor, got)
			}
		}
	})

	t.Run("ExhaustiveRadices", func(t *testing.T) {
		for _, floor := range []uint64{100, 1_000_000} {
			for radix := 2; radix <= 65536; radix++ {
				got := minLenForDomain(radix, floor)
				want := arithTestRefMinLen(radix, floor)
				if got != want {
					t.Fatalf("minLenForDomain(%d, %d) = %d; reference %d", radix, floor, got, want)
				}
				arithTestCheckMinLen(t, radix, floor, got)
			}
		}
	})
}

// --------------------------------------------------------------------------
// bBytes and dBytes
// --------------------------------------------------------------------------

func TestArithBBytes(t *testing.T) {
	t.Run("KnownValues", func(t *testing.T) {
		cases := []struct {
			radix, v, want int
		}{
			{2, 1, 1},
			{2, 8, 1}, // 2^8-1 = 255 -> 1 byte; the -1 matters (2^8 needs 2)
			{2, 9, 2},
			{2, 232, 29}, // 232 bits -> 29 bytes
			{10, 1, 1},
			{10, 2, 1},
			{10, 3, 2},    // 999 -> 10 bits -> 2 bytes
			{10, 6, 3},    // 999999 -> 20 bits -> 3 bytes
			{16, 1, 1},    // 15 -> 4 bits
			{16, 2, 1},    // 255 -> 8 bits
			{16, 3, 2},    // 4095 -> 12 bits
			{36, 1, 1},    // 35 -> 6 bits
			{1000, 2, 3},  // 999999 -> 20 bits
			{256, 1, 1},   // 255 -> 8 bits
			{256, 2, 2},   // 65535 -> 16 bits
			{65536, 1, 2}, // 65535 -> 16 bits
			{65536, 2, 4}, // 2^32-1 -> 32 bits
		}
		for _, tc := range cases {
			got := bBytes(tc.radix, tc.v)
			if got != tc.want {
				t.Errorf("bBytes(%d, %d) = %d; want %d", tc.radix, tc.v, got, tc.want)
			}
			d := dBytes(got)
			if d < got+4 {
				t.Errorf("dBytes(%d) = %d; want >= %d", got, d, got+4)
			}
			if d%4 != 0 {
				t.Errorf("dBytes(%d) = %d; want a multiple of 4", got, d)
			}
		}
	})

	t.Run("PowerOfTwoRadices", func(t *testing.T) {
		// For radix = 2^k, radix^v - 1 = 2^(k*v) - 1 has bit length k*v.
		for _, radix := range []int{2, 4, 8, 16, 32, 64, 256, 65536} {
			k := 0
			for r := radix; r > 1; r >>= 1 {
				k++
			}
			for v := 1; v <= 64; v++ {
				want := (k*v + 7) / 8
				if got := bBytes(radix, v); got != want {
					t.Fatalf("bBytes(%d, %d) = %d; want %d (radix=2^%d)", radix, v, got, want, k)
				}
			}
		}
	})

	t.Run("ExhaustiveRadicesV1To64", func(t *testing.T) {
		one := big.NewInt(1)
		var pm1 big.Int
		for radix := 2; radix <= 65536; radix++ {
			r := big.NewInt(int64(radix))
			p := big.NewInt(1) // becomes radix^v
			for v := 1; v <= 64; v++ {
				p.Mul(p, r)
				pm1.Sub(p, one)
				want := (pm1.BitLen() + 7) / 8
				got := bBytes(radix, v)
				if got != want {
					t.Fatalf("bBytes(%d, %d) = %d; want %d (independent big.Int reference)", radix, v, got, want)
				}
				d := dBytes(got)
				if d < got+4 || d%4 != 0 {
					t.Fatalf("dBytes(%d) = %d; want >= %d and a multiple of 4", got, d, got+4)
				}
			}
		}
	})

	t.Run("SelectedRadicesVUpTo600", func(t *testing.T) {
		radices := []int{2, 3, 10, 16, 100, 256, 1000, 65535, 65536}
		one := big.NewInt(1)
		var pm1 big.Int
		for _, radix := range radices {
			r := big.NewInt(int64(radix))
			p := big.NewInt(1)
			for v := 1; v <= 600; v++ {
				p.Mul(p, r)
				pm1.Sub(p, one)
				want := (pm1.BitLen() + 7) / 8
				if got := bBytes(radix, v); got != want {
					t.Fatalf("bBytes(%d, %d) = %d; want %d", radix, v, got, want)
				}
			}
		}
	})
}

func TestArithDbytes(t *testing.T) {
	cases := []struct{ b, want int }{
		{0, 4}, {1, 8}, {2, 8}, {3, 8}, {4, 8}, {5, 12}, {6, 12}, {7, 12},
		{8, 12}, {9, 16}, {12, 16}, {13, 20}, {16, 20}, {17, 24},
		{100, 104}, {101, 108},
	}
	for _, tc := range cases {
		got := dBytes(tc.b)
		if got != tc.want {
			t.Errorf("dBytes(%d) = %d; want %d", tc.b, got, tc.want)
		}
	}
	check := func(b int) {
		t.Helper()
		got := dBytes(b)
		want := 4*((b+3)/4) + 4
		if got != want {
			t.Fatalf("dBytes(%d) = %d; want %d", b, got, want)
		}
		if got < b+4 {
			t.Fatalf("dBytes(%d) = %d; want >= %d", b, got, b+4)
		}
		if got%4 != 0 {
			t.Fatalf("dBytes(%d) = %d; want a multiple of 4", b, got)
		}
	}
	for b := 0; b <= 5000; b++ {
		check(b)
	}
	for _, b := range []int{1 << 10, 1<<16 + 1, 1 << 20, 1<<24 + 3} {
		check(b)
	}
}

// --------------------------------------------------------------------------
// powRadix
// --------------------------------------------------------------------------

func TestArithPowRadix(t *testing.T) {
	radices := []int{2, 3, 4, 10, 16, 36, 62, 256, 1000, 65535, 65536}
	for _, radix := range radices {
		for exp := 0; exp <= 32; exp++ {
			got := powRadix(radix, exp)
			want := big.NewInt(1)
			r := big.NewInt(int64(radix))
			for i := 0; i < exp; i++ {
				want.Mul(want, r)
			}
			if got.Cmp(want) != 0 {
				t.Fatalf("powRadix(%d, %d) = %s; want %s", radix, exp, got, want)
			}
		}
	}

	// Large exponents and exact identities.
	if got, want := powRadix(2, 1000), new(big.Int).Lsh(big.NewInt(1), 1000); got.Cmp(want) != 0 {
		t.Fatalf("powRadix(2, 1000) = %s; want %s", got, want)
	}
	if got, want := powRadix(65536, 100), new(big.Int).Lsh(big.NewInt(1), 1600); got.Cmp(want) != 0 {
		t.Fatalf("powRadix(65536, 100) = %s; want 2^1600", got)
	}
	if got, want := powRadix(10, 18), arithTestBig(t, "1000000000000000000"); got.Cmp(want) != 0 {
		t.Fatalf("powRadix(10, 18) = %s; want %s", got, want)
	}
	if got, want := powRadix(3, 40), arithTestBig(t, "12157665459056928801"); got.Cmp(want) != 0 {
		t.Fatalf("powRadix(3, 40) = %s; want %s", got, want)
	}
	if got := powRadix(65536, 0); got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("powRadix(65536, 0) = %s; want 1", got)
	}

	// Each call must return a newly allocated value.
	a := powRadix(10, 3)
	b := powRadix(10, 3)
	if a == b {
		t.Fatal("powRadix returned the same pointer for two calls")
	}
	a.SetInt64(0)
	if b.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("mutating one powRadix result changed another: b = %s", b)
	}
}

// --------------------------------------------------------------------------
// numRadix and strRadix
// --------------------------------------------------------------------------

func TestArithNumRadix(t *testing.T) {
	cases := []struct {
		name  string
		radix int
		x     []uint16
		want  string
	}{
		{"nil", 10, nil, "0"},
		{"empty", 10, []uint16{}, "0"},
		{"singleZero", 10, []uint16{0}, "0"},
		{"zeros", 10, []uint16{0, 0, 0}, "0"},
		{"decimal", 10, []uint16{1, 2, 3}, "123"},
		{"leadingZeroDecimal", 10, []uint16{0, 1, 2}, "12"},
		{"maxDecimal", 10, []uint16{9, 9, 9}, "999"},
		{"binary", 2, []uint16{1, 0, 1}, "5"},
		{"binaryMax", 2, []uint16{1, 1, 1, 1}, "15"},
		{"hex", 16, []uint16{10, 15}, "175"},
		{"base36", 36, []uint16{35, 35}, "1295"},
		{"base62", 62, []uint16{61, 61}, "3843"},
		{"base256", 256, []uint16{1, 0}, "256"},
		{"base256max", 256, []uint16{255, 255}, "65535"},
		{"base1000", 1000, []uint16{1, 2, 3}, "1002003"},
		{"base65536_low", 65536, []uint16{0, 0, 1}, "1"},
		{"base65536_high", 65536, []uint16{1, 0, 0}, "4294967296"},
		{"base65536_max", 65536, []uint16{65535, 65535}, "4294967295"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := arithTestSnapU16(tc.x)
			got := numRadix(tc.radix, tc.x)
			if got == nil {
				t.Fatal("numRadix returned nil")
			}
			want := arithTestBig(t, tc.want)
			if got.Cmp(want) != 0 {
				t.Fatalf("numRadix(%d, %v) = %s; want %s", tc.radix, tc.x, got, want)
			}
			if ref := arithTestRefNumRadix(tc.radix, tc.x); got.Cmp(ref) != 0 {
				t.Fatalf("numRadix(%d, %v) = %s; reference %s", tc.radix, tc.x, got, ref)
			}
			if !slices.Equal(tc.x, snap) {
				t.Fatalf("numRadix mutated its input slice: got %v; want %v", tc.x, snap)
			}
		})
	}
}

func TestArithStrRadix(t *testing.T) {
	cases := []struct {
		name  string
		radix int
		width int
		x     string
		want  []uint16
	}{
		{"decimalZero", 10, 5, "0", []uint16{0, 0, 0, 0, 0}},
		{"decimalSmall", 10, 5, "5", []uint16{0, 0, 0, 0, 5}},
		{"decimalLeadingZero", 10, 5, "123", []uint16{0, 0, 1, 2, 3}},
		{"decimalMax", 10, 5, "99999", []uint16{9, 9, 9, 9, 9}},
		{"binaryZero", 2, 8, "0", []uint16{0, 0, 0, 0, 0, 0, 0, 0}},
		{"binaryFive", 2, 8, "5", []uint16{0, 0, 0, 0, 0, 1, 0, 1}},
		{"binaryMax", 2, 8, "255", []uint16{1, 1, 1, 1, 1, 1, 1, 1}},
		{"hex", 16, 4, "2579", []uint16{0, 10, 1, 3}},
		{"hexMax", 16, 4, "65535", []uint16{15, 15, 15, 15}},
		{"base256", 256, 3, "258", []uint16{0, 1, 2}},
		{"base256Max", 256, 2, "65535", []uint16{255, 255}},
		{"base62", 62, 4, "3905", []uint16{0, 1, 0, 61}},
		{"base65536_low", 65536, 3, "1", []uint16{0, 0, 1}},
		{"base65536_mid", 65536, 3, "65536", []uint16{0, 1, 0}},
		{"base65536_max", 65536, 3, "281474976710655", []uint16{65535, 65535, 65535}},
		{"width1_zero", 10, 1, "0", []uint16{0}},
		{"width1_max", 10, 1, "9", []uint16{9}},
		{"width1_radix65536_max", 65536, 1, "65535", []uint16{65535}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := arithTestBig(t, tc.x)
			snap := arithTestSnapBig(x)
			got := strRadix(tc.radix, tc.width, x)
			if x.Cmp(snap) != 0 {
				t.Fatalf("strRadix mutated x: got %s; want %s", x, snap)
			}
			if len(got) != tc.width {
				t.Fatalf("strRadix(%d, %d, %s) length = %d; want %d", tc.radix, tc.width, tc.x, len(got), tc.width)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("strRadix(%d, %d, %s) = %v; want %v", tc.radix, tc.width, tc.x, got, tc.want)
			}
			if ref := arithTestRefStrRadix(tc.radix, tc.width, x); !slices.Equal(got, ref) {
				t.Fatalf("strRadix(%d, %d, %s) = %v; reference %v", tc.radix, tc.width, tc.x, got, ref)
			}
			for i, d := range got {
				if int(d) >= tc.radix {
					t.Fatalf("strRadix(%d, %d, %s) digit %d = %d; out of range", tc.radix, tc.width, tc.x, i, d)
				}
			}
		})
	}

	t.Run("ZeroWidth", func(t *testing.T) {
		x := big.NewInt(0)
		snap := arithTestSnapBig(x)
		got := strRadix(10, 0, x)
		if len(got) != 0 {
			t.Fatalf("strRadix(10, 0, 0) length = %d; want 0", len(got))
		}
		if x.Cmp(snap) != 0 {
			t.Fatalf("strRadix mutated x: got %s; want %s", x, snap)
		}
	})

	t.Run("FreshAllocation", func(t *testing.T) {
		x := big.NewInt(123)
		a := strRadix(10, 5, x)
		b := strRadix(10, 5, x)
		if len(a) != 5 || len(b) != 5 {
			t.Fatalf("unexpected lengths: %d, %d", len(a), len(b))
		}
		a[0] = 9
		if !slices.Equal(b, []uint16{0, 0, 1, 2, 3}) {
			t.Fatalf("mutating one strRadix result changed another: %v", b)
		}
		c := strRadix(10, 5, x)
		if !slices.Equal(c, []uint16{0, 0, 1, 2, 3}) {
			t.Fatalf("mutating a previous result changed a later call: %v", c)
		}
	})
}

func TestArithRadixRoundTrip(t *testing.T) {
	radices := []int{2, 3, 10, 16, 36, 62, 256, 1000, 65535, 65536}
	rng := rand.New(rand.NewSource(20261227))

	for _, radix := range radices {
		for width := 2; width <= 100; width++ {
			limit := powRadix(radix, width)
			maxVal := new(big.Int).Sub(limit, big.NewInt(1))

			check := func(label string, digits []uint16) {
				t.Helper()
				snap := arithTestSnapU16(digits)

				num := numRadix(radix, digits)
				if !slices.Equal(digits, snap) {
					t.Fatalf("radix=%d width=%d %s: numRadix mutated input: got %v; want %v", radix, width, label, digits, snap)
				}
				if ref := arithTestRefNumRadix(radix, digits); num.Cmp(ref) != 0 {
					t.Fatalf("radix=%d width=%d %s: numRadix = %s; reference %s", radix, width, label, num, ref)
				}
				if num.Sign() < 0 || num.Cmp(limit) >= 0 {
					t.Fatalf("radix=%d width=%d %s: numRadix = %s; want in [0, radix^width=%s)", radix, width, label, num, limit)
				}

				numSnap := arithTestSnapBig(num)
				got := strRadix(radix, width, num)
				if num.Cmp(numSnap) != 0 {
					t.Fatalf("radix=%d width=%d %s: strRadix mutated x: got %s; want %s", radix, width, label, num, numSnap)
				}
				if len(got) != width {
					t.Fatalf("radix=%d width=%d %s: strRadix length = %d; want %d", radix, width, label, len(got), width)
				}
				if !slices.Equal(got, digits) {
					t.Fatalf("radix=%d width=%d %s: round trip mismatch: got %v; want %v", radix, width, label, got, digits)
				}
				if ref := arithTestRefStrRadix(radix, width, num); !slices.Equal(got, ref) {
					t.Fatalf("radix=%d width=%d %s: strRadix = %v; reference %v", radix, width, label, got, ref)
				}
				for i, d := range got {
					if int(d) >= radix {
						t.Fatalf("radix=%d width=%d %s: digit %d = %d out of range", radix, width, label, i, d)
					}
				}
			}

			// All zeros.
			zeros := make([]uint16, width)
			check("zeros", zeros)
			if num := numRadix(radix, zeros); num.Sign() != 0 {
				t.Fatalf("radix=%d width=%d: NUM(all zeros) = %s; want 0", radix, width, num)
			}

			// All maximum digits: value radix^width - 1.
			maxDigits := arithTestRepeatU16(uint16(radix-1), width)
			check("max", maxDigits)
			if num := numRadix(radix, maxDigits); num.Cmp(maxVal) != 0 {
				t.Fatalf("radix=%d width=%d: NUM(all max) = %s; want %s", radix, width, num, maxVal)
			}

			// Value 1: leading zeros preserved.
			one := make([]uint16, width)
			one[width-1] = 1
			check("one", one)

			// Value radix^(width-1): leading digit 1 followed by zeros.
			top := make([]uint16, width)
			top[0] = 1
			check("top", top)

			// Explicit leading zeros with random trailing digits.
			lead := make([]uint16, width)
			if width > 2 {
				lead[0], lead[1] = 0, 0
				for i := 2; i < width-1; i++ {
					lead[i] = uint16(rng.Intn(radix))
				}
				lead[width-1] = uint16(1 + rng.Intn(radix-1)) // ensure value is non-zero
			} else {
				lead[0] = 0
				lead[1] = uint16(1 + rng.Intn(radix-1))
			}
			check("leading_zeros", lead)

			// Deterministic pseudo-random digits.
			for rep := 0; rep < 3; rep++ {
				digits := make([]uint16, width)
				for i := range digits {
					digits[i] = uint16(rng.Intn(radix))
				}
				check("random", digits)
			}
		}
	}
}

func TestArithRadixLargeWidth(t *testing.T) {
	cases := []struct{ radix, width int }{
		{2, 512},
		{10, 256},
		{65536, 128},
		{65536, 512},
	}
	rng := rand.New(rand.NewSource(424242))
	for _, tc := range cases {
		limit := powRadix(tc.radix, tc.width)
		maxVal := new(big.Int).Sub(limit, big.NewInt(1))

		// Maximum value: all radix-1 numerals.
		maxDigits := arithTestRepeatU16(uint16(tc.radix-1), tc.width)
		num := numRadix(tc.radix, maxDigits)
		if num.Cmp(maxVal) != 0 {
			t.Fatalf("radix=%d width=%d: NUM(max) = %s; want %s", tc.radix, tc.width, num, maxVal)
		}
		snap := arithTestSnapBig(num)
		got := strRadix(tc.radix, tc.width, num)
		if num.Cmp(snap) != 0 {
			t.Fatalf("radix=%d width=%d: strRadix mutated x", tc.radix, tc.width)
		}
		if !slices.Equal(got, maxDigits) {
			t.Fatalf("radix=%d width=%d: STR(NUM(max)) mismatch", tc.radix, tc.width)
		}

		// Random value with a leading zero numeral.
		digits := make([]uint16, tc.width)
		digits[0] = 0
		for i := 1; i < tc.width; i++ {
			digits[i] = uint16(rng.Intn(tc.radix))
		}
		num2 := numRadix(tc.radix, digits)
		got2 := strRadix(tc.radix, tc.width, num2)
		if !slices.Equal(got2, digits) {
			t.Fatalf("radix=%d width=%d: round trip with leading zero failed", tc.radix, tc.width)
		}
	}
}

// --------------------------------------------------------------------------
// fixedBytes
// --------------------------------------------------------------------------

func TestArithFixedBytes(t *testing.T) {
	t.Run("KnownValues", func(t *testing.T) {
		cases := []struct {
			name  string
			x     string // decimal
			width int
			want  string // hex
		}{
			{"zero_w1", "0", 1, "00"},
			{"zero_w4", "0", 4, "00000000"},
			{"zero_w16", "0", 16, strings.Repeat("00", 16)},
			{"one_w1", "1", 1, "01"},
			{"one_w4", "1", 4, "00000001"},
			{"one_w16", "1", 16, strings.Repeat("00", 15) + "01"},
			{"0x0102_w2", "258", 2, "0102"},
			{"0x0102_w4", "258", 4, "00000102"},
			{"0x0102_w8", "258", 8, "0000000000000102"},
			{"255_w1", "255", 1, "ff"},
			{"255_w2", "255", 2, "00ff"},
			{"2pow64minus1_w8", "18446744073709551615", 8, "ffffffffffffffff"},
			{"2pow64minus1_w9", "18446744073709551615", 9, "00ffffffffffffffff"},
			{"2pow64_w9", "18446744073709551616", 9, "010000000000000000"},
			{"2pow128minus1_w16", "340282366920938463463374607431768211455", 16, strings.Repeat("ff", 16)},
			{"123456789_w4", "123456789", 4, "075bcd15"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				x := arithTestBig(t, tc.x)
				snap := arithTestSnapBig(x)
				got := fixedBytes(x, tc.width)
				if x.Cmp(snap) != 0 {
					t.Fatalf("fixedBytes mutated x: got %s; want %s", x, snap)
				}
				if len(got) != tc.width {
					t.Fatalf("fixedBytes(%s, %d) length = %d; want %d", tc.x, tc.width, len(got), tc.width)
				}
				want := arithTestHex(t, tc.want)
				if !bytes.Equal(got, want) {
					t.Fatalf("fixedBytes(%s, %d) = %x; want %x", tc.x, tc.width, got, want)
				}
				if back := new(big.Int).SetBytes(got); back.Cmp(x) != 0 {
					t.Fatalf("SetBytes(fixedBytes(%s, %d)) = %s; want %s", tc.x, tc.width, back, x)
				}
				if ref := arithTestRefFixedBytes(x, tc.width); !bytes.Equal(got, ref) {
					t.Fatalf("fixedBytes(%s, %d) = %x; reference %x", tc.x, tc.width, got, ref)
				}
			})
		}
	})

	t.Run("ZeroWidth", func(t *testing.T) {
		x := big.NewInt(0)
		snap := arithTestSnapBig(x)
		got := fixedBytes(x, 0)
		if len(got) != 0 {
			t.Fatalf("fixedBytes(0, 0) length = %d; want 0", len(got))
		}
		if x.Cmp(snap) != 0 {
			t.Fatalf("fixedBytes mutated x: got %s; want %s", x, snap)
		}
	})

	t.Run("Width1To16", func(t *testing.T) {
		rng := rand.New(rand.NewSource(0x5EED))
		one := big.NewInt(1)
		for width := 1; width <= 16; width++ {
			bits := 8 * width
			maxVal := new(big.Int).Sub(new(big.Int).Lsh(one, uint(bits)), one)
			vals := []*big.Int{
				big.NewInt(0),
				new(big.Int).Set(one),
				maxVal,
				new(big.Int).Sub(maxVal, one),
				new(big.Int).Lsh(one, uint(bits-1)),
			}
			for j := 0; j < 16; j++ {
				buf := make([]byte, width)
				_, _ = rng.Read(buf)
				if j%4 == 0 {
					buf[0] = 0 // exercise leading zero bytes
				}
				vals = append(vals, new(big.Int).SetBytes(buf))
			}
			for i, x := range vals {
				snap := arithTestSnapBig(x)
				got := fixedBytes(x, width)
				if x.Cmp(snap) != 0 {
					t.Fatalf("fixedBytes mutated x (width=%d case=%d)", width, i)
				}
				if len(got) != width {
					t.Fatalf("fixedBytes(%s, %d) length = %d; want %d", x, width, len(got), width)
				}
				if ref := arithTestRefFixedBytes(x, width); !bytes.Equal(got, ref) {
					t.Fatalf("fixedBytes(%s, %d) = %x; reference %x", x, width, got, ref)
				}
				if back := new(big.Int).SetBytes(got); back.Cmp(x) != 0 {
					t.Fatalf("SetBytes(fixedBytes(%s, %d)) = %s; want %s", x, width, back, x)
				}
			}
		}
	})

	t.Run("LargeWidths", func(t *testing.T) {
		rng := rand.New(rand.NewSource(0xC0FFEE))
		one := big.NewInt(1)
		for _, width := range []int{32, 64, 100, 128, 257, 512} {
			maxVal := new(big.Int).Sub(new(big.Int).Lsh(one, uint(8*width)), one)
			topBit := new(big.Int).Lsh(one, uint(8*width-1))
			vals := []*big.Int{
				big.NewInt(0),
				new(big.Int).Set(one),
				maxVal,
				topBit,
			}
			buf := make([]byte, width)
			_, _ = rng.Read(buf)
			buf[0] = 0
			vals = append(vals, new(big.Int).SetBytes(buf))
			for _, x := range vals {
				snap := arithTestSnapBig(x)
				got := fixedBytes(x, width)
				if x.Cmp(snap) != 0 {
					t.Fatalf("fixedBytes mutated x (width=%d)", width)
				}
				if len(got) != width {
					t.Fatalf("fixedBytes(x, %d) length = %d; want %d", width, len(got), width)
				}
				if ref := arithTestRefFixedBytes(x, width); !bytes.Equal(got, ref) {
					t.Fatalf("fixedBytes(%s, %d) mismatch against reference", x, width)
				}
				if back := new(big.Int).SetBytes(got); back.Cmp(x) != 0 {
					t.Fatalf("SetBytes(fixedBytes(%s, %d)) = %s; want %s", x, width, back, x)
				}
				if x.Sign() == 0 {
					for i, b := range got {
						if b != 0 {
							t.Fatalf("fixedBytes(0, %d)[%d] = %d; want 0", width, i, b)
						}
					}
				}
				if x.Cmp(one) == 0 {
					for i := 0; i < width-1; i++ {
						if got[i] != 0 {
							t.Fatalf("fixedBytes(1, %d)[%d] = %d; want leading zero", width, i, got[i])
						}
					}
					if got[width-1] != 1 {
						t.Fatalf("fixedBytes(1, %d) last byte = %d; want 1", width, got[width-1])
					}
				}
				if x.Cmp(maxVal) == 0 {
					for i, b := range got {
						if b != 0xFF {
							t.Fatalf("fixedBytes(max, %d)[%d] = %d; want 255", width, i, b)
						}
					}
				}
			}
		}
	})

	t.Run("FreshAllocation", func(t *testing.T) {
		x := big.NewInt(258)
		a := fixedBytes(x, 4)
		b := fixedBytes(x, 4)
		if bytes.Equal(a, b) && len(a) == 4 {
			a[0] = 0xAA
			if !bytes.Equal(b, []byte{0, 0, 1, 2}) {
				t.Fatalf("mutating one fixedBytes result changed another: %x", b)
			}
			c := fixedBytes(x, 4)
			if !bytes.Equal(c, []byte{0, 0, 1, 2}) {
				t.Fatalf("mutating a previous result changed a later call: %x", c)
			}
		} else {
			t.Fatalf("unexpected fixedBytes results: %x %x", a, b)
		}
	})
}

// --------------------------------------------------------------------------
// modAdd and modSub
// --------------------------------------------------------------------------

func TestArithModAdd(t *testing.T) {
	t.Run("Table", func(t *testing.T) {
		vectors := []struct{ x, y, mod string }{
			{"0", "0", "1"},
			{"0", "5", "1"},
			{"5", "0", "1"},
			{"5", "7", "1"},
			{"123456789012345678901234567890", "998877665544332211", "1"},
			{"0", "0", "2"},
			{"1", "1", "2"},
			{"1", "2", "2"},
			{"3", "3", "2"},
			{"5", "7", "10"},
			{"9", "9", "10"},
			{"10", "0", "10"},
			{"10", "11", "10"},
			{"99", "100", "10"},
			{"0", "0", "10"},
			{"7", "0", "10"},
			{"0", "7", "10"},
			{"123456789012345678901234567890", "987654321098765432109876543210", "10"},
			{"999999", "1", "1000000"},
			{"1000000", "1000000", "1000000"},
			{"2000001", "1999999", "1000000"},
			{"4294967295", "4294967296", "16777216"},
			{"18446744073709551615", "18446744073709551615", "18446744073709551617"},
		}
		for _, tc := range vectors {
			x := arithTestBig(t, tc.x)
			y := arithTestBig(t, tc.y)
			mod := arithTestBig(t, tc.mod)
			arithTestModAddCheck(t, x, y, mod)
			// Addition modulo mod is commutative.
			if a, b := modAdd(x, y, mod), modAdd(y, x, mod); a.Cmp(b) != 0 {
				t.Fatalf("modAdd not commutative for x=%s y=%s mod=%s: %s vs %s", tc.x, tc.y, tc.mod, a, b)
			}
		}
	})

	t.Run("LargeModuli", func(t *testing.T) {
		specs := []struct{ radix, exp int }{
			{2, 256},
			{10, 50},
			{36, 40},
			{256, 32},
			{65536, 20},
		}
		one := big.NewInt(1)
		for _, spec := range specs {
			mod := powRadix(spec.radix, spec.exp)
			modMinus1 := new(big.Int).Sub(mod, one)
			modPlus1 := new(big.Int).Add(mod, one)
			twiceMod := new(big.Int).Lsh(mod, 1)
			vals := []*big.Int{
				big.NewInt(0),
				new(big.Int).Set(one),
				modMinus1,
				new(big.Int).Set(mod),
				modPlus1,
				twiceMod,
				new(big.Int).Add(twiceMod, one),
			}
			for _, x := range vals {
				for _, y := range vals {
					arithTestModAddCheck(t, x, y, mod)
				}
			}
		}
	})

	t.Run("RandomProperties", func(t *testing.T) {
		rng := rand.New(rand.NewSource(0xA11CE))
		specs := []struct{ radix, exp int }{
			{2, 20},
			{10, 12},
			{36, 8},
			{256, 16},
			{1000, 6},
			{65536, 8},
		}
		for _, spec := range specs {
			mod := powRadix(spec.radix, spec.exp)
			fourMod := new(big.Int).Lsh(mod, 2)
			for i := 0; i < 200; i++ {
				x := arithTestRandBelow(rng, mod)
				y := arithTestRandBelow(rng, mod)
				if i%6 == 0 {
					x.SetInt64(0)
				}
				if i%7 == 0 {
					y.SetInt64(0)
				}
				if i%5 == 0 {
					x = arithTestRandBelow(rng, fourMod)
				}
				if i%5 == 1 {
					y = arithTestRandBelow(rng, fourMod)
				}
				if i%11 == 0 {
					x = arithTestRandBelow(rng, fourMod)
					y = arithTestRandBelow(rng, fourMod)
				}
				arithTestModAddCheck(t, x, y, mod)

				sum := modAdd(x, y, mod)
				if diff := modSub(sum, y, mod); diff.Cmp(new(big.Int).Mod(x, mod)) != 0 {
					t.Fatalf("modSub(modAdd(%s, %s, %s), %s, %s) = %s; want %s mod %s", x, y, mod, y, mod, diff, x, mod)
				}
			}
		}
	})
}

func TestArithModSub(t *testing.T) {
	t.Run("Table", func(t *testing.T) {
		vectors := []struct{ x, y, mod string }{
			{"0", "0", "1"},
			{"0", "5", "1"},
			{"5", "0", "1"},
			{"5", "7", "1"},
			{"123456789012345678901234567890", "998877665544332211", "1"},
			{"0", "1", "2"},
			{"1", "0", "2"},
			{"0", "2", "2"},
			{"3", "0", "2"},
			{"1", "3", "2"},
			{"3", "5", "10"},
			{"0", "9", "10"},
			{"0", "10", "10"},
			{"0", "11", "10"},
			{"5", "5", "10"},
			{"9", "0", "10"},
			{"11", "3", "10"},
			{"3", "11", "10"},
			{"99", "100", "10"},
			{"123456789012345678901234567890", "987654321098765432109876543210", "10"},
			{"0", "1", "1000000"},
			{"1", "1000001", "1000000"},
			{"999999", "0", "1000000"},
			{"0", "999999", "1000000"},
			{"2000001", "1999999", "1000000"},
			{"1999999", "2000001", "1000000"},
			{"18446744073709551615", "18446744073709551616", "18446744073709551617"},
		}
		for _, tc := range vectors {
			x := arithTestBig(t, tc.x)
			y := arithTestBig(t, tc.y)
			mod := arithTestBig(t, tc.mod)
			arithTestModSubCheck(t, x, y, mod)
		}
	})

	t.Run("LargeModuli", func(t *testing.T) {
		specs := []struct{ radix, exp int }{
			{2, 256},
			{10, 50},
			{36, 40},
			{256, 32},
			{65536, 20},
		}
		one := big.NewInt(1)
		for _, spec := range specs {
			mod := powRadix(spec.radix, spec.exp)
			modMinus1 := new(big.Int).Sub(mod, one)
			modPlus1 := new(big.Int).Add(mod, one)
			twiceMod := new(big.Int).Lsh(mod, 1)
			vals := []*big.Int{
				big.NewInt(0),
				new(big.Int).Set(one),
				modMinus1,
				new(big.Int).Set(mod),
				modPlus1,
				twiceMod,
				new(big.Int).Add(twiceMod, one),
			}
			for _, x := range vals {
				for _, y := range vals {
					arithTestModSubCheck(t, x, y, mod)
				}
			}
		}
	})

	t.Run("RandomProperties", func(t *testing.T) {
		rng := rand.New(rand.NewSource(0xBEEF))
		specs := []struct{ radix, exp int }{
			{2, 20},
			{10, 12},
			{36, 8},
			{256, 16},
			{1000, 6},
			{65536, 8},
		}
		for _, spec := range specs {
			mod := powRadix(spec.radix, spec.exp)
			fourMod := new(big.Int).Lsh(mod, 2)
			for i := 0; i < 200; i++ {
				x := arithTestRandBelow(rng, mod)
				y := arithTestRandBelow(rng, mod)
				if i%6 == 0 {
					x.SetInt64(0)
				}
				if i%7 == 0 {
					y.SetInt64(0)
				}
				if i%5 == 0 {
					x = arithTestRandBelow(rng, fourMod)
				}
				if i%5 == 1 {
					y = arithTestRandBelow(rng, fourMod)
				}
				if i%11 == 0 {
					x = arithTestRandBelow(rng, fourMod)
					y = arithTestRandBelow(rng, fourMod)
				}
				arithTestModSubCheck(t, x, y, mod)

				if same := modSub(x, x, mod); same.Sign() != 0 {
					t.Fatalf("modSub(%s, %s, %s) = %s; want 0", x, x, mod, same)
				}
				xm := new(big.Int).Mod(x, mod)
				if round := modAdd(modSub(x, y, mod), y, mod); round.Cmp(xm) != 0 {
					t.Fatalf("modAdd(modSub(%s, %s, %s), %s, %s) = %s; want %s", x, y, mod, y, mod, round, xm)
				}
			}
		}
	})
}
