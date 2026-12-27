package fpe

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// valTestSentinels lists every sentinel in errors.go so tests can assert that
// an error wraps exactly one sentinel.
var valTestSentinels = []error{
	ErrInvalidKeySize,
	ErrInvalidRadix,
	ErrInputTooShort,
	ErrInputTooLong,
	ErrDomainTooSmall,
	ErrSymbolOutOfRange,
	ErrSymbolNotInAlphabet,
	ErrInvalidAlphabet,
	ErrInvalidUTF8,
	ErrTweakTooLong,
	ErrUninitializedCipher,
}

// valTestCheckHygiene verifies that an error message contains no fmt artifact
// and none of the forbidden substrings (never any key/tweak/input material).
func valTestCheckHygiene(t *testing.T, err error, forbidden ...string) {
	t.Helper()
	msg := err.Error()
	if strings.Contains(msg, "%!") {
		t.Fatalf("error message %q contains a fmt artifact", msg)
	}
	for _, f := range forbidden {
		if f != "" && strings.Contains(msg, f) {
			t.Fatalf("error message %q contains forbidden material %q", msg, f)
		}
	}
}

// valTestOnlySentinel checks that err is non-nil, wraps want, wraps no other
// sentinel, mentions want's text exactly once, and passes hygiene checks.
func valTestOnlySentinel(t *testing.T, err, want error, forbidden ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error wrapping %v, got nil", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("error %q does not wrap %v", err, want)
	}
	for _, s := range valTestSentinels {
		if s == want {
			continue
		}
		if errors.Is(err, s) {
			t.Fatalf("error %q unexpectedly wraps %v", err, s)
		}
	}
	if n := strings.Count(err.Error(), want.Error()); n != 1 {
		t.Fatalf("error %q contains sentinel text %q %d times, want 1", err, want.Error(), n)
	}
	valTestCheckHygiene(t, err, forbidden...)
}

// valTestWantSubstrings checks that the error message contains every substring.
func valTestWantSubstrings(t *testing.T, err error, subs ...string) {
	t.Helper()
	msg := err.Error()
	for _, s := range subs {
		if !strings.Contains(msg, s) {
			t.Fatalf("error %q does not contain %q", msg, s)
		}
	}
}

func TestValidateConstants(t *testing.T) {
	// Compile-time checks: the spec length limits are typed int64 so they are
	// representable on 32-bit platforms.
	var _ int64 = maxInputLength
	var _ int64 = maxTweakLength

	if minRadix != 2 {
		t.Errorf("minRadix = %d, want 2", minRadix)
	}
	if maxRadix != 65536 {
		t.Errorf("maxRadix = %d, want 65536", maxRadix)
	}
	if minInputLength != 2 {
		t.Errorf("minInputLength = %d, want 2", minInputLength)
	}
	if strictMinDomain != 1000000 {
		t.Errorf("strictMinDomain = %d, want 1000000", strictMinDomain)
	}
	if maxInputLength != int64(1<<32-1) {
		t.Errorf("maxInputLength = %d, want %d", maxInputLength, int64(1<<32-1))
	}
	if maxTweakLength != int64(1<<32-1) {
		t.Errorf("maxTweakLength = %d, want %d", maxTweakLength, int64(1<<32-1))
	}
	if maxInputLength+1 != int64(1)<<32 {
		t.Errorf("maxInputLength+1 = %d, want 2^32", maxInputLength+1)
	}
	if maxTweakLength+1 != int64(1)<<32 {
		t.Errorf("maxTweakLength+1 = %d, want 2^32", maxTweakLength+1)
	}
}

func TestValidateRadix(t *testing.T) {
	for _, radix := range []int{2, 3, 10, 256, 1000, 65535, 65536} {
		if err := validateRadix(radix); err != nil {
			t.Errorf("validateRadix(%d) = %v, want nil", radix, err)
		}
	}
	for _, radix := range []int{-1, 0, 1, 65537, 65538, math.MaxInt, math.MinInt} {
		err := validateRadix(radix)
		valTestOnlySentinel(t, err, ErrInvalidRadix)
		valTestWantSubstrings(t, err,
			"radix "+strconv.Itoa(radix),
			"must be in [2, 65536]")
	}
}

func TestValidateKey(t *testing.T) {
	keyFor := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(0xA0 + i%32)
		}
		return b
	}

	for _, n := range []int{16, 24, 32} {
		k := keyFor(n)
		orig := append([]byte(nil), k...)
		if err := validateKey(k); err != nil {
			t.Errorf("validateKey(len %d) = %v, want nil", n, err)
		}
		for i := range orig {
			if k[i] != orig[i] {
				t.Fatalf("validateKey mutated key at byte %d", i)
			}
		}
	}

	// nil and empty keys are invalid and report length 0.
	for _, k := range [][]byte{nil, {}} {
		err := validateKey(k)
		valTestOnlySentinel(t, err, ErrInvalidKeySize)
		valTestWantSubstrings(t, err, "key length 0", "must be 16, 24, or 32 bytes")
	}

	for _, n := range []int{1, 15, 17, 23, 25, 31, 33, 64} {
		k := keyFor(n)
		err := validateKey(k)
		valTestOnlySentinel(t, err, ErrInvalidKeySize, string(k))
		valTestWantSubstrings(t, err,
			"key length "+strconv.Itoa(n),
			"must be 16, 24, or 32 bytes")
	}

	// Printable key material must never appear in the error message.
	secrets := [][]byte{
		[]byte("S3cr3tK3yM4t3r1"),           // 15 bytes
		[]byte("S3cr3tK3yM4t3r1A5"),         // 17 bytes
		[]byte("S3cr3tK3yM4t3r1A5S3cr3tK3"), // 25 bytes
	}
	for _, k := range secrets {
		if len(k) == 16 || len(k) == 24 || len(k) == 32 {
			t.Fatalf("test data bug: secret of length %d is a valid key size", len(k))
		}
		err := validateKey(k)
		valTestOnlySentinel(t, err, ErrInvalidKeySize, string(k), "S3cr3t")
		valTestWantSubstrings(t, err, "key length "+strconv.Itoa(len(k)))
	}
}

func TestValidateInputLength(t *testing.T) {
	for _, n := range []int{2, 3, 6, 10, 20, 65536, 1 << 20} {
		if err := validateInputLength(n); err != nil {
			t.Errorf("validateInputLength(%d) = %v, want nil", n, err)
		}
	}

	// Short inputs, including negative defensive values.
	for _, n := range []int{math.MinInt, -100, -1, 0, 1} {
		err := validateInputLength(n)
		valTestOnlySentinel(t, err, ErrInputTooShort)
		valTestWantSubstrings(t, err,
			"input length "+strconv.Itoa(n),
			"below minimum 2")
	}

	// Lengths above 2^32-1 can only be expressed as int on 64-bit platforms.
	if int64(math.MaxInt) > maxInputLength {
		at64 := maxInputLength
		at := int(at64)
		if err := validateInputLength(at); err != nil {
			t.Errorf("validateInputLength(maxInputLength=%d) = %v, want nil", at, err)
		}
		if err := validateInputLength(at - 1); err != nil {
			t.Errorf("validateInputLength(maxInputLength-1=%d) = %v, want nil", at-1, err)
		}

		over64 := maxInputLength + 1
		over := int(over64)
		wantMax := strconv.FormatInt(maxInputLength, 10)
		err := validateInputLength(over)
		valTestOnlySentinel(t, err, ErrInputTooLong)
		valTestWantSubstrings(t, err,
			"input length "+strconv.Itoa(over),
			"exceeds maximum "+wantMax)

		err = validateInputLength(math.MaxInt)
		valTestOnlySentinel(t, err, ErrInputTooLong)
		valTestWantSubstrings(t, err,
			"input length "+strconv.Itoa(math.MaxInt),
			"exceeds maximum "+wantMax)
	}

	// On 32-bit platforms every non-negative int fits within the spec bound.
	if int64(math.MaxInt) <= maxInputLength {
		if err := validateInputLength(math.MaxInt); err != nil {
			t.Errorf("validateInputLength(math.MaxInt) = %v, want nil on this platform", err)
		}
	}
}

func TestValidateTweakLength(t *testing.T) {
	for _, n := range []int{0, 1, 16, 32, 65536, 1 << 20} {
		if err := validateTweakLength(n); err != nil {
			t.Errorf("validateTweakLength(%d) = %v, want nil", n, err)
		}
	}

	// On 32-bit platforms every non-negative int fits within the spec bound.
	if int64(math.MaxInt) <= maxTweakLength {
		if err := validateTweakLength(math.MaxInt); err != nil {
			t.Errorf("validateTweakLength(math.MaxInt) = %v, want nil on this platform", err)
		}
	}

	// The boundary values 2^32-1 and 2^32 can only be expressed as int on
	// 64-bit platforms.
	if int64(math.MaxInt) > maxTweakLength {
		limit64 := maxTweakLength
		limit := int(limit64)
		if err := validateTweakLength(limit); err != nil {
			t.Errorf("validateTweakLength(maxTweakLength=%d) = %v, want nil", limit, err)
		}
		if err := validateTweakLength(limit - 1); err != nil {
			t.Errorf("validateTweakLength(maxTweakLength-1=%d) = %v, want nil", limit-1, err)
		}

		over64 := maxTweakLength + 1
		over := int(over64)
		wantMax := strconv.FormatInt(maxTweakLength, 10)
		err := validateTweakLength(over)
		valTestOnlySentinel(t, err, ErrTweakTooLong)
		valTestWantSubstrings(t, err,
			"tweak length "+strconv.Itoa(over),
			"exceeds maximum "+wantMax)

		err = validateTweakLength(math.MaxInt)
		valTestOnlySentinel(t, err, ErrTweakTooLong)
		valTestWantSubstrings(t, err,
			"tweak length "+strconv.Itoa(math.MaxInt),
			"exceeds maximum "+wantMax)
	}
}

func TestValidateDomainMinLenTable(t *testing.T) {
	cases := []struct {
		radix int
		want  int
	}{
		{2, 20},
		{3, 13},
		{4, 10},
		{5, 9},
		{7, 8},
		{8, 7},
		{9, 7},
		{10, 6},
		{16, 5},
		{26, 5},
		{36, 4},
		{62, 4},
		{100, 3},
		{256, 3},
		{999, 3},
		{1000, 2},
		{1024, 2},
		{65535, 2},
		{65536, 2},
	}
	for _, tc := range cases {
		if got := domainMinLen(tc.radix); got != tc.want {
			t.Errorf("domainMinLen(%d) = %d, want %d", tc.radix, got, tc.want)
		}
	}
}

// valTestPowInt returns radix^exp using big.Int, independent of the
// implementation's clamped integer loop.
func valTestPowInt(radix, exp int) *big.Int {
	return new(big.Int).Exp(big.NewInt(int64(radix)), big.NewInt(int64(exp)), nil)
}

func TestValidateDomainExhaustive(t *testing.T) {
	floor := big.NewInt(strictMinDomain)
	for radix := minRadix; radix <= maxRadix; radix++ {
		m := domainMinLen(radix)
		if want := minLenForDomain(radix, strictMinDomain); m != want {
			t.Fatalf("domainMinLen(%d) = %d, minLenForDomain = %d", radix, m, want)
		}
		if m < minInputLength {
			t.Fatalf("domainMinLen(%d) = %d, want >= %d", radix, m, minInputLength)
		}

		// Independent big.Int check: radix^m >= floor and radix^(m-1) < floor,
		// i.e. m is both sufficient and minimal.
		if pow := valTestPowInt(radix, m); pow.Cmp(floor) < 0 {
			t.Fatalf("domainMinLen(%d) = %d but radix^%d = %s < %s", radix, m, m, pow, floor)
		}
		if pow := valTestPowInt(radix, m-1); pow.Cmp(floor) >= 0 {
			t.Fatalf("domainMinLen(%d) = %d but radix^%d = %s >= %s (not minimal)", radix, m, m-1, pow, floor)
		}

		// validateDomain agrees exactly at the boundary and above it.
		if err := validateDomain(radix, m); err != nil {
			t.Fatalf("validateDomain(%d, %d) = %v, want nil", radix, m, err)
		}
		if err := validateDomain(radix, m+1); err != nil {
			t.Fatalf("validateDomain(%d, %d) = %v, want nil", radix, m+1, err)
		}
		if err := validateDomain(radix, m-1); !errors.Is(err, ErrDomainTooSmall) {
			t.Fatalf("validateDomain(%d, %d) = %v, want ErrDomainTooSmall", radix, m-1, err)
		}

		// n < 2 is rejected defensively for every radix.
		for _, n := range []int{-1, 0, 1} {
			if err := validateDomain(radix, n); !errors.Is(err, ErrDomainTooSmall) {
				t.Fatalf("validateDomain(%d, %d) = %v, want ErrDomainTooSmall", radix, n, err)
			}
		}
	}
}

func TestValidateDomain(t *testing.T) {
	cases := []struct {
		radix   int
		n       int
		wantErr error
		subs    []string
	}{
		// radix 2: strict minimum 20 (2^19 < 1e6 <= 2^20).
		{2, -5, ErrDomainTooSmall, []string{"input length -5", "below minimum 20", "for radix 2", "radix^n must be >= 1000000"}},
		{2, 0, ErrDomainTooSmall, []string{"input length 0", "below minimum 20", "for radix 2", "1000000"}},
		{2, 1, ErrDomainTooSmall, []string{"input length 1", "below minimum 20", "for radix 2"}},
		{2, 2, ErrDomainTooSmall, []string{"input length 2", "below minimum 20"}},
		{2, 6, ErrDomainTooSmall, []string{"input length 6", "below minimum 20"}},
		{2, 7, ErrDomainTooSmall, []string{"input length 7", "below minimum 20"}},
		{2, 19, ErrDomainTooSmall, []string{"input length 19", "below minimum 20", "for radix 2", "radix^n must be >= 1000000"}},
		{2, 20, nil, nil},
		{2, 21, nil, nil},
		{2, 100, nil, nil},
		{2, 65536, nil, nil},
		{2, math.MaxInt, nil, nil},

		// radix 3: minimum 13 (3^12 < 1e6 <= 3^13).
		{3, 12, ErrDomainTooSmall, []string{"input length 12", "below minimum 13", "for radix 3", "1000000"}},
		{3, 13, nil, nil},

		// radix 10: minimum 6 (10^5 < 1e6 <= 10^6).
		{10, 0, ErrDomainTooSmall, []string{"input length 0", "below minimum 6", "for radix 10", "1000000"}},
		{10, 5, ErrDomainTooSmall, []string{"input length 5", "below minimum 6", "for radix 10", "radix^n must be >= 1000000"}},
		{10, 6, nil, nil},
		{10, 7, nil, nil},
		{10, 65536, nil, nil},

		// radix 16: minimum 5 (16^4 < 1e6 <= 16^5).
		{16, 4, ErrDomainTooSmall, []string{"input length 4", "below minimum 5", "for radix 16"}},
		{16, 5, nil, nil},

		// radix 100: minimum 3 (100^2 < 1e6 <= 100^3).
		{100, 2, ErrDomainTooSmall, []string{"input length 2", "below minimum 3", "for radix 100"}},
		{100, 3, nil, nil},

		// radix 1000: minimum 2 (1000^2 = 1e6 exactly).
		{1000, 0, ErrDomainTooSmall, []string{"input length 0", "below minimum 2", "for radix 1000", "1000000"}},
		{1000, 1, ErrDomainTooSmall, []string{"input length 1", "below minimum 2", "for radix 1000"}},
		{1000, 2, nil, nil},
		{1000, 3, nil, nil},

		// radix 65536: minimum 2.
		{65536, 0, ErrDomainTooSmall, []string{"input length 0", "below minimum 2", "for radix 65536", "1000000"}},
		{65536, 1, ErrDomainTooSmall, []string{"input length 1", "below minimum 2", "for radix 65536"}},
		{65536, 2, nil, nil},
	}

	for _, tc := range cases {
		err := validateDomain(tc.radix, tc.n)
		if tc.wantErr == nil {
			if err != nil {
				t.Errorf("validateDomain(%d, %d) = %v, want nil", tc.radix, tc.n, err)
			}
			continue
		}
		valTestOnlySentinel(t, err, tc.wantErr)
		valTestWantSubstrings(t, err, tc.subs...)
	}
}

func TestValidateNumerals(t *testing.T) {
	accept := []struct {
		name  string
		radix int
		x     []uint16
	}{
		{"nil", 10, nil},
		{"empty", 10, []uint16{}},
		{"radix 2", 2, []uint16{0, 1, 1, 0}},
		{"radix 3", 3, []uint16{0, 1, 2}},
		{"radix 10", 10, []uint16{0, 9, 5, 0}},
		{"radix 256", 256, []uint16{0, 255, 128, 1}},
		{"radix 1000", 1000, []uint16{0, 999, 500}},
		{"radix 65535", 65535, []uint16{0, 65534, 1}},
		{"radix 65536", 65536, []uint16{0, 65535, 32768}},
		{"radix 65536 repeated max", 65536, []uint16{65535, 65535, 0, 1}},
	}
	for _, tc := range accept {
		if err := validateNumerals(tc.radix, tc.x); err != nil {
			t.Errorf("%s: validateNumerals(%d, %v) = %v, want nil", tc.name, tc.radix, tc.x, err)
		}
	}

	// Exhaustive: radix 65536 accepts every uint16 value (0..65535).
	all := make([]uint16, 65536)
	for i := range all {
		all[i] = uint16(i)
	}
	if err := validateNumerals(65536, all); err != nil {
		t.Fatalf("validateNumerals(65536, all uint16 values) = %v, want nil", err)
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	if err := validateNumerals(65536, all); err != nil {
		t.Fatalf("validateNumerals(65536, reversed all uint16 values) = %v, want nil", err)
	}

	reject := []struct {
		name    string
		radix   int
		x       []uint16
		wantIdx int
		forbid  []string // offending symbol values must not appear in the message
	}{
		{"radix 2 index 0", 2, []uint16{40000}, 0, []string{"40000"}},
		{"radix 2 index 1", 2, []uint16{0, 40000}, 1, []string{"40000"}},
		{"radix 2 index 3", 2, []uint16{1, 1, 0, 40000}, 3, []string{"40000"}},
		{"radix 3 index 2", 3, []uint16{0, 1, 40000}, 2, []string{"40000"}},
		{"radix 10 first offending", 10, []uint16{0, 5, 11, 12}, 2, []string{"11", "12"}},
		{"radix 10 large value", 10, []uint16{9, 60000}, 1, []string{"60000"}},
		{"radix 10 index 10", 10, []uint16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 10, nil},
		{"radix 10 earliest of several", 10, []uint16{0, 1, 2, 60000, 40000}, 3, []string{"60000", "40000"}},
		{"radix 256 index 2", 256, []uint16{0, 255, 1000}, 2, []string{"1000"}},
		{"radix 256 value 256", 256, []uint16{256}, 0, nil},
		{"radix 1000 index 1", 1000, []uint16{999, 5000}, 1, []string{"5000"}},
		{"radix 60000 index 1", 60000, []uint16{0, 65534}, 1, []string{"65534"}},
		{"radix 65535 value 65535", 65535, []uint16{65535}, 0, nil},
	}
	for _, tc := range reject {
		snapshot := append([]uint16(nil), tc.x...)
		err := validateNumerals(tc.radix, tc.x)
		valTestOnlySentinel(t, err, ErrSymbolOutOfRange, tc.forbid...)
		valTestWantSubstrings(t, err,
			"symbol at index "+strconv.Itoa(tc.wantIdx),
			"valid range [0, "+strconv.Itoa(tc.radix)+")")
		if len(tc.x) != len(snapshot) {
			t.Fatalf("%s: input length changed", tc.name)
		}
		for i := range snapshot {
			if tc.x[i] != snapshot[i] {
				t.Fatalf("%s: validateNumerals mutated input at index %d", tc.name, i)
			}
		}
	}
}

func TestValidateNumeralsRadixSweep(t *testing.T) {
	for radix := minRadix; radix <= maxRadix; radix++ {
		last := uint16(radix - 1)
		if err := validateNumerals(radix, []uint16{0, 1, last}); err != nil {
			t.Fatalf("validateNumerals(%d, {0, 1, %d}) = %v, want nil", radix, last, err)
		}
		if radix < maxRadix {
			err := validateNumerals(radix, []uint16{last, uint16(radix)})
			if !errors.Is(err, ErrSymbolOutOfRange) {
				t.Fatalf("validateNumerals(%d, {%d, %d}) = %v, want ErrSymbolOutOfRange", radix, last, radix, err)
			}
		}
	}
}

func TestValidateNoAllocations(t *testing.T) {
	radix := 10
	key := make([]byte, 16)
	nums := []uint16{0, 1, 2, 3, 4, 5}
	var err error
	allocs := testing.AllocsPerRun(100, func() {
		if err = validateRadix(radix); err != nil {
			return
		}
		if err = validateKey(key); err != nil {
			return
		}
		if err = validateInputLength(6); err != nil {
			return
		}
		if err = validateTweakLength(0); err != nil {
			return
		}
		if err = validateDomain(radix, 6); err != nil {
			return
		}
		if err = validateNumerals(radix, nums); err != nil {
			return
		}
		_ = domainMinLen(radix)
	})
	if err != nil {
		t.Fatalf("success-path validation returned error: %v", err)
	}
	if allocs != 0 {
		t.Errorf("success-path validation allocated %.2f times per run, want 0", allocs)
	}
}

func TestValidateHelpersConcurrent(t *testing.T) {
	const goroutines = 8
	const iterations = 100
	key := make([]byte, 32)

	var wg sync.WaitGroup
	errCh := make(chan error, goroutines)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				radix := 2 + ((g*8191 + i*4099) % 65535)
				n := 2 + (g+i)%30
				minLen := domainMinLen(radix)
				if minLen < minInputLength {
					errCh <- fmt.Errorf("radix %d: domainMinLen %d < %d", radix, minLen, minInputLength)
					return
				}
				if err := validateRadix(radix); err != nil {
					errCh <- err
					return
				}
				if err := validateKey(key); err != nil {
					errCh <- err
					return
				}
				if err := validateInputLength(n); err != nil {
					errCh <- err
					return
				}
				if err := validateTweakLength(i % 64); err != nil {
					errCh <- err
					return
				}
				errDomain := validateDomain(radix, n)
				if n < minLen {
					if !errors.Is(errDomain, ErrDomainTooSmall) {
						errCh <- fmt.Errorf("radix %d n %d: expected ErrDomainTooSmall, got %v", radix, n, errDomain)
						return
					}
				} else if errDomain != nil {
					errCh <- errDomain
					return
				}
				if err := validateNumerals(radix, []uint16{0, 1, uint16(radix - 1)}); err != nil {
					errCh <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}
