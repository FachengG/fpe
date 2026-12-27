package fpe

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// codecSentinels lists every sentinel in errors.go so tests can assert that an
// error wraps exactly one sentinel.
var codecSentinels = []error{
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

// codecRequireOnlySentinel checks that err is non-nil, wraps want, wraps no
// other sentinel, and mentions want's text exactly once.
func codecRequireOnlySentinel(t *testing.T, err, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error wrapping %v, got nil", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("error %q does not wrap %v", err, want)
	}
	for _, s := range codecSentinels {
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
}

// codecUnicodeAlphabetOfSize returns n distinct valid runes encoded as a
// string, starting at U+0020 and skipping surrogate code points. U+FFFD is
// included as an ordinary rune. It is deterministic and returns fewer than n
// runes only if the Unicode scalar space is exhausted.
func codecUnicodeAlphabetOfSize(n int) (string, []rune) {
	runes := make([]rune, 0, n)
	for r := rune(0x20); r <= 0x10FFFF && len(runes) < n; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		runes = append(runes, r)
	}
	var b strings.Builder
	b.Grow(len(runes) * 2)
	for _, r := range runes {
		b.WriteRune(r)
	}
	return b.String(), runes
}

func TestStringCodec_ConstructValid(t *testing.T) {
	full, fullRunes := codecUnicodeAlphabetOfSize(65536)
	if len(fullRunes) != 65536 {
		t.Fatalf("helper produced %d runes, want 65536", len(fullRunes))
	}
	if n := utf8.RuneCountInString(full); n != 65536 {
		t.Fatalf("helper string has %d runes, want 65536", n)
	}

	cases := []struct {
		name      string
		symbols   string
		wantRadix int
	}{
		{"binary", "01", 2},
		{"decimal", "0123456789", 10},
		{"base36", "0123456789abcdefghijklmnopqrstuvwxyz", 36},
		{"greek", "αβγδε", 5},
		{"mixed-unicode", "aéñ€😀", 5},
		{"nul-and-ascii", "\x00a", 2},
		{"reversed-order", "zyx", 3},
		{"u-fffd-second", "0\uFFFD", 2},
		{"u-fffd-first", "\uFFFD0", 2},
		{"emoji-only", "😀😎", 2},
		{"full-65536", full, 65536},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := newStringCodec(tc.symbols)
			if err != nil {
				t.Fatalf("newStringCodec: %v", err)
			}
			if c == nil {
				t.Fatal("newStringCodec returned nil codec and nil error")
			}
			if got := c.radix(); got != tc.wantRadix {
				t.Errorf("radix() = %d, want %d", got, tc.wantRadix)
			}
			if len(c.runes) != tc.wantRadix {
				t.Errorf("len(runes) = %d, want %d", len(c.runes), tc.wantRadix)
			}
			if len(c.index) != tc.wantRadix {
				t.Errorf("len(index) = %d, want %d", len(c.index), tc.wantRadix)
			}

			// Encoding the alphabet yields 0..radix-1 in order.
			nums, err := c.encode(tc.symbols)
			if err != nil {
				t.Fatalf("encode(alphabet): %v", err)
			}
			if len(nums) != tc.wantRadix {
				t.Fatalf("len(nums) = %d, want %d", len(nums), tc.wantRadix)
			}
			for i, d := range nums {
				if int(d) != i {
					t.Fatalf("encode(alphabet)[%d] = %d, want %d", i, d, i)
				}
			}
			// Decoding 0..radix-1 yields the alphabet in order.
			if got := c.decode(nums); got != tc.symbols {
				t.Fatalf("decode(0..radix-1) mismatch (got %d bytes, want %d)", len(got), len(tc.symbols))
			}
			// Single-symbol checks for small alphabets.
			if tc.wantRadix <= 64 {
				ri := 0
				for _, r := range tc.symbols {
					one, err := c.encode(string(r))
					if err != nil {
						t.Fatalf("encode(%q): %v", r, err)
					}
					if len(one) != 1 || int(one[0]) != ri {
						t.Fatalf("encode(%q) = %v, want [%d]", r, one, ri)
					}
					if got := c.decode([]uint16{uint16(ri)}); got != string(r) {
						t.Fatalf("decode(%d) = %q, want %q", ri, got, string(r))
					}
					ri++
				}
			}
		})
	}
}

func TestStringCodec_UFFFDIsOrdinaryRune(t *testing.T) {
	c, err := newStringCodec("0\uFFFD")
	if err != nil {
		t.Fatalf("newStringCodec with U+FFFD: %v", err)
	}
	nums, err := c.encode("\uFFFD")
	if err != nil {
		t.Fatalf("encode(U+FFFD): %v", err)
	}
	if !slices.Equal(nums, []uint16{1}) {
		t.Fatalf("encode(U+FFFD) = %v, want [1]", nums)
	}
	if got := c.decode([]uint16{1}); got != "\uFFFD" {
		t.Fatalf("decode([1]) = %q, want U+FFFD", got)
	}
	if got := c.decode([]uint16{0, 1, 1, 0}); got != "0\uFFFD\uFFFD0" {
		t.Fatalf("decode([0 1 1 0]) = %q", got)
	}
}

func TestStringCodec_ConstructErrors(t *testing.T) {
	tooMany, tooManyRunes := codecUnicodeAlphabetOfSize(65537)
	if len(tooManyRunes) != 65537 {
		t.Fatalf("helper produced %d runes, want 65537", len(tooManyRunes))
	}
	if n := utf8.RuneCountInString(tooMany); n != 65537 {
		t.Fatalf("helper string has %d runes, want 65537", n)
	}

	invalidUTF8 := func(prefix string, bad ...byte) string {
		return prefix + string(bad)
	}
	cases := []struct {
		name    string
		symbols string
		leaks   []string
	}{
		{"empty", "", nil},
		{"one-ascii", "Z", []string{"Z"}},
		{"one-greek", "α", []string{"α"}},
		{"one-emoji", "😀", []string{"😀"}},
		{"one-fffd", "\uFFFD", []string{"\uFFFD"}},
		{"duplicate-two", "αα", []string{"α"}},
		{"duplicate-three", "αβα", []string{"α", "β"}},
		{"duplicate-emoji", "😀😀", []string{"😀"}},
		{"duplicate-fffd", "0\uFFFD\uFFFD", []string{"\uFFFD"}},
		{"too-many-65537", tooMany, []string{"\uFFFD", "😀"}},
		{"invalid-utf8-only", "\xff\xfe", []string{"\xff", "\xfe"}},
		{"invalid-utf8-after-valid", invalidUTF8("α", 0xff), []string{"α", "\xff"}},
		{"invalid-utf8-truncated", "α" + string([]byte{0xCE}), []string{"α", "\xce"}},
		{"invalid-utf8-continuation", invalidUTF8("α", 0x80), []string{"α", "\x80"}},
		{"invalid-utf8-overlong", invalidUTF8("α", 0xC0, 0xAF), []string{"α", "\xc0"}},
		{"invalid-utf8-surrogate-encoding", invalidUTF8("α", 0xED, 0xA0, 0x80), []string{"α", "\xed"}},
		{"invalid-utf8-visible-prefix", "α\x7f\xff", []string{"α", "\x7f", "\xff"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := newStringCodec(tc.symbols)
			if c != nil {
				t.Errorf("expected nil codec on error, got %+v", c)
			}
			codecRequireOnlySentinel(t, err, ErrInvalidAlphabet)
			msg := err.Error()
			for _, leak := range tc.leaks {
				if strings.Contains(msg, leak) {
					t.Errorf("error message %q leaks symbol %q", msg, leak)
				}
			}
		})
	}
}

func TestCountRunes(t *testing.T) {
	cases := []struct {
		name string
		s    string
		want int
	}{
		{"empty", "", 0},
		{"ascii", "abc", 3},
		{"decimal", "0123456789", 10},
		{"greek", "αβγδε", 5},
		{"emoji", "😀😀", 2},
		{"mixed", "aéñ€😀", 5},
		{"nul", "\x00a", 2},
		{"fffd", "\uFFFD", 1},
		{"invalid-single-byte", string([]byte{0xff}), 1},
		{"invalid-each-byte", string([]byte{'a', 0xff, 0xfe, 'b'}), 4},
		{"truncated-multibyte", string([]byte{0xe2, 0x82}), 2},
		{"surrogate-encoding", string([]byte{0xed, 0xa0, 0x80}), 3},
		{"valid-multibyte", "€", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := countRunes(tc.s); got != tc.want {
				t.Errorf("countRunes(%q) = %d, want %d", tc.s, got, tc.want)
			}
		})
	}

	// Counts runes, not bytes, on larger inputs.
	bigASCII := strings.Repeat("a", 1<<16)
	if got := countRunes(bigASCII); got != 1<<16 {
		t.Errorf("countRunes(big ASCII) = %d, want %d", got, 1<<16)
	}
	bigUnicode := strings.Repeat("α", 1<<15)
	if got := countRunes(bigUnicode); got != 1<<15 {
		t.Errorf("countRunes(big unicode) = %d, want %d", got, 1<<15)
	}
}

func TestStringCodec_EncodeDecodeRoundtrip(t *testing.T) {
	cases := []struct {
		name     string
		alphabet string
		input    string
	}{
		{"binary", "01", "011001"},
		{"binary-leading-zero", "01", "001"},
		{"decimal-leading-zero", "0123456789", "000123"},
		{"base36", "0123456789abcdefghijklmnopqrstuvwxyz", "a0z9"},
		{"case-sensitive", "aA", "aAAa"},
		{"greek", "αβγδε", "εαββα"},
		{"mixed-unicode", "aéñ€😀", "😀a€éa"},
		{"nul-symbol", "\x00a", "a\x00a"},
		{"u-fffd-symbol", "0\uFFFD", "0\uFFFD\uFFFD0"},
		{"emoji", "😀😎", "😎😀😎"},
		{"reversed-order", "zyx", "zyxzyy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := newStringCodec(tc.alphabet)
			if err != nil {
				t.Fatalf("newStringCodec: %v", err)
			}
			radix := c.radix()
			pos := make(map[rune]uint16, radix)
			for i, r := range []rune(tc.alphabet) {
				pos[r] = uint16(i)
			}
			want := make([]uint16, 0, countRunes(tc.input))
			for _, r := range tc.input {
				d, ok := pos[r]
				if !ok {
					t.Fatalf("test input rune %q not in alphabet", r)
				}
				want = append(want, d)
			}
			nums, err := c.encode(tc.input)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !slices.Equal(nums, want) {
				t.Fatalf("encode(%q) = %v, want %v", tc.input, nums, want)
			}
			if got := c.decode(nums); got != tc.input {
				t.Fatalf("decode(encode(%q)) = %q", tc.input, got)
			}
			// Full ordinal decode.
			all := make([]uint16, radix)
			for i := range all {
				all[i] = uint16(i)
			}
			if got := c.decode(all); got != tc.alphabet {
				t.Fatalf("decode(0..radix-1) mismatch")
			}
		})
	}

	t.Run("order-and-case", func(t *testing.T) {
		c, err := newStringCodec("aA")
		if err != nil {
			t.Fatal(err)
		}
		lower, err := c.encode("aA")
		if err != nil {
			t.Fatal(err)
		}
		upper, err := c.encode("Aa")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(lower, []uint16{0, 1}) {
			t.Fatalf("encode(aA) = %v, want [0 1]", lower)
		}
		if !slices.Equal(upper, []uint16{1, 0}) {
			t.Fatalf("encode(Aa) = %v, want [1 0]", upper)
		}
		if got := c.decode([]uint16{1, 0}); got != "Aa" {
			t.Fatalf("decode([1 0]) = %q, want Aa", got)
		}

		c2, err := newStringCodec("zyx")
		if err != nil {
			t.Fatal(err)
		}
		nums, err := c2.encode("zyx")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(nums, []uint16{0, 1, 2}) {
			t.Fatalf("encode(zyx) = %v, want [0 1 2]", nums)
		}
	})

	t.Run("leading-zero-symbol-preserved", func(t *testing.T) {
		c, err := newStringCodec("01")
		if err != nil {
			t.Fatal(err)
		}
		nums, err := c.encode("001")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(nums, []uint16{0, 0, 1}) {
			t.Fatalf("encode(001) = %v, want [0 0 1]", nums)
		}
		if got := c.decode([]uint16{0, 0, 1}); got != "001" {
			t.Fatalf("decode([0 0 1]) = %q, want 001", got)
		}
	})

	t.Run("empty-input", func(t *testing.T) {
		c, err := newStringCodec("01")
		if err != nil {
			t.Fatal(err)
		}
		nums, err := c.encode("")
		if err != nil {
			t.Fatalf("encode(empty): %v", err)
		}
		if len(nums) != 0 {
			t.Fatalf("encode(empty) = %v, want empty", nums)
		}
		if got := c.decode(nil); got != "" {
			t.Fatalf("decode(nil) = %q, want empty", got)
		}
		if got := c.decode([]uint16{}); got != "" {
			t.Fatalf("decode(empty) = %q, want empty", got)
		}
	})
}

func TestStringCodec_NoNormalizationOrCaseFolding(t *testing.T) {
	// Precomposed é (U+00E9) and decomposed e + U+0301 are distinct; no
	// normalization is applied.
	c, err := newStringCodec("eé")
	if err != nil {
		t.Fatal(err)
	}
	nums, err := c.encode("é")
	if err != nil {
		t.Fatalf("encode(precomposed): %v", err)
	}
	if !slices.Equal(nums, []uint16{1}) {
		t.Fatalf("encode(é) = %v, want [1]", nums)
	}
	out, err := c.encode("e\u0301")
	if out != nil {
		t.Errorf("expected nil output for decomposed form, got %v", out)
	}
	codecRequireOnlySentinel(t, err, ErrSymbolNotInAlphabet)
	if !strings.Contains(err.Error(), "index 1") {
		t.Errorf("decomposed form error %q should report rune index 1", err)
	}

	// Conversely, a decomposed alphabet does not accept the precomposed rune.
	cDecomp, err := newStringCodec("e\u0301")
	if err != nil {
		t.Fatalf("newStringCodec(decomposed): %v", err)
	}
	out, err = cDecomp.encode("é")
	if out != nil {
		t.Errorf("expected nil output for precomposed form, got %v", out)
	}
	codecRequireOnlySentinel(t, err, ErrSymbolNotInAlphabet)
	if !strings.Contains(err.Error(), "index 0") {
		t.Errorf("precomposed form error %q should report rune index 0", err)
	}

	// Case is significant and never folded.
	c2, err := newStringCodec("aA")
	if err != nil {
		t.Fatal(err)
	}
	lower, err := c2.encode("a")
	if err != nil {
		t.Fatal(err)
	}
	upper, err := c2.encode("A")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(lower, []uint16{0}) {
		t.Fatalf("encode(a) = %v, want [0]", lower)
	}
	if !slices.Equal(upper, []uint16{1}) {
		t.Fatalf("encode(A) = %v, want [1]", upper)
	}

	// Whitespace is not trimmed.
	out, err = c2.encode(" a")
	if out != nil {
		t.Errorf("expected nil output for leading space, got %v", out)
	}
	codecRequireOnlySentinel(t, err, ErrSymbolNotInAlphabet)
	if !strings.Contains(err.Error(), "index 0") {
		t.Errorf("leading space error %q should report rune index 0", err)
	}
}

func TestStringCodec_FullUnicodeAlphabet(t *testing.T) {
	full, runes := codecUnicodeAlphabetOfSize(65536)
	if len(runes) != 65536 {
		t.Fatalf("alphabet has %d runes, want 65536", len(runes))
	}
	if !utf8.ValidString(full) {
		t.Fatal("full unicode alphabet is not valid UTF-8")
	}
	if n := utf8.RuneCountInString(full); n != 65536 {
		t.Fatalf("alphabet rune count = %d, want 65536", n)
	}
	for i, r := range runes {
		if r >= 0xD800 && r <= 0xDFFF {
			t.Fatalf("alphabet[%d] is a surrogate: %U", i, r)
		}
	}
	last := runes[len(runes)-1]
	if last <= 0xFFFF {
		t.Fatalf("last alphabet rune %U is in the BMP; want a rune above the BMP", last)
	}
	fffdIdx := slices.Index(runes, utf8.RuneError)
	if fffdIdx < 0 {
		t.Fatal("full unicode alphabet does not contain U+FFFD")
	}

	c, err := newStringCodec(full)
	if err != nil {
		t.Fatalf("newStringCodec(full): %v", err)
	}
	if got := c.radix(); got != 65536 {
		t.Fatalf("radix() = %d, want 65536", got)
	}
	if len(c.runes) != 65536 || len(c.index) != 65536 {
		t.Fatalf("unexpected sizes: runes=%d index=%d", len(c.runes), len(c.index))
	}

	// Encoding the whole alphabet yields 0..65535.
	nums, err := c.encode(full)
	if err != nil {
		t.Fatalf("encode(full): %v", err)
	}
	if len(nums) != 65536 {
		t.Fatalf("len(nums) = %d, want 65536", len(nums))
	}
	for i, d := range nums {
		if int(d) != i {
			t.Fatalf("encode(full)[%d] = %d, want %d", i, d, i)
		}
	}

	// Decoding 0..65535 yields the full alphabet.
	src := make([]uint16, 65536)
	for i := range src {
		src[i] = uint16(i)
	}
	if got := c.decode(src); got != full {
		t.Fatalf("decode(0..65535) does not match alphabet (got %d bytes, want %d)", len(got), len(full))
	}

	// U+FFFD is an ordinary symbol at its alphabet index.
	fffdNums, err := c.encode(string(utf8.RuneError))
	if err != nil {
		t.Fatalf("encode(U+FFFD): %v", err)
	}
	if len(fffdNums) != 1 || int(fffdNums[0]) != fffdIdx {
		t.Fatalf("encode(U+FFFD) = %v, want [%d]", fffdNums, fffdIdx)
	}
	if got := c.decode([]uint16{uint16(fffdIdx)}); got != string(utf8.RuneError) {
		t.Fatalf("decode(U+FFFD index) = %q, want U+FFFD", got)
	}

	// Sample roundtrip spanning the surrogate gap, U+FFFD, and the BMP boundary.
	sampleIdx := []int{0, 1, 255, fffdIdx, 55263, 55264, 63455, 65535}
	var sb strings.Builder
	for _, i := range sampleIdx {
		sb.WriteRune(runes[i])
	}
	sample := sb.String()
	sampleNums, err := c.encode(sample)
	if err != nil {
		t.Fatalf("encode(sample): %v", err)
	}
	if len(sampleNums) != len(sampleIdx) {
		t.Fatalf("len(sampleNums) = %d, want %d", len(sampleNums), len(sampleIdx))
	}
	for j, i := range sampleIdx {
		if int(sampleNums[j]) != i {
			t.Fatalf("sample encode[%d] = %d, want %d", j, sampleNums[j], i)
		}
	}
	if got := c.decode(sampleNums); got != sample {
		t.Fatalf("sample roundtrip mismatch")
	}
}

func TestStringCodec_EncodeErrors(t *testing.T) {
	t.Run("ascii-alphabet", func(t *testing.T) {
		c, err := newStringCodec("01")
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name       string
			input      string
			want       error
			wantIndex  int
			wantByteAt int // set when the byte offset differs from the rune index
			leaks      []string
		}{
			{"unknown-first", "Z01", ErrSymbolNotInAlphabet, 0, 0, []string{"Z"}},
			{"unknown-middle", "001Z1", ErrSymbolNotInAlphabet, 3, 3, []string{"Z"}},
			{"unknown-nul", "01\x00", ErrSymbolNotInAlphabet, 2, 2, []string{"\x00"}},
			{"fffd-not-in-alphabet", "01\uFFFD", ErrSymbolNotInAlphabet, 2, 2, []string{"\uFFFD"}},
			{"fffd-middle", "0\uFFFD1", ErrSymbolNotInAlphabet, 1, 1, []string{"\uFFFD"}},
			{"invalid-utf8-start", string([]byte{0xff}) + "01", ErrInvalidUTF8, 0, 0, []string{"\xff"}},
			{"invalid-utf8-end", "01" + string([]byte{0xff}) + "0", ErrInvalidUTF8, 2, 2, []string{"\xff"}},
			{"truncated-utf8", "01" + string([]byte{0xE2, 0x82}), ErrInvalidUTF8, 2, 2, []string{"\xe2"}},
			{"overlong-utf8", "01" + string([]byte{0xC0, 0xAF}), ErrInvalidUTF8, 2, 2, []string{"\xc0"}},
			{"continuation-utf8", "01" + string([]byte{0x80}), ErrInvalidUTF8, 2, 2, []string{"\x80"}},
			{"surrogate-encoding", "01" + string([]byte{0xED, 0xA0, 0x80}), ErrInvalidUTF8, 2, 2, []string{"\xed"}},
			{"utf8-beats-earlier-unknown-symbol", "Z\xff", ErrInvalidUTF8, 1, 1, []string{"Z", "\xff"}},
			{"utf8-beats-later-unknown-symbol", "Z0\xff", ErrInvalidUTF8, 2, 2, []string{"Z", "\xff"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				out, err := c.encode(tc.input)
				if out != nil {
					t.Errorf("expected nil output on error, got %v", out)
				}
				codecRequireOnlySentinel(t, err, tc.want)
				msg := err.Error()
				if !strings.Contains(msg, "index "+strconv.Itoa(tc.wantIndex)) {
					t.Errorf("message %q does not report rune index %d", msg, tc.wantIndex)
				}
				if n := strings.Count(msg, "index "); n != 1 {
					t.Errorf("message %q reports %d indices, want 1", msg, n)
				}
				isUTF8 := errors.Is(err, ErrInvalidUTF8)
				if isUTF8 != strings.Contains(msg, "UTF-8") {
					t.Errorf("message %q: UTF-8 mention = %v, want %v", msg, strings.Contains(msg, "UTF-8"), isUTF8)
				}
				for _, leak := range tc.leaks {
					if strings.Contains(msg, leak) {
						t.Errorf("message %q leaks offending symbol %q", msg, leak)
					}
				}
			})
		}
	})

	t.Run("unicode-alphabet-rune-index", func(t *testing.T) {
		c, err := newStringCodec("αβγ")
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name       string
			input      string
			want       error
			wantIndex  int
			wantByteAt int
			leaks      []string
		}{
			{"unknown-after-multibyte", "αβγΩ", ErrSymbolNotInAlphabet, 3, 6, []string{"Ω"}},
			{"unknown-middle", "αΩβ", ErrSymbolNotInAlphabet, 1, 2, []string{"Ω"}},
			{"fffd-not-in-alphabet", "αβ\uFFFD", ErrSymbolNotInAlphabet, 2, 4, []string{"\uFFFD"}},
			{"nul-unknown", "αβ\x00", ErrSymbolNotInAlphabet, 2, 4, []string{"\x00"}},
			{"invalid-utf8-after-multibyte", "αβγ" + string([]byte{0xfe}), ErrInvalidUTF8, 3, 6, []string{"\xfe"}},
			{"invalid-utf8-middle", "α" + string([]byte{0xfe}) + "β", ErrInvalidUTF8, 1, 2, []string{"\xfe"}},
			{"surrogate-encoding-after-multibyte", "αβ" + string([]byte{0xED, 0xA0, 0x80}), ErrInvalidUTF8, 2, 4, []string{"\xed"}},
			{"utf8-beats-earlier-unknown-symbol", "Ωα" + string([]byte{0xff}), ErrInvalidUTF8, 2, 4, []string{"Ω", "\xff"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				out, err := c.encode(tc.input)
				if out != nil {
					t.Errorf("expected nil output on error, got %v", out)
				}
				codecRequireOnlySentinel(t, err, tc.want)
				msg := err.Error()
				if !strings.Contains(msg, "index "+strconv.Itoa(tc.wantIndex)) {
					t.Errorf("message %q does not report rune index %d", msg, tc.wantIndex)
				}
				if tc.wantByteAt != tc.wantIndex && strings.Contains(msg, "index "+strconv.Itoa(tc.wantByteAt)) {
					t.Errorf("message %q reports byte offset %d instead of rune index %d", msg, tc.wantByteAt, tc.wantIndex)
				}
				if n := strings.Count(msg, "index "); n != 1 {
					t.Errorf("message %q reports %d indices, want 1", msg, n)
				}
				isUTF8 := errors.Is(err, ErrInvalidUTF8)
				if isUTF8 != strings.Contains(msg, "UTF-8") {
					t.Errorf("message %q: UTF-8 mention = %v, want %v", msg, strings.Contains(msg, "UTF-8"), isUTF8)
				}
				for _, leak := range tc.leaks {
					if strings.Contains(msg, leak) {
						t.Errorf("message %q leaks offending symbol %q", msg, leak)
					}
				}
			})
		}
	})
}

func TestStringCodec_DecodeOutOfRangeNoPanic(t *testing.T) {
	c, err := newStringCodec("αβγ")
	if err != nil {
		t.Fatal(err)
	}
	src := []uint16{0, 2, 3, 100, 65535}
	// Must not panic; documented defensive behavior maps out-of-range numerals
	// to the ordinal-0 symbol, preserving the rune count.
	out := c.decode(src)
	if n := utf8.RuneCountInString(out); n != len(src) {
		t.Fatalf("decoded rune count = %d, want %d", n, len(src))
	}
	runes := []rune(out)
	if runes[0] != 'α' || runes[1] != 'γ' {
		t.Errorf("valid numerals decoded to %q", string(runes[:2]))
	}
	for _, i := range []int{2, 3, 4} {
		if runes[i] != 'α' {
			t.Errorf("out-of-range numeral at %d decoded to %q, want %q", i, runes[i], 'α')
		}
	}
	if got := c.decode(nil); got != "" {
		t.Errorf("decode(nil) = %q, want empty", got)
	}
	if got := c.decode([]uint16{}); got != "" {
		t.Errorf("decode(empty) = %q, want empty", got)
	}
	if got := c.decode([]uint16{0, 1, 2}); got != "αβγ" {
		t.Errorf("decode(0..2) = %q, want αβγ", got)
	}

	// Same guarantee for an alphabet containing U+FFFD.
	c2, err := newStringCodec("0\uFFFD")
	if err != nil {
		t.Fatal(err)
	}
	out2 := c2.decode([]uint16{0, 1, 2, 65535})
	if out2 != "0\uFFFD00" {
		t.Errorf("decode with out-of-range numerals = %q, want 0\\uFFFD00", out2)
	}
}

func TestStringCodec_InputIsolation(t *testing.T) {
	c, err := newStringCodec("0123456789")
	if err != nil {
		t.Fatal(err)
	}

	in := "0123"
	// encode returns fresh slices that never alias each other.
	n1, err := c.encode(in)
	if err != nil {
		t.Fatal(err)
	}
	n2, err := c.encode(in)
	if err != nil {
		t.Fatal(err)
	}
	n1[0] = 9
	if n2[0] != 0 {
		t.Fatalf("encode outputs alias: n2[0] = %d after mutating n1", n2[0])
	}
	n3, err := c.encode(in)
	if err != nil {
		t.Fatal(err)
	}
	if n3[0] != 0 {
		t.Fatalf("encode output aliases later call: n3[0] = %d", n3[0])
	}

	// decode does not mutate its input and returns a string independent of the
	// input slice's later contents.
	src := []uint16{0, 1, 2}
	srcCopy := append([]uint16(nil), src...)
	s1 := c.decode(src)
	if !slices.Equal(src, srcCopy) {
		t.Fatalf("decode mutated input: %v, want %v", src, srcCopy)
	}
	src[0] = 9
	if s1 != "012" {
		t.Fatalf("decoded string changed after mutating input slice: %q", s1)
	}
	src[0] = 0
	if s2 := c.decode(src); s2 != "012" {
		t.Fatalf("second decode = %q, want 012", s2)
	}
}

func TestStringCodec_Concurrent(t *testing.T) {
	ascii, err := newStringCodec("0123456789")
	if err != nil {
		t.Fatal(err)
	}
	uni, err := newStringCodec("αβγδε")
	if err != nil {
		t.Fatal(err)
	}
	fffd, err := newStringCodec("0\uFFFD")
	if err != nil {
		t.Fatal(err)
	}
	const goroutines = 8
	const iters = 200
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				in := "0123456789"
				nums, err := ascii.encode(in)
				if err != nil {
					t.Errorf("encode: %v", err)
					return
				}
				for j, d := range nums {
					if int(d) != j {
						t.Errorf("encode[%d] = %d, want %d", j, d, j)
						return
					}
				}
				if out := ascii.decode(nums); out != in {
					t.Errorf("roundtrip = %q, want %q", out, in)
					return
				}
				uin := "αβγδεα"
				unums, err := uni.encode(uin)
				if err != nil {
					t.Errorf("unicode encode: %v", err)
					return
				}
				if !slices.Equal(unums, []uint16{0, 1, 2, 3, 4, 0}) {
					t.Errorf("unicode encode = %v", unums)
					return
				}
				if out := uni.decode(unums); out != uin {
					t.Errorf("unicode roundtrip = %q, want %q", out, uin)
					return
				}
				fin := "0\uFFFD0"
				fnums, err := fffd.encode(fin)
				if err != nil {
					t.Errorf("fffd encode: %v", err)
					return
				}
				if !slices.Equal(fnums, []uint16{0, 1, 0}) {
					t.Errorf("fffd encode = %v", fnums)
					return
				}
				if out := fffd.decode(fnums); out != fin {
					t.Errorf("fffd roundtrip = %q, want %q", out, fin)
					return
				}
				// Error paths are also safe under concurrency.
				if _, err := ascii.encode("0Z"); !errors.Is(err, ErrSymbolNotInAlphabet) {
					t.Errorf("encode(0Z) err = %v, want ErrSymbolNotInAlphabet", err)
					return
				}
				if _, err := ascii.encode("0" + string([]byte{0xff})); !errors.Is(err, ErrInvalidUTF8) {
					t.Errorf("encode(invalid UTF-8) err = %v, want ErrInvalidUTF8", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
