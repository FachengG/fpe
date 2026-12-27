package fpe

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	codecMinRunes = 2
	codecMaxRunes = 65536
)

// stringCodec maps runes to numerals and back for StringCipher.
//
// The rune table and lookup map are built once in newStringCodec and never
// mutated afterwards, so a stringCodec is immutable and safe for concurrent
// use. Inputs are never retained or mutated; encode returns a fresh []uint16
// and decode builds a new string.
type stringCodec struct {
	runes []rune          // numeral -> rune; len(runes) is the radix
	index map[rune]uint16 // rune -> numeral
}

// newStringCodec validates and builds a rune alphabet. The d-th rune of
// symbols is the symbol for numeral d (most-significant digit first). symbols
// is decoded with utf8.DecodeRuneInString so invalid UTF-8 is detected
// explicitly. U+FFFD is an ordinary rune; no normalization or case folding is
// applied.
//
// The alphabet must be valid UTF-8 with 2..65536 distinct runes. All errors
// wrap ErrInvalidAlphabet and mention only lengths and indices, never symbol
// bytes.
func newStringCodec(symbols string) (*stringCodec, error) {
	c := &stringCodec{
		index: make(map[rune]uint16),
	}
	for i := 0; i < len(symbols); {
		r, size := utf8.DecodeRuneInString(symbols[i:])
		if r == utf8.RuneError && size == 1 {
			return nil, fmt.Errorf("%w: invalid UTF-8 in alphabet at byte index %d", ErrInvalidAlphabet, i)
		}
		if _, dup := c.index[r]; dup {
			return nil, fmt.Errorf("%w: duplicate rune in alphabet at rune index %d", ErrInvalidAlphabet, len(c.runes))
		}
		if len(c.runes) == codecMaxRunes {
			return nil, fmt.Errorf("%w: alphabet has more than %d runes", ErrInvalidAlphabet, codecMaxRunes)
		}
		c.index[r] = uint16(len(c.runes))
		c.runes = append(c.runes, r)
		i += size
	}
	if len(c.runes) < codecMinRunes {
		return nil, fmt.Errorf("%w: alphabet rune count %d is below minimum %d", ErrInvalidAlphabet, len(c.runes), codecMinRunes)
	}
	return c, nil
}

// radix returns the alphabet size in runes (2..65536).
func (c *stringCodec) radix() int {
	return len(c.runes)
}

// countRunes returns the number of runes in s for API length checks. Invalid
// UTF-8 bytes each count as one rune (utf8.RuneCountInString semantics), so
// length precedence is preserved and length checks run before UTF-8
// validation.
func countRunes(s string) int {
	return utf8.RuneCountInString(s)
}

// encode maps each rune of s to its numeral in the alphabet.
//
// Validation follows the API precedence: the whole string is checked for valid
// UTF-8 first (ErrInvalidUTF8 at the zero-based rune index of the first
// invalid byte), then each rune is checked for membership in the alphabet
// (ErrSymbolNotInAlphabet at the zero-based rune index). On error it returns
// nil and an error wrapping exactly one sentinel. No normalization or case
// folding is applied. On success it returns a fresh []uint16.
func (c *stringCodec) encode(s string) ([]uint16, error) {
	n := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return nil, fmt.Errorf("%w: invalid UTF-8 at rune index %d", ErrInvalidUTF8, n)
		}
		i += size
		n++
	}
	out := make([]uint16, n)
	idx := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		d, ok := c.index[r]
		if !ok {
			return nil, fmt.Errorf("%w: symbol at rune index %d is not in the alphabet", ErrSymbolNotInAlphabet, idx)
		}
		out[idx] = d
		idx++
	}
	return out, nil
}

// decode maps each numeral to its rune and returns the resulting string.
//
// Precondition: every numeral is in [0, radix). The FF1 core guarantees this
// for cipher outputs. Out-of-range numerals do not panic; as a defensive
// measure they decode to the ordinal-0 symbol, preserving the rune count.
func (c *stringCodec) decode(src []uint16) string {
	var b strings.Builder
	for _, d := range src {
		if int(d) < len(c.runes) {
			b.WriteRune(c.runes[d])
		} else {
			b.WriteRune(c.runes[0])
		}
	}
	return b.String()
}
