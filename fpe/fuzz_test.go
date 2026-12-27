package fpe_test

// Native Go fuzz targets for the public fpe API. Inputs are capped to modest
// sizes so fuzzing stays fast; every target asserts that errors wrap exactly
// one expected sentinel, that outputs never alias inputs, and that no input or
// tweak is mutated. Run the seed corpus with a normal `go test`.

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	fpe "github.com/FachengG/fpe/fpe"
)

const (
	v3FuzzMaxKeyBytes       = 64
	v3FuzzMaxTweakBytes     = 4096
	v3FuzzMaxNumSymbols     = 512
	v3FuzzMaxByteLen        = 1024
	v3FuzzMaxAlphaBytes     = 4096
	v3FuzzMaxPTBytes        = 4096
	v3FuzzMaxStringRunes    = 128
	v3FuzzMaxSanitizedAlpha = 64
)

func v3FuzzTruncate(b []byte, max int) []byte {
	if len(b) > max {
		return b[:max]
	}
	return b
}

func v3FuzzKey128() []byte {
	return []byte{
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
	}
}

// v3FuzzEncodeU16 encodes numerals as big-endian byte pairs, the inverse of
// the decoding done in the fuzz targets.
func v3FuzzEncodeU16(vals ...uint16) []byte {
	b := make([]byte, 2*len(vals))
	for i, v := range vals {
		b[2*i] = byte(v >> 8)
		b[2*i+1] = byte(v)
	}
	return b
}

// v3FuzzRequireOneOf asserts err is non-nil, matches one of allowed via
// errors.Is, and matches exactly one package sentinel.
func v3FuzzRequireOneOf(t *testing.T, err error, allowed ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error matching one of %v, got nil", allowed)
	}
	matched := false
	for _, a := range allowed {
		if errors.Is(err, a) {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("error %q does not match any allowed sentinel %v", err, allowed)
	}
	n := 0
	for _, s := range v3Sentinels {
		if errors.Is(err, s) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("error %q matches %d sentinels, want exactly 1", err, n)
	}
}

// v3FuzzPickRadix maps an arbitrary int to an edge-case or valid radix.
// Selectors congruent to 0..7 mod 16 map to fixed invalid or edge radices;
// all other selectors map to an arbitrary radix in [2, 65536].
func v3FuzzPickRadix(sel int) int {
	switch sel % 16 {
	case 0:
		return 0
	case 1:
		return 1
	case 2:
		return -1
	case 3:
		return 65537
	case 4:
		return 65536
	case 5:
		return 2
	case 6:
		return 10
	case 7:
		return 36
	default:
		v := sel / 16
		if v < 0 {
			v = -v
		}
		return int(v%65535) + 2
	}
}

// v3FuzzNumerals decodes big-endian byte pairs into numerals. When mode even
// and radix is valid, numerals are reduced modulo radix so that valid inputs
// occur often; when mode is odd the raw uint16 values are used, exercising
// ErrSymbolOutOfRange for small radices and the full uint16 range for 65536.
func v3FuzzNumerals(in []byte, radix int, mode byte, maxSymbols int) []uint16 {
	if len(in) > 2*maxSymbols {
		in = in[:2*maxSymbols]
	}
	n := len(in) / 2
	out := make([]uint16, n)
	reduce := mode&1 == 0 && radix >= 2 && radix <= 65536
	for i := 0; i < n; i++ {
		d := uint16(in[2*i])<<8 | uint16(in[2*i+1])
		if reduce {
			d = uint16(int(d) % radix)
		}
		out[i] = d
	}
	return out
}

// v3FuzzMinLen returns the strict minimum input length for radix over the
// 1,000,000 domain floor (radix >= 2).
func v3FuzzMinLen(radix int) int {
	p := uint64(1)
	n := 0
	r := uint64(radix)
	for p < 1000000 {
		if p > 1000000/r {
			p = 1000000
		} else {
			p *= r
		}
		n++
	}
	if n < 2 {
		n = 2
	}
	return n
}

// v3FuzzDistinctRunes extracts distinct valid runes from data, in first-seen
// order, up to max. Invalid UTF-8 bytes collapse to U+FFFD, which is a valid
// rune, so the result is always valid UTF-8 when non-empty.
func v3FuzzDistinctRunes(data []byte, max int) []rune {
	s := string(data)
	out := make([]rune, 0, max)
	seen := make(map[rune]struct{}, max)
	for _, r := range s {
		if _, ok := seen[r]; ok {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
		if len(out) == max {
			break
		}
	}
	return out
}

// ------------------------------ Cipher fuzz ---------------------------------

func FuzzV3CipherRoundTrip(f *testing.F) {
	key128 := v3FuzzKey128()
	key192 := v3Key(24)
	key256 := v3Key(32)
	tweak10 := []byte{0x39, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0x30}
	tweak11 := []byte{0x37, 0x37, 0x37, 0x37, 0x70, 0x71, 0x72, 0x73, 0x37, 0x37, 0x37, 0x37}
	digits10 := v3FuzzEncodeU16(0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	digits36 := v3FuzzEncodeU16(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18)

	// NIST samples 1, 2, 3 (key/radix/tweak/plaintext).
	f.Add(6, byte(0), key128, []byte(nil), digits10)
	f.Add(6, byte(0), key128, tweak10, digits10)
	f.Add(7, byte(0), key128, tweak11, digits36)

	// Other AES key sizes on NIST sample 1 plaintext.
	f.Add(6, byte(0), key192, []byte(nil), digits10)
	f.Add(6, byte(0), key256, []byte(nil), digits10)

	// Edge radix/length combinations.
	f.Add(6, byte(0), key128, []byte(nil), make([]byte, 12)) // radix 10 n=6 all-zero
	f.Add(6, byte(1), key128, []byte(nil), v3FuzzEncodeU16(9, 9, 9, 9, 9, 9))
	f.Add(6, byte(0), key128, []byte(nil), v3FuzzEncodeU16(0, 0, 0, 0, 0, 0))
	f.Add(5, byte(0), key128, []byte(nil), v3FuzzEncodeU16(0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1)) // radix 2 n=20
	f.Add(4, byte(1), key128, []byte(nil), v3FuzzEncodeU16(0xffff, 0x0000))                                             // radix 65536 n=2
	f.Add(4, byte(1), key128, v3Tweak(32), v3FuzzEncodeU16(0x0000, 0xffff))
	f.Add(15976, byte(1), key128, []byte(nil), v3FuzzEncodeU16(999, 0)) // radix 1000 n=2
	f.Add(6, byte(0), key128, v3Tweak(256), digits10)                   // large tweak

	// Invalid radices and key sizes.
	f.Add(0, byte(0), key128, []byte(nil), digits10)
	f.Add(1, byte(0), key128, []byte(nil), digits10)
	f.Add(2, byte(0), key128, []byte(nil), digits10)
	f.Add(3, byte(0), key128, []byte(nil), digits10)
	f.Add(6, byte(0), []byte{}, []byte(nil), digits10)
	f.Add(6, byte(0), make([]byte, 15), []byte(nil), digits10)
	f.Add(6, byte(0), make([]byte, 17), []byte(nil), digits10)

	// Invalid numerals and lengths.
	f.Add(6, byte(1), key128, []byte(nil), v3FuzzEncodeU16(0, 10, 1, 2, 3, 4))
	f.Add(6, byte(0), key128, []byte(nil), v3FuzzEncodeU16(1, 2, 3, 4, 5)) // domain too small
	f.Add(6, byte(0), key128, []byte(nil), []byte(nil))
	f.Add(6, byte(0), key128, []byte(nil), v3FuzzEncodeU16(1))

	f.Fuzz(func(t *testing.T, radixSel int, mode byte, keyIn, tweakIn, numIn []byte) {
		radix := v3FuzzPickRadix(radixSel)
		key := v3FuzzTruncate(keyIn, v3FuzzMaxKeyBytes)
		tweak := v3FuzzTruncate(tweakIn, v3FuzzMaxTweakBytes)
		keyOrig := slices.Clone(key)
		tweakOrig := slices.Clone(tweak)
		pt := v3FuzzNumerals(numIn, radix, mode, v3FuzzMaxNumSymbols)
		ptOrig := slices.Clone(pt)

		c, err := fpe.NewCipher(radix, key)
		if !bytes.Equal(key, keyOrig) {
			t.Fatalf("NewCipher mutated key input")
		}
		if err != nil {
			v3FuzzRequireOneOf(t, err, fpe.ErrInvalidKeySize, fpe.ErrInvalidRadix)
			if c != nil {
				t.Fatalf("NewCipher returned non-nil cipher with error")
			}
			return
		}
		if c == nil {
			t.Fatalf("NewCipher returned nil cipher with nil error")
		}
		if radix < 2 || radix > 65536 {
			t.Fatalf("NewCipher accepted invalid radix %d", radix)
		}

		out, err := c.Encrypt(pt, tweak)
		if err != nil {
			v3FuzzRequireOneOf(t, err,
				fpe.ErrInputTooShort, fpe.ErrInputTooLong, fpe.ErrTweakTooLong,
				fpe.ErrSymbolOutOfRange, fpe.ErrDomainTooSmall)
			if out != nil {
				t.Fatalf("Encrypt returned non-nil output %v with error", out)
			}
			if !slices.Equal(pt, ptOrig) || !bytes.Equal(tweak, tweakOrig) {
				t.Fatalf("Encrypt mutated its inputs on error")
			}
			if !bytes.Equal(key, keyOrig) {
				t.Fatalf("Encrypt mutated the key slice")
			}
			dout, derr := c.Decrypt(pt, tweak)
			v3FuzzRequireOneOf(t, derr,
				fpe.ErrInputTooShort, fpe.ErrInputTooLong, fpe.ErrTweakTooLong,
				fpe.ErrSymbolOutOfRange, fpe.ErrDomainTooSmall)
			if dout != nil {
				t.Fatalf("Decrypt returned non-nil output %v with error", dout)
			}
			return
		}

		if len(out) != len(pt) {
			t.Fatalf("Encrypt output length %d, want %d", len(out), len(pt))
		}
		for i, d := range out {
			if int(d) >= radix {
				t.Fatalf("ciphertext[%d]=%d is not < radix %d", i, d, radix)
			}
		}
		if !slices.Equal(pt, ptOrig) || !bytes.Equal(tweak, tweakOrig) {
			t.Fatalf("Encrypt mutated its inputs")
		}
		if !bytes.Equal(key, keyOrig) {
			t.Fatalf("Encrypt mutated the key slice")
		}
		if len(out) > 0 && len(pt) > 0 && &out[0] == &pt[0] {
			t.Fatalf("Encrypt output aliases plaintext")
		}
		outSnap := slices.Clone(out)

		back, err := c.Decrypt(out, tweak)
		if err != nil {
			t.Fatalf("Decrypt(Encrypt(pt)) failed: %v", err)
		}
		if !slices.Equal(out, outSnap) {
			t.Fatalf("Decrypt mutated ciphertext")
		}
		if !slices.Equal(back, ptOrig) {
			t.Fatalf("Decrypt(Encrypt(pt)) = %v, want %v", back, ptOrig)
		}
		if !bytes.Equal(tweak, tweakOrig) {
			t.Fatalf("Decrypt mutated tweak")
		}

		// Decrypt on the original input: validation is identical to Encrypt,
		// so this must succeed, and Encrypt(Decrypt(pt)) == pt.
		dec, err := c.Decrypt(pt, tweak)
		if err != nil {
			t.Fatalf("Decrypt accepted-input failed after Encrypt succeeded: %v", err)
		}
		if len(dec) != len(pt) {
			t.Fatalf("Decrypt output length %d, want %d", len(dec), len(pt))
		}
		for i, d := range dec {
			if int(d) >= radix {
				t.Fatalf("decrypted numeral[%d]=%d is not < radix %d", i, d, radix)
			}
		}
		enc2, err := c.Encrypt(dec, tweak)
		if err != nil {
			t.Fatalf("Encrypt(Decrypt(pt)) failed: %v", err)
		}
		if !slices.Equal(enc2, ptOrig) {
			t.Fatalf("Encrypt(Decrypt(pt)) = %v, want %v", enc2, ptOrig)
		}
	})
}

// --------------------------- StringCipher fuzz ------------------------------

// v3FuzzStringOutputCheck verifies the shape of an Encrypt result and its
// decryption back to wantPT.
func v3FuzzStringOutputCheck(t *testing.T, sc *fpe.StringCipher, wantPT, got string, tweak []byte, alpha string) {
	t.Helper()
	if !utf8.ValidString(got) {
		t.Fatalf("Encrypt output %q is not valid UTF-8", got)
	}
	if utf8.RuneCountInString(got) != utf8.RuneCountInString(wantPT) {
		t.Fatalf("Encrypt output rune count %d, want %d", utf8.RuneCountInString(got), utf8.RuneCountInString(wantPT))
	}
	if !v3AllRunesInAlpha(got, alpha) {
		t.Fatalf("Encrypt output %q contains a rune outside the alphabet", got)
	}
	back, err := sc.Decrypt(got, tweak)
	if err != nil {
		t.Fatalf("Decrypt(Encrypt(pt)) failed: %v", err)
	}
	if back != wantPT {
		t.Fatalf("Decrypt(Encrypt(pt)) = %q, want %q", back, wantPT)
	}
}

// v3FuzzStringAfterEncryptOK performs the shared success-path assertions:
// output shape, Decrypt(Encrypt(pt)) == pt, and Encrypt(Decrypt(pt)) == pt.
func v3FuzzStringAfterEncryptOK(t *testing.T, sc *fpe.StringCipher, pt, out string, tweak, tweakOrig []byte, alpha string) {
	t.Helper()
	if !bytes.Equal(tweak, tweakOrig) {
		t.Fatalf("Encrypt mutated tweak")
	}
	v3FuzzStringOutputCheck(t, sc, pt, out, tweak, alpha)
	dec, err := sc.Decrypt(pt, tweak)
	if err != nil {
		t.Fatalf("Decrypt of input that Encrypt accepted failed: %v", err)
	}
	if !utf8.ValidString(dec) || utf8.RuneCountInString(dec) != utf8.RuneCountInString(pt) || !v3AllRunesInAlpha(dec, alpha) {
		t.Fatalf("Decrypt(pt) returned malformed plaintext %q", dec)
	}
	enc2, err := sc.Encrypt(dec, tweak)
	if err != nil {
		t.Fatalf("Encrypt(Decrypt(pt)) failed: %v", err)
	}
	if enc2 != pt {
		t.Fatalf("Encrypt(Decrypt(pt)) = %q, want %q", enc2, pt)
	}
	if !bytes.Equal(tweak, tweakOrig) {
		t.Fatalf("Decrypt/Encrypt mutated tweak")
	}
}

// v3FuzzStringAny runs Encrypt/Decrypt on an arbitrary string, accepting and
// checking either an error or a successful round-trip.
func v3FuzzStringAny(t *testing.T, sc *fpe.StringCipher, pt string, tweak, tweakOrig []byte, alpha string) {
	t.Helper()
	out, err := sc.Encrypt(pt, tweak)
	if err != nil {
		v3FuzzRequireOneOf(t, err,
			fpe.ErrInputTooShort, fpe.ErrInputTooLong, fpe.ErrTweakTooLong,
			fpe.ErrInvalidUTF8, fpe.ErrSymbolNotInAlphabet, fpe.ErrDomainTooSmall)
		if out != "" {
			t.Fatalf("Encrypt returned non-empty output %q with error", out)
		}
		if !bytes.Equal(tweak, tweakOrig) {
			t.Fatalf("Encrypt mutated tweak on error")
		}
		dout, derr := sc.Decrypt(pt, tweak)
		v3FuzzRequireOneOf(t, derr,
			fpe.ErrInputTooShort, fpe.ErrInputTooLong, fpe.ErrTweakTooLong,
			fpe.ErrInvalidUTF8, fpe.ErrSymbolNotInAlphabet, fpe.ErrDomainTooSmall)
		if dout != "" {
			t.Fatalf("Decrypt returned non-empty output %q with error", dout)
		}
		if !bytes.Equal(tweak, tweakOrig) {
			t.Fatalf("Decrypt mutated tweak on error")
		}
		return
	}
	v3FuzzStringAfterEncryptOK(t, sc, pt, out, tweak, tweakOrig, alpha)
}

// v3FuzzStringStrict runs Encrypt/Decrypt on a string guaranteed to be valid
// over alpha; Encrypt must succeed.
func v3FuzzStringStrict(t *testing.T, sc *fpe.StringCipher, pt string, tweak, tweakOrig []byte, alpha string) {
	t.Helper()
	out, err := sc.Encrypt(pt, tweak)
	if err != nil {
		t.Fatalf("Encrypt of valid string (len %d runes, alphabet %d runes) failed: %v",
			utf8.RuneCountInString(pt), utf8.RuneCountInString(alpha), err)
	}
	v3FuzzStringAfterEncryptOK(t, sc, pt, out, tweak, tweakOrig, alpha)
}

func FuzzV3StringCipher(f *testing.F) {
	key := v3FuzzKey128()
	const (
		greekAlpha = "αβγδεζηθικ"
		mixedAlpha = "aé中😀bß日🚀αω"
		base36     = "0123456789abcdefghijklmnopqrstuvwxyz"
	)
	tweak16 := v3Tweak(16)

	// Valid ASCII and Unicode alphabets with valid inputs.
	f.Add(key, []byte("0123456789"), []byte(nil), "0123456789", byte(0))
	f.Add(key, []byte("0123456789"), tweak16, "123456", byte(0))
	f.Add(key, []byte("0123456789"), tweak16, "000000", byte(0))
	f.Add(key, []byte(greekAlpha), []byte(nil), greekAlpha, byte(0))
	f.Add(key, []byte(mixedAlpha), tweak16, mixedAlpha, byte(0))
	f.Add(key, []byte(base36), []byte(nil), "0123abcd", byte(0))
	f.Add(key, []byte("01"), []byte(nil), strings.Repeat("0", 20), byte(0))
	f.Add(key, []byte("0123456789"), v3Tweak(256), "0123456789", byte(0))

	// Invalid alphabets.
	f.Add(key, []byte("aab"), []byte(nil), "aaaaaa", byte(0))
	f.Add(key, []byte("a"), []byte(nil), "aaaaaa", byte(0))
	f.Add(key, []byte(""), []byte(nil), "aaaaaa", byte(0))
	f.Add(key, []byte{0xff, 'a', 'b'}, []byte(nil), "ababab", byte(0))

	// Invalid inputs.
	f.Add(key, []byte("0123456789"), []byte(nil), "12345", byte(0))     // domain too small
	f.Add(key, []byte("0123456789"), []byte(nil), "12x456", byte(0))    // unknown rune
	f.Add(key, []byte("0123456789"), []byte(nil), "12\xff34", byte(0))  // invalid UTF-8
	f.Add(key, []byte("0123456789"), []byte(nil), "1", byte(0))         // too short
	f.Add(key, []byte("0123456789"), []byte(nil), "", byte(0))          // too short
	f.Add(key, []byte("0123456789"), tweak16, "12345", byte(1))         // raw-only mode
	f.Add(key, []byte{0xff, 0xfe}, []byte(nil), "ababab", byte(0))      // invalid alphabet bytes
	f.Add(key, []byte("0123456789"), v3Tweak(256), "1234\xff", byte(0)) // invalid UTF-8 + large tweak

	// Invalid keys.
	f.Add([]byte{}, []byte("0123456789"), []byte(nil), "0123456789", byte(0))
	f.Add(make([]byte, 15), []byte("0123456789"), []byte(nil), "0123456789", byte(0))
	f.Add(make([]byte, 17), []byte("0123456789"), []byte(nil), "0123456789", byte(0))
	f.Add(v3Key(24), []byte("0123456789"), []byte(nil), "0123456789", byte(0))
	f.Add(v3Key(32), []byte("0123456789"), []byte(nil), "0123456789", byte(0))

	f.Fuzz(func(t *testing.T, keyIn, alphaIn, tweakIn []byte, ptIn string, mode byte) {
		key := v3FuzzTruncate(keyIn, v3FuzzMaxKeyBytes)
		tweak := v3FuzzTruncate(tweakIn, v3FuzzMaxTweakBytes)
		alphaRaw := v3FuzzTruncate(alphaIn, v3FuzzMaxAlphaBytes)
		alpha := string(alphaRaw)
		pt := ptIn
		if len(pt) > v3FuzzMaxPTBytes {
			pt = pt[:v3FuzzMaxPTBytes]
		}
		keyOrig := slices.Clone(key)
		tweakOrig := slices.Clone(tweak)

		sc, err := fpe.NewStringCipher(key, alpha)
		if !bytes.Equal(key, keyOrig) {
			t.Fatalf("NewStringCipher mutated key input")
		}
		if err != nil {
			v3FuzzRequireOneOf(t, err, fpe.ErrInvalidKeySize, fpe.ErrInvalidAlphabet)
			if sc != nil {
				t.Fatalf("NewStringCipher returned non-nil cipher with error")
			}
		} else {
			if sc == nil {
				t.Fatalf("NewStringCipher returned nil cipher with nil error")
			}
			v3FuzzStringAny(t, sc, pt, tweak, tweakOrig, alpha)
		}

		// Sanitized alphabet path: derive a valid, distinct-rune alphabet
		// from alphaIn so the success path is exercised frequently.
		runes := v3FuzzDistinctRunes(alphaRaw, v3FuzzMaxSanitizedAlpha)
		if len(runes) < 2 {
			return
		}
		alpha2 := string(runes)
		sc2, err := fpe.NewStringCipher(key, alpha2)
		if err != nil {
			v3FuzzRequireOneOf(t, err, fpe.ErrInvalidKeySize, fpe.ErrInvalidAlphabet)
			if !errors.Is(err, fpe.ErrInvalidKeySize) {
				t.Fatalf("NewStringCipher with valid %d-rune alphabet and len(key)=%d failed with %v",
					len(runes), len(key), err)
			}
			return
		}
		if len(key) != 16 && len(key) != 24 && len(key) != 32 {
			t.Fatalf("NewStringCipher accepted invalid key length %d", len(key))
		}
		if mode&1 == 0 {
			radix := len(runes)
			minLen := v3FuzzMinLen(radix)
			wantLen := minLen
			if rc := utf8.RuneCountInString(pt); rc > minLen {
				wantLen = rc
			}
			if wantLen > v3FuzzMaxStringRunes {
				wantLen = v3FuzzMaxStringRunes
			}
			var b strings.Builder
			for i := 0; i < wantLen; i++ {
				idx := 0
				if len(pt) > 0 {
					idx = int(pt[i%len(pt)]) % radix
				}
				b.WriteRune(runes[idx])
			}
			v3FuzzStringStrict(t, sc2, b.String(), tweak, tweakOrig, alpha2)
		} else {
			v3FuzzStringAny(t, sc2, pt, tweak, tweakOrig, alpha2)
		}
	})
}

// ---------------------------- ByteCipher fuzz -------------------------------

func FuzzV3ByteCipher(f *testing.F) {
	key128 := v3FuzzKey128()
	seq16 := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	edge := []byte{0x00, 0x00, 0xff, 0x00, 0x01, 0xfe, 0x00, 0x00, 0x00}

	f.Add(key128, []byte(nil), []byte{0x00, 0x01, 0x02})
	f.Add(key128, []byte(nil), []byte{0x00, 0x00, 0x00})
	f.Add(key128, []byte("tweak"), edge)
	f.Add(key128, v3Tweak(16), seq16)
	f.Add(v3Key(24), v3Tweak(32), seq16)
	f.Add(v3Key(32), v3Tweak(256), []byte{0xff, 0xfe, 0x00, 0x01})
	f.Add(key128, []byte(nil), []byte{})
	f.Add(key128, []byte(nil), []byte{0x01})
	f.Add(key128, []byte(nil), []byte{0x01, 0x02}) // domain too small
	f.Add([]byte{}, []byte(nil), edge)
	f.Add(make([]byte, 15), []byte(nil), edge)
	f.Add(make([]byte, 17), []byte(nil), edge)
	f.Add(make([]byte, 31), []byte(nil), edge)
	f.Add(make([]byte, 33), []byte(nil), edge)

	f.Fuzz(func(t *testing.T, keyIn, tweakIn, ptIn []byte) {
		key := v3FuzzTruncate(keyIn, v3FuzzMaxKeyBytes)
		tweak := v3FuzzTruncate(tweakIn, v3FuzzMaxTweakBytes)
		pt := v3FuzzTruncate(ptIn, v3FuzzMaxByteLen)
		keyOrig := slices.Clone(key)
		tweakOrig := slices.Clone(tweak)
		ptOrig := slices.Clone(pt)

		bc, err := fpe.NewByteCipher(key)
		if !bytes.Equal(key, keyOrig) {
			t.Fatalf("NewByteCipher mutated key input")
		}
		if err != nil {
			v3FuzzRequireOneOf(t, err, fpe.ErrInvalidKeySize)
			if bc != nil {
				t.Fatalf("NewByteCipher returned non-nil cipher with error")
			}
			return
		}
		if bc == nil {
			t.Fatalf("NewByteCipher returned nil cipher with nil error")
		}

		out, err := bc.Encrypt(pt, tweak)
		if err != nil {
			v3FuzzRequireOneOf(t, err,
				fpe.ErrInputTooShort, fpe.ErrInputTooLong, fpe.ErrTweakTooLong, fpe.ErrDomainTooSmall)
			if out != nil {
				t.Fatalf("Encrypt returned non-nil output %v with error", out)
			}
			switch len(pt) {
			case 0, 1:
				if !errors.Is(err, fpe.ErrInputTooShort) {
					t.Fatalf("len=%d: got %v, want ErrInputTooShort", len(pt), err)
				}
			case 2:
				if !errors.Is(err, fpe.ErrDomainTooSmall) {
					t.Fatalf("len=2: got %v, want ErrDomainTooSmall", err)
				}
			default:
				t.Fatalf("unexpected Encrypt error for capped %d-byte input and %d-byte tweak: %v",
					len(pt), len(tweak), err)
			}
			if !bytes.Equal(pt, ptOrig) || !bytes.Equal(tweak, tweakOrig) {
				t.Fatalf("Encrypt mutated inputs on error")
			}
			if !bytes.Equal(key, keyOrig) {
				t.Fatalf("Encrypt mutated key on error")
			}
			dout, derr := bc.Decrypt(pt, tweak)
			v3FuzzRequireOneOf(t, derr,
				fpe.ErrInputTooShort, fpe.ErrInputTooLong, fpe.ErrTweakTooLong, fpe.ErrDomainTooSmall)
			if dout != nil {
				t.Fatalf("Decrypt returned non-nil output %v with error", dout)
			}
			return
		}

		if len(pt) < 3 {
			t.Fatalf("Encrypt accepted %d-byte input", len(pt))
		}
		if len(out) != len(pt) {
			t.Fatalf("Encrypt output length %d, want %d", len(out), len(pt))
		}
		if !bytes.Equal(pt, ptOrig) || !bytes.Equal(tweak, tweakOrig) {
			t.Fatalf("Encrypt mutated inputs")
		}
		if !bytes.Equal(key, keyOrig) {
			t.Fatalf("Encrypt mutated key")
		}
		if &out[0] == &pt[0] {
			t.Fatalf("Encrypt output aliases plaintext")
		}
		outSnap := slices.Clone(out)

		back, err := bc.Decrypt(out, tweak)
		if err != nil {
			t.Fatalf("Decrypt(Encrypt(pt)) failed: %v", err)
		}
		if !bytes.Equal(out, outSnap) {
			t.Fatalf("Decrypt mutated ciphertext")
		}
		if !bytes.Equal(back, ptOrig) {
			t.Fatalf("Decrypt(Encrypt(pt)) = %x, want %x", back, ptOrig)
		}
		if !bytes.Equal(tweak, tweakOrig) {
			t.Fatalf("Decrypt mutated tweak")
		}

		dec, err := bc.Decrypt(pt, tweak)
		if err != nil {
			t.Fatalf("Decrypt of input that Encrypt accepted failed: %v", err)
		}
		if len(dec) != len(pt) {
			t.Fatalf("Decrypt output length %d, want %d", len(dec), len(pt))
		}
		enc2, err := bc.Encrypt(dec, tweak)
		if err != nil {
			t.Fatalf("Encrypt(Decrypt(pt)) failed: %v", err)
		}
		if !bytes.Equal(enc2, ptOrig) {
			t.Fatalf("Encrypt(Decrypt(pt)) = %x, want %x", enc2, ptOrig)
		}
	})
}
