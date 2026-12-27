package fpe_test

// Benchmarks for the public fpe API. These are informational only; no
// production code is optimized or gated on them.

import (
	"strings"
	"testing"

	fpe "github.com/FachengG/fpe/fpe"
)

// Package-level sinks prevent the compiler from eliminating benchmarked work.
var (
	v3BenchU16   []uint16
	v3BenchStr   string
	v3BenchBytes []byte
	v3BenchCiph  *fpe.Cipher
	v3BenchSCiph *fpe.StringCipher
	v3BenchBCiph *fpe.ByteCipher
)

type v3BenchCase struct {
	name     string
	radix    int
	n        int
	keyLen   int
	tweakLen int
}

func v3CipherCases() []v3BenchCase {
	const min16 = 16
	return []v3BenchCase{
		// Key sizes at the two representative parameters.
		{"Key/AES128/Radix10/Len6", 10, 6, 16, 0},
		{"Key/AES192/Radix10/Len6", 10, 6, 24, 0},
		{"Key/AES256/Radix10/Len6", 10, 6, 32, 0},
		{"Key/AES128/Radix36/Len19", 36, 19, 16, 0},
		{"Key/AES192/Radix36/Len19", 36, 19, 24, 0},
		{"Key/AES256/Radix36/Len19", 36, 19, 32, 0},

		// Radices at their strict minimum lengths (AES-128, empty tweak).
		{"Radix/2/Len20", 2, 20, min16, 0},
		{"Radix/10/Len6", 10, 6, min16, 0},
		{"Radix/36/Len4", 36, 4, min16, 0},
		{"Radix/62/Len4", 62, 4, min16, 0},
		{"Radix/256/Len3", 256, 3, min16, 0},
		{"Radix/65536/Len2", 65536, 2, min16, 0},

		// Longer inputs.
		{"Long/Radix2/Len128", 2, 128, min16, 0},
		{"Long/Radix10/Len64", 10, 64, min16, 0},
		{"Long/Radix36/Len128", 36, 128, min16, 0},
		{"Long/Radix256/Len64", 256, 64, min16, 0},
		{"Long/Radix65536/Len32", 65536, 32, min16, 0},

		// Tweak sizes for radix 10, length 6.
		{"Tweak/Radix10/Len6/Tweak0", 10, 6, min16, 0},
		{"Tweak/Radix10/Len6/Tweak16", 10, 6, min16, 16},
		{"Tweak/Radix10/Len6/Tweak32", 10, 6, min16, 32},
		{"Tweak/Radix10/Len6/Tweak100", 10, 6, min16, 100},
	}
}

func v3RunCipherBench(b *testing.B, decrypt bool) {
	for _, tc := range v3CipherCases() {
		b.Run(tc.name, func(b *testing.B) {
			c, err := fpe.NewCipher(tc.radix, v3Key(tc.keyLen))
			if err != nil {
				b.Fatalf("NewCipher: %v", err)
			}
			pt := v3NewRNG(uint64(tc.radix)*101+uint64(tc.n)*17+uint64(tc.tweakLen)).digits(tc.radix, tc.n)
			tweak := v3Tweak(tc.tweakLen)
			in := pt
			if decrypt {
				in, err = c.Encrypt(pt, tweak)
				if err != nil {
					b.Fatalf("precompute Encrypt: %v", err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if decrypt {
					v3BenchU16, err = c.Decrypt(in, tweak)
				} else {
					v3BenchU16, err = c.Encrypt(in, tweak)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkV3CipherEncrypt(b *testing.B) { v3RunCipherBench(b, false) }
func BenchmarkV3CipherDecrypt(b *testing.B) { v3RunCipherBench(b, true) }

func BenchmarkV3StringCipherEncrypt(b *testing.B) { v3RunStringBench(b, false) }
func BenchmarkV3StringCipherDecrypt(b *testing.B) { v3RunStringBench(b, true) }

func v3RunStringBench(b *testing.B, decrypt bool) {
	const (
		greek  = "αβγδεζηθικ"
		mixed  = "aé中😀bß日🚀αω"
		base36 = "0123456789abcdefghijklmnopqrstuvwxyz"
	)
	cases := []struct {
		name     string
		alpha    string
		n        int
		tweakLen int
	}{
		{"ASCII/Digits/Len6/Tweak0", "0123456789", 6, 0},
		{"ASCII/Digits/Len6/Tweak16", "0123456789", 6, 16},
		{"ASCII/Digits/Len64/Tweak0", "0123456789", 64, 0},
		{"ASCII/Base36/Len4/Tweak0", base36, 4, 0},
		{"ASCII/Base36/Len64/Tweak16", base36, 64, 16},
		{"Unicode/Greek/Len6/Tweak0", greek, 6, 0},
		{"Unicode/Greek/Len6/Tweak16", greek, 6, 16},
		{"Unicode/Greek/Len64/Tweak0", greek, 64, 0},
		{"Unicode/Mixed/Len6/Tweak0", mixed, 6, 0},
		{"Unicode/Mixed/Len16/Tweak16", mixed, 16, 16},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			sc, err := fpe.NewStringCipher(v3Key(16), tc.alpha)
			if err != nil {
				b.Fatalf("NewStringCipher: %v", err)
			}
			runes := []rune(tc.alpha)
			pt := v3MakeString(v3NewRNG(uint64(len(tc.alpha))*31+uint64(tc.n)*13+uint64(tc.tweakLen)), runes, tc.n)
			pt = string(runes[0]) + string([]rune(pt)[1:])
			tweak := v3Tweak(tc.tweakLen)
			in := pt
			if decrypt {
				in, err = sc.Encrypt(pt, tweak)
				if err != nil {
					b.Fatalf("precompute Encrypt: %v", err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if decrypt {
					v3BenchStr, err = sc.Decrypt(in, tweak)
				} else {
					v3BenchStr, err = sc.Encrypt(in, tweak)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkV3ByteCipherEncrypt(b *testing.B) { v3RunByteBench(b, false) }
func BenchmarkV3ByteCipherDecrypt(b *testing.B) { v3RunByteBench(b, true) }

func v3RunByteBench(b *testing.B, decrypt bool) {
	const keyLen = 16
	cases := []struct {
		name     string
		n        int
		tweakLen int
	}{
		{"Len3/Tweak0", 3, 0},
		{"Len3/Tweak16", 3, 16},
		{"Len16/Tweak0", 16, 0},
		{"Len16/Tweak16", 16, 16},
		{"Len64/Tweak0", 64, 0},
		{"Len1024/Tweak0", 1024, 0},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			bc, err := fpe.NewByteCipher(v3Key(keyLen))
			if err != nil {
				b.Fatalf("NewByteCipher: %v", err)
			}
			pt := v3NewRNG(uint64(tc.n)*19 + uint64(tc.tweakLen)*7).bytes(tc.n)
			pt[0] = 0
			tweak := v3Tweak(tc.tweakLen)
			in := pt
			if decrypt {
				in, err = bc.Encrypt(pt, tweak)
				if err != nil {
					b.Fatalf("precompute Encrypt: %v", err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if decrypt {
					v3BenchBytes, err = bc.Decrypt(in, tweak)
				} else {
					v3BenchBytes, err = bc.Encrypt(in, tweak)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkV3NewCipher(b *testing.B) {
	b.Run("NewCipher/AES128/Radix10", func(b *testing.B) {
		key := v3Key(16)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			c, err := fpe.NewCipher(10, key)
			if err != nil {
				b.Fatal(err)
			}
			v3BenchCiph = c
		}
	})
	b.Run("NewCipher/AES192/Radix10", func(b *testing.B) {
		key := v3Key(24)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			c, err := fpe.NewCipher(10, key)
			if err != nil {
				b.Fatal(err)
			}
			v3BenchCiph = c
		}
	})
	b.Run("NewCipher/AES256/Radix10", func(b *testing.B) {
		key := v3Key(32)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			c, err := fpe.NewCipher(10, key)
			if err != nil {
				b.Fatal(err)
			}
			v3BenchCiph = c
		}
	})

	// A 64-rune alphabet of distinct private-use runes for a larger-table
	// construction case.
	unicode64 := func() string {
		var sb strings.Builder
		for i := 0; i < 64; i++ {
			sb.WriteRune(rune(0xE000 + i))
		}
		return sb.String()
	}()

	stringCases := []struct {
		name  string
		alpha string
	}{
		{"ASCII10", "0123456789"},
		{"ASCII36", "0123456789abcdefghijklmnopqrstuvwxyz"},
		{"UnicodeGreek10", "αβγδεζηθικ"},
		{"UnicodeMixed10", "aé中😀bß日🚀αω"},
		{"Unicode64", unicode64},
	}
	for _, tc := range stringCases {
		b.Run("NewStringCipher/"+tc.name, func(b *testing.B) {
			key := v3Key(16)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				sc, err := fpe.NewStringCipher(key, tc.alpha)
				if err != nil {
					b.Fatal(err)
				}
				v3BenchSCiph = sc
			}
		})
	}

	b.Run("NewByteCipher/AES128", func(b *testing.B) {
		key := v3Key(16)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			bc, err := fpe.NewByteCipher(key)
			if err != nil {
				b.Fatal(err)
			}
			v3BenchBCiph = bc
		}
	})
	b.Run("NewByteCipher/AES256", func(b *testing.B) {
		key := v3Key(32)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			bc, err := fpe.NewByteCipher(key)
			if err != nil {
				b.Fatal(err)
			}
			v3BenchBCiph = bc
		}
	})
}
