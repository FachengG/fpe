package fpe_test

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	fpe "github.com/FachengG/fpe/fpe"
)

// ExampleV3Cipher encrypts and decrypts the NIST SP 800-38G sample 1
// numeral string (radix 10, 10 digits, empty tweak) with the public Cipher
// type.
func ExampleV3Cipher() {
	key := []byte{
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
	}
	c, err := fpe.NewCipher(10, key)
	if err != nil {
		fmt.Println("new cipher:", err)
		return
	}

	plaintext := []uint16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	ciphertext, err := c.Encrypt(plaintext, nil)
	if err != nil {
		fmt.Println("encrypt:", err)
		return
	}
	fmt.Println("ciphertext:", v3ExampleDigitsString(ciphertext))

	decrypted, err := c.Decrypt(ciphertext, nil)
	if err != nil {
		fmt.Println("decrypt:", err)
		return
	}
	fmt.Println("plaintext:", v3ExampleDigitsString(decrypted))
	// Output:
	// ciphertext: 2433477484
	// plaintext: 0123456789
}

// ExampleV3StringCipher encrypts and decrypts a decimal string over the
// digits alphabet. The tweak is provided per call.
func ExampleV3StringCipher() {
	key := []byte("0123456789abcdef")
	c, err := fpe.NewStringCipher(key, "0123456789")
	if err != nil {
		fmt.Println("new cipher:", err)
		return
	}
	tweak := []byte("example-tweak")

	ciphertext, err := c.Encrypt("123456", tweak)
	if err != nil {
		fmt.Println("encrypt:", err)
		return
	}
	fmt.Println("ciphertext:", ciphertext)

	plaintext, err := c.Decrypt(ciphertext, tweak)
	if err != nil {
		fmt.Println("decrypt:", err)
		return
	}
	fmt.Println("plaintext:", plaintext)
	// Output:
	// ciphertext: 215498
	// plaintext: 123456
}

// ExampleV3ByteCipher encrypts and decrypts the minimum-length 3-byte input.
// Byte values including NUL and 0xFF are valid symbols.
func ExampleV3ByteCipher() {
	key := []byte("0123456789abcdef")
	c, err := fpe.NewByteCipher(key)
	if err != nil {
		fmt.Println("new cipher:", err)
		return
	}
	tweak := []byte("example-tweak")

	plaintext := []byte{0x00, 0x01, 0x02}
	ciphertext, err := c.Encrypt(plaintext, tweak)
	if err != nil {
		fmt.Println("encrypt:", err)
		return
	}
	fmt.Println("ciphertext:", hex.EncodeToString(ciphertext))

	decrypted, err := c.Decrypt(ciphertext, tweak)
	if err != nil {
		fmt.Println("decrypt:", err)
		return
	}
	fmt.Println("plaintext:", hex.EncodeToString(decrypted))
	// Output:
	// ciphertext: 295cf4
	// plaintext: 000102
}

// ExampleV3Errors shows how to match errors returned by the package with
// errors.Is. A 5-digit decimal string is below the strict 1,000,000 domain
// floor, and a rune outside the alphabet is rejected as well.
func ExampleV3Errors() {
	key := []byte("0123456789abcdef")
	c, err := fpe.NewStringCipher(key, "0123456789")
	if err != nil {
		fmt.Println("new cipher:", err)
		return
	}

	_, err = c.Encrypt("12345", nil) // 10^5 = 100,000 < 1,000,000
	fmt.Println("domain too small:", errors.Is(err, fpe.ErrDomainTooSmall))

	_, err = c.Encrypt("12x456", nil) // 'x' is not a digit
	fmt.Println("symbol not in alphabet:", errors.Is(err, fpe.ErrSymbolNotInAlphabet))
	// Output:
	// domain too small: true
	// symbol not in alphabet: true
}

func v3ExampleDigitsString(d []uint16) string {
	var b strings.Builder
	for _, v := range d {
		b.WriteByte(byte('0' + v))
	}
	return b.String()
}

// The four test-only marker types below give the ExampleV3* functions a
// package-level identifier to associate with so that go vet's tests analyzer
// accepts the V3-prefixed example names. They are never constructed.
type (
	V3Cipher       struct{}
	V3StringCipher struct{}
	V3ByteCipher   struct{}
	V3Errors       struct{}
)
