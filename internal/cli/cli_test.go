package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	fpe "github.com/FachengG/fpe/fpe"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const (
	// nistKeyHex is the public NIST SP 800-38G Appendix D sample key (AES-128).
	nistKeyHex = "2b7e151628aed2a6abf7158809cf4f3c"
	// digitsAlphabet is the decimal alphabet used throughout the tests.
	digitsAlphabet = "0123456789"
	// secretKeyHex is a recognizable, non-production test key used to check
	// that key material never appears in errors or output.
	secretKeyHex = "deadbeefcafebabe0123456789abcdef"
)

var errBoom = errors.New("boom")

// testKey returns deterministic key bytes for AES-128, AES-192, or AES-256.
func testKey(n int) []byte {
	k := make([]byte, n)
	for i := range k {
		k[i] = byte(0x10 + 7*i)
	}
	return k
}

func testKeyHex(n int) string { return hex.EncodeToString(testKey(n)) }

// largeAlphabet returns n distinct valid runes starting at U+0100, skipping
// surrogates and U+FFFD.
func largeAlphabet(n int) string {
	var b strings.Builder
	b.Grow(n * 2)
	count := 0
	for r := rune(0x100); count < n && r <= utf8.MaxRune; r++ {
		if (r >= 0xD800 && r <= 0xDFFF) || r == utf8.RuneError {
			continue
		}
		b.WriteRune(r)
		count++
	}
	if count != n {
		panic(fmt.Sprintf("test helper: could only build %d of %d runes", count, n))
	}
	return b.String()
}

// runCLIBuild runs the CLI with the given stdin content and BuildInfo.
func runCLIBuild(t *testing.T, info BuildInfo, stdin string, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	err := RunWithBuildInfo(context.Background(), args, strings.NewReader(stdin), &out, &errb, info)
	return out.String(), errb.String(), err
}

func runCLI(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	return runCLIBuild(t, BuildInfo{}, stdin, args...)
}

// writeTestFile writes content to dir/name with an exact permission mode
// (chmod is applied explicitly so the test is independent of umask).
func writeTestFile(t *testing.T, dir, name, content string, perm fs.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), perm); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatalf("chmod %s: %v", p, err)
	}
	return p
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func mustNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("%s exists, want it absent", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Lstat(%s): %v", path, err)
	}
}

// assertDirEntries asserts that dir contains exactly the named entries (and
// therefore no leftover temporary files).
func assertDirEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	wantSet := make(map[string]bool, len(want))
	for _, w := range want {
		wantSet[w] = true
	}
	for _, e := range entries {
		if !wantSet[e.Name()] {
			t.Errorf("unexpected entry %q in %s (leftover temporary file?)", e.Name(), dir)
		}
	}
	for _, w := range want {
		if _, err := os.Lstat(filepath.Join(dir, w)); err != nil {
			t.Errorf("expected entry %q in %s: %v", w, dir, err)
		}
	}
}

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// mustUsage asserts that err is a usage error with the help hint for the
// given command ("" for root).
func mustUsage(t *testing.T, err error, cmd string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected usage error, got nil")
	}
	if !IsUsageError(err) {
		t.Fatalf("error %q is not a usage error", err)
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "fpe: ") {
		t.Errorf("usage error %q does not start with %q", msg, "fpe: ")
	}
	wantHint := "run 'fpe help' for usage"
	if cmd != "" {
		wantHint = "run 'fpe help " + cmd + "' for usage"
	}
	if !strings.Contains(msg, wantHint) {
		t.Errorf("usage error %q does not contain hint %q", msg, wantHint)
	}
}

// mustRuntime asserts that err is a non-usage error matching want (if want is
// non-nil, via errors.Is).
func mustRuntime(t *testing.T, err error, want error) {
	t.Helper()
	if err == nil {
		if want == nil {
			t.Fatalf("expected a non-usage error, got nil")
		}
		t.Fatalf("expected error matching %v, got nil", want)
	}
	if IsUsageError(err) {
		t.Fatalf("error %q was classified as a usage error", err)
	}
	if !strings.HasPrefix(err.Error(), "fpe: ") {
		t.Errorf("runtime error %q does not start with %q", err.Error(), "fpe: ")
	}
	if want != nil && !errors.Is(err, want) {
		t.Fatalf("error %q does not match %v", err, want)
	}
}

func mustContain(t *testing.T, s, sub string) {
	t.Helper()
	if !strings.Contains(s, sub) {
		t.Errorf("%q does not contain %q", s, sub)
	}
}

func mustNotContain(t *testing.T, s, sub string) {
	t.Helper()
	if strings.Contains(s, sub) {
		t.Errorf("%q unexpectedly contains %q", s, sub)
	}
}

// ---------------------------------------------------------------------------
// Help, version, help topics
// ---------------------------------------------------------------------------

func TestRootHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"-help"}, {"help"}} {
		out, errb, err := runCLI(t, "", args...)
		mustOK(t, err)
		if out != rootHelp {
			t.Errorf("%v: stdout mismatch:\ngot:\n%s\nwant:\n%s", args, out, rootHelp)
		}
		if errb != "" {
			t.Errorf("%v: stderr = %q, want empty", args, errb)
		}
	}

	mustContain(t, rootHelp, "fpe - Format-Preserving Encryption (FF1) CLI")
	mustContain(t, rootHelp, "fpe <command> [options]")
	for _, cmd := range []string{"encrypt", "decrypt", "keygen", "version", "help"} {
		mustContain(t, rootHelp, cmd)
	}
	mustContain(t, rootHelp, "fpe keygen --bits 256 --output-file key.hex")
	mustContain(t, rootHelp, "printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789")
	mustContain(t, rootHelp, `Use "fpe <command> --help" for command-specific help.`)
}

func TestCommandHelp(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{"encrypt", cryptHelp("encrypt")},
		{"decrypt", cryptHelp("decrypt")},
		{"keygen", keygenHelp},
		{"version", versionHelp},
		{"help", helpHelp},
	}
	for _, tc := range cases {
		for _, args := range [][]string{{tc.cmd, "--help"}, {tc.cmd, "-h"}, {"help", tc.cmd}} {
			out, errb, err := runCLI(t, "", args...)
			mustOK(t, err)
			if out != tc.want {
				t.Errorf("%v: stdout mismatch:\ngot:\n%s\nwant:\n%s", args, out, tc.want)
			}
			if errb != "" {
				t.Errorf("%v: stderr = %q, want empty", args, errb)
			}
			mustContain(t, out, "Usage:")
		}
	}
	// "fpe help --help" is help about help.
	out, errb, err := runCLI(t, "", "help", "--help")
	mustOK(t, err)
	if out != helpHelp || errb != "" {
		t.Errorf("help --help: out=%q err=%q", out, errb)
	}

	for _, flagName := range []string{"--key-file", "--alphabet", "--alphabet-file", "--tweak-hex", "--input-file", "--output-file", "--force"} {
		mustContain(t, cryptHelp("encrypt"), flagName)
		mustContain(t, cryptHelp("decrypt"), flagName)
	}
	for _, flagName := range []string{"--bits", "--output-file", "--force"} {
		mustContain(t, keygenHelp, flagName)
	}
	mustContain(t, cryptHelp("encrypt"), "--tweak-hex")
	mustContain(t, cryptHelp("encrypt"), "0x")
	mustContain(t, cryptHelp("encrypt"), "trailing newline")
	mustContain(t, cryptHelp("decrypt"), "decrypt")
	mustContain(t, cryptHelp("encrypt"), "64 MiB")
}

func TestVersionOutput(t *testing.T) {
	goLine := fmt.Sprintf("go: %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	info := BuildInfo{Version: "v1.2.3", Commit: "abc123", Built: "2026-01-02T03:04:05Z"}
	want := "fpe version: v1.2.3\ncommit: abc123\nbuilt: 2026-01-02T03:04:05Z\n" + goLine
	for _, args := range [][]string{{"version"}, {"--version"}, {"-version"}} {
		out, errb, err := runCLIBuild(t, info, "", args...)
		mustOK(t, err)
		if out != want {
			t.Errorf("%v: stdout mismatch:\ngot:\n%s\nwant:\n%s", args, out, want)
		}
		if errb != "" {
			t.Errorf("%v: stderr = %q, want empty", args, errb)
		}
	}

	// Zero BuildInfo and Run use the documented development defaults.
	wantDev := "fpe version: dev\ncommit: unknown\nbuilt: unknown\n" + goLine
	out, errb, err := runCLIBuild(t, BuildInfo{}, "", "version")
	mustOK(t, err)
	if out != wantDev || errb != "" {
		t.Errorf("default version output: out=%q err=%q", out, errb)
	}
	var o, e bytes.Buffer
	mustOK(t, Run(context.Background(), []string{"version"}, strings.NewReader(""), &o, &e))
	if o.String() != wantDev || e.Len() != 0 {
		t.Errorf("Run(version): out=%q err=%q", o.String(), e.String())
	}

	// Empty fields normalize individually.
	out, _, err = runCLIBuild(t, BuildInfo{Version: "v9.9.9"}, "", "version")
	mustOK(t, err)
	mustContain(t, out, "fpe version: v9.9.9\ncommit: unknown\nbuilt: unknown\ngo: ")
	out, _, err = runCLIBuild(t, BuildInfo{Commit: "c", Built: "b"}, "", "version")
	mustOK(t, err)
	mustContain(t, out, "fpe version: dev\ncommit: c\nbuilt: b\ngo: ")

	// Version has no other flags or positional arguments.
	out, _, err = runCLI(t, "", "version", "--help")
	mustOK(t, err)
	if out != versionHelp {
		t.Errorf("version --help stdout mismatch")
	}
	_, _, err = runCLI(t, "", "version", "--bogus")
	mustUsage(t, err, "version")
	_, _, err = runCLI(t, "", "version", "extra")
	mustUsage(t, err, "version")
}

// ---------------------------------------------------------------------------
// Usage errors (exit code 2 category)
// ---------------------------------------------------------------------------

func TestUsageErrors(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)
	alphaPath := writeTestFile(t, dir, "alpha.txt", digitsAlphabet, 0o600)
	kp := filepath.Join(dir, "out.hex")

	cases := []struct {
		name string
		args []string
		cmd  string // expected help hint command; "" for root
	}{
		{"no-command", nil, ""},
		{"unknown-command", []string{"encipher"}, ""},
		{"root-unknown-flag", []string{"--bogus"}, ""},
		{"root-help-extra-arg", []string{"--help", "encrypt"}, ""},
		{"root-version-extra-arg", []string{"--version", "extra"}, ""},

		{"encrypt-unknown-flag", []string{"encrypt", "--bogus", "--key-file", keyPath, "--alphabet", digitsAlphabet}, "encrypt"},
		{"decrypt-unknown-flag", []string{"decrypt", "--bogus", "--key-file", keyPath, "--alphabet", digitsAlphabet}, "decrypt"},
		{"encrypt-missing-key-file", []string{"encrypt", "--alphabet", digitsAlphabet}, "encrypt"},
		{"decrypt-missing-key-file", []string{"decrypt", "--alphabet", digitsAlphabet}, "decrypt"},
		{"encrypt-missing-alphabet", []string{"encrypt", "--key-file", keyPath}, "encrypt"},
		{"decrypt-missing-alphabet", []string{"decrypt", "--key-file", keyPath}, "decrypt"},
		{"encrypt-both-alphabets", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--alphabet-file", alphaPath}, "encrypt"},
		{"decrypt-both-alphabets", []string{"decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--alphabet-file", alphaPath}, "decrypt"},
		{"encrypt-empty-key-path", []string{"encrypt", "--key-file=", "--alphabet", digitsAlphabet}, "encrypt"},
		{"encrypt-empty-alphabet-file-path", []string{"encrypt", "--key-file", keyPath, "--alphabet-file="}, "encrypt"},
		{"encrypt-empty-input-path", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--input-file="}, "encrypt"},
		{"encrypt-empty-output-path", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--output-file="}, "encrypt"},
		{"encrypt-tweak-odd", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--tweak-hex", "abc"}, "encrypt"},
		{"encrypt-tweak-odd-long", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--tweak-hex", "0"}, "encrypt"},
		{"encrypt-tweak-nonhex", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--tweak-hex", "zz"}, "encrypt"},
		{"encrypt-tweak-0x-prefix", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--tweak-hex", "0x00"}, "encrypt"},
		{"encrypt-tweak-space", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--tweak-hex", "00 11"}, "encrypt"},
		{"encrypt-tweak-nonascii", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--tweak-hex", "é"}, "encrypt"},
		{"decrypt-tweak-odd", []string{"decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--tweak-hex", "f"}, "decrypt"},
		{"encrypt-extra-positional", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "123456"}, "encrypt"},
		{"decrypt-extra-positional", []string{"decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "123456"}, "decrypt"},
		{"encrypt-flags-after-positional", []string{"encrypt", "123456", "--key-file", keyPath, "--alphabet", digitsAlphabet}, "encrypt"},
		{"encrypt-key-file-missing-value", []string{"encrypt", "--key-file"}, "encrypt"},
		{"encrypt-flag-bad-syntax", []string{"encrypt", "---force", "--key-file", keyPath, "--alphabet", digitsAlphabet}, "encrypt"},
		{"encrypt-bool-bad-value", []string{"encrypt", "--force=maybe", "--key-file", keyPath, "--alphabet", digitsAlphabet}, "encrypt"},
		{"encrypt-duplicate-key-file", []string{"encrypt", "--key-file", keyPath, "--key-file", keyPath, "--alphabet", digitsAlphabet}, "encrypt"},
		{"encrypt-duplicate-alphabet", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--alphabet", digitsAlphabet}, "encrypt"},

		{"keygen-unknown-flag", []string{"keygen", "--bogus", "--bits", "128", "--output-file", kp}, "keygen"},
		{"keygen-missing-bits", []string{"keygen", "--output-file", kp}, "keygen"},
		{"keygen-missing-output-file", []string{"keygen", "--bits", "128"}, "keygen"},
		{"keygen-invalid-bits-0", []string{"keygen", "--bits", "0", "--output-file", kp}, "keygen"},
		{"keygen-invalid-bits-64", []string{"keygen", "--bits", "64", "--output-file", kp}, "keygen"},
		{"keygen-invalid-bits-512", []string{"keygen", "--bits", "512", "--output-file", kp}, "keygen"},
		{"keygen-invalid-bits-abc", []string{"keygen", "--bits", "abc", "--output-file", kp}, "keygen"},
		{"keygen-invalid-bits-empty", []string{"keygen", "--bits=", "--output-file", kp}, "keygen"},
		{"keygen-invalid-bits-leading-zero", []string{"keygen", "--bits", "0128", "--output-file", kp}, "keygen"},
		{"keygen-invalid-bits-plus", []string{"keygen", "--bits", "+128", "--output-file", kp}, "keygen"},
		{"keygen-empty-output-file", []string{"keygen", "--bits", "128", "--output-file="}, "keygen"},
		{"keygen-extra-positional", []string{"keygen", "--bits", "128", "--output-file", kp, "extra"}, "keygen"},
		{"keygen-flags-after-positional", []string{"keygen", "extra", "--bits", "128", "--output-file", kp}, "keygen"},
		{"keygen-missing-value", []string{"keygen", "--bits"}, "keygen"},
		{"keygen-duplicate-bits", []string{"keygen", "--bits", "128", "--bits", "256", "--output-file", kp}, "keygen"},

		{"version-unknown-flag", []string{"version", "--bogus"}, "version"},
		{"version-extra-positional", []string{"version", "extra"}, "version"},

		{"help-unknown-topic", []string{"help", "bogus"}, "help"},
		{"help-unknown-flag-topic", []string{"help", "--bogus"}, "help"},
		{"help-too-many-args", []string{"help", "encrypt", "decrypt"}, "help"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, errb, err := runCLI(t, "123456", tc.args...)
			mustUsage(t, err, tc.cmd)
			if out != "" {
				t.Errorf("stdout = %q, want empty on usage error", out)
			}
			if errb != "" {
				t.Errorf("stderr = %q, want empty on usage error (Run does not print errors)", errb)
			}
		})
	}
	mustNotExist(t, kp)
}

func TestFlagForms(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)

	want, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
	mustOK(t, err)
	if errb != "" {
		t.Fatalf("unexpected stderr %q", errb)
	}

	// --flag=value form.
	out, errb, err := runCLI(t, "123456", "encrypt", "--key-file="+keyPath, "--alphabet="+digitsAlphabet)
	mustOK(t, err)
	if out != want || errb != "" {
		t.Errorf("--flag=value: out=%q err=%q, want %q", out, errb, want)
	}

	// Single-dash form (accepted by Go's flag package).
	out, errb, err = runCLI(t, "123456", "encrypt", "-key-file", keyPath, "-alphabet", digitsAlphabet)
	mustOK(t, err)
	if out != want || errb != "" {
		t.Errorf("single-dash flags: out=%q err=%q, want %q", out, errb, want)
	}

	// keygen with = forms.
	kp := filepath.Join(dir, "k.hex")
	out, errb, err = runCLI(t, "", "keygen", "--bits=192", "--output-file="+kp)
	mustOK(t, err)
	if errb != "" {
		t.Errorf("keygen stderr = %q", errb)
	}
	mustContain(t, out, "Generated AES-192 key.\nKey file: "+kp+"\n")
}

// ---------------------------------------------------------------------------
// Encrypt / decrypt behavior
// ---------------------------------------------------------------------------

func TestNISTSample(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", nistKeyHex+"\n", 0o600)

	out, errb, err := runCLI(t, "0123456789", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
	mustOK(t, err)
	if out != "2433477484" || errb != "" {
		t.Fatalf("encrypt sample: out=%q err=%q, want ciphertext 2433477484", out, errb)
	}
	back, errb, err := runCLI(t, "2433477484", "decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
	mustOK(t, err)
	if back != "0123456789" || errb != "" {
		t.Fatalf("decrypt sample: out=%q err=%q, want 0123456789", back, errb)
	}

	// After the first failure stdout must stay untouched; also check that a
	// second successful encryption is deterministic across invocations.
	out2, _, err := runCLI(t, "0123456789", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
	mustOK(t, err)
	if out2 != out {
		t.Errorf("encryption is not deterministic: %q vs %q", out2, out)
	}
}

func TestRoundTripAlphabetsAndTweaks(t *testing.T) {
	dir := t.TempDir()
	// AES-192 key file to exercise a non-default key length too.
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(24)+"\r\n", 0o600)
	key := testKey(24)

	alphabets := []struct {
		name     string
		alphabet string
		input    string
	}{
		{"digits", digitsAlphabet, "1234567890"},
		{"digits-leading-zeros", digitsAlphabet, "000123"},
		{"base36", "0123456789abcdefghijklmnopqrstuvwxyz", "hello"},
		{"greek", "αβγδεζηθικ", "αβγδεζ"},
		{"multibyte-mixed", "é中😀ß日🚀αωλЖ", "😀é中🚀ß日"},
		{"binary-min-domain", "01", strings.Repeat("01", 10)},
	}
	tweaks := []struct {
		name  string
		set   bool
		flag  string
		bytes []byte
	}{
		{"default-empty", false, "", nil},
		{"explicit-empty", true, "", []byte{}},
		{"nonempty", true, "00ff10ab", []byte{0x00, 0xff, 0x10, 0xab}},
		{"uppercase-hex", true, "DEADBEEF", []byte{0xde, 0xad, 0xbe, 0xef}},
	}

	for _, a := range alphabets {
		for _, tw := range tweaks {
			t.Run(a.name+"/"+tw.name, func(t *testing.T) {
				c, err := fpe.NewStringCipher(key, a.alphabet)
				mustOK(t, err)
				wantCT, err := c.Encrypt(a.input, tw.bytes)
				mustOK(t, err)

				encArgs := []string{"encrypt", "--key-file", keyPath, "--alphabet", a.alphabet}
				if tw.set {
					encArgs = append(encArgs, "--tweak-hex", tw.flag)
				}
				out, errb, err := runCLI(t, a.input, encArgs...)
				mustOK(t, err)
				if errb != "" {
					t.Fatalf("stderr = %q, want empty", errb)
				}
				if out != wantCT {
					t.Fatalf("encrypt = %q, want library ciphertext %q", out, wantCT)
				}
				if got, want := utf8.RuneCountInString(out), utf8.RuneCountInString(a.input); got != want {
					t.Errorf("ciphertext rune count = %d, want %d", got, want)
				}

				decArgs := []string{"decrypt", "--key-file", keyPath, "--alphabet", a.alphabet}
				if tw.set {
					decArgs = append(decArgs, "--tweak-hex", tw.flag)
				}
				back, errb, err := runCLI(t, out, decArgs...)
				mustOK(t, err)
				if errb != "" {
					t.Fatalf("decrypt stderr = %q, want empty", errb)
				}
				if back != a.input {
					t.Fatalf("decrypt = %q, want %q", back, a.input)
				}
			})
		}
	}
}

func TestTweakSemantics(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)
	base := []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet}

	ctDefault, errb, err := runCLI(t, "123456", base...)
	mustOK(t, err)
	if errb != "" {
		t.Fatalf("stderr = %q", errb)
	}
	ctEmpty, _, err := runCLI(t, "123456", append(append([]string{}, base...), "--tweak-hex", "")...)
	mustOK(t, err)
	if ctEmpty != ctDefault {
		t.Errorf("--tweak-hex \"\" changed the ciphertext: %q vs %q", ctEmpty, ctDefault)
	}
	ctA, _, err := runCLI(t, "123456", append(append([]string{}, base...), "--tweak-hex", "00ff10")...)
	mustOK(t, err)
	ctB, _, err := runCLI(t, "123456", append(append([]string{}, base...), "--tweak-hex", "00ff11")...)
	mustOK(t, err)
	if ctA == ctDefault {
		t.Error("non-empty tweak produced the same ciphertext as empty tweak")
	}
	if ctA == ctB {
		t.Error("different tweaks produced the same ciphertext")
	}

	// Decryption with the matching tweak recovers the plaintext.
	decryptArgs := func(tweak string) []string {
		return []string{"decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--tweak-hex", tweak}
	}
	back, _, err := runCLI(t, ctA, decryptArgs("00ff10")...)
	mustOK(t, err)
	if back != "123456" {
		t.Errorf("decrypt with matching tweak = %q, want 123456", back)
	}

	// Decryption with a wrong tweak succeeds (FF1 is unauthenticated) but
	// yields the library's wrong-tweak plaintext, not the original.
	c, err := fpe.NewStringCipher(testKey(16), digitsAlphabet)
	mustOK(t, err)
	wantWrong, err := c.Decrypt(ctA, []byte{0x00, 0xff, 0x11})
	mustOK(t, err)
	wrong, errb, err := runCLI(t, ctA, decryptArgs("00ff11")...)
	mustOK(t, err)
	if errb != "" {
		t.Fatalf("stderr = %q", errb)
	}
	if wrong != wantWrong {
		t.Errorf("wrong-tweak decrypt = %q, want library result %q", wrong, wantWrong)
	}
	if wrong == "123456" {
		t.Error("wrong-tweak decrypt unexpectedly recovered the plaintext")
	}
}

func TestCryptValidationErrors(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(32)+"\n", 0o600)

	cases := []struct {
		name     string
		cmd      string
		alphabet string
		input    string
		want     error
	}{
		{"encrypt-trailing-newline", "encrypt", digitsAlphabet, "123456\n", fpe.ErrSymbolNotInAlphabet},
		{"encrypt-leading-space", "encrypt", digitsAlphabet, " 123456", fpe.ErrSymbolNotInAlphabet},
		{"encrypt-trailing-space", "encrypt", digitsAlphabet, "123456 ", fpe.ErrSymbolNotInAlphabet},
		{"encrypt-letter", "encrypt", digitsAlphabet, "12345a", fpe.ErrSymbolNotInAlphabet},
		{"encrypt-snowman", "encrypt", digitsAlphabet, "12345☃", fpe.ErrSymbolNotInAlphabet},
		{"decrypt-letter", "decrypt", digitsAlphabet, "12345a", fpe.ErrSymbolNotInAlphabet},
		{"decrypt-snowman", "decrypt", digitsAlphabet, "12345☃", fpe.ErrSymbolNotInAlphabet},
		{"encrypt-domain-5-digits", "encrypt", digitsAlphabet, "12345", fpe.ErrDomainTooSmall},
		{"decrypt-domain-5-digits", "decrypt", digitsAlphabet, "12345", fpe.ErrDomainTooSmall},
		{"encrypt-binary-19", "encrypt", "01", strings.Repeat("01", 9) + "0", fpe.ErrDomainTooSmall},
		{"encrypt-empty-input", "encrypt", digitsAlphabet, "", fpe.ErrInputTooShort},
		{"encrypt-one-rune", "encrypt", digitsAlphabet, "1", fpe.ErrInputTooShort},
		{"decrypt-one-rune", "decrypt", digitsAlphabet, "1", fpe.ErrInputTooShort},
		{"encrypt-invalid-utf8-len6", "encrypt", digitsAlphabet, "\xff\xff\xff\xff\xff\xff", fpe.ErrInvalidUTF8},
		{"decrypt-invalid-utf8-tail", "decrypt", digitsAlphabet, "12345\xff", fpe.ErrInvalidUTF8},
		{"encrypt-invalid-utf8-before-membership", "encrypt", digitsAlphabet, "12a4\xff6", fpe.ErrInvalidUTF8},
		{"encrypt-case-sensitive", "encrypt", "abcdef", "ABCdef", fpe.ErrSymbolNotInAlphabet},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, errb, err := runCLI(t, tc.input, tc.cmd, "--key-file", keyPath, "--alphabet", tc.alphabet)
			mustRuntime(t, err, tc.want)
			if out != "" {
				t.Errorf("stdout = %q, want empty on error", out)
			}
			if errb != "" {
				t.Errorf("stderr = %q, want empty", errb)
			}
			msg := err.Error()
			if !strings.HasPrefix(msg, "fpe: "+tc.cmd+": ") {
				t.Errorf("error %q lacks %q prefix", msg, "fpe: "+tc.cmd+": ")
			}
			// No plaintext or input symbols in the error (library errors
			// report only lengths, indices, and limits).
			for _, marker := range []string{"123456", "12345", "☃", "12345a"} {
				mustNotContain(t, msg, marker)
			}
		})
	}

	// Radix-2 domain boundary: 20 runes succeed and round-trip.
	in20 := strings.Repeat("01", 10)
	ct, errb, err := runCLI(t, in20, "encrypt", "--key-file", keyPath, "--alphabet", "01")
	mustOK(t, err)
	if errb != "" {
		t.Fatalf("stderr = %q", errb)
	}
	back, _, err := runCLI(t, ct, "decrypt", "--key-file", keyPath, "--alphabet", "01")
	mustOK(t, err)
	if back != in20 {
		t.Errorf("binary round-trip = %q, want %q", back, in20)
	}

	// Leading zeros are preserved through encrypt/decrypt.
	ct, _, err = runCLI(t, "000123", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
	mustOK(t, err)
	back, _, err = runCLI(t, ct, "decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
	mustOK(t, err)
	if back != "000123" {
		t.Errorf("leading-zero round-trip = %q, want 000123", back)
	}
}

func TestAlphabetErrors(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)

	alphabets := []struct {
		name     string
		alphabet string
	}{
		{"empty-flag-value", ""},
		{"single-rune", "0"},
		{"single-unicode-rune", "α"},
		{"duplicate-ascii", "0123456780"},
		{"duplicate-unicode", "αβγδεζηθικα"},
		{"invalid-utf8", "0123456789\xff"},
		{"invalid-utf8-truncated", "0123456789\xc3"},
		{"too-many-runes-65537", largeAlphabet(65537)},
	}
	for _, tc := range alphabets {
		for _, cmd := range []string{"encrypt", "decrypt"} {
			t.Run(cmd+"/"+tc.name, func(t *testing.T) {
				out, errb, err := runCLI(t, "123456", cmd, "--key-file", keyPath, "--alphabet", tc.alphabet)
				mustRuntime(t, err, fpe.ErrInvalidAlphabet)
				if out != "" || errb != "" {
					t.Errorf("out=%q err=%q, want both empty", out, errb)
				}
				if !strings.HasPrefix(err.Error(), "fpe: "+cmd+": ") {
					t.Errorf("error %q lacks %q prefix", err.Error(), "fpe: "+cmd+": ")
				}
				// Alphabet material is not echoed by the library.
				if tc.alphabet != "" {
					mustNotContain(t, err.Error(), tc.alphabet)
				}
			})
		}
	}

	// A 65536-rune alphabet is accepted (radix 65536; 2 runes suffice).
	alpha := largeAlphabet(65536)
	in := string([]rune(alpha)[0:1]) + string([]rune(alpha)[65535:65536])
	ct, _, err := runCLI(t, in, "encrypt", "--key-file", keyPath, "--alphabet", alpha)
	mustOK(t, err)
	if utf8.RuneCountInString(ct) != 2 {
		t.Errorf("ciphertext rune count = %d, want 2", utf8.RuneCountInString(ct))
	}
	back, _, err := runCLI(t, ct, "decrypt", "--key-file", keyPath, "--alphabet", alpha)
	mustOK(t, err)
	if back != in {
		t.Errorf("65536-rune alphabet round-trip mismatch")
	}
}

func TestAlphabetFile(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)
	key := testKey(16)

	t.Run("exact-content", func(t *testing.T) {
		alphaPath := writeTestFile(t, dir, "digits.txt", digitsAlphabet, 0o600)
		c, err := fpe.NewStringCipher(key, digitsAlphabet)
		mustOK(t, err)
		wantCT, err := c.Encrypt("123456", nil)
		mustOK(t, err)

		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet-file", alphaPath)
		mustOK(t, err)
		if out != wantCT || errb != "" {
			t.Fatalf("out=%q err=%q, want %q", out, errb, wantCT)
		}
		back, _, err := runCLI(t, out, "decrypt", "--key-file", keyPath, "--alphabet-file", alphaPath)
		mustOK(t, err)
		if back != "123456" {
			t.Errorf("decrypt = %q, want 123456", back)
		}
	})

	t.Run("trailing-newline-is-a-symbol", func(t *testing.T) {
		alphaNoNL := writeTestFile(t, dir, "digits-no-nl.txt", digitsAlphabet, 0o600)
		alphaNL := writeTestFile(t, dir, "digits-nl.txt", digitsAlphabet+"\n", 0o600)
		cNL, err := fpe.NewStringCipher(key, digitsAlphabet+"\n")
		mustOK(t, err)
		cPlain, err := fpe.NewStringCipher(key, digitsAlphabet)
		mustOK(t, err)

		wantNL, err := cNL.Encrypt("123456", nil)
		mustOK(t, err)
		wantPlain, err := cPlain.Encrypt("123456", nil)
		mustOK(t, err)
		if wantNL == wantPlain {
			t.Fatal("test setup: newline did not change the alphabet")
		}
		gotNL, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet-file", alphaNL)
		mustOK(t, err)
		if gotNL != wantNL || errb != "" {
			t.Fatalf("with trailing newline: out=%q err=%q, want %q", gotNL, errb, wantNL)
		}
		gotPlain, _, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet-file", alphaNoNL)
		mustOK(t, err)
		if gotPlain != wantPlain {
			t.Fatalf("without trailing newline: out=%q, want %q", gotPlain, wantPlain)
		}

		// The trailing newline really is an accepted symbol: a 6-rune input
		// ending in a newline succeeds with the newline-terminated alphabet...
		inWithNL := "12345\n"
		wantInWithNL, err := cNL.Encrypt(inWithNL, nil)
		mustOK(t, err)
		got, _, err := runCLI(t, inWithNL, "encrypt", "--key-file", keyPath, "--alphabet-file", alphaNL)
		mustOK(t, err)
		if got != wantInWithNL {
			t.Errorf("newline-containing input: out=%q, want %q", got, wantInWithNL)
		}
		back, _, err := runCLI(t, got, "decrypt", "--key-file", keyPath, "--alphabet-file", alphaNL)
		mustOK(t, err)
		if back != inWithNL {
			t.Errorf("newline-containing round-trip = %q, want %q", back, inWithNL)
		}
		// ...while the file without a trailing newline rejects it.
		out, errb, err := runCLI(t, inWithNL, "encrypt", "--key-file", keyPath, "--alphabet-file", alphaNoNL)
		mustRuntime(t, err, fpe.ErrSymbolNotInAlphabet)
		if out != "" || errb != "" {
			t.Errorf("out=%q err=%q, want both empty", out, errb)
		}
	})

	t.Run("unicode-content", func(t *testing.T) {
		alpha := "αβγδεζηθικ"
		alphaPath := writeTestFile(t, dir, "greek.txt", alpha, 0o600)
		c, err := fpe.NewStringCipher(key, alpha)
		mustOK(t, err)
		wantCT, err := c.Encrypt("αβγδεζ", nil)
		mustOK(t, err)
		out, errb, err := runCLI(t, "αβγδεζ", "encrypt", "--key-file", keyPath, "--alphabet-file", alphaPath)
		mustOK(t, err)
		if out != wantCT || errb != "" {
			t.Fatalf("out=%q err=%q, want %q", out, errb, wantCT)
		}
		back, _, err := runCLI(t, out, "decrypt", "--key-file", keyPath, "--alphabet-file", alphaPath)
		mustOK(t, err)
		if back != "αβγδεζ" {
			t.Errorf("decrypt = %q, want αβγδεζ", back)
		}
	})

	t.Run("empty-file-invalid-alphabet", func(t *testing.T) {
		emptyPath := writeTestFile(t, dir, "empty.txt", "", 0o600)
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet-file", emptyPath)
		mustRuntime(t, err, fpe.ErrInvalidAlphabet)
		if out != "" || errb != "" {
			t.Errorf("out=%q err=%q, want both empty", out, errb)
		}
	})

	t.Run("duplicate-in-file", func(t *testing.T) {
		dupPath := writeTestFile(t, dir, "dup.txt", "0123456780", 0o600)
		_, _, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet-file", dupPath)
		mustRuntime(t, err, fpe.ErrInvalidAlphabet)
	})

	t.Run("missing-file", func(t *testing.T) {
		missing := filepath.Join(dir, "no-such-alphabet.txt")
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet-file", missing)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "alphabet file")
		if out != "" || errb != "" {
			t.Errorf("out=%q err=%q, want both empty", out, errb)
		}
	})

	t.Run("directory", func(t *testing.T) {
		_, _, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet-file", dir)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "directory")
	})

	t.Run("too-large", func(t *testing.T) {
		bigPath := writeTestFile(t, dir, "big-alphabet.txt", strings.Repeat("a", maxAlphabetFileBytes+1), 0o600)
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet-file", bigPath)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "maximum size")
		if out != "" || errb != "" {
			t.Errorf("out=%q err=%q, want both empty", out, errb)
		}
	})
}

// ---------------------------------------------------------------------------
// Key files
// ---------------------------------------------------------------------------

func TestKeyFileFormats(t *testing.T) {
	for _, bits := range []int{128, 192, 256} {
		keyBytes := bits / 8
		hexKey := testKeyHex(keyBytes)
		c, err := fpe.NewStringCipher(testKey(keyBytes), digitsAlphabet)
		mustOK(t, err)
		wantCT, err := c.Encrypt("123456", nil)
		mustOK(t, err)

		variants := []struct {
			name    string
			content string
		}{
			{"bare", hexKey},
			{"lf", hexKey + "\n"},
			{"crlf", hexKey + "\r\n"},
			{"upper-bare", strings.ToUpper(hexKey)},
			{"upper-lf", strings.ToUpper(hexKey) + "\n"},
			{"upper-crlf", strings.ToUpper(hexKey) + "\r\n"},
			{"mixed-case", mixedCaseHex(hexKey) + "\n"},
		}
		for _, v := range variants {
			t.Run(fmt.Sprintf("aes-%d/%s", bits, v.name), func(t *testing.T) {
				dir := t.TempDir()
				keyPath := writeTestFile(t, dir, "key.hex", v.content, 0o600)
				out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
				mustOK(t, err)
				if out != wantCT {
					t.Errorf("encrypt = %q, want %q", out, wantCT)
				}
				if errb != "" {
					t.Errorf("stderr = %q, want empty for 0600 key file", errb)
				}
				back, _, err := runCLI(t, out, "decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
				mustOK(t, err)
				if back != "123456" {
					t.Errorf("decrypt = %q, want 123456", back)
				}
			})
		}
	}
}

// mixedCaseHex returns a hex string with alternating letter case (digits are
// unchanged).
func mixedCaseHex(s string) string {
	b := []byte(s)
	for i := range b {
		if i%2 == 0 && b[i] >= 'a' && b[i] <= 'f' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}

func TestKeyFileInvalid(t *testing.T) {
	// secretKeyHex is 32 hex characters (AES-128) with recognizable content.
	s := secretKeyHex
	invalid := []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"newline-only", "\n"},
		{"crlf-only", "\r\n"},
		{"single-char", "a"},
		{"short-16", s[:16]},
		{"short-30", s[:30]},
		{"short-30-lf", s[:30] + "\n"},
		{"odd-31", s[:31]},
		{"odd-31-lf", s[:31] + "\n"},
		{"odd-33", s + "a"},
		{"odd-33-lf", s + "a\n"},
		{"len-34", s + "ab"},
		{"len-40", s + s[:8]},
		{"len-47", s + s[:15]},
		{"len-49", s + s[:17]},
		{"len-56", s + s[:24]},
		{"len-63", s + s[:31]},
		{"len-66", s + s + "ab"},
		{"nonhex-first", "z" + s[1:]},
		{"nonhex-first-upper", "G" + s[1:]},
		{"nonhex-last", s[:31] + "z"},
		{"nonhex-middle", s[:10] + "-" + s[11:]},
		{"nonhex-in-64", s + s[:31] + "g"},
		{"0x-prefix", "0x" + s[:30]},
		{"0x-prefix-over-length", "0x" + s},
		{"leading-space", " " + s},
		{"trailing-space", s + " "},
		{"trailing-space-lf", s + " \n"},
		{"trailing-tab", s + "\t"},
		{"trailing-tab-lf", s + "\t\n"},
		{"leading-tab", "\t" + s},
		{"leading-newline", "\n" + s},
		{"embedded-space", s[:8] + " " + s[9:]},
		{"embedded-newline", s[:16] + "\n" + s[16:]},
		{"blank-line-after", s + "\n\n"},
		{"blank-line-before", "\n" + s + "\n"},
		{"crlf-plus-lf", s + "\r\n\n"},
		{"crlf-plus-crlf", s + "\r\n\r\n"},
		{"cr-only", s + "\r"},
		{"lf-then-cr", s + "\n\r"},
		{"cr-only-inside", s[:16] + "\r" + s[16:]},
		{"two-keys", s + "\n" + s},
		{"two-keys-lf", s + "\n" + s + "\n"},
		{"hex-nonascii", s[:10] + "é" + s[11:]},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			keyPath := writeTestFile(t, dir, "key.hex", tc.content, 0o600)
			out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
			mustRuntime(t, err, nil)
			msg := err.Error()
			mustContain(t, msg, "key file")
			mustContain(t, msg, filepath.Base(keyPath))
			if out != "" || errb != "" {
				t.Errorf("out=%q err=%q, want both empty", out, errb)
			}
			// No key material may appear in the error (case-insensitive).
			lower := strings.ToLower(msg)
			for _, marker := range []string{"deadbeef", "cafebabe", "0123456789abcdef"} {
				mustNotContain(t, lower, marker)
			}
			mustNotContain(t, msg, strings.ToUpper(s))
		})
	}
}

func TestKeyFileIOErrors(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing.hex")
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", missing, "--alphabet", digitsAlphabet)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "key file")
		mustContain(t, err.Error(), "missing.hex")
		if out != "" || errb != "" {
			t.Errorf("out=%q err=%q, want both empty", out, errb)
		}
	})

	t.Run("directory", func(t *testing.T) {
		dir := t.TempDir()
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", dir, "--alphabet", digitsAlphabet)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "key file")
		mustContain(t, err.Error(), "directory")
		if out != "" || errb != "" {
			t.Errorf("out=%q err=%q, want both empty", out, errb)
		}
	})

	t.Run("too-large", func(t *testing.T) {
		dir := t.TempDir()
		bigPath := writeTestFile(t, dir, "big.hex", strings.Repeat("a", maxKeyFileBytes+1), 0o600)
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", bigPath, "--alphabet", digitsAlphabet)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "maximum size")
		if out != "" || errb != "" {
			t.Errorf("out=%q err=%q, want both empty", out, errb)
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX permission bits are not enforced on Windows")
		}
		dir := t.TempDir()
		keyPath := writeTestFile(t, dir, "locked.hex", testKeyHex(16)+"\n", 0o600)
		if err := os.Chmod(keyPath, 0); err != nil {
			t.Skipf("chmod 000 unsupported: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(keyPath, 0o600) })
		// Root (or a filesystem without permission enforcement) can still open.
		if f, err := os.Open(keyPath); err == nil {
			f.Close()
			t.Skip("running with privileges that bypass file permissions")
		}
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "key file")
		if out != "" || errb != "" {
			t.Errorf("out=%q err=%q, want both empty", out, errb)
		}
		mustNotContain(t, strings.ToLower(err.Error()), "deadbeef")
	})

	t.Run("missing-key-not-masked-by-output-check", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := writeTestFile(t, dir, "bad.hex", "not-a-key\n", 0o600)
		out, _, err := runCLI(t, "123456", "decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
		mustRuntime(t, err, nil)
		if out != "" {
			t.Errorf("stdout = %q, want empty", out)
		}
		mustNotContain(t, err.Error(), "not-a-key")
	})
}

func TestKeyFilePermissionWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}
	dir := t.TempDir()
	hexKey := testKeyHex(16)
	c, err := fpe.NewStringCipher(testKey(16), digitsAlphabet)
	mustOK(t, err)
	wantCT, err := c.Encrypt("123456", nil)
	mustOK(t, err)

	permissive := []fs.FileMode{0o644, 0o640, 0o604, 0o666, 0o755, 0o607, 0o770}
	for _, perm := range permissive {
		t.Run(fmt.Sprintf("warn-%04o", perm), func(t *testing.T) {
			p := writeTestFile(t, dir, fmt.Sprintf("warn-%04o.hex", perm), hexKey+"\n", perm)
			out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", p, "--alphabet", digitsAlphabet)
			mustOK(t, err)
			if out != wantCT {
				t.Errorf("encrypt = %q, want %q", out, wantCT)
			}
			wantWarn := fmt.Sprintf("warning: key file permissions %04o are too permissive; chmod 600 is recommended\n", perm)
			if errb != wantWarn {
				t.Errorf("stderr = %q, want %q", errb, wantWarn)
			}
			mustNotContain(t, strings.ToLower(errb), "deadbeef")
			mustNotContain(t, strings.ToLower(errb), "cafebabe")
		})
	}

	strict := []fs.FileMode{0o600, 0o400, 0o700}
	for _, perm := range strict {
		t.Run(fmt.Sprintf("quiet-%04o", perm), func(t *testing.T) {
			p := writeTestFile(t, dir, fmt.Sprintf("quiet-%04o.hex", perm), hexKey+"\n", perm)
			out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", p, "--alphabet", digitsAlphabet)
			mustOK(t, err)
			if out != wantCT {
				t.Errorf("encrypt = %q, want %q", out, wantCT)
			}
			if errb != "" {
				t.Errorf("stderr = %q, want empty for %04o", errb, perm)
			}
		})
	}

	// Decrypt also warns once.
	p := writeTestFile(t, dir, "decrypt-warn.hex", hexKey+"\n", 0o644)
	out, errb, err := runCLI(t, wantCT, "decrypt", "--key-file", p, "--alphabet", digitsAlphabet)
	mustOK(t, err)
	if out != "123456" {
		t.Errorf("decrypt = %q, want 123456", out)
	}
	wantWarn := "warning: key file permissions 0644 are too permissive; chmod 600 is recommended\n"
	if errb != wantWarn {
		t.Errorf("decrypt stderr = %q, want %q", errb, wantWarn)
	}
}

// ---------------------------------------------------------------------------
// Input and output streams and files
// ---------------------------------------------------------------------------

func TestInputOutputFiles(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)
	c, err := fpe.NewStringCipher(testKey(16), digitsAlphabet)
	mustOK(t, err)
	wantCT, err := c.Encrypt("123456", nil)
	mustOK(t, err)

	t.Run("file-to-file", func(t *testing.T) {
		sub := t.TempDir()
		inPath := writeTestFile(t, sub, "in.txt", "123456", 0o600)
		outPath := filepath.Join(sub, "out.txt")
		// stdin content is invalid; --input-file must take precedence.
		out, errb, err := runCLI(t, "IGNORED☃", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet,
			"--input-file", inPath, "--output-file", outPath)
		mustOK(t, err)
		if out != "" || errb != "" {
			t.Fatalf("stdout=%q stderr=%q, want both empty when using --output-file", out, errb)
		}
		if got := readTestFile(t, outPath); got != wantCT {
			t.Errorf("output file content = %q, want %q", got, wantCT)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(outPath)
			mustOK(t, err)
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("output file mode = %04o, want 0600", fi.Mode().Perm())
			}
		}
		assertDirEntries(t, sub, "in.txt", "out.txt")

		// Decrypt file-to-file.
		ctPath := writeTestFile(t, sub, "ct.txt", wantCT, 0o600)
		ptPath := filepath.Join(sub, "pt.txt")
		out, errb, err = runCLI(t, "", "decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet,
			"--input-file", ctPath, "--output-file", ptPath)
		mustOK(t, err)
		if out != "" || errb != "" {
			t.Fatalf("decrypt: stdout=%q stderr=%q, want both empty", out, errb)
		}
		if got := readTestFile(t, ptPath); got != "123456" {
			t.Errorf("decrypted file = %q, want 123456", got)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(ptPath)
			mustOK(t, err)
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("output file mode = %04o, want 0600", fi.Mode().Perm())
			}
		}
		assertDirEntries(t, sub, "in.txt", "out.txt", "ct.txt", "pt.txt")
	})

	t.Run("stdout-exact-no-newline", func(t *testing.T) {
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
		mustOK(t, err)
		if out != wantCT || errb != "" {
			t.Fatalf("stdout=%q stderr=%q, want %q", out, errb, wantCT)
		}
		if strings.ContainsAny(out, "\r\n") {
			t.Errorf("stdout %q contains a newline", out)
		}
		back, errb, err := runCLI(t, out, "decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
		mustOK(t, err)
		if back != "123456" || errb != "" {
			t.Fatalf("decrypt stdout=%q stderr=%q, want 123456", back, errb)
		}
	})

	t.Run("input-file-trailing-newline-rejected", func(t *testing.T) {
		sub := t.TempDir()
		inPath := writeTestFile(t, sub, "in-nl.txt", "123456\n", 0o600)
		outPath := filepath.Join(sub, "never.txt")
		out, errb, err := runCLI(t, "", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet,
			"--input-file", inPath, "--output-file", outPath)
		mustRuntime(t, err, fpe.ErrSymbolNotInAlphabet)
		if out != "" || errb != "" {
			t.Errorf("stdout=%q stderr=%q, want both empty", out, errb)
		}
		mustNotExist(t, outPath)
		assertDirEntries(t, sub, "in-nl.txt")
	})

	t.Run("missing-input-file", func(t *testing.T) {
		sub := t.TempDir()
		outPath := filepath.Join(sub, "never.txt")
		out, errb, err := runCLI(t, "", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet,
			"--input-file", filepath.Join(sub, "missing.txt"), "--output-file", outPath)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "input file")
		if out != "" || errb != "" {
			t.Errorf("stdout=%q stderr=%q, want both empty", out, errb)
		}
		mustNotExist(t, outPath)
		assertDirEntries(t, sub)
	})

	t.Run("input-file-is-directory", func(t *testing.T) {
		sub := t.TempDir()
		_, _, err := runCLI(t, "", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--input-file", sub)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "directory")
	})

	t.Run("output-in-missing-directory", func(t *testing.T) {
		sub := t.TempDir()
		outPath := filepath.Join(sub, "no-such-dir", "out.txt")
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--output-file", outPath)
		mustRuntime(t, err, nil)
		if out != "" || errb != "" {
			t.Errorf("stdout=%q stderr=%q, want both empty", out, errb)
		}
		assertDirEntries(t, sub)
	})

	t.Run("output-target-is-directory", func(t *testing.T) {
		sub := t.TempDir()
		outDir := filepath.Join(sub, "outdir")
		if err := os.Mkdir(outDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, force := range []bool{false, true} {
			args := []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--output-file", outDir}
			if force {
				args = append(args, "--force")
			}
			out, errb, err := runCLI(t, "123456", args...)
			mustRuntime(t, err, nil)
			mustContain(t, err.Error(), "directory")
			if out != "" || errb != "" {
				t.Errorf("force=%v: stdout=%q stderr=%q, want both empty", force, out, errb)
			}
		}
		fi, err := os.Stat(outDir)
		mustOK(t, err)
		if !fi.IsDir() {
			t.Error("output directory target was replaced")
		}
		assertDirEntries(t, sub, "outdir")
	})
}

func TestOutputFileOverwrite(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)
	c, err := fpe.NewStringCipher(testKey(16), digitsAlphabet)
	mustOK(t, err)
	wantCT, err := c.Encrypt("123456", nil)
	mustOK(t, err)

	t.Run("refused-without-force", func(t *testing.T) {
		sub := t.TempDir()
		outPath := writeTestFile(t, sub, "existing.txt", "KEEP-ME", 0o644)
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--output-file", outPath)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "already exists")
		if out != "" || errb != "" {
			t.Errorf("stdout=%q stderr=%q, want both empty", out, errb)
		}
		if got := readTestFile(t, outPath); got != "KEEP-ME" {
			t.Errorf("existing file was modified: %q", got)
		}
		assertDirEntries(t, sub, "existing.txt")
	})

	t.Run("replaced-with-force-permissions-reset", func(t *testing.T) {
		sub := t.TempDir()
		outPath := writeTestFile(t, sub, "existing.txt", "KEEP-ME", 0o644)
		out, errb, err := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--output-file", outPath, "--force")
		mustOK(t, err)
		if out != "" || errb != "" {
			t.Fatalf("stdout=%q stderr=%q, want both empty", out, errb)
		}
		got := readTestFile(t, outPath)
		if got != wantCT {
			t.Errorf("replaced file content = %q, want %q", got, wantCT)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(outPath)
			mustOK(t, err)
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("replaced file mode = %04o, want 0600", fi.Mode().Perm())
			}
		}
		assertDirEntries(t, sub, "existing.txt")
	})

	t.Run("force-flag-before-flags", func(t *testing.T) {
		sub := t.TempDir()
		outPath := writeTestFile(t, sub, "existing.txt", "KEEP-ME", 0o600)
		_, _, err := runCLI(t, "123456", "encrypt", "--force", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--output-file", outPath)
		mustOK(t, err)
		if got := readTestFile(t, outPath); got != wantCT {
			t.Errorf("replaced file content = %q, want %q", got, wantCT)
		}
	})

	t.Run("failing-crypto-leaves-no-temp-or-target", func(t *testing.T) {
		sub := t.TempDir()
		outPath := filepath.Join(sub, "out.txt")
		out, errb, err := runCLI(t, "12345", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--output-file", outPath)
		mustRuntime(t, err, fpe.ErrDomainTooSmall)
		if out != "" || errb != "" {
			t.Errorf("stdout=%q stderr=%q, want both empty", out, errb)
		}
		mustNotExist(t, outPath)
		assertDirEntries(t, sub)
	})

	t.Run("decrypt-force", func(t *testing.T) {
		sub := t.TempDir()
		ctPath := writeTestFile(t, sub, "ct.txt", wantCT, 0o600)
		outPath := writeTestFile(t, sub, "plain.txt", "OLD-PLAIN", 0o600)
		_, _, err := runCLI(t, "", "decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--input-file", ctPath, "--output-file", outPath, "--force")
		mustOK(t, err)
		if got := readTestFile(t, outPath); got != "123456" {
			t.Errorf("decrypted file = %q, want 123456", got)
		}
		assertDirEntries(t, sub, "ct.txt", "plain.txt")
	})
}

func TestInputSizeLimitAndConstants(t *testing.T) {
	if maxInputBytes != 64<<20 {
		t.Errorf("maxInputBytes = %d, want %d", maxInputBytes, 64<<20)
	}
	if maxAlphabetFileBytes != 1<<20 {
		t.Errorf("maxAlphabetFileBytes = %d, want %d", maxAlphabetFileBytes, 1<<20)
	}
	if maxKeyFileBytes != 4<<10 {
		t.Errorf("maxKeyFileBytes = %d, want %d", maxKeyFileBytes, 4<<10)
	}

	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)
	bigPath := filepath.Join(dir, "big.txt")
	f, err := os.Create(bigPath)
	mustOK(t, err)
	if err := f.Truncate(maxInputBytes + 1); err != nil {
		f.Close()
		t.Skipf("cannot create large sparse test file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "out.txt")
	out, errb, err := runCLI(t, "", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--input-file", bigPath, "--output-file", outPath)
	mustRuntime(t, err, nil)
	mustContain(t, err.Error(), "maximum size")
	if out != "" || errb != "" {
		t.Errorf("stdout=%q stderr=%q, want both empty", out, errb)
	}
	mustNotExist(t, outPath)
}

func TestReadAllLimited(t *testing.T) {
	ctx := context.Background()
	for _, n := range []int{0, 1, 7, 8} {
		got, exceeded, err := readAllLimited(ctx, strings.NewReader(strings.Repeat("a", n)), 8)
		mustOK(t, err)
		if exceeded {
			t.Errorf("n=%d: exceeded=true, want false", n)
		}
		if len(got) != n {
			t.Errorf("n=%d: len(data)=%d", n, len(got))
		}
	}
	data, exceeded, err := readAllLimited(ctx, strings.NewReader(strings.Repeat("a", 9)), 8)
	mustOK(t, err)
	if !exceeded {
		t.Error("n=9: exceeded=false, want true")
	}
	if data != nil {
		t.Errorf("n=9: data=%q, want nil on exceeded", data)
	}

	_, _, err = readAllLimited(ctx, errReader{}, 8)
	if !errors.Is(err, errBoom) {
		t.Errorf("error reader: err=%v, want errBoom", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, _, err = readAllLimited(canceled, strings.NewReader("abc"), 8)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("canceled ctx: err=%v, want context.Canceled", err)
	}
}

// ---------------------------------------------------------------------------
// I/O failures and context cancellation
// ---------------------------------------------------------------------------

type errReader struct{}

func (errReader) Read(p []byte) (int, error) { return 0, errBoom }

type errWriter struct{}

func (errWriter) Write(p []byte) (int, error) { return 0, errBoom }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p) - 1, nil
}

type cancelOnRead struct{ cancel context.CancelFunc }

func (r cancelOnRead) Read(p []byte) (int, error) {
	r.cancel()
	return copy(p, "123456"), nil
}

func TestIOErrors(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)
	encArgs := []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet}

	t.Run("failing-stdin", func(t *testing.T) {
		var out, errb bytes.Buffer
		err := Run(context.Background(), encArgs, errReader{}, &out, &errb)
		mustRuntime(t, err, errBoom)
		if out.Len() != 0 || errb.Len() != 0 {
			t.Errorf("out=%q err=%q, want both empty", out.String(), errb.String())
		}
	})

	t.Run("failing-stdout", func(t *testing.T) {
		var errb bytes.Buffer
		err := Run(context.Background(), encArgs, strings.NewReader("123456"), errWriter{}, &errb)
		mustRuntime(t, err, errBoom)
		if errb.Len() != 0 {
			t.Errorf("stderr=%q, want empty", errb.String())
		}
	})

	t.Run("short-stdout", func(t *testing.T) {
		var errb bytes.Buffer
		err := Run(context.Background(), encArgs, strings.NewReader("123456"), shortWriter{}, &errb)
		mustRuntime(t, err, io.ErrShortWrite)
	})

	t.Run("failing-stdout-for-help-and-version", func(t *testing.T) {
		cases := [][]string{
			{"--help"},
			{"help", "encrypt"},
			{"help"},
			{"version"},
			{"--version"},
			{"encrypt", "--help"},
			{"keygen", "--help"},
			{"version", "--help"},
		}
		for _, args := range cases {
			var errb bytes.Buffer
			err := Run(context.Background(), args, strings.NewReader(""), errWriter{}, &errb)
			mustRuntime(t, err, errBoom)
			if errb.Len() != 0 {
				t.Errorf("%v: stderr=%q, want empty", args, errb.String())
			}
		}
	})

	t.Run("failing-stdout-for-keygen-message", func(t *testing.T) {
		kp := filepath.Join(t.TempDir(), "key.hex")
		var errb bytes.Buffer
		err := Run(context.Background(), []string{"keygen", "--bits", "128", "--output-file", kp}, strings.NewReader(""), errWriter{}, &errb)
		mustRuntime(t, err, errBoom)
		if errb.Len() != 0 {
			t.Errorf("stderr=%q, want empty", errb.String())
		}
	})

	t.Run("nil-io-arguments-are-tolerated", func(t *testing.T) {
		// nil stdout/stderr are discarded and nil stdin reads as empty.
		err := Run(context.Background(), encArgs, nil, nil, nil)
		mustRuntime(t, err, fpe.ErrInputTooShort)
		mustOK(t, Run(context.Background(), []string{"version"}, nil, nil, nil))
		mustOK(t, Run(context.Background(), []string{"help"}, nil, nil, nil))
		mustOK(t, Run(nil, []string{"version"}, nil, nil, nil)) //nolint:staticcheck // nil ctx is tolerated
	})
}

func TestCanceledContext(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "key.hex", testKeyHex(16)+"\n", 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Canceled before dispatch: command arguments are never inspected or acted on.
	cases := [][]string{
		{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet},
		{"decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet},
		{"version"},
		{"--version"},
		{"--help"},
		{"help", "encrypt"},
		{"keygen", "--bits", "128", "--output-file", filepath.Join(dir, "k.hex")},
	}
	for _, args := range cases {
		var out, errb bytes.Buffer
		err := Run(ctx, args, strings.NewReader("123456"), &out, &errb)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%v: err=%v, want context.Canceled", args, err)
		}
		if IsUsageError(err) {
			t.Errorf("%v: canceled error classified as usage error", args)
		}
		if out.Len() != 0 || errb.Len() != 0 {
			t.Errorf("%v: out=%q err=%q, want both empty", args, out.String(), errb.String())
		}
	}
	mustNotExist(t, filepath.Join(dir, "k.hex"))

	// Canceled during the input read: the read stops at the next Read call and
	// the error surfaces as context.Canceled with no output written.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	var out, errb bytes.Buffer
	err := Run(ctx2, []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet}, cancelOnRead{cancel: cancel2}, &out, &errb)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("canceled during read: err=%v, want context.Canceled", err)
	}
	if IsUsageError(err) {
		t.Error("canceled-during-read error classified as usage error")
	}
	if out.Len() != 0 || errb.Len() != 0 {
		t.Errorf("out=%q err=%q, want both empty", out.String(), errb.String())
	}

	// A context that is never canceled behaves normally.
	okOut, okErr, okErr2 := runCLI(t, "123456", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
	mustOK(t, okErr2)
	if len(okOut) != 6 || okErr != "" {
		t.Errorf("control run: out=%q err=%q", okOut, okErr)
	}
}

// ---------------------------------------------------------------------------
// keygen
// ---------------------------------------------------------------------------

func isAllLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func TestKeygen(t *testing.T) {
	for _, tc := range []struct {
		bits string
		n    int
	}{{"128", 16}, {"192", 24}, {"256", 32}} {
		t.Run("bits-"+tc.bits, func(t *testing.T) {
			dir := t.TempDir()
			keyPath := filepath.Join(dir, "key.hex")
			out, errb, err := runCLI(t, "", "keygen", "--bits", tc.bits, "--output-file", keyPath)
			mustOK(t, err)
			if errb != "" {
				t.Errorf("stderr = %q, want empty", errb)
			}
			wantMsg := fmt.Sprintf("Generated AES-%s key.\nKey file: %s\n", tc.bits, keyPath)
			if out != wantMsg {
				t.Errorf("stdout = %q, want %q", out, wantMsg)
			}
			assertDirEntries(t, dir, "key.hex")

			data := []byte(readTestFile(t, keyPath))
			if len(data) != tc.n*2+1 {
				t.Fatalf("key file length = %d, want %d", len(data), tc.n*2+1)
			}
			if data[len(data)-1] != '\n' {
				t.Fatalf("key file does not end with newline: %q", data)
			}
			hexPart := string(data[:len(data)-1])
			if len(hexPart) != tc.n*2 {
				t.Errorf("hex length = %d, want %d", len(hexPart), tc.n*2)
			}
			if !isAllLowerHex(hexPart) {
				t.Errorf("key hex is not lowercase hex: %q", hexPart)
			}
			key, err := parseKeyData(data)
			mustOK(t, err)
			if len(key) != tc.n {
				t.Errorf("parsed key length = %d, want %d", len(key), tc.n)
			}
			// The generated key is accepted by the library.
			if _, err := fpe.NewStringCipher(key, digitsAlphabet); err != nil {
				t.Errorf("library rejected generated key: %v", err)
			}
			// Key material is never printed to stdout or stderr.
			mustNotContain(t, out, hexPart)
			mustNotContain(t, out, hexPart[:16])
			mustNotContain(t, errb, hexPart[:8])

			if runtime.GOOS != "windows" {
				fi, err := os.Stat(keyPath)
				mustOK(t, err)
				if fi.Mode().Perm() != 0o600 {
					t.Errorf("key file mode = %04o, want 0600", fi.Mode().Perm())
				}
			}
		})
	}

	t.Run("two-invocations-differ", func(t *testing.T) {
		dir := t.TempDir()
		p1 := filepath.Join(dir, "k1.hex")
		p2 := filepath.Join(dir, "k2.hex")
		_, _, err := runCLI(t, "", "keygen", "--bits", "256", "--output-file", p1)
		mustOK(t, err)
		_, _, err = runCLI(t, "", "keygen", "--bits", "256", "--output-file", p2)
		mustOK(t, err)
		if readTestFile(t, p1) == readTestFile(t, p2) {
			t.Error("two keygen invocations produced identical keys")
		}
		assertDirEntries(t, dir, "k1.hex", "k2.hex")
	})

	t.Run("generated-key-works-end-to-end", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "key.hex")
		_, _, err := runCLI(t, "", "keygen", "--bits", "256", "--output-file", keyPath)
		mustOK(t, err)
		ct, errb, err := runCLI(t, "1234567890", "encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
		mustOK(t, err)
		if len(ct) != 10 || errb != "" {
			t.Fatalf("encrypt with generated key: out=%q err=%q", ct, errb)
		}
		pt, _, err := runCLI(t, ct, "decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet)
		mustOK(t, err)
		if pt != "1234567890" {
			t.Errorf("round-trip with generated key = %q, want 1234567890", pt)
		}
	})
}

func TestKeygenOverwriteAndErrors(t *testing.T) {
	t.Run("refuses-existing-without-force", func(t *testing.T) {
		dir := t.TempDir()
		existing := writeTestFile(t, dir, "exists.hex", "KEEP-CONTENT\n", 0o600)
		out, errb, err := runCLI(t, "", "keygen", "--bits", "128", "--output-file", existing)
		mustRuntime(t, err, nil)
		mustContain(t, err.Error(), "already exists")
		if out != "" || errb != "" {
			t.Errorf("stdout=%q stderr=%q, want both empty", out, errb)
		}
		if got := readTestFile(t, existing); got != "KEEP-CONTENT\n" {
			t.Errorf("existing key file was modified: %q", got)
		}
		assertDirEntries(t, dir, "exists.hex")
	})

	t.Run("force-replaces-existing", func(t *testing.T) {
		dir := t.TempDir()
		existing := writeTestFile(t, dir, "exists.hex", "KEEP-CONTENT\n", 0o644)
		out, errb, err := runCLI(t, "", "keygen", "--bits", "192", "--output-file", existing, "--force")
		mustOK(t, err)
		if errb != "" {
			t.Errorf("stderr = %q, want empty", errb)
		}
		if want := fmt.Sprintf("Generated AES-192 key.\nKey file: %s\n", existing); out != want {
			t.Errorf("stdout = %q, want %q", out, want)
		}
		data := []byte(readTestFile(t, existing))
		if string(data) == "KEEP-CONTENT\n" {
			t.Fatal("existing key file was not replaced")
		}
		key, err := parseKeyData(data)
		mustOK(t, err)
		if len(key) != 24 {
			t.Errorf("replaced key length = %d, want 24", len(key))
		}
		mustNotContain(t, out, string(data[:len(data)-1]))
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(existing)
			mustOK(t, err)
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("replaced key file mode = %04o, want 0600", fi.Mode().Perm())
			}
		}
		assertDirEntries(t, dir, "exists.hex")
	})

	t.Run("usage-errors-create-nothing", func(t *testing.T) {
		dir := t.TempDir()
		badPath := filepath.Join(dir, "never.hex")
		cases := [][]string{
			{"keygen", "--bits", "512", "--output-file", badPath},
			{"keygen", "--bits", "256"},
			{"keygen", "--output-file", badPath},
			{"keygen", "--bits", "256", "--output-file", ""},
			{"keygen", "--bits", "256", "--output-file", badPath, "extra"},
		}
		for _, args := range cases {
			out, errb, err := runCLI(t, "", args...)
			mustUsage(t, err, "keygen")
			if out != "" || errb != "" {
				t.Errorf("%v: stdout=%q stderr=%q, want both empty", args, out, errb)
			}
		}
		assertDirEntries(t, dir)
	})

	t.Run("output-in-missing-directory", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "missing", "key.hex")
		out, errb, err := runCLI(t, "", "keygen", "--bits", "256", "--output-file", outPath)
		mustRuntime(t, err, nil)
		if out != "" || errb != "" {
			t.Errorf("stdout=%q stderr=%q, want both empty", out, errb)
		}
		assertDirEntries(t, dir)
	})

	t.Run("output-is-directory", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, force := range []bool{false, true} {
			args := []string{"keygen", "--bits", "256", "--output-file", sub}
			if force {
				args = append(args, "--force")
			}
			out, errb, err := runCLI(t, "", args...)
			mustRuntime(t, err, nil)
			mustContain(t, err.Error(), "directory")
			if out != "" || errb != "" {
				t.Errorf("force=%v: stdout=%q stderr=%q, want both empty", force, out, errb)
			}
		}
		fi, err := os.Stat(sub)
		mustOK(t, err)
		if !fi.IsDir() {
			t.Error("directory target was replaced")
		}
		assertDirEntries(t, dir, "sub")
	})
}

// ---------------------------------------------------------------------------
// Misc error hygiene
// ---------------------------------------------------------------------------

func TestIsUsageErrorBasics(t *testing.T) {
	if IsUsageError(nil) {
		t.Error("IsUsageError(nil) = true, want false")
	}
	if IsUsageError(errors.New("plain")) {
		t.Error("IsUsageError(plain error) = true, want false")
	}
	if IsUsageError(fmt.Errorf("wrapped: %w", errBoom)) {
		t.Error("IsUsageError(wrapped plain error) = true, want false")
	}
	if !IsUsageError(usagef("encrypt", "x")) {
		t.Error("IsUsageError(usagef(...)) = false, want true")
	}
	// Library errors keep their sentinel identity through the CLI wrapper.
	c, err := fpe.NewStringCipher(testKey(16), digitsAlphabet)
	mustOK(t, err)
	_, libErr := c.Encrypt("12345", nil)
	wrapped := wrapOp("encrypt", libErr)
	if !errors.Is(wrapped, fpe.ErrDomainTooSmall) {
		t.Errorf("wrapped error %q lost sentinel identity", wrapped)
	}
	if IsUsageError(wrapped) {
		t.Error("wrapped library error classified as usage error")
	}
	if strings.Count(wrapped.Error(), "fpe:") != 1 {
		t.Errorf("wrapped error %q should contain a single %q prefix", wrapped.Error(), "fpe:")
	}
}

func TestNoSecretInErrors(t *testing.T) {
	dir := t.TempDir()
	// 0644 keeps the permissive warning quiet check separate; use 0600 here.
	keyPath := writeTestFile(t, dir, "key.hex", secretKeyHex+"\n", 0o600)

	scenarios := []struct {
		name  string
		stdin string
		args  []string
	}{
		{"bad-key-file", "123456", []string{"encrypt", "--key-file", writeTestFile(t, dir, "bad.hex", secretKeyHex+"\n\n", 0o600), "--alphabet", digitsAlphabet}},
		{"bad-alphabet", "123456", []string{"encrypt", "--key-file", keyPath, "--alphabet", "0123456780"}},
		{"symbol-not-in-alphabet", "12345☃MARKER", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet}},
		{"domain-too-small", "12345", []string{"decrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet}},
		{"trailing-newline", "123456\n", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet}},
		{"tweak-invalid", "123456", []string{"encrypt", "--key-file", keyPath, "--alphabet", digitsAlphabet, "--tweak-hex", "0123456789xyz"}},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			out, errb, err := runCLI(t, sc.stdin, sc.args...)
			if err == nil {
				t.Fatalf("expected an error")
			}
			if out != "" || errb != "" {
				t.Errorf("out=%q err=%q, want both empty", out, errb)
			}
			msg := err.Error()
			if !strings.HasPrefix(msg, "fpe: ") {
				t.Errorf("error %q does not start with %q", msg, "fpe: ")
			}
			for _, secret := range []string{"deadbeef", "cafebabe", "0123456789abcdef"} {
				mustNotContain(t, strings.ToLower(msg), secret)
			}
			// Plaintext-looking content must not be echoed.
			mustNotContain(t, msg, "MARKER")
			mustNotContain(t, msg, "☃")
		})
	}
}

// TestFlagErrorRedaction ensures usage errors never echo arbitrary
// user-supplied tokens or flag values (including secrets mistakenly passed
// through argv).
func TestFlagErrorRedaction(t *testing.T) {
	const secret = "supersecretTokenX9"
	cases := []struct {
		name string
		args []string
	}{
		{"bad-flag-syntax", []string{"encrypt", "---" + secret + "=value"}},
		{"invalid-bool-value", []string{"encrypt", "--force=" + secret}},
		{"duplicate-flag-value", []string{"encrypt", "--alphabet", "0123456789", "--alphabet", secret, "--key-file", "/nonexistent"}},
		{"unknown-root-command", []string{secret}},
		{"unknown-root-flag", []string{"--" + secret + "=value"}},
		{"unknown-encrypt-flag", []string{"encrypt", "--" + secret + "=value"}},
		{"unknown-keygen-flag", []string{"keygen", "--" + secret + "=value"}},
		{"unknown-version-flag", []string{"version", "--" + secret + "=value"}},
		{"unknown-help-topic", []string{"help", secret}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, errb, err := runCLI(t, "", tc.args...)
			if err == nil {
				t.Fatalf("%v: expected error", tc.args)
			}
			if !IsUsageError(err) {
				t.Fatalf("%v: error %q is not a usage error", tc.args, err)
			}
			mustNotContain(t, err.Error(), secret)
			mustNotContain(t, out, secret)
			mustNotContain(t, errb, secret)
			if tc.name == "unknown-root-command" || tc.name == "unknown-help-topic" {
				mustContain(t, err.Error(), "unknown")
			}
		})
	}
}
