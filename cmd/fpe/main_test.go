package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runMain(t *testing.T, ctx context.Context, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(ctx, args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

// oneLine returns the single stderr line, failing if stderr does not consist
// of exactly one newline-terminated line (errors must be printed once).
func oneLine(t *testing.T, stderr string) string {
	t.Helper()
	if !strings.HasSuffix(stderr, "\n") {
		t.Fatalf("stderr %q does not end with a newline", stderr)
	}
	if got := strings.Count(stderr, "\n"); got != 1 {
		t.Fatalf("stderr %q has %d lines, want exactly 1 (error printed once)", stderr, got)
	}
	return strings.TrimSuffix(stderr, "\n")
}

func TestBuildVarsDefaultsNonEmpty(t *testing.T) {
	if version == "" {
		t.Error("version build variable is empty")
	}
	if commit == "" {
		t.Error("commit build variable is empty")
	}
	if built == "" {
		t.Error("built build variable is empty")
	}
}

func TestRunSuccessExitCodeZero(t *testing.T) {
	// version
	code, out, errb := runMain(t, context.Background(), "", "version")
	if code != 0 {
		t.Fatalf("version exit code = %d, want 0 (stderr=%q)", code, errb)
	}
	if errb != "" {
		t.Errorf("version stderr = %q, want empty", errb)
	}
	for _, want := range []string{
		"fpe version: " + version + "\n",
		"commit: " + commit + "\n",
		"built: " + built + "\n",
		"go: go",
		"/",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("version stdout does not contain %q:\n%s", want, out)
		}
	}

	// --version
	code, out2, errb := runMain(t, context.Background(), "", "--version")
	if code != 0 || out2 != out || errb != "" {
		t.Errorf("--version: code=%d out=%q err=%q, want same output as version", code, out2, errb)
	}

	// help variants
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {"help", "encrypt"}, {"keygen", "--help"}, {"encrypt", "-h"}} {
		code, out, errb := runMain(t, context.Background(), "", args...)
		if code != 0 {
			t.Errorf("%v: exit code = %d, want 0 (stderr=%q)", args, code, errb)
		}
		if out == "" || !strings.Contains(out, "Usage:") {
			t.Errorf("%v: stdout missing usage text", args)
		}
		if errb != "" {
			t.Errorf("%v: stderr = %q, want empty", args, errb)
		}
	}

	// Real encrypt/decrypt round-trip through the public library.
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.hex")
	keyHex := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n"
	if err := os.WriteFile(keyPath, []byte(keyHex), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	code, ct, errb := runMain(t, context.Background(), "123456", "encrypt", "--key-file", keyPath, "--alphabet", "0123456789")
	if code != 0 || errb != "" {
		t.Fatalf("encrypt: code=%d stderr=%q", code, errb)
	}
	if len(ct) != 6 || strings.ContainsAny(ct, "\r\n") {
		t.Fatalf("encrypt stdout = %q, want 6 symbols and no newline", ct)
	}
	code, pt, errb := runMain(t, context.Background(), ct, "decrypt", "--key-file", keyPath, "--alphabet", "0123456789")
	if code != 0 || errb != "" {
		t.Fatalf("decrypt: code=%d stderr=%q", code, errb)
	}
	if pt != "123456" {
		t.Fatalf("decrypt stdout = %q, want 123456", pt)
	}

	// keygen success.
	genPath := filepath.Join(dir, "generated.hex")
	code, out, errb = runMain(t, context.Background(), "", "keygen", "--bits", "192", "--output-file", genPath)
	if code != 0 || errb != "" {
		t.Fatalf("keygen: code=%d stderr=%q", code, errb)
	}
	wantMsg := "Generated AES-192 key.\nKey file: " + genPath + "\n"
	if out != wantMsg {
		t.Errorf("keygen stdout = %q, want %q", out, wantMsg)
	}
	if _, err := os.Stat(genPath); err != nil {
		t.Errorf("keygen did not create %s: %v", genPath, err)
	}
}

func TestRunUsageErrorsExitTwo(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.hex")
	if err := os.WriteFile(keyPath, []byte("000102030405060708090a0b0c0d0e0f\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := [][]string{
		{},                                 // missing command
		{"bogus"},                          // unknown command
		{"--bogus"},                        // unknown root flag
		{"encrypt"},                        // missing required flags
		{"encrypt", "--key-file", keyPath}, // missing alphabet
		{"encrypt", "--key-file", keyPath, "--alphabet", "0123456789", "--bogus"},
		{"encrypt", "--key-file", keyPath, "--alphabet", "0123456789", "extra"},
		{"encrypt", "--key-file", keyPath, "--alphabet", "0123456789", "--tweak-hex", "abc"},
		{"decrypt", "--key-file", keyPath, "--alphabet", "0123456789", "--alphabet-file", keyPath},
		{"keygen", "--bits", "123", "--output-file", filepath.Join(dir, "x.hex")},
		{"keygen", "--bits", "256"},
		{"version", "extra"},
		{"help", "bogus"},
	}
	for _, args := range cases {
		code, out, errb := runMain(t, context.Background(), "123456", args...)
		if code != 2 {
			t.Errorf("%v: exit code = %d, want 2 (stderr=%q)", args, code, errb)
			continue
		}
		if out != "" {
			t.Errorf("%v: stdout = %q, want empty", args, out)
		}
		line := oneLine(t, errb)
		if !strings.HasPrefix(line, "fpe: ") {
			t.Errorf("%v: stderr line %q does not start with %q", args, line, "fpe: ")
		}
		if !strings.Contains(line, "run 'fpe help") {
			t.Errorf("%v: stderr line %q lacks help guidance", args, line)
		}
	}
}

func TestRunRuntimeErrorsExitOne(t *testing.T) {
	dir := t.TempDir()
	writeKey := func(name, content string, perm os.FileMode) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), perm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keyPath := writeKey("key.hex", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n", 0o600)
	badKeyPath := writeKey("bad.hex", "not-a-key\n", 0o600)

	cases := []struct {
		name  string
		stdin string
		args  []string
	}{
		{"missing-key-file", "123456", []string{"encrypt", "--key-file", filepath.Join(dir, "missing.hex"), "--alphabet", "0123456789"}},
		{"bad-key-file", "123456", []string{"encrypt", "--key-file", badKeyPath, "--alphabet", "0123456789"}},
		{"empty-alphabet", "123456", []string{"encrypt", "--key-file", keyPath, "--alphabet", ""}},
		{"duplicate-alphabet", "123456", []string{"encrypt", "--key-file", keyPath, "--alphabet", "0123456780"}},
		{"symbol-not-in-alphabet", "12345a", []string{"decrypt", "--key-file", keyPath, "--alphabet", "0123456789"}},
		{"trailing-newline-input", "123456\n", []string{"encrypt", "--key-file", keyPath, "--alphabet", "0123456789"}},
		{"domain-too-small", "123456", []string{"encrypt", "--key-file", keyPath, "--alphabet", "0123456789", "--input-file", writeKey("short.txt", "12345", 0o600)}},
		{"keygen-missing-output-dir", "", []string{"keygen", "--bits", "256", "--output-file", filepath.Join(dir, "missing", "k.hex")}},
		{"existing-output-file", "123456", []string{"encrypt", "--key-file", keyPath, "--alphabet", "0123456789", "--output-file", writeKey("exists.txt", "KEEP", 0o600)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errb := runMain(t, context.Background(), tc.stdin, tc.args...)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, errb)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty on error", out)
			}
			line := oneLine(t, errb)
			if !strings.HasPrefix(line, "fpe: ") {
				t.Errorf("stderr line %q does not start with %q", line, "fpe: ")
			}
			if strings.Contains(line, "run 'fpe help") {
				t.Errorf("runtime error %q unexpectedly has usage guidance", line)
			}
			if strings.Contains(line, "not-a-key") || strings.Contains(line, "0001020304050607") {
				t.Errorf("stderr leaked key material: %q", line)
			}
			if strings.Contains(line, "KEEP") || strings.Contains(line, "123456") {
				t.Errorf("stderr leaked plaintext/output content: %q", line)
			}
		})
	}
}

func TestRunCanceledContextExit130(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, args := range [][]string{
		{"version"},
		{"--help"},
		{"encrypt", "--key-file", "unused.hex", "--alphabet", "0123456789"},
	} {
		code, out, errb := runMain(t, ctx, "123456", args...)
		if code != 130 {
			t.Errorf("%v: exit code = %d, want 130 (stderr=%q)", args, code, errb)
			continue
		}
		if out != "" {
			t.Errorf("%v: stdout = %q, want empty when interrupted", args, out)
		}
		line := oneLine(t, errb)
		if line != "fpe: interrupted" {
			t.Errorf("%v: stderr = %q, want %q", args, line, "fpe: interrupted")
		}
	}
}

func TestRunNilContextAndStderr(t *testing.T) {
	var out bytes.Buffer
	// nil ctx is tolerated (treated as not canceled).
	code := run(nil, []string{"version"}, strings.NewReader(""), &out, nil) //nolint:staticcheck // explicit nil-tolerance check
	if code != 0 {
		t.Fatalf("nil ctx version exit code = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "fpe version: ") {
		t.Errorf("nil ctx version stdout = %q", out.String())
	}
	// nil stderr must not panic on error paths.
	code = run(context.Background(), []string{"bogus"}, strings.NewReader(""), &out, nil)
	if code != 2 {
		t.Errorf("nil stderr usage error exit code = %d, want 2", code)
	}
}
