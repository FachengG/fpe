package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
)

// loadKeyFile reads, validates, and decodes the hex-encoded AES key in path.
//
// The file is read once per invocation and never cached. Errors mention only
// the path, lengths, and offsets, never key content. On non-Windows systems a
// regular file granting any group or other permission bits triggers a
// concise warning on stderr, after which processing continues.
func loadKeyFile(ctx context.Context, path string, stderr io.Writer) ([]byte, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("fpe: key file %q: %w", path, err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("fpe: key file %q: %w", path, err)
	}
	if err := checkFileInfo(fi, "key file", path, maxKeyFileBytes, ""); err != nil {
		f.Close()
		return nil, err
	}
	if runtime.GOOS != "windows" && fi.Mode().IsRegular() {
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			fmt.Fprintf(stderr, "warning: key file permissions %04o are too permissive; chmod 600 is recommended\n", perm)
		}
	}
	data, err := readOpenedFileLimited(ctx, f, "key file", path, maxKeyFileBytes, "")
	if err != nil {
		return nil, err
	}
	key, err := parseKeyData(data)
	if err != nil {
		return nil, fmt.Errorf("fpe: key file %q: %w", path, err)
	}
	return key, nil
}

// parseKeyData validates the canonical key file format: exactly 32, 48, or 64
// hex characters (AES-128, AES-192, or AES-256), optionally followed by a
// single "\n" or "\r\n" line terminator. Upper- and lowercase hex are
// accepted. Any other whitespace, prefix, extra line, or character is
// rejected. Error messages never include key content.
func parseKeyData(data []byte) ([]byte, error) {
	body := data
	switch {
	case bytes.HasSuffix(body, []byte("\r\n")):
		body = body[:len(body)-2]
	case bytes.HasSuffix(body, []byte("\n")):
		body = body[:len(body)-1]
	}
	switch len(body) {
	case 32, 48, 64:
		// Valid hex length; check the characters below.
	default:
		return nil, fmt.Errorf("invalid key length: got %d bytes before any line terminator; want 32, 48, or 64 hex characters optionally followed by one newline", len(body))
	}
	for i := 0; i < len(body); i++ {
		if !isHexDigit(body[i]) {
			return nil, fmt.Errorf("invalid character at offset %d; want only hex digits 0-9, a-f, A-F (no whitespace, 0x prefix, or extra lines)", i)
		}
	}
	key := make([]byte, len(body)/2)
	if _, err := hex.Decode(key, body); err != nil {
		// Unreachable after the length and character checks.
		return nil, errors.New("invalid hex encoding")
	}
	return key, nil
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
