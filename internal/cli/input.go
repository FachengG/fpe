package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// Practical size limits. They are documented in docs/CLI.md and docs/CLI_DESIGN.md.
const (
	// maxInputBytes is the maximum accepted encrypt/decrypt input size: 64 MiB.
	maxInputBytes = 64 << 20
	// maxAlphabetFileBytes is the maximum accepted alphabet-file size: 1 MiB.
	// A valid alphabet is at most 65536 runes, i.e. at most 262144 UTF-8 bytes.
	maxAlphabetFileBytes = 1 << 20
	// maxKeyFileBytes is the maximum accepted key-file size: 4 KiB. A valid
	// key file is at most 66 bytes (64 hex digits plus CRLF).
	maxKeyFileBytes = 4 << 10
)

const (
	inputTooLargeMessage = "input exceeds maximum size of 67108864 bytes (64 MiB)"
	alphabetLimitSuffix  = " (1 MiB)"
	inputLimitSuffix     = " (64 MiB)"
	alphabetFileKind     = "alphabet file"
	inputFileKind        = "input file"
)

// readAllLimited reads at most limit bytes from r. When r yields more than
// limit bytes it returns exceeded=true with no data (never a truncated
// result).
func readAllLimited(ctx context.Context, r io.Reader, limit int64) (data []byte, exceeded bool, err error) {
	if err := checkCtx(ctx); err != nil {
		return nil, false, err
	}
	lr := &io.LimitedReader{R: &ctxReader{ctx: ctx, r: r}, N: limit + 1}
	data, err = io.ReadAll(lr)
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, true, nil
	}
	return data, false, nil
}

func readStdin(ctx context.Context, r io.Reader) (string, error) {
	data, exceeded, err := readAllLimited(ctx, r, maxInputBytes)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return "", cerr
		}
		return "", fmt.Errorf("fpe: read stdin: %w", err)
	}
	if exceeded {
		return "", errors.New("fpe: " + inputTooLargeMessage)
	}
	if err := checkCtx(ctx); err != nil {
		return "", err
	}
	return string(data), nil
}

// checkFileInfo rejects directories and regular files larger than limit.
func checkFileInfo(fi fs.FileInfo, kind, path string, limit int64, limitDesc string) error {
	if fi.IsDir() {
		return fmt.Errorf("fpe: %s %q is a directory", kind, path)
	}
	if fi.Mode().IsRegular() && fi.Size() > limit {
		return fmt.Errorf("fpe: %s %q exceeds maximum size of %d bytes%s", kind, path, limit, limitDesc)
	}
	return nil
}

// readOpenedFileLimited reads and closes f with a byte limit, reporting
// errors with the given kind ("key file", "alphabet file", "input file") and
// path. Context cancellation is reported as ctx.Err().
func readOpenedFileLimited(ctx context.Context, f *os.File, kind, path string, limit int64, limitDesc string) ([]byte, error) {
	data, exceeded, rerr := readAllLimited(ctx, f, limit)
	cerr := f.Close()
	if rerr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("fpe: read %s %q: %w", kind, path, rerr)
	}
	if exceeded {
		return nil, fmt.Errorf("fpe: %s %q exceeds maximum size of %d bytes%s", kind, path, limit, limitDesc)
	}
	if cerr != nil {
		return nil, fmt.Errorf("fpe: close %s %q: %w", kind, path, cerr)
	}
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	return data, nil
}

// readLimitedFile opens path, rejects directories and oversized files, reads
// it with a byte limit, and closes it.
func readLimitedFile(ctx context.Context, path, kind string, limit int64, limitDesc string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("fpe: %s %q: %w", kind, path, err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("fpe: %s %q: %w", kind, path, err)
	}
	if err := checkFileInfo(fi, kind, path, limit, limitDesc); err != nil {
		f.Close()
		return nil, err
	}
	return readOpenedFileLimited(ctx, f, kind, path, limit, limitDesc)
}

// readInputFile reads an encrypt/decrypt input file exactly, capped at
// maxInputBytes.
func readInputFile(ctx context.Context, path string) (string, error) {
	data, err := readLimitedFile(ctx, path, inputFileKind, maxInputBytes, inputLimitSuffix)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// readAlphabetFile reads an alphabet file as its exact raw bytes, capped at
// maxAlphabetFileBytes. Nothing is trimmed or normalized; the library
// validates UTF-8, uniqueness, and rune count.
func readAlphabetFile(ctx context.Context, path string) (string, error) {
	data, err := readLimitedFile(ctx, path, alphabetFileKind, maxAlphabetFileBytes, alphabetLimitSuffix)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
