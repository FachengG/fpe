package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// usageError marks invalid command-line usage. main maps it to exit code 2,
// as opposed to runtime, cryptographic, validation, and I/O errors (exit 1).
type usageError struct {
	msg string
	cmd string // command name for the help hint; empty means root help
}

func (e *usageError) Error() string {
	hint := "run 'fpe help' for usage"
	if e.cmd != "" {
		hint = fmt.Sprintf("run 'fpe help %s' for usage", e.cmd)
	}
	return "fpe: " + e.msg + "; " + hint
}

// IsUsageError reports whether err represents invalid command-line usage:
// an unknown command or flag, missing required flag, mutually exclusive
// flags, invalid flag value, unexpected positional argument, or unknown help
// topic. main maps usage errors to exit code 2 and all other non-nil errors
// to exit code 1.
func IsUsageError(err error) bool {
	var ue *usageError
	return errors.As(err, &ue)
}

func usagef(cmd, format string, args ...any) error {
	return &usageError{msg: fmt.Sprintf(format, args...), cmd: cmd}
}

// sanitizeFlagError converts a standard-library flag parsing error into a
// safe, value-free message. The flag package embeds raw user-supplied tokens
// or values in several error strings (bad syntax, invalid boolean value,
// invalid custom value), so only recognized structural parts are retained.
func sanitizeFlagError(err error) string {
	msg := err.Error()
	const undef = "flag provided but not defined: "
	if strings.HasPrefix(msg, undef) {
		// Do not echo the flag name: a user may paste an arbitrary token
		// (including a secret) where a flag name is expected.
		return "unknown flag"
	}
	if strings.HasPrefix(msg, "bad flag syntax") {
		return "invalid flag syntax"
	}
	if strings.HasPrefix(msg, "invalid boolean value") {
		if i := strings.Index(msg, " for -"); i >= 0 {
			rest := msg[i+len(" for "):]
			if j := strings.Index(rest, ":"); j >= 0 {
				return "invalid boolean value for " + rest[:j] + ": must be true or false"
			}
		}
		return "invalid boolean value: must be true or false"
	}
	if strings.HasPrefix(msg, "invalid value ") {
		if i := strings.Index(msg, " for flag -"); i >= 0 {
			rest := msg[i+len(" for flag "):]
			if j := strings.Index(rest, ": "); j >= 0 {
				return "invalid value for flag " + rest[:j] + ": " + rest[j+2:]
			}
		}
		return "invalid flag value"
	}
	return "invalid flag syntax"
}

// cliError adds CLI operation context to a library error while preserving
// errors.Is/errors.As for the wrapped sentinel. Library messages already start
// with "fpe: "; that prefix is dropped so the combined message has a single
// "fpe: " prefix.
type cliError struct {
	msg string
	err error
}

func (e *cliError) Error() string { return e.msg }
func (e *cliError) Unwrap() error { return e.err }

func wrapOp(op string, err error) error {
	msg := strings.TrimPrefix(err.Error(), "fpe: ")
	return &cliError{msg: "fpe: " + op + ": " + msg, err: err}
}

// checkCtx returns ctx.Err() if ctx is done. The CLI checks it at command
// boundaries and before and after I/O steps; it cannot preempt an FF1
// computation already in progress.
func checkCtx(ctx context.Context) error {
	return ctx.Err()
}

// ctxReader checks ctx before every Read. It cannot interrupt a Read that is
// already blocked in the underlying reader, but it stops further reads once
// ctx is canceled and reports ctx.Err() promptly between reads.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// writeAll writes all of p to w and reports a short write without an error as
// io.ErrShortWrite.
func writeAll(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}
