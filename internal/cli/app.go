// Package cli implements the fpe command-line interface on top of the public
// github.com/FachengG/fpe/fpe API. It uses fpe.StringCipher only, adds no
// cryptographic primitives, and never accepts keys or plaintext as
// command-line arguments.
package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
)

// BuildInfo holds version metadata injected at build time via
// -ldflags "-X main.version=... -X main.commit=... -X main.built=...".
// Empty fields are displayed as their development defaults: "dev" for
// Version and "unknown" for Commit and Built.
type BuildInfo struct {
	Version string
	Commit  string
	Built   string
}

func (b BuildInfo) normalized() BuildInfo {
	if b.Version == "" {
		b.Version = "dev"
	}
	if b.Commit == "" {
		b.Commit = "unknown"
	}
	if b.Built == "" {
		b.Built = "unknown"
	}
	return b
}

type app struct {
	ctx    context.Context
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	info   BuildInfo
}

// Run runs the fpe CLI with default build information. See RunWithBuildInfo.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return RunWithBuildInfo(ctx, args, stdin, stdout, stderr, BuildInfo{})
}

// RunWithBuildInfo runs the fpe CLI. args contains the command and its flags
// without the program name. It returns nil on success, a usage error (test
// with IsUsageError) for invalid command-line usage, ctx.Err() when ctx is
// canceled at a checkpoint, or a runtime, cryptographic, validation, or I/O
// error otherwise.
//
// RunWithBuildInfo never calls os.Exit and never prints returned errors
// itself. Help and version text and the keygen success message are written to
// stdout; the key-file permission warning is written to stderr; errors are
// left to the caller (cmd/fpe prints them once to stderr and maps exit codes).
func RunWithBuildInfo(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, info BuildInfo) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	a := &app{ctx: ctx, stdin: stdin, stdout: stdout, stderr: stderr, info: info}
	if len(args) == 0 {
		return usagef("", "missing command")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "encrypt", "decrypt":
		return a.runCrypt(cmd, rest)
	case "keygen":
		return a.runKeygen(rest)
	case "version":
		return a.runVersion(rest)
	case "help":
		return a.runHelp(rest)
	case "--help", "-help", "-h":
		if len(rest) != 0 {
			return usagef("", "unexpected argument after %s", cmd)
		}
		return a.writeHelp(rootHelp)
	case "--version", "-version":
		if len(rest) != 0 {
			return usagef("", "unexpected argument after %s", cmd)
		}
		return a.writeVersion()
	default:
		if strings.HasPrefix(cmd, "-") {
			return usagef("", "unknown flag")
		}
		return usagef("", "unknown command")
	}
}

func (a *app) writeHelp(text string) error {
	if err := checkCtx(a.ctx); err != nil {
		return err
	}
	if err := writeAll(a.stdout, []byte(text)); err != nil {
		return fmt.Errorf("fpe: write help: %w", err)
	}
	return nil
}
