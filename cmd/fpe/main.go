// Command fpe is a command-line interface for format-preserving encryption
// (FF1) built on the public github.com/FachengG/fpe/fpe API.
//
// Usage:
//
//	fpe <command> [options]
//
// Commands are encrypt, decrypt, keygen, version, and help. Run
// "fpe help" or "fpe help <command>" for details.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/FachengG/fpe/internal/cli"
)

// Build metadata injected by release ldflags:
//
//	-X main.version=... -X main.commit=... -X main.built=...
var (
	version = "dev"
	commit  = "unknown"
	built   = "unknown"
)

func main() {
	os.Exit(realMain())
}

func realMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
}

// run executes the CLI and maps the result to a process exit code:
//
//	0   success (encrypt, decrypt, keygen, version, help, --help, --version)
//	1   runtime, cryptographic, validation, or I/O error
//	2   invalid command-line usage
//	130 interrupted (ctx canceled)
//
// Any returned error is printed to stderr exactly once.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stderr == nil {
		stderr = io.Discard
	}
	err := cli.RunWithBuildInfo(ctx, args, stdin, stdout, stderr, cli.BuildInfo{
		Version: version,
		Commit:  commit,
		Built:   built,
	})
	if err == nil {
		return 0
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "fpe: interrupted")
		return 130
	}
	fmt.Fprintln(stderr, err)
	if cli.IsUsageError(err) {
		return 2
	}
	return 1
}
