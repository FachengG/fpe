package cli

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
)

type keygenOptions struct {
	bits       stringFlag
	outputFile stringFlag
	force      bool
	bitCount   int
	keyBytes   int
}

// parseKeygenOptions parses flags for keygen. It returns help=true when
// -h/--help was requested. All returned errors are usage errors.
func parseKeygenOptions(args []string) (opts *keygenOptions, help bool, err error) {
	opts = &keygenOptions{}
	fs := newFlagSet("fpe keygen")
	fs.Var(&opts.bits, "bits", "")
	fs.Var(&opts.outputFile, "output-file", "")
	fs.BoolVar(&opts.force, "force", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, true, nil
		}
		return nil, false, usagef("keygen", "%s", sanitizeFlagError(err))
	}
	if fs.NArg() != 0 {
		return nil, false, usagef("keygen", "unexpected positional argument")
	}
	if !opts.bits.set {
		return nil, false, usagef("keygen", "missing required flag --bits")
	}
	switch opts.bits.value {
	case "128":
		opts.bitCount, opts.keyBytes = 128, 16
	case "192":
		opts.bitCount, opts.keyBytes = 192, 24
	case "256":
		opts.bitCount, opts.keyBytes = 256, 32
	default:
		return nil, false, usagef("keygen", "invalid value for --bits: must be 128, 192, or 256")
	}
	if !opts.outputFile.set {
		return nil, false, usagef("keygen", "missing required flag --output-file")
	}
	if opts.outputFile.value == "" {
		return nil, false, usagef("keygen", "--output-file requires a non-empty path")
	}
	return opts, false, nil
}

func (a *app) runKeygen(args []string) error {
	opts, help, err := parseKeygenOptions(args)
	if help {
		return a.writeHelp(keygenHelp)
	}
	if err != nil {
		return err
	}
	if err := checkCtx(a.ctx); err != nil {
		return err
	}
	// Fail fast before consuming randomness if the destination is unusable.
	if err := checkOutputTarget(opts.outputFile.value, opts.force); err != nil {
		return err
	}
	key := make([]byte, opts.keyBytes)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return fmt.Errorf("fpe: keygen: random source failed: %w", err)
	}
	if err := checkCtx(a.ctx); err != nil {
		return err
	}
	content := []byte(hex.EncodeToString(key) + "\n")
	if err := writeFileAtomic(opts.outputFile.value, content, opts.force); err != nil {
		return err
	}
	msg := fmt.Sprintf("Generated AES-%d key.\nKey file: %s\n", opts.bitCount, opts.outputFile.value)
	if err := writeAll(a.stdout, []byte(msg)); err != nil {
		return fmt.Errorf("fpe: write output: %w", err)
	}
	return nil
}
