package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"

	fpe "github.com/FachengG/fpe/fpe"
)

// stringFlag is a single-valued string flag that rejects repeated use.
type stringFlag struct {
	value string
	set   bool
}

func (s *stringFlag) String() string { return s.value }

func (s *stringFlag) Set(v string) error {
	if s.set {
		return errors.New("flag specified more than once")
	}
	s.value = v
	s.set = true
	return nil
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

type cryptOptions struct {
	keyFile      stringFlag
	alphabet     stringFlag
	alphabetFile stringFlag
	tweakHex     stringFlag
	inputFile    stringFlag
	outputFile   stringFlag
	force        bool
	tweak        []byte
}

// parseCryptOptions parses flags for encrypt and decrypt. It returns
// help=true when -h/--help was requested. All returned errors are usage
// errors.
func parseCryptOptions(cmd string, args []string) (opts *cryptOptions, help bool, err error) {
	opts = &cryptOptions{}
	fs := newFlagSet("fpe " + cmd)
	fs.Var(&opts.keyFile, "key-file", "")
	fs.Var(&opts.alphabet, "alphabet", "")
	fs.Var(&opts.alphabetFile, "alphabet-file", "")
	fs.Var(&opts.tweakHex, "tweak-hex", "")
	fs.Var(&opts.inputFile, "input-file", "")
	fs.Var(&opts.outputFile, "output-file", "")
	fs.BoolVar(&opts.force, "force", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, true, nil
		}
		return nil, false, usagef(cmd, "%s", sanitizeFlagError(err))
	}
	if fs.NArg() != 0 {
		return nil, false, usagef(cmd, "unexpected positional argument; input is read from stdin or --input-file")
	}
	if !opts.keyFile.set {
		return nil, false, usagef(cmd, "missing required flag --key-file")
	}
	if !opts.alphabet.set && !opts.alphabetFile.set {
		return nil, false, usagef(cmd, "one of --alphabet or --alphabet-file is required")
	}
	if opts.alphabet.set && opts.alphabetFile.set {
		return nil, false, usagef(cmd, "--alphabet and --alphabet-file are mutually exclusive")
	}
	if opts.keyFile.value == "" {
		return nil, false, usagef(cmd, "--key-file requires a non-empty path")
	}
	if opts.alphabetFile.set && opts.alphabetFile.value == "" {
		return nil, false, usagef(cmd, "--alphabet-file requires a non-empty path")
	}
	if opts.inputFile.set && opts.inputFile.value == "" {
		return nil, false, usagef(cmd, "--input-file requires a non-empty path")
	}
	if opts.outputFile.set && opts.outputFile.value == "" {
		return nil, false, usagef(cmd, "--output-file requires a non-empty path")
	}
	if opts.tweakHex.set {
		tweak, err := parseTweakHex(opts.tweakHex.value)
		if err != nil {
			return nil, false, usagef(cmd, "invalid value for --tweak-hex: %v", err)
		}
		opts.tweak = tweak
	}
	return opts, false, nil
}

// parseTweakHex decodes strict hex: an even number of [0-9a-fA-F] characters
// with no prefix or whitespace. The empty string decodes to an empty tweak.
// Error messages never echo the tweak value.
func parseTweakHex(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd number of hex digits (%d); must be even", len(s))
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		hi, ok := hexNibble(s[2*i])
		if !ok {
			return nil, fmt.Errorf("invalid hex digit at position %d", 2*i)
		}
		lo, ok := hexNibble(s[2*i+1])
		if !ok {
			return nil, fmt.Errorf("invalid hex digit at position %d", 2*i+1)
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func (a *app) runCrypt(cmd string, args []string) error {
	opts, help, err := parseCryptOptions(cmd, args)
	if help {
		return a.writeHelp(cryptHelp(cmd))
	}
	if err != nil {
		return err
	}
	if err := checkCtx(a.ctx); err != nil {
		return err
	}
	// Fail fast on an unusable --output-file before reading any input.
	if opts.outputFile.set {
		if err := checkOutputTarget(opts.outputFile.value, opts.force); err != nil {
			return err
		}
	}
	key, err := loadKeyFile(a.ctx, opts.keyFile.value, a.stderr)
	if err != nil {
		return err
	}
	var alphabet string
	if opts.alphabet.set {
		alphabet = opts.alphabet.value
	} else {
		alphabet, err = readAlphabetFile(a.ctx, opts.alphabetFile.value)
		if err != nil {
			return err
		}
	}
	cipher, err := fpe.NewStringCipher(key, alphabet)
	if err != nil {
		return wrapOp(cmd, err)
	}
	if err := checkCtx(a.ctx); err != nil {
		return err
	}
	var input string
	if opts.inputFile.set {
		input, err = readInputFile(a.ctx, opts.inputFile.value)
	} else {
		input, err = readStdin(a.ctx, a.stdin)
	}
	if err != nil {
		return err
	}
	if err := checkCtx(a.ctx); err != nil {
		return err
	}
	var out string
	if cmd == "encrypt" {
		out, err = cipher.Encrypt(input, opts.tweak)
	} else {
		out, err = cipher.Decrypt(input, opts.tweak)
	}
	if err != nil {
		return wrapOp(cmd, err)
	}
	if err := checkCtx(a.ctx); err != nil {
		return err
	}
	return a.writeResult(opts, []byte(out))
}

func (a *app) writeResult(opts *cryptOptions, out []byte) error {
	if opts.outputFile.set {
		return writeFileAtomic(opts.outputFile.value, out, opts.force)
	}
	if err := writeAll(a.stdout, out); err != nil {
		return fmt.Errorf("fpe: write output: %w", err)
	}
	return nil
}
