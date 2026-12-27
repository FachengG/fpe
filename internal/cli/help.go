package cli

import "strings"

const rootHelp = `fpe - Format-Preserving Encryption (FF1) CLI

Usage:
  fpe <command> [options]
  fpe --help | -h
  fpe --version

Commands:
  encrypt    Encrypt input read from stdin or --input-file
  decrypt    Decrypt input read from stdin or --input-file
  keygen     Generate a random AES key file
  version    Print version and build information
  help       Show this help or help for a command

Examples:
  fpe keygen --bits 256 --output-file key.hex
  printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789
  fpe encrypt --key-file key.hex --alphabet 0123456789 --input-file plain.txt --output-file cipher.txt
  fpe decrypt --key-file key.hex --alphabet 0123456789 --input-file cipher.txt --output-file plain.txt

Keys and plaintext are never accepted as command-line arguments: keys come
from a key file (or fpe keygen) and input comes from stdin or --input-file.

Use "fpe <command> --help" for command-specific help.
`

func cryptHelp(cmd string) string {
	var b strings.Builder
	if cmd == "decrypt" {
		b.WriteString(`fpe decrypt - decrypt a string with FF1 (format-preserving encryption)

Usage:
  fpe decrypt --key-file PATH (--alphabet STR | --alphabet-file PATH)
              [--tweak-hex HEX] [--input-file PATH] [--output-file PATH] [--force]

Reads ciphertext from stdin (default) or --input-file, decrypts it with
fpe.StringCipher (NIST SP 800-38G FF1), and writes the plaintext to stdout
(default) or --output-file. Input bytes are used exactly as read: no
trimming, newline conversion, case folding, or Unicode normalization.

`)
	} else {
		b.WriteString(`fpe encrypt - encrypt a string with FF1 (format-preserving encryption)

Usage:
  fpe encrypt --key-file PATH (--alphabet STR | --alphabet-file PATH)
              [--tweak-hex HEX] [--input-file PATH] [--output-file PATH] [--force]

Reads plaintext from stdin (default) or --input-file, encrypts it with
fpe.StringCipher (NIST SP 800-38G FF1), and writes the ciphertext to stdout
(default) or --output-file. Input bytes are used exactly as read: no
trimming, newline conversion, case folding, or Unicode normalization.

`)
	}
	b.WriteString(`Flags:
  --key-file PATH       Required. Hex-encoded AES key file (AES-128/192/256).
  --alphabet STR        Alphabet as a string of Unicode code points (UTF-8
                        runes), 2..65536 unique runes. Exactly one of
                        --alphabet or --alphabet-file is required.
  --alphabet-file PATH  Read the alphabet from the exact raw bytes of PATH.
                        Nothing is trimmed: a trailing newline in the file is
                        an alphabet symbol.
  --tweak-hex HEX       Optional tweak as strict hex (even length, digits
                        0-9a-fA-F only, no 0x prefix). The default is the
                        empty tweak (zero bytes); --tweak-hex "" is also valid.
  --input-file PATH     Read input bytes from PATH instead of stdin.
  --output-file PATH    Write the result to PATH instead of stdout. Uses a
                        mode-0600 temp file in the same directory, then renames
                        it into place. Refuses to overwrite an existing file
                        unless --force is given.
  --force               Allow replacing an existing --output-file.
  -h, --help            Show this help.

Key file format:
  Exactly 32, 48, or 64 hex characters (16, 24, or 32 bytes for AES-128,
  AES-192, or AES-256), optionally followed by one "\n" or "\r\n". No other
  whitespace, prefix, or extra lines are allowed.

Validation and limits:
  Every input rune must be in the alphabet, and the domain must satisfy
  alphabet_size^rune_count >= 1,000,000 (for example, at least 6 digits).
  The result has the same rune count as the input. FF1 is deterministic and
  unauthenticated: a wrong key or tweak can still "decrypt" to valid-looking
  symbols. Limits: input 64 MiB, alphabet file 1 MiB, key file 4 KiB. Output
  is written only after the operation succeeds.
`)
	if cmd == "decrypt" {
		b.WriteString(`
Examples:
  printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789 > cipher.txt
  fpe decrypt --key-file key.hex --alphabet 0123456789 --input-file cipher.txt
  printf '%s' '<ciphertext>' | fpe decrypt --key-file key.hex --alphabet 0123456789 --tweak-hex 00ff

  printf '%s' omits the trailing newline that echo adds (echo would make the
  input one rune longer, and the newline is usually not in the alphabet). On
  Windows, piping strings from PowerShell can also add a newline; prefer
  files written without one:
  [IO.File]::WriteAllText("$PWD\cipher.txt", "<ciphertext>", [Text.UTF8Encoding]::new($false))
  fpe decrypt --key-file key.hex --alphabet 0123456789 --input-file cipher.txt --output-file plain.txt
`)
	} else {
		b.WriteString(`
Examples:
  printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789
  fpe encrypt --key-file key.hex --alphabet-file digits.txt --input-file in.txt --output-file out.txt
  printf '%s' '1234567890' | fpe encrypt --key-file key.hex --alphabet 0123456789 --tweak-hex 00ff

  printf '%s' omits the trailing newline that echo adds (echo would make the
  input one rune longer, and the newline is usually not in the alphabet). On
  Windows, piping strings from PowerShell can also add a newline; prefer
  files written without one:
  [IO.File]::WriteAllText("$PWD\in.txt", "1234567890", [Text.UTF8Encoding]::new($false))
  fpe encrypt --key-file key.hex --alphabet 0123456789 --input-file in.txt --output-file out.txt
`)
	}
	return b.String()
}

const keygenHelp = `fpe keygen - generate a random AES key file

Usage:
  fpe keygen --bits 128|192|256 --output-file PATH [--force]

Generates a key with crypto/rand and writes it as lowercase hex followed by a
single newline (32, 48, or 64 hex characters for AES-128, AES-192, AES-256).
The key is never printed to stdout or stderr.

Flags:
  --bits N            Required. Key size: 128, 192, or 256.
  --output-file PATH  Required. Destination key file. Written through a
                      mode-0600 temp file in the same directory, then renamed
                      into place. Refuses to overwrite an existing file
                      unless --force is given.
  --force             Allow replacing an existing --output-file.
  -h, --help          Show this help.

On success the only stdout output is:
  Generated AES-<bits> key.
  Key file: <PATH>

Examples:
  fpe keygen --bits 256 --output-file key.hex
  fpe keygen --bits 128 --output-file existing.hex --force
`

const versionHelp = `fpe version - print version and build information

Usage:
  fpe version
  fpe --version

Prints the version, commit, and build metadata embedded at build time
(defaults: dev, unknown, unknown), followed by the Go runtime version and
OS/architecture. The reported version is informational and is not a minimum
Go version requirement.

Flags:
  -h, --help  Show this help.
`

const helpHelp = `fpe help - show help

Usage:
  fpe help [command]

Without a command, prints the root help. With a command, prints help for one
of: encrypt, decrypt, keygen, version, help.

Commands:
  encrypt  Encrypt input read from stdin or --input-file
  decrypt  Decrypt input read from stdin or --input-file
  keygen   Generate a random AES key file
  version  Print version and build information
  help     Show this help

Flags:
  -h, --help  Show this help.
`

func (a *app) runHelp(args []string) error {
	if len(args) == 0 {
		return a.writeHelp(rootHelp)
	}
	if len(args) > 1 {
		return usagef("help", "too many arguments")
	}
	switch args[0] {
	case "-h", "--help", "-help":
		return a.writeHelp(helpHelp)
	case "encrypt":
		return a.writeHelp(cryptHelp("encrypt"))
	case "decrypt":
		return a.writeHelp(cryptHelp("decrypt"))
	case "keygen":
		return a.writeHelp(keygenHelp)
	case "version":
		return a.writeHelp(versionHelp)
	case "help":
		return a.writeHelp(helpHelp)
	default:
		return usagef("help", "unknown help topic")
	}
}
