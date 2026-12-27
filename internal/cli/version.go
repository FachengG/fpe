package cli

import (
	"errors"
	"flag"
	"fmt"
	"runtime"
)

func (a *app) writeVersion() error {
	if err := checkCtx(a.ctx); err != nil {
		return err
	}
	info := a.info.normalized()
	text := fmt.Sprintf("fpe version: %s\ncommit: %s\nbuilt: %s\ngo: %s (%s/%s)\n",
		info.Version, info.Commit, info.Built, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	if err := writeAll(a.stdout, []byte(text)); err != nil {
		return fmt.Errorf("fpe: write version information: %w", err)
	}
	return nil
}

func (a *app) runVersion(args []string) error {
	fs := newFlagSet("fpe version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return a.writeHelp(versionHelp)
		}
		return usagef("version", "%s", sanitizeFlagError(err))
	}
	if fs.NArg() != 0 {
		return usagef("version", "unexpected positional argument")
	}
	return a.writeVersion()
}
