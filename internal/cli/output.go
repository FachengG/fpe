package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// checkOutputTarget verifies that path can be used as an output file. It
// refuses directories and, unless force is true, any existing path. Lstat is
// used, so an existing symlink (even a dangling one) counts as existing.
func checkOutputTarget(path string, force bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("fpe: output file %q: %w", path, err)
	}
	if fi.IsDir() {
		return fmt.Errorf("fpe: output file %q is a directory", path)
	}
	if !force {
		return fmt.Errorf("fpe: output file %q already exists (use --force to overwrite)", path)
	}
	return nil
}

// writeFileAtomic writes data to path with mode 0600 using a temporary file
// in the same directory followed by a rename. Without force it refuses to
// replace an existing path; with force the rename replaces it. On any failure
// the temporary file is removed and any existing target is left untouched.
func writeFileAtomic(path string, data []byte, force bool) error {
	if err := checkOutputTarget(path, force); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	f, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("fpe: create temporary output file for %q: %w", path, err)
	}
	tmp := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("fpe: set permissions on temporary output file for %q: %w", path, err)
	}
	if err := writeAll(f, data); err != nil {
		return fmt.Errorf("fpe: write output file %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fpe: sync output file %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("fpe: close output file %q: %w", path, err)
	}
	if !force {
		// Re-check to narrow the window between the first check and rename.
		// Placement is still not atomic against a concurrent creator on all
		// platforms; see docs/CLI.md.
		if err := checkOutputTarget(path, false); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("fpe: replace output file %q: %w", path, err)
	}
	committed = true
	return nil
}
