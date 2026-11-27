package backup

// Durable file helpers. The store's correctness rests on one rule: a final
// file name exists only after its contents were written, synced, and
// atomically renamed into place. Every final file is therefore complete.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// errNotExist aliases fs.ErrNotExist so callers in this package have one name.
var errNotExist = fs.ErrNotExist

// writeFileAtomic writes data into dir as a new file, syncs it, renames it to
// finalName, and syncs the directory. If any step fails, no file named
// finalName is left behind and the temporary file is removed.
func writeFileAtomic(dir, finalName string, data []byte) error {
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("backup: creating temporary file in %s: %w", dir, err)
	}
	tmp := f.Name()
	fail := func(op string, cause error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: %s %s: %w", op, finalName, cause)
	}
	if _, err := f.Write(data); err != nil {
		return fail("writing", err)
	}
	if err := f.Sync(); err != nil {
		return fail("syncing", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: closing %s: %w", finalName, err)
	}
	final := filepath.Join(dir, finalName)
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: renaming %s into place: %w", finalName, err)
	}
	return syncDir(dir)
}

// syncDir flushes a directory so that creations and renames inside it are
// durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("backup: opening directory %s for sync: %w", dir, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("backup: syncing directory %s: %w", dir, err)
	}
	return nil
}

var _ = errors.Is
