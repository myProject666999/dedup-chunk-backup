package backup

import (
	"errors"
	"fmt"
)

// Errors and structured failures. Error text may name a snapshot and may carry
// at most the first 8 hexadecimal characters of a block digest; it must never
// carry block contents.

var (
	// ErrUnsupportedVersion matches *UnsupportedVersionError: a manifest whose
	// version this build cannot read (above 2).
	ErrUnsupportedVersion = errors.New("backup: unsupported snapshot manifest version")
	// ErrManifestCorrupt reports an unreadable or inconsistent manifest.
	ErrManifestCorrupt = errors.New("backup: snapshot manifest is corrupt")
	// ErrSnapshotExists reports a backup naming an existing or in-flight
	// snapshot.
	ErrSnapshotExists = errors.New("backup: snapshot already exists")
	// ErrSnapshotNotFound reports Delete or Restore naming no snapshot.
	ErrSnapshotNotFound = errors.New("backup: snapshot not found")
	// ErrBlockMissing matches *MissingBlockError.
	ErrBlockMissing = errors.New("backup: block missing")
	// ErrBlockCorrupt matches *CorruptBlockError.
	ErrBlockCorrupt = errors.New("backup: block corrupt")
	// ErrInvalidSnapshotName reports a name that cannot be used as a file name.
	ErrInvalidSnapshotName = errors.New("backup: invalid snapshot name")
	// ErrStoreClosed reports an operation on a closed Store.
	ErrStoreClosed = errors.New("backup: store is closed")
)

// UnsupportedVersionError reports a manifest version above 2.
type UnsupportedVersionError struct {
	Snapshot string
	Version  int
}

func (e *UnsupportedVersionError) Error() string {
	return fmt.Sprintf("backup: snapshot %q has unsupported manifest version %d", e.Snapshot, e.Version)
}

func (e *UnsupportedVersionError) Unwrap() error { return ErrUnsupportedVersion }

// BackupError reports a backup whose input failed partway through. Bytes is
// the number of input bytes consumed; blocks already written remain on disk
// unreferenced, no manifest exists, and the session registration has been
// cancelled by the time this is returned.
type BackupError struct {
	Snapshot string
	Bytes    int64
	Err      error
}

func (e *BackupError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("backup: snapshot %q failed after %d bytes", e.Snapshot, e.Bytes)
	}
	return fmt.Sprintf("backup: snapshot %q failed after %d bytes: %v", e.Snapshot, e.Bytes, e.Err)
}

func (e *BackupError) Unwrap() error { return e.Err }

// MissingBlockError reports a restored snapshot that needs a block whose file
// does not exist. It names the snapshot and the digest prefix.
type MissingBlockError struct {
	Snapshot string
	Digest   Digest
}

func (e *MissingBlockError) Error() string {
	return fmt.Sprintf("backup: snapshot %q is missing block %s", e.Snapshot, e.Digest.Short())
}

func (e *MissingBlockError) Unwrap() error { return ErrBlockMissing }

// CorruptBlockError reports a block that does not hash to its name or whose
// length disagrees with the manifest. It names the snapshot and the digest
// prefix. Verify reports these; it never deletes a block.
type CorruptBlockError struct {
	Snapshot string
	Digest   Digest
	Err      error
}

func (e *CorruptBlockError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("backup: snapshot %q has corrupt block %s", e.Snapshot, e.Digest.Short())
	}
	return fmt.Sprintf("backup: snapshot %q has corrupt block %s: %v", e.Snapshot, e.Digest.Short(), e.Err)
}

func (e *CorruptBlockError) Unwrap() error { return ErrBlockCorrupt }

// isNotFoundErr reports whether err wraps ErrSnapshotNotFound.
func isNotFoundErr(err error) bool { return errors.Is(err, ErrSnapshotNotFound) }

// isNotExist reports whether err means a missing file.
func isNotExist(err error) bool { return errors.Is(err, errNotExist) }
