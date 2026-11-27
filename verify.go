package backup

// Verify re-hashes every block of a snapshot without repairing anything.

import (
	"errors"
	"fmt"
)

// VerifyBlockFailure describes one block that Verify found unusable.
type VerifyBlockFailure struct {
	Snapshot string
	Digest   Digest
	Err      error
}

func (f VerifyBlockFailure) Error() string {
	return fmt.Sprintf("snapshot %q block %s: %v", f.Snapshot, f.Digest.Short(), f.Err)
}

// VerifyResult lists the failures of a verify pass.
type VerifyResult struct {
	// Failures is non-empty when at least one block could not be verified.
	Failures []VerifyBlockFailure
}

// OK reports whether every block verified.
func (r VerifyResult) OK() bool { return len(r.Failures) == 0 }

// Verify re-reads every block of snapshot name and recomputes its SHA-256
// digest, checking the length recorded in the manifest as well. It reports
// each damaged block together with the snapshot it belongs to, and never
// deletes or repairs anything.
//
// If name is empty, Verify checks every snapshot and reports failures across
// all of them.
func (s *Store) Verify(name string) (VerifyResult, error) {
	if s.isClosed() {
		return VerifyResult{}, ErrStoreClosed
	}
	names := []string{name}
	if name == "" {
		var err error
		names, err = listManifestNames(s.root)
		if err != nil {
			return VerifyResult{}, err
		}
	} else if err := validateSnapshotName(name); err != nil {
		return VerifyResult{}, err
	}

	var res VerifyResult
	for _, n := range names {
		var m manifest
		err := s.withLock(false, func() error {
			var e error
			m, e = loadManifest(s.root, n)
			return e
		})
		if err != nil {
			if errors.Is(err, ErrSnapshotNotFound) {
				if name != "" {
					return VerifyResult{}, err
				}
				// Scanning everything, a manifest deleted concurrently is
				// skipped rather than reported.
				continue
			}
			// A corrupt or unsupported manifest is itself a failure; report it
			// against the snapshot name even when scanning everything.
			res.Failures = append(res.Failures, VerifyBlockFailure{Snapshot: n, Err: err})
			continue
		}
		seen := make(map[Digest]struct{}, len(m.Blocks))
		for _, b := range m.Blocks {
			if _, done := seen[b.Digest]; done {
				continue // verify each distinct block once per snapshot
			}
			seen[b.Digest] = struct{}{}
			err := s.withLock(false, func() error {
				_, e := s.readBlock(n, b)
				return e
			})
			if err != nil {
				// Corrupt, missing and read-error blocks are all reported with
				// the snapshot they were found in; the wrapped error carries the
				// specific cause.
				res.Failures = append(res.Failures, VerifyBlockFailure{Snapshot: n, Digest: b.Digest, Err: err})
			}
		}
	}
	return res, nil
}
