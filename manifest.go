package backup

// Snapshot manifest format.
//
// A manifest is immutable once published: it is written to a temporary file,
// synced, renamed into place, and the manifest directory is synced. Version 2
// is current and records the logical length. Version 1 predates that field; its
// logical length is derived as the sum of block lengths. Any version above 2 is
// rejected with ErrUnsupportedVersion.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

const (
	// ManifestVersion is the version this build writes.
	ManifestVersion = 2
	// manifestDirName holds snapshot manifests under the store root.
	manifestDirName = "manifests"
	// blockDirName holds block files under the store root.
	blockDirName = "blocks"
	// sessionDirName holds session registrations under the store root.
	sessionDirName = "sessions"
	// refcountsFileName is the reference-count cache, relative to the root.
	refcountsFileName = "refcounts.json"
	// manifestSuffix is appended to a snapshot name to make its file name.
	manifestSuffix = ".json"
)

// manifestBlock is one occurrence of a block inside a snapshot. A block may
// occur more than once; each occurrence contributes its length.
type manifestBlock struct {
	Digest Digest `json:"digest"`
	Length int64  `json:"length"`
}

// manifest is the in-memory snapshot description.
type manifest struct {
	Version       int
	Name          string
	Created       time.Time
	LogicalLength int64
	Blocks        []manifestBlock
}

// wireManifest is the JSON shape. LogicalLength is a pointer so that a missing
// field (version 1) is distinguishable from a present zero.
type wireManifest struct {
	Version       int             `json:"version"`
	Name          string          `json:"name"`
	Created       time.Time       `json:"created"`
	LogicalLength *int64          `json:"logical_length,omitempty"`
	Blocks        []manifestBlock `json:"blocks"`
}

// MarshalJSON encodes a digest as its full lowercase hexadecimal string.
func (d Digest) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.String())
}

// UnmarshalJSON parses a 64-character hexadecimal digest.
func (d *Digest) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	p, err := ParseDigest(s)
	if err != nil {
		return err
	}
	*d = p
	return nil
}

// validateSnapshotName rejects names unsafe as file names: empty, longer than
// 128 characters, starting with a dot, or containing anything but letters,
// digits, '.', '_' and '-'.
func validateSnapshotName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: empty name", ErrInvalidSnapshotName)
	}
	if len(name) > 128 {
		return fmt.Errorf("%w: %q is longer than 128 characters", ErrInvalidSnapshotName, name)
	}
	if strings.HasPrefix(name, ".") {
		return fmt.Errorf("%w: %q begins with a dot", ErrInvalidSnapshotName, name)
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '.' && r != '_' && r != '-' {
			return fmt.Errorf("%w: %q contains a disallowed character", ErrInvalidSnapshotName, name)
		}
	}
	return nil
}

// encodeManifest returns the canonical JSON for m.
func encodeManifest(m manifest) ([]byte, error) {
	logical := m.LogicalLength
	w := wireManifest{
		Version:       ManifestVersion,
		Name:          m.Name,
		Created:       m.Created.UTC(),
		LogicalLength: &logical,
		Blocks:        m.Blocks,
	}
	if w.Blocks == nil {
		// Always encode an empty array rather than null.
		w.Blocks = []manifestBlock{}
	}
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("backup: encoding manifest for %q: %w", m.Name, err)
	}
	return append(b, '\n'), nil
}

// decodeManifest parses manifest JSON. name is the snapshot name implied by the
// file name; it is used in error messages and checked for consistency.
func decodeManifest(data []byte, name string) (manifest, error) {
	var w wireManifest
	if err := json.Unmarshal(data, &w); err != nil {
		return manifest{}, fmt.Errorf("%w: snapshot %q: %v", ErrManifestCorrupt, name, err)
	}
	if w.Version > ManifestVersion {
		return manifest{}, &UnsupportedVersionError{Snapshot: name, Version: w.Version}
	}
	if w.Version < 1 {
		return manifest{}, fmt.Errorf("%w: snapshot %q has version %d", ErrManifestCorrupt, name, w.Version)
	}
	if w.Name != "" && w.Name != name {
		return manifest{}, fmt.Errorf("%w: snapshot %q names itself %q", ErrManifestCorrupt, name, w.Name)
	}
	var derived int64
	for i, b := range w.Blocks {
		if b.Digest.IsZero() {
			return manifest{}, fmt.Errorf("%w: snapshot %q block %d has an empty digest", ErrManifestCorrupt, name, i)
		}
		if b.Length < 0 {
			return manifest{}, fmt.Errorf("%w: snapshot %q block %d has a negative length", ErrManifestCorrupt, name, i)
		}
		derived += b.Length
	}
	logical := derived
	if w.LogicalLength != nil {
		if *w.LogicalLength < 0 {
			return manifest{}, fmt.Errorf("%w: snapshot %q has a negative logical length", ErrManifestCorrupt, name)
		}
		logical = *w.LogicalLength
	}
	// Version 1 has no logical length; the value derived above is the
	// documented fallback. A version 2 file without the field is also derived
	// rather than rejected: it is usable and consistent.
	m := manifest{
		Version:       w.Version,
		Name:          name,
		Created:       w.Created,
		LogicalLength: logical,
		Blocks:        w.Blocks,
	}
	if m.Blocks == nil {
		m.Blocks = []manifestBlock{}
	}
	// A version-2 manifest whose declared length disagrees with its blocks is
	// corrupt; the sum is authoritative for restore arithmetic.
	if w.Version >= 2 && w.LogicalLength != nil && logical != derived {
		return manifest{}, fmt.Errorf("%w: snapshot %q declares logical length %d but blocks sum to %d",
			ErrManifestCorrupt, name, logical, derived)
	}
	return m, nil
}

// manifestPath returns the manifest path of a snapshot.
func manifestPath(root, name string) string {
	return filepath.Join(root, manifestDirName, name+manifestSuffix)
}

// loadManifest reads one snapshot manifest, or reports ErrSnapshotNotFound.
func loadManifest(root, name string) (manifest, error) {
	data, err := os.ReadFile(manifestPath(root, name))
	if err != nil {
		if isNotExist(err) {
			return manifest{}, fmt.Errorf("%w: %q", ErrSnapshotNotFound, name)
		}
		return manifest{}, fmt.Errorf("backup: reading manifest for %q: %w", name, err)
	}
	return decodeManifest(data, name)
}

// listManifestNames returns the snapshot names present on disk, sorted by name.
// Temporary and foreign files are ignored.
func listManifestNames(root string) ([]string, error) {
	dir := filepath.Join(root, manifestDirName)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if isNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("backup: listing manifests: %w", err)
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, manifestSuffix) || isTempName(n) {
			continue
		}
		names = append(names, strings.TrimSuffix(n, manifestSuffix))
	}
	return names, nil
}
