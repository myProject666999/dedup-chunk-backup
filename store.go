package backup

// Package backup implements a content-defined, deduplicating local backup
// store using only the Go standard library.
//
// The store keeps chunks ("blocks") on disk under their SHA-256 digest and
// records each backup as a versioned snapshot manifest. Deleting a snapshot
// only removes its manifest; GC then collects blocks that no manifest reaches
// and that no live backup session protects.
//
// The chunk split rule and its parameters are fixed by the specification:
// minimum 2048 bytes, maximum 16384 bytes, a 256-entry gear table, and a
// boundary when the top 12 bits of the rolling hash are all zero. See
// docs/DESIGN.md.
//
// Log messages and errors may contain a snapshot name and at most the first 8
// hexadecimal characters of a block digest; they never contain block contents.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

// Logger receives warnings about recoverable inconsistencies, such as a
// reference-count cache that disagreed with the manifests and was rebuilt. It
// must not log block contents, and any digest it mentions must be shortened to
// 8 characters.
type Logger interface {
	Warnf(format string, args ...any)
}

type nopLogger struct{}

func (nopLogger) Warnf(string, ...any) {}

// Options configures a Store.
type Options struct {
	// Root is the directory holding the store. Required.
	Root string
	// Clock supplies the current time for snapshot timestamps and for judging
	// whether a dead session registration has expired. It defaults to time.Now.
	Clock func() time.Time
	// Logger receives warnings and may be nil.
	Logger Logger
	// SessionTimeout is how long a backup session's registration keeps
	// protecting its blocks after that session's last activity. Registrations
	// idle longer than this are treated as stale on Open and GC. It defaults
	// to one hour.
	SessionTimeout time.Duration
}

const defaultSessionTimeout = time.Hour

// Snapshot describes one committed snapshot.
type Snapshot struct {
	Name          string    // snapshot name
	Created       time.Time // commit time, from the injected clock
	LogicalLength int64     // sum of block lengths over all occurrences
	BlockCount    int       // block occurrences, repeats included
	UniqueBlocks  int       // distinct blocks referenced
}

// Store is a local backup store. It is safe for concurrent use by multiple
// goroutines, including across distinct Store values that share one root.
type Store struct {
	root    string
	clock   func() time.Time
	logger  Logger
	timeout time.Duration

	lockPath string

	mu       sync.Mutex
	closed   bool
	counts   map[Digest]int // reference-count cache; advisory only
	sessions map[string]*Session
	reserved map[string]bool // snapshot names claimed by in-flight backups
}

// Open opens or initialises a store rooted at opts.Root. On open it removes
// temporary files left by interrupted atomic writes, discards backup-session
// registrations idle past the session timeout, and reconciles the
// reference-count cache with the manifests, logging one Warn if they differ.
func Open(opts Options) (*Store, error) {
	if opts.Root == "" {
		return nil, fmt.Errorf("backup: Options.Root is required")
	}
	s := &Store{
		root:     opts.Root,
		clock:    opts.Clock,
		logger:   opts.Logger,
		timeout:  opts.SessionTimeout,
		counts:   make(map[Digest]int),
		sessions: make(map[string]*Session),
		reserved: make(map[string]bool),
	}
	if s.clock == nil {
		s.clock = time.Now
	}
	if s.logger == nil {
		s.logger = nopLogger{}
	}
	if s.timeout <= 0 {
		s.timeout = defaultSessionTimeout
	}
	s.lockPath = filepath.Join(s.root, "store.lock")

	for _, d := range []string{s.root, s.blockDir(), s.manifestDir(), s.sessionDir()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("backup: creating %s: %w", d, err)
		}
	}
	if err := s.cleanTemporaries(); err != nil {
		return nil, err
	}
	if err := s.expireSessions(false); err != nil {
		return nil, err
	}
	if err := s.loadCounts(); err != nil {
		return nil, err
	}
	if err := s.reconcileCounts(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) blockDir() string    { return filepath.Join(s.root, blockDirName) }
func (s *Store) manifestDir() string { return filepath.Join(s.root, manifestDirName) }
func (s *Store) sessionDir() string  { return filepath.Join(s.root, sessionDirName) }
func (s *Store) countsPath() string  { return filepath.Join(s.root, refcountsFileName) }
func (s *Store) blockPath(d Digest) string {
	return filepath.Join(s.blockDir(), d.String())
}

// Close marks the store closed and closes any open session journal handles it
// owns. It does not wait for in-flight backups and does not remove their
// registrations: an abandoned registration is what a crashed process leaves
// behind, and is handled by the timeout rules.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	sessions := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		sess.closeJournal()
	}
	return nil
}

func (s *Store) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// withLock runs fn while holding the store's advisory file lock. A shared lock
// excludes only GC; an exclusive lock also excludes block writes. The lock
// lives on an open file description, so distinct Store values and distinct
// processes sharing one root serialise against each other too.
func (s *Store) withLock(exclusive bool, fn func() error) error {
	f, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return fmt.Errorf("backup: opening lock file: %w", err)
	}
	defer f.Close()
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		return fmt.Errorf("backup: acquiring store lock: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

// cleanTemporaries removes dot-prefixed temporary files left by interrupted
// atomic writes. Only names created by os.CreateTemp are touched.
func (s *Store) cleanTemporaries() error {
	for _, dir := range []string{s.root, s.blockDir(), s.manifestDir(), s.sessionDir()} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if isNotExist(err) {
				continue
			}
			return fmt.Errorf("backup: listing %s: %w", dir, err)
		}
		removed := false
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !isTempName(name) {
				continue
			}
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !isNotExist(err) {
				return fmt.Errorf("backup: removing leftover temporary %s: %w", name, err)
			}
			removed = true
		}
		if removed {
			if err := syncDir(dir); err != nil {
				return err
			}
		}
	}
	return nil
}

// isTempName reports whether name is a temporary file made by os.CreateTemp.
func isTempName(name string) bool {
	const prefix = ".tmp-"
	return len(name) > len(prefix) && name[:len(prefix)] == prefix
}

// Backup stores r as a snapshot named name and returns its description.
//
// The durability-relevant order is:
//  1. the session registration is written and synced;
//  2. for each chunk: the digest is added to the registration and the
//     registration synced, then the block is written to a temporary file,
//     synced, renamed to its digest name, and the block directory synced;
//  3. the manifest is written to a temporary file, synced, renamed to its
//     final name, and the manifest directory synced;
//  4. the session registration is removed;
//  5. the reference-count cache is updated, best effort.
//
// A crash before step 3's rename leaves no snapshot and the written blocks
// unreferenced. A crash after it leaves a complete snapshot whose count cache
// is repaired at the next Open. If reading r fails, the error is a
// *BackupError carrying the number of bytes read; the session is cancelled and
// blocks already written are left in the store unreferenced.
func (s *Store) Backup(name string, r io.Reader) (Snapshot, error) {
	if s.isClosed() {
		return Snapshot{}, ErrStoreClosed
	}
	sess, err := s.Begin(name)
	if err != nil {
		return Snapshot{}, err
	}

	splitter := NewSplitter(r)
	for {
		data, err := splitter.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Snapshot{}, failBackup(sess, splitter.TotalRead(), err)
		}
		if _, _, err := sess.AddChunk(data); err != nil {
			return Snapshot{}, failBackup(sess, splitter.TotalRead(), err)
		}
	}
	return sess.Commit()
}

// failBackup cancels a failed session and returns a *BackupError. It is used on
// every failure path of Backup.
func failBackup(sess *Session, bytesRead int64, err error) error {
	if cerr := sess.Cancel(); cerr != nil {
		sess.store.logger.Warnf("backup: cancelling session for %q: %v", sess.name, cerr)
	}
	return &BackupError{Snapshot: sess.name, Bytes: bytesRead, Err: err}
}

// Restore writes the concatenation of snapshot name's blocks to w. Every block
// is re-hashed before it is written, so corrupt data is never emitted. A
// missing block yields *MissingBlockError; a block whose bytes do not match its
// digest or its recorded length yields *CorruptBlockError. Both name the
// snapshot and the digest prefix.
func (s *Store) Restore(name string, w io.Writer) error {
	if s.isClosed() {
		return ErrStoreClosed
	}
	if err := validateSnapshotName(name); err != nil {
		return err
	}
	// Hold the shared lock for the whole restore, not per block. A GC takes
	// the exclusive lock, so this keeps collection from running between two
	// blocks of the same snapshot and deleting a block that has not been read
	// yet. The writer may block for a long time; that only delays GC, never
	// correctness.
	return s.withLock(false, func() error {
		m, err := loadManifest(s.root, name)
		if err != nil {
			return err
		}
		for _, b := range m.Blocks {
			data, err := s.readBlock(name, b)
			if err != nil {
				return err
			}
			if _, err := w.Write(data); err != nil {
				return fmt.Errorf("backup: writing restored data for %q: %w", name, err)
			}
		}
		return nil
	})
}

// readBlock loads and verifies one block. The caller holds the shared lock.
func (s *Store) readBlock(snapshot string, b manifestBlock) ([]byte, error) {
	data, err := os.ReadFile(s.blockPath(b.Digest))
	if err != nil {
		if isNotExist(err) {
			return nil, &MissingBlockError{Snapshot: snapshot, Digest: b.Digest}
		}
		return nil, fmt.Errorf("backup: reading block %s for %q: %w", b.Digest.Short(), snapshot, err)
	}
	if got := DigestOf(data); got != b.Digest {
		return nil, &CorruptBlockError{Snapshot: snapshot, Digest: b.Digest, Err: fmt.Errorf("content hashes to %s", got.Short())}
	}
	if int64(len(data)) != b.Length {
		return nil, &CorruptBlockError{Snapshot: snapshot, Digest: b.Digest, Err: fmt.Errorf("length is %d, manifest says %d", len(data), b.Length)}
	}
	return data, nil
}

// Delete removes snapshot name's manifest. Blocks become collectable once no
// manifest reaches them and no session protects them; GC performs the removal.
// The reference-count cache is refreshed best effort.
func (s *Store) Delete(name string) error {
	if s.isClosed() {
		return ErrStoreClosed
	}
	if err := validateSnapshotName(name); err != nil {
		return err
	}
	// Check existence and remove under one shared lock so a concurrent
	// collector or listing cannot observe a half-deleted snapshot pair.
	if err := s.withLock(false, func() error {
		if _, e := loadManifest(s.root, name); e != nil {
			return e
		}
		if err := os.Remove(manifestPath(s.root, name)); err != nil {
			if isNotExist(err) {
				return fmt.Errorf("%w: %q", ErrSnapshotNotFound, name)
			}
			return fmt.Errorf("backup: deleting snapshot %q: %w", name, err)
		}
		return syncDir(s.manifestDir())
	}); err != nil {
		return err
	}
	if err := s.refreshCounts(); err != nil {
		s.logger.Warnf("backup: snapshot %q deleted but reference counts were not updated: %v", name, err)
	}
	return nil
}

// List returns every committed snapshot, ordered by name.
func (s *Store) List() ([]Snapshot, error) {
	if s.isClosed() {
		return nil, ErrStoreClosed
	}
	names, err := listManifestNames(s.root)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]Snapshot, 0, len(names))
	for _, name := range names {
		m, err := loadManifest(s.root, name)
		if err != nil {
			if errors.Is(err, ErrSnapshotNotFound) {
				continue
			}
			return nil, err
		}
		out = append(out, snapshotOf(m))
	}
	return out, nil
}

func snapshotOf(m manifest) Snapshot {
	unique := make(map[Digest]struct{}, len(m.Blocks))
	for _, b := range m.Blocks {
		unique[b.Digest] = struct{}{}
	}
	return Snapshot{
		Name:          m.Name,
		Created:       m.Created,
		LogicalLength: m.LogicalLength,
		BlockCount:    len(m.Blocks),
		UniqueBlocks:  len(unique),
	}
}

func (s *Store) reserveName(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrStoreClosed
	}
	if s.reserved[name] {
		return fmt.Errorf("%w: %q is already being written", ErrSnapshotExists, name)
	}
	s.reserved[name] = true
	return nil
}

func (s *Store) releaseName(name string) {
	s.mu.Lock()
	delete(s.reserved, name)
	s.mu.Unlock()
}

func newSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("backup: generating session id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
