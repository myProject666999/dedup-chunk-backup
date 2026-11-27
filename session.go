package backup

// Backup sessions.
//
// A backup session is registered on disk before its first block is written or
// hit. While the registration is live, every block the session wrote or hit is
// protected from GC, even if it has become unreachable from every manifest.
// Protection ends when the session commits or cancels, or when the registration
// has been idle longer than the session timeout and is judged stale.
//
// The registration is an append-only journal, one JSON object per line:
//
//	{"t":"header","id":"...","name":"...","created":"..."}      first line
//	{"t":"block","d":"<64 hex>","at":"..."}                     one per digest
//
// Each block line is appended and fsynced before the corresponding block file
// is created, so a block file never exists with its protection missing. The
// journal is append-only rather than rewritten, so protecting the n-th block
// costs one small write, not a rewrite of the previous n-1: a backup of a
// million chunks stays linear instead of quadratic.
//
// A crash can leave a torn final line. The reader drops an unparsable trailing
// line (that block was never durably protected, and its file was never
// created). A journal whose header is missing or invalid is ignored and
// removed, since such a file can only come from an external torn write.
//
// Two ordering rules make collection safe:
//
//   - protection is durable before the block file exists;
//   - Commit (publish manifest, then remove registration) and GC both run under
//     the store's exclusive lock, so GC never observes "manifest not published"
//     and "session already gone" at the same time.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	sessionSuffix   = ".jsonl"
	sessionEvHeader = "header"
	sessionEvBlock  = "block"
)

// sessionEvent is one line of a session journal.
type sessionEvent struct {
	Type    string    `json:"t"`
	ID      string    `json:"id,omitempty"`
	Name    string    `json:"name,omitempty"`
	Created time.Time `json:"created,omitempty"`
	Digest  Digest    `json:"d,omitempty"`
	At      time.Time `json:"at,omitempty"`
}

// sessionRecord is the replayed state of a session journal.
type sessionRecord struct {
	ID           string
	Name         string
	Created      time.Time
	LastActivity time.Time
	Blocks       []Digest
}

// Session is an in-progress backup. Chunks are added one at a time, so a caller
// can stream an arbitrarily large input, and a caller (or test) can drive the
// interleaving of a session with Delete and GC explicitly.
//
// A Session is not safe for concurrent use by multiple goroutines, but it may
// coexist with other sessions and with a concurrent GC.
type Session struct {
	store *Store
	id    string
	name  string

	mu           sync.Mutex
	created      time.Time
	lastActivity time.Time
	protected    map[Digest]struct{}
	blocks       []manifestBlock // occurrences, in order
	f            *os.File        // append-only journal
	closed       bool            // journal file closed
	done         bool            // session committed or cancelled
}

// Begin starts a backup session that will publish a snapshot named name. The
// name is claimed against existing manifests and against other in-flight
// backups in this process. The journal's header is durable before Begin returns.
func (s *Store) Begin(name string) (*Session, error) {
	if s.isClosed() {
		return nil, ErrStoreClosed
	}
	if err := validateSnapshotName(name); err != nil {
		return nil, err
	}
	if _, err := loadManifest(s.root, name); err == nil {
		return nil, fmt.Errorf("%w: %q", ErrSnapshotExists, name)
	} else if !isNotFoundErr(err) {
		return nil, err
	}
	if err := s.reserveName(name); err != nil {
		return nil, err
	}
	id, err := newSessionID()
	if err != nil {
		s.releaseName(name)
		return nil, err
	}
	now := s.clock().UTC()
	sess := &Session{
		store:        s,
		id:           id,
		name:         name,
		created:      now,
		lastActivity: now,
		protected:    make(map[Digest]struct{}),
	}
	if err := sess.persistHeader(); err != nil {
		s.releaseName(name)
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		sess.closeJournal()
		_ = os.Remove(s.sessionFilePath(id))
		s.releaseName(name)
		return nil, ErrStoreClosed
	}
	s.sessions[id] = sess
	s.mu.Unlock()
	return sess, nil
}

// AddChunk stores data as a block if it is not already present, and records the
// occurrence in the pending snapshot. It reports whether the block was already
// present (a hit). On a hit the contents are not read: the block file name is
// the digest, so a file's existence is the comparison.
func (sess *Session) AddChunk(data []byte) (Digest, bool, error) {
	if len(data) == 0 {
		return Digest{}, false, fmt.Errorf("backup: refusing to store an empty chunk")
	}
	if len(data) > MaxChunkSize {
		return Digest{}, false, fmt.Errorf("backup: chunk is %d bytes, over the %d-byte maximum", len(data), MaxChunkSize)
	}
	d := DigestOf(data)

	var hit bool
	err := sess.store.withLock(false, func() error {
		if err := sess.protect(d); err != nil {
			return err
		}
		if _, err := os.Stat(sess.store.blockPath(d)); err == nil {
			hit = true
			return nil
		} else if !isNotExist(err) {
			return fmt.Errorf("backup: checking block %s: %w", d.Short(), err)
		}
		return writeFileAtomic(sess.store.blockDir(), d.String(), data)
	})
	if err != nil {
		return Digest{}, false, err
	}

	sess.mu.Lock()
	sess.blocks = append(sess.blocks, manifestBlock{Digest: d, Length: int64(len(data))})
	sess.mu.Unlock()
	return d, hit, nil
}

// Commit publishes the pending snapshot: manifest written atomically, then the
// session journal removed, then the reference-count cache refreshed (best
// effort). Publishing and retiring happen under the exclusive store lock, which
// is what makes them atomic with respect to GC.
func (sess *Session) Commit() (Snapshot, error) {
	sess.mu.Lock()
	if sess.done {
		sess.mu.Unlock()
		return Snapshot{}, ErrStoreClosed
	}
	blocks := append([]manifestBlock(nil), sess.blocks...)
	sess.mu.Unlock()

	var logical int64
	for _, b := range blocks {
		logical += b.Length
	}
	m := manifest{
		Name:          sess.name,
		Created:       sess.store.clock().UTC(),
		LogicalLength: logical,
		Blocks:        blocks,
	}
	data, err := encodeManifest(m)
	if err != nil {
		return Snapshot{}, err
	}
	err = sess.store.withLock(true, func() error {
		sess.mu.Lock()
		if sess.done {
			sess.mu.Unlock()
			return ErrStoreClosed
		}
		sess.mu.Unlock()

		// Claim the final name under the exclusive lock. Claiming earlier (in
		// Begin) only guards this process; another process backing up the same
		// name would otherwise have its manifest silently renamed over.
		if _, statErr := os.Stat(manifestPath(sess.store.root, sess.name)); statErr == nil {
			sess.markDone()
			sess.store.finishSession(sess)
			return fmt.Errorf("%w: %q", ErrSnapshotExists, sess.name)
		} else if !isNotExist(statErr) {
			return statErr
		}

		// Publish. If publication fails nothing is visible on disk under the
		// final name, and the session is retired below so its blocks do not
		// stay protected forever.
		perr := writeFileAtomic(sess.store.manifestDir(), sess.name+manifestSuffix, data)

		sess.markDone()
		// Remove the registration while still holding the exclusive lock, so
		// no GC can interleave between the manifest becoming visible and the
		// protection being withdrawn.
		sess.store.finishSession(sess)
		return perr
	})
	if err != nil {
		sess.store.releaseName(sess.name)
		return Snapshot{}, err
	}
	if err := sess.store.refreshCounts(); err != nil {
		sess.store.logger.Warnf("backup: snapshot %q committed but reference counts were not updated: %v", sess.name, err)
	}
	sess.store.releaseName(sess.name)
	return snapshotOf(m), nil
}

// Cancel abandons the session. Blocks it wrote stay on disk unreferenced and
// become collectable at the next GC; its protection is released immediately.
func (sess *Session) Cancel() error {
	sess.mu.Lock()
	if sess.done {
		sess.mu.Unlock()
		return nil
	}
	sess.done = true
	sess.mu.Unlock()
	sess.store.finishSession(sess)
	sess.store.releaseName(sess.name)
	return nil
}

// Name returns the snapshot name this session will publish.
func (sess *Session) Name() string { return sess.name }

func (sess *Session) markDone() {
	sess.mu.Lock()
	sess.done = true
	sess.mu.Unlock()
}

// sessionFilePath returns the journal path for an id.
func (s *Store) sessionFilePath(id string) string {
	return filepath.Join(s.sessionDir(), id+sessionSuffix)
}

// persistHeader writes the journal's header atomically and opens the file for
// appending.
func (sess *Session) persistHeader() error {
	header, err := json.Marshal(sessionEvent{
		Type:    sessionEvHeader,
		ID:      sess.id,
		Name:    sess.name,
		Created: sess.created,
	})
	if err != nil {
		return fmt.Errorf("backup: encoding session header %s: %w", sess.id, err)
	}
	header = append(header, '\n')
	dir := sess.store.sessionDir()
	if err := writeFileAtomic(dir, sess.id+sessionSuffix, header); err != nil {
		return err
	}
	f, err := os.OpenFile(sess.store.sessionFilePath(sess.id), os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		_ = os.Remove(sess.store.sessionFilePath(sess.id))
		return fmt.Errorf("backup: opening session journal %s: %w", sess.id, err)
	}
	sess.mu.Lock()
	sess.f = f
	sess.mu.Unlock()
	return nil
}

// protect records d as protected and durably appends a block line before
// returning. It is a no-op when d is already protected. The caller holds the
// store's shared lock, so this cannot interleave with GC.
func (sess *Session) protect(d Digest) error {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.done {
		return ErrStoreClosed
	}
	if _, ok := sess.protected[d]; ok {
		return nil
	}
	now := sess.store.clock().UTC()
	line, err := json.Marshal(sessionEvent{Type: sessionEvBlock, Digest: d, At: now})
	if err != nil {
		return fmt.Errorf("backup: encoding session block line: %w", err)
	}
	line = append(line, '\n')
	if _, err := sess.f.Write(line); err != nil {
		return fmt.Errorf("backup: appending to session journal %s: %w", sess.id, err)
	}
	if err := sess.f.Sync(); err != nil {
		return fmt.Errorf("backup: syncing session journal %s: %w", sess.id, err)
	}
	sess.protected[d] = struct{}{}
	sess.lastActivity = now
	return nil
}

// closeJournal closes the append handle if it is open. Caller may hold sess.mu
// or not; the method takes it.
func (sess *Session) closeJournal() {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.f != nil && !sess.closed {
		_ = sess.f.Close()
		sess.closed = true
	}
}

// finishSession removes a session's journal and forgets it. It is idempotent.
func (s *Store) finishSession(sess *Session) {
	sess.closeJournal()
	if err := os.Remove(s.sessionFilePath(sess.id)); err != nil && !isNotExist(err) {
		s.logger.Warnf("backup: removing session registration %s: %v", sess.id, err)
	} else if err := syncDir(s.sessionDir()); err != nil {
		s.logger.Warnf("backup: syncing session directory: %v", err)
	}
	s.mu.Lock()
	delete(s.sessions, sess.id)
	s.mu.Unlock()
}

// expireSessions deletes journals idle longer than the timeout. verbose asks
// for one Warn per removal; Open passes false, GC passes true.
func (s *Store) expireSessions(verbose bool) error {
	recs, err := readSessionRecords(s.sessionDir())
	if err != nil {
		return err
	}
	now := s.clock()
	removed := false
	for _, rec := range recs {
		if now.Sub(rec.LastActivity) <= s.timeout {
			continue
		}
		if err := os.Remove(s.sessionFilePath(rec.ID)); err != nil && !isNotExist(err) {
			return fmt.Errorf("backup: removing expired session %s: %w", rec.ID, err)
		}
		removed = true
		if verbose {
			s.logger.Warnf("backup: session %s expired after %s of inactivity", rec.ID, now.Sub(rec.LastActivity).Round(time.Second))
		}
	}
	if removed {
		return syncDir(s.sessionDir())
	}
	return nil
}

// readSessionRecords replays every session journal on disk.
//
// Interpreting a journal:
//   - the first line must be a valid header, else the file is removed;
//   - block lines accumulate into the protected set;
//   - an unparsable trailing line is ignored (torn append);
//   - an unparsable line in the middle is skipped (external tampering).
func readSessionRecords(dir string) ([]sessionRecord, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if isNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("backup: listing sessions: %w", err)
	}
	var out []sessionRecord
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, sessionSuffix) || isTempName(name) {
			continue
		}
		path := filepath.Join(dir, name)
		rec, ok, err := replayJournal(path, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			_ = os.Remove(path)
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

// replayJournal parses one journal file. ok is false when the file must be
// discarded (missing or invalid header, or a name mismatch).
func replayJournal(path, fileName string) (sessionRecord, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if isNotExist(err) {
			return sessionRecord{}, false, nil
		}
		return sessionRecord{}, false, fmt.Errorf("backup: opening session %s: %w", fileName, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)

	var rec sessionRecord
	headerDone := false
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev sessionEvent
		parsed := json.Unmarshal(line, &ev) == nil
		if !headerDone {
			if !parsed || ev.Type != sessionEvHeader || ev.ID == "" {
				return sessionRecord{}, false, nil
			}
			if ev.ID+sessionSuffix != fileName {
				return sessionRecord{}, false, nil
			}
			rec = sessionRecord{ID: ev.ID, Name: ev.Name, Created: ev.Created, LastActivity: ev.Created}
			headerDone = true
			continue
		}
		if !parsed || ev.Type != sessionEvBlock || ev.Digest.IsZero() {
			// Skip a malformed line. It is dropped from protection; because
			// appends are fsynced before block creation, such a line can only
			// be a torn final append (whose block was never created) or
			// external tampering.
			continue
		}
		rec.Blocks = append(rec.Blocks, ev.Digest)
		if ev.At.After(rec.LastActivity) {
			rec.LastActivity = ev.At
		}
	}
	if err := sc.Err(); err != nil {
		return sessionRecord{}, false, fmt.Errorf("backup: reading session %s: %w", fileName, err)
	}
	if !headerDone {
		return sessionRecord{}, false, nil
	}
	if rec.LastActivity.IsZero() {
		rec.LastActivity = rec.Created
	}
	return rec, true, nil
}

// protectiveDigests returns the digests protected by any session journal that
// has not timed out, plus the in-process sessions. Caller holds the exclusive
// store lock during GC, so the result cannot go stale underneath.
func (s *Store) protectiveDigests(now time.Time) (map[Digest]struct{}, error) {
	protected := make(map[Digest]struct{})
	recs, err := readSessionRecords(s.sessionDir())
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		if now.Sub(rec.LastActivity) > s.timeout {
			continue
		}
		for _, d := range rec.Blocks {
			protected[d] = struct{}{}
		}
	}
	s.mu.Lock()
	sessions := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		sess.mu.Lock()
		for d := range sess.protected {
			protected[d] = struct{}{}
		}
		sess.mu.Unlock()
	}
	return protected, nil
}
