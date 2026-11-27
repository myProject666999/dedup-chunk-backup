package backup

// Reference counts and garbage collection.
//
// Reference counts are a cache, not the authority. GC computes reachability
// from every manifest on disk, which is the truth. The count cache exists so a
// caller can cheaply inspect what a snapshot contributes, and it is rebuilt
// from manifests whenever it disagrees with them.
//
// Using the count alone would be wrong under at least one crash order; see
// docs/DESIGN.md for the exact sequence.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"
)

// refcountsFile is the on-disk shape of the reference-count cache.
type refcountsFile struct {
	Version    int            `json:"version"`
	References map[string]int `json:"references"`
	Updated    time.Time      `json:"updated"`
}

const refcountsVersion = 1

// loadCounts reads the reference-count cache into memory. A missing or
// unreadable cache is not an error: the cache is rebuilt from manifests.
func (s *Store) loadCounts() error {
	data, err := os.ReadFile(s.countsPath())
	if err != nil {
		if !isNotExist(err) {
			s.logger.Warnf("backup: reading reference counts: %v", err)
		}
		s.mu.Lock()
		s.counts = make(map[Digest]int)
		s.mu.Unlock()
		return nil
	}
	var rc refcountsFile
	if err := json.Unmarshal(data, &rc); err != nil {
		s.logger.Warnf("backup: reference count file is unreadable, rebuilding from manifests: %v", err)
		s.mu.Lock()
		s.counts = make(map[Digest]int)
		s.mu.Unlock()
		return nil
	}
	counts := make(map[Digest]int, len(rc.References))
	for k, v := range rc.References {
		d, perr := ParseDigest(k)
		if perr != nil || v <= 0 {
			continue
		}
		counts[d] = v
	}
	s.mu.Lock()
	s.counts = counts
	s.mu.Unlock()
	return nil
}

// reconcileCounts compares the cache with the manifests and rewrites it from
// them if they differ, logging one Warn. The cache may never hold more
// references than the manifests: that is the inconsistency this repairs.
func (s *Store) reconcileCounts() error {
	truth, err := s.countsFromManifests()
	if err != nil {
		return err
	}
	s.mu.Lock()
	cached := s.counts
	s.mu.Unlock()

	if sameCounts(cached, truth) {
		return nil
	}
	s.logger.Warnf("backup: reference counts disagree with manifests; rebuilding from manifests (cache had %d entries, manifests have %d)", len(cached), len(truth))
	s.mu.Lock()
	s.counts = truth
	s.mu.Unlock()
	return s.persistCounts()
}

// countsFromManifests computes reference counts from every manifest. A block
// referenced by one snapshot counts once for that snapshot regardless of how
// many times it occurs inside it: counts are per snapshot, not per occurrence.
func (s *Store) countsFromManifests() (map[Digest]int, error) {
	names, err := listManifestNames(s.root)
	if err != nil {
		return nil, err
	}
	counts := make(map[Digest]int)
	for _, name := range names {
		m, err := loadManifest(s.root, name)
		if err != nil {
			if errors.Is(err, ErrSnapshotNotFound) {
				continue
			}
			return nil, err
		}
		for d := range uniqueDigests(m.Blocks) {
			counts[d]++
		}
	}
	return counts, nil
}

func uniqueDigests(blocks []manifestBlock) map[Digest]struct{} {
	seen := make(map[Digest]struct{}, len(blocks))
	for _, b := range blocks {
		seen[b.Digest] = struct{}{}
	}
	return seen
}

func sameCounts(a, b map[Digest]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// persistCounts writes the cache atomically.
func (s *Store) persistCounts() error {
	s.mu.Lock()
	refs := make(map[string]int, len(s.counts))
	for d, n := range s.counts {
		refs[d.String()] = n
	}
	s.mu.Unlock()
	rc := refcountsFile{Version: refcountsVersion, References: refs, Updated: s.clock().UTC()}
	data, err := json.MarshalIndent(rc, "", "  ")
	if err != nil {
		return fmt.Errorf("backup: encoding reference counts: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(s.root, refcountsFileName, data)
}

// refreshCounts recomputes the cache from every manifest under the exclusive
// lock and writes it. Counts are always recomputed rather than incremented in
// place: that keeps the cache correct when two processes commit or delete
// concurrently and each holds its own in-memory copy. The manifests are the
// authority; the cache is derived.
func (s *Store) refreshCounts() error {
	return s.withLock(true, func() error { return s.reconcileCountsUnderLock() })
}

// RefCount returns the cached number of snapshots referencing d. The value is
// advisory; GC does not use it.
func (s *Store) RefCount(d Digest) (int, error) {
	if s.isClosed() {
		return 0, ErrStoreClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[d], nil
}

// GCResult summarises a collection pass.
type GCResult struct {
	// Deleted lists the removed blocks, in digest order.
	Deleted []Digest
	// FreedBytes is the total size of the removed blocks.
	FreedBytes int64
	// Protected counts unreachable blocks kept because a live or unexpired
	// session referenced them.
	Protected int
}

// GC removes blocks that are neither reachable from any manifest nor
// protected by a live or unexpired backup session. It holds the store's
// exclusive lock, which excludes every other operation that reads or writes
// blocks, manifests or registrations: backups, restores and deletes. This is
// what makes "reachable now" a safe criterion: nothing can make a block
// reachable between the reachability scan and its removal.
//
// The blocks reclaimed here include exactly the leftovers of a backup killed
// mid-write: block files that no manifest names and no session protects.
func (s *Store) GC() (GCResult, error) {
	if s.isClosed() {
		return GCResult{}, ErrStoreClosed
	}
	var res GCResult
	err := s.withLock(true, func() error {
		if err := s.expireSessions(true); err != nil {
			return err
		}
		reachable, err := s.reachableFromManifests()
		if err != nil {
			return err
		}
		protected, err := s.protectiveDigests(s.clock())
		if err != nil {
			return err
		}
		entries, err := os.ReadDir(s.blockDir())
		if err != nil {
			if isNotExist(err) {
				return nil
			}
			return fmt.Errorf("backup: listing blocks: %w", err)
		}
		var deletedAny bool
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || len(name) != 64 {
				continue
			}
			d, perr := ParseDigest(name)
			if perr != nil {
				continue // not a block file
			}
			if _, ok := reachable[d]; ok {
				continue
			}
			if _, ok := protected[d]; ok {
				res.Protected++
				continue
			}
			info, err := e.Info()
			if err != nil {
				if isNotExist(err) {
					continue
				}
				return fmt.Errorf("backup: stat block %s: %w", d.Short(), err)
			}
			if err := os.Remove(s.blockPath(d)); err != nil {
				if isNotExist(err) {
					continue
				}
				return fmt.Errorf("backup: removing block %s: %w", d.Short(), err)
			}
			deletedAny = true
			res.Deleted = append(res.Deleted, d)
			res.FreedBytes += info.Size()
		}
		if deletedAny {
			if err := syncDir(s.blockDir()); err != nil {
				return err
			}
		}
		if err := s.reconcileCountsUnderLock(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return GCResult{}, err
	}
	sort.Slice(res.Deleted, func(i, j int) bool { return res.Deleted[i].String() < res.Deleted[j].String() })
	return res, nil
}

// reconcileCountsUnderLock rebuilds the cache from manifests. GC has just
// changed the set of blocks; if the cache had drifted (for example after a
// crash between manifest rename and count update) this repairs it.
func (s *Store) reconcileCountsUnderLock() error {
	truth, err := s.countsFromManifests()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.counts = truth
	s.mu.Unlock()
	return s.persistCounts()
}

// reachableFromManifests is the set of digests named by any manifest.
func (s *Store) reachableFromManifests() (map[Digest]struct{}, error) {
	names, err := listManifestNames(s.root)
	if err != nil {
		return nil, err
	}
	reachable := make(map[Digest]struct{})
	for _, name := range names {
		m, err := loadManifest(s.root, name)
		if err != nil {
			if errors.Is(err, ErrSnapshotNotFound) {
				continue // deleted concurrently
			}
			return nil, err
		}
		for d := range uniqueDigests(m.Blocks) {
			reachable[d] = struct{}{}
		}
	}
	return reachable, nil
}
