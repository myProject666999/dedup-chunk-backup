package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Fixtures and helpers
// ---------------------------------------------------------------------------

// xorshift64Stream returns the fixed fixture input: x starts at 1; each step
// applies x ^= x<<13, x ^= x>>7, x ^= x<<17; each state is written as eight
// little-endian bytes. The first n bytes are returned.
func xorshift64Stream(n int) []byte {
	out := make([]byte, 0, n+8)
	x := uint64(1)
	for len(out) < n {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		for k := 0; k < 8; k++ {
			out = append(out, byte(x>>(8*k)))
		}
	}
	return out[:n]
}

func digestOf(b []byte) Digest { return DigestOf(b) }

// testLogger records warnings so tests can assert on them.
type testLogger struct {
	mu   sync.Mutex
	msgs []string
}

func (l *testLogger) Warnf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, fmt.Sprintf(format, args...))
}

func (l *testLogger) warnings() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.msgs...)
}

// testClock is a clock the test advances by hand.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// openStore opens a store in a fresh temp directory.
func openStore(t *testing.T) (*Store, *testClock, *testLogger, string) {
	t.Helper()
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	s, err := Open(Options{Root: root, Clock: clk.Now, Logger: log, SessionTimeout: time.Hour})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s, clk, log, root
}

func openStoreAt(t *testing.T, root string, clk *testClock, log *testLogger) *Store {
	t.Helper()
	s, err := Open(Options{Root: root, Clock: clk.Now, Logger: log, SessionTimeout: time.Hour})
	if err != nil {
		t.Fatalf("Open(%s): %v", root, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func restoreAll(t *testing.T, s *Store, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := s.Restore(name, &buf); err != nil {
		t.Fatalf("Restore(%q): %v", name, err)
	}
	return buf.Bytes()
}

func blockFileNames(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, blockDirName))
	if err != nil {
		t.Fatalf("ReadDir(blocks): %v", err)
	}
	var names []string
	for _, e := range entries {
		if n := e.Name(); len(n) == 64 && !isTempName(n) {
			names = append(names, n)
		}
	}
	return names
}

func manifestFileNames(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, manifestDirName))
	if err != nil {
		t.Fatalf("ReadDir(manifests): %v", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && !isTempName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	return names
}

func blockOnDisk(root string, d Digest) bool {
	_, err := os.Stat(filepath.Join(root, blockDirName, d.String()))
	return err == nil
}

func sessionFiles(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, sessionDirName))
	if err != nil {
		t.Fatalf("ReadDir(sessions): %v", err)
	}
	var names []string
	for _, e := range entries {
		if !isTempName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	return names
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// corruptMarker must never appear in a log line or error message.
const corruptMarker = "SECRET-BLOCK-CONTENT-MARKER"

func containsMarker(s string) bool { return strings.Contains(s, corruptMarker) }

// ---------------------------------------------------------------------------
// Chunking: fixed vectors
// ---------------------------------------------------------------------------

func TestGearTableFormula(t *testing.T) {
	final := func(z uint64) uint64 {
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		return z ^ (z >> 31)
	}
	golden := uint64(0x9E3779B97F4A7C15)
	tbl := GearTable()
	if want := final(uint64(1) * golden); tbl[0] != want {
		t.Fatalf("gear[0] = %#x, want %#x", tbl[0], want)
	}
	if want := final(uint64(200) * golden); tbl[199] != want {
		t.Fatalf("gear[199] = %#x, want %#x", tbl[199], want)
	}
	if want := final(uint64(256) * golden); tbl[255] != want {
		t.Fatalf("gear[255] = %#x, want %#x", tbl[255], want)
	}
	seen := make(map[uint64]struct{}, 256)
	for i, v := range tbl {
		if _, dup := seen[v]; dup {
			t.Fatalf("gear table repeats a value at entry %d", i)
		}
		seen[v] = struct{}{}
	}
	if _, ok := seen[0]; ok {
		t.Fatal("gear table contains a zero entry")
	}
	// The returned table must be a copy, not an alias of package state.
	tbl[0] = 0
	if GearTable()[0] == 0 {
		t.Fatal("GearTable returned an aliased table")
	}
}

func TestFixtureExactlyThirtyChunks(t *testing.T) {
	in := xorshift64Stream(200000)
	chunks, err := SplitBytes(in)
	if err != nil {
		t.Fatalf("SplitBytes: %v", err)
	}
	if len(chunks) != 30 {
		t.Fatalf("fixture split into %d chunks, want 30", len(chunks))
	}
	var sum int
	for _, c := range chunks {
		sum += len(c)
	}
	if sum != len(in) {
		t.Fatalf("chunk lengths sum to %d, want %d", sum, len(in))
	}
}

func TestFixtureFirstFiveLengths(t *testing.T) {
	in := xorshift64Stream(200000)
	chunks, err := SplitBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{11817, 16384, 10342, 10955, 3684}
	for i, w := range want {
		if len(chunks[i]) != w {
			t.Fatalf("chunk %d = %d bytes, want %d", i+1, len(chunks[i]), w)
		}
	}
}

func TestFixtureLastChunkLength(t *testing.T) {
	in := xorshift64Stream(200000)
	chunks, err := SplitBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks[29]) != 5297 {
		t.Fatalf("last chunk = %d bytes, want 5297", len(chunks[29]))
	}
}

func TestFixtureFirstDigestPrefix(t *testing.T) {
	in := xorshift64Stream(200000)
	chunks, err := SplitBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(chunks[0])
	if got := hex.EncodeToString(sum[:]); !strings.HasPrefix(got, "b690e043") {
		t.Fatalf("first chunk SHA-256 = %s, want prefix b690e043", got)
	}
}

func TestFixtureForcedCutsAreSecondAndTwentyFirst(t *testing.T) {
	// Exactly two non-final chunks are cut by the maximum-length rule: chunk 2
	// and chunk 21 (one-based). A chunk that merely happens to sit at the
	// maximum is indistinguishable, so the rule is that the boundary-set is
	// exactly {2, 21}.
	in := xorshift64Stream(200000)
	chunks, err := SplitBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	var forced []int
	for i, c := range chunks {
		if i == len(chunks)-1 {
			continue
		}
		if len(c) == MaxChunkSize {
			forced = append(forced, i+1)
		}
	}
	if len(forced) != 2 || forced[0] != 2 || forced[1] != 21 {
		t.Fatalf("chunks cut at the maximum = %v, want [2 21]", forced)
	}
	// Chunk 21 must not be confused with a hash boundary: recompute its hash
	// at the cut offset and confirm the top 12 bits are not zero (i.e. the cut
	// was forced). This double-checks the split rule's branch order.
	if lastHashOfChunkIsBoundary(chunks[20]) {
		t.Fatal("chunk 21's cut coincided with a hash boundary; the fixture expects a forced cut")
	}
}

// lastHashOfChunkIsBoundary recomputes the rolling hash over c and reports
// whether the top 12 bits are zero.
func lastHashOfChunkIsBoundary(c []byte) bool {
	var h uint64
	for _, b := range c {
		h = h<<1 + GearTable()[b]
	}
	return h&cutMask == 0
}

func TestFixtureLeadingZeroShiftsOnlyFirstChunk(t *testing.T) {
	base := xorshift64Stream(200000)
	baseChunks, err := SplitBytes(base)
	if err != nil {
		t.Fatal(err)
	}
	shifted := append([]byte{0}, base...)
	shiftedChunks, err := SplitBytes(shifted)
	if err != nil {
		t.Fatal(err)
	}
	if len(shiftedChunks) != len(baseChunks) {
		t.Fatalf("shifted input gave %d chunks, want %d", len(shiftedChunks), len(baseChunks))
	}
	if len(shiftedChunks[0]) != 11818 {
		t.Fatalf("shifted first chunk = %d bytes, want 11818", len(shiftedChunks[0]))
	}
	// The remaining 29 chunk lengths and digests must be unchanged.
	for i := 1; i < len(baseChunks); i++ {
		if len(shiftedChunks[i]) != len(baseChunks[i]) {
			t.Fatalf("shifted chunk %d = %d bytes, want %d", i+1, len(shiftedChunks[i]), len(baseChunks[i]))
		}
		if digestOf(shiftedChunks[i]) != digestOf(baseChunks[i]) {
			t.Fatalf("shifted chunk %d digest changed", i+1)
		}
	}
	if len(shiftedChunks[29]) != 5297 {
		t.Fatalf("shifted last chunk = %d bytes, want 5297", len(shiftedChunks[29]))
	}
	// The first chunk itself must differ, since a zero byte was prepended.
	if digestOf(shiftedChunks[0]) == digestOf(baseChunks[0]) {
		t.Fatal("prepending a zero byte did not change the first chunk")
	}
}

func TestFixtureFortyThousandZeros(t *testing.T) {
	chunks, err := SplitBytes(make([]byte, 40000))
	if err != nil {
		t.Fatalf("SplitBytes: %v", err)
	}
	if len(chunks) != 3 {
		t.Fatalf("40000 zero bytes gave %d chunks, want 3", len(chunks))
	}
	want := []int{16384, 16384, 7232}
	for i, w := range want {
		if len(chunks[i]) != w {
			t.Fatalf("zero-byte chunk %d = %d, want %d", i+1, len(chunks[i]), w)
		}
	}
}

func TestFixtureRepeatedFirstChunk(t *testing.T) {
	first := xorshift64Stream(200000)[:11817]
	in := concat(first, first, first)
	chunks, err := SplitBytes(in)
	if err != nil {
		t.Fatalf("SplitBytes: %v", err)
	}
	if len(chunks) != 3 {
		t.Fatalf("repeated input gave %d chunks, want 3", len(chunks))
	}
	for i, c := range chunks {
		if len(c) != 11817 {
			t.Fatalf("chunk %d = %d bytes, want 11817", i+1, len(c))
		}
		if digestOf(c) != digestOf(chunks[0]) {
			t.Fatalf("chunk %d does not share chunk 1's digest", i+1)
		}
	}
}

func TestFixtureEmptyInput(t *testing.T) {
	chunks, err := SplitBytes(nil)
	if err != nil {
		t.Fatalf("SplitBytes(nil): %v", err)
	}
	if len(chunks) != 0 {
		t.Fatalf("empty input gave %d chunks, want 0", len(chunks))
	}
	if _, err := NewSplitter(bytes.NewReader(nil)).Next(); err != io.EOF {
		t.Fatalf("Next on empty input returned %v, want io.EOF", err)
	}
}

func TestFixtureNoEmptyChunkAndBounds(t *testing.T) {
	in := xorshift64Stream(200000)
	chunks, err := SplitBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range chunks {
		if len(c) == 0 {
			t.Fatalf("chunk %d is empty", i+1)
		}
		if len(c) > MaxChunkSize {
			t.Fatalf("chunk %d = %d bytes, over the maximum", i+1, len(c))
		}
		if i != len(chunks)-1 && len(c) < MinChunkSize {
			t.Fatalf("non-final chunk %d = %d bytes, under the minimum", i+1, len(c))
		}
	}
}

func TestFixtureReassembly(t *testing.T) {
	in := xorshift64Stream(200000)
	chunks, err := SplitBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := concat(chunks...); !bytes.Equal(got, in) {
		t.Fatal("reassembled chunks differ from the input")
	}
}

// ---------------------------------------------------------------------------
// Backup, restore, dedup, list
// ---------------------------------------------------------------------------

func TestBackupRestoreRoundTrip(t *testing.T) {
	s, _, _, _ := openStore(t)
	in := xorshift64Stream(200000)
	if _, err := s.Backup("full", bytes.NewReader(in)); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if got := restoreAll(t, s, "full"); !bytes.Equal(got, in) {
		t.Fatal("restored bytes differ from the input")
	}
	snaps, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("List returned %d snapshots, want 1", len(snaps))
	}
	if snaps[0].Name != "full" || snaps[0].LogicalLength != int64(len(in)) || snaps[0].BlockCount != 30 {
		t.Fatalf("snapshot = %+v, want name=full length=%d blocks=30", snaps[0], len(in))
	}
}

func TestRepeatedContentStoredOnce(t *testing.T) {
	s, _, _, root := openStore(t)
	first := xorshift64Stream(200000)[:11817]
	in := concat(first, first, first)

	before := len(blockFileNames(t, root))
	snap, err := s.Backup("dedup", bytes.NewReader(in))
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if snap.BlockCount != 3 {
		t.Fatalf("block occurrences = %d, want 3", snap.BlockCount)
	}
	if snap.UniqueBlocks != 1 {
		t.Fatalf("unique blocks = %d, want 1", snap.UniqueBlocks)
	}
	if snap.LogicalLength != 35451 {
		t.Fatalf("logical length = %d, want 35451", snap.LogicalLength)
	}
	after := len(blockFileNames(t, root))
	if after-before != 1 {
		t.Fatalf("stored %d block files, want exactly 1", after-before)
	}
	// The reference count counts snapshots, not occurrences.
	refs, err := s.RefCount(digestOf(first))
	if err != nil {
		t.Fatalf("RefCount: %v", err)
	}
	if refs != 1 {
		t.Fatalf("block refcount = %d, want 1", refs)
	}
	// Two snapshots that both use the block give 2, not 5.
	if _, err := s.Backup("dedup2", bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	refs, _ = s.RefCount(digestOf(first))
	if refs != 2 {
		t.Fatalf("block refcount after two snapshots = %d, want 2", refs)
	}
}

func TestEmptySnapshotRoundTrip(t *testing.T) {
	s, _, _, root := openStore(t)
	snap, err := s.Backup("empty", bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("Backup(empty): %v", err)
	}
	if snap.LogicalLength != 0 || snap.BlockCount != 0 || snap.UniqueBlocks != 0 {
		t.Fatalf("empty snapshot = %+v, want all zero", snap)
	}
	if got := restoreAll(t, s, "empty"); len(got) != 0 {
		t.Fatalf("restoring the empty snapshot gave %d bytes, want 0", len(got))
	}
	if n := len(blockFileNames(t, root)); n != 0 {
		t.Fatalf("empty snapshot wrote %d blocks, want 0", n)
	}
}

// ---------------------------------------------------------------------------
// GC: cross-snapshot reachability and freed byte accounting
// ---------------------------------------------------------------------------

func TestGCDeletesOnlyUnreachableAfterSnapshotDelete(t *testing.T) {
	// A = {x,y,z}, B = {y,z,w}. Deleting A and collecting frees exactly x,
	// and the freed byte count equals x's length. Deleting B frees y,z,w.
	// The pieces are real chunks of the fixture, so each is one block.
	s, _, _, root := openStore(t)
	chunks, err := SplitBytes(xorshift64Stream(200000))
	if err != nil {
		t.Fatal(err)
	}
	x, y, z, w := chunks[0], chunks[1], chunks[2], chunks[3]
	dx, dy, dz, dw := digestOf(x), digestOf(y), digestOf(z), digestOf(w)

	if _, err := s.Backup("A", bytes.NewReader(concat(x, y, z))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Backup("B", bytes.NewReader(concat(y, z, w))); err != nil {
		t.Fatal(err)
	}
	if n := len(blockFileNames(t, root)); n != 4 {
		t.Fatalf("store holds %d blocks, want 4", n)
	}

	if err := s.Delete("A"); err != nil {
		t.Fatalf("Delete(A): %v", err)
	}
	res, err := s.GC()
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if len(res.Deleted) != 1 || res.Deleted[0] != dx {
		t.Fatalf("GC deleted %d blocks, want only x (%s)", len(res.Deleted), dx.Short())
	}
	if res.FreedBytes != int64(len(x)) {
		t.Fatalf("freed %d bytes, want %d (x's length)", res.FreedBytes, len(x))
	}
	for _, d := range []Digest{dy, dz, dw} {
		if !blockOnDisk(root, d) {
			t.Fatalf("GC dropped %s, which snapshot B still references", d.Short())
		}
	}

	if err := s.Delete("B"); err != nil {
		t.Fatalf("Delete(B): %v", err)
	}
	res, err = s.GC()
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if len(res.Deleted) != 3 {
		t.Fatalf("second GC deleted %d blocks, want y,z,w", len(res.Deleted))
	}
	want := map[Digest]int64{dy: int64(len(y)), dz: int64(len(z)), dw: int64(len(w))}
	var got int64
	for _, d := range res.Deleted {
		size, ok := want[d]
		if !ok {
			t.Fatalf("second GC deleted unexpected block %s", d.Short())
		}
		got += size
	}
	if got != res.FreedBytes {
		t.Fatalf("freed %d bytes, want %d", res.FreedBytes, got)
	}
	if n := len(blockFileNames(t, root)); n != 0 {
		t.Fatalf("%d blocks remain after deleting every snapshot", n)
	}
}

func TestGCKeepsBlocksStillReferenced(t *testing.T) {
	s, _, _, root := openStore(t)
	in := xorshift64Stream(200000)
	if _, err := s.Backup("a", bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Backup("b", bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("a"); err != nil {
		t.Fatal(err)
	}
	res, err := s.GC()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Deleted) != 0 {
		t.Fatalf("GC deleted %d blocks that snapshot b still needs", len(res.Deleted))
	}
	if n := len(blockFileNames(t, root)); n != 30 {
		t.Fatalf("%d blocks remain, want 30", n)
	}
	if got := restoreAll(t, s, "b"); !bytes.Equal(got, in) {
		t.Fatal("snapshot b no longer restores after GC")
	}
}

func TestGCOrphanBlocksFromKilledBackup(t *testing.T) {
	s, _, _, root := openStore(t)
	if _, err := s.Backup("keep", bytes.NewReader(xorshift64Stream(40000))); err != nil {
		t.Fatal(err)
	}
	kept := len(blockFileNames(t, root))

	// A block written by a backup that was killed before publishing its
	// manifest: the file exists, nothing references it.
	orphan := bytes.Repeat([]byte{0x21}, 5000)
	od := digestOf(orphan)
	if err := writeFileAtomic(filepath.Join(root, blockDirName), od.String(), orphan); err != nil {
		t.Fatalf("planting orphan: %v", err)
	}

	res, err := s.GC()
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if len(res.Deleted) != 1 || res.Deleted[0] != od {
		t.Fatalf("GC deleted %d blocks, want the single orphan", len(res.Deleted))
	}
	if res.FreedBytes != int64(len(orphan)) {
		t.Fatalf("freed %d bytes, want %d", res.FreedBytes, len(orphan))
	}
	if n := len(blockFileNames(t, root)); n != kept {
		t.Fatalf("%d blocks remain, want %d", n, kept)
	}
}

// ---------------------------------------------------------------------------
// Session protection: the required adversarial order, via barriers only
// ---------------------------------------------------------------------------

func TestSessionProtectsHitBlockAcrossDeleteAndGC(t *testing.T) {
	// Required order, reproduced with explicit checkpoints and no sleeps:
	//   1. session hits block x;                      (barrier: AddChunk returned)
	//   2. deleting snapshot A makes x unreachable;    (barrier: Delete returned)
	//   3. GC runs while the session is still live;    (barrier: GC returned)
	//   4. the session commits.
	// x must survive step 3, and the committed snapshot must restore fully.
	s, _, _, root := openStore(t)

	// Snapshot A contains x plus a block only A uses. Both are real chunks of
	// the fixture, so each is exactly one stored block.
	allChunks, err := SplitBytes(xorshift64Stream(200000))
	if err != nil {
		t.Fatal(err)
	}
	x := allChunks[0]
	onlyA := allChunks[1]
	if _, err := s.Backup("A", bytes.NewReader(concat(x, onlyA))); err != nil {
		t.Fatalf("Backup A: %v", err)
	}
	dx := digestOf(x)
	if !blockOnDisk(root, dx) {
		t.Fatal("x was not stored by snapshot A")
	}

	// 1. Start a session and hit x (it already exists), then add a new block.
	sess, err := s.Begin("live")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	mine := allChunks[2]
	if _, hit, err := sess.AddChunk(x); err != nil || !hit {
		t.Fatalf("AddChunk(x): hit=%v err=%v; want hit=true", hit, err)
	}
	if _, _, err := sess.AddChunk(mine); err != nil {
		t.Fatalf("AddChunk(mine): %v", err)
	}

	// 2. Delete A: x is now reachable from no manifest.
	if err := s.Delete("A"); err != nil {
		t.Fatalf("Delete A: %v", err)
	}

	// 3. GC while the session is live.
	res, err := s.GC()
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if !blockOnDisk(root, dx) {
		t.Fatal("GC removed x while a live session protected it")
	}
	if res.Protected < 1 {
		t.Fatalf("GC reported %d protected blocks, want at least 1", res.Protected)
	}
	// onlyA is neither reachable nor protected and must be reclaimed now.
	if blockOnDisk(root, digestOf(onlyA)) {
		t.Fatal("GC kept a block no manifest reaches and no session protects")
	}

	// 4. Commit, and verify full restore and that x is now retained by GC for
	//    the manifest rather than for the session.
	if _, err := sess.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if got := restoreAll(t, s, "live"); !bytes.Equal(got, concat(x, mine)) {
		t.Fatal("the committed snapshot does not restore its input")
	}
	res, err = s.GC()
	if err != nil {
		t.Fatalf("GC after commit: %v", err)
	}
	if len(res.Deleted) != 0 {
		t.Fatalf("GC after commit deleted %d referenced blocks", len(res.Deleted))
	}
	if got := restoreAll(t, s, "live"); !bytes.Equal(got, concat(x, mine)) {
		t.Fatal("the snapshot no longer restores after post-commit GC")
	}
	if n := len(sessionFiles(t, root)); n != 0 {
		t.Fatalf("%d session registrations remain after commit", n)
	}
}

func TestCrashedSessionRegistrationProtectsUntilExpiry(t *testing.T) {
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	s := openStoreAt(t, root, clk, log)

	block := bytes.Repeat([]byte{0x41}, 4096)
	db := digestOf(block)
	sess, err := s.Begin("crashed")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, _, err := sess.AddChunk(block); err != nil {
		t.Fatalf("AddChunk: %v", err)
	}
	// Abandon the session: the registration stays on disk, like a killed
	// process. Close the store without committing or cancelling.
	s.Close()

	// Reopen before the timeout: the block must survive GC.
	s2 := openStoreAt(t, root, clk, log)
	res, err := s2.GC()
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if !blockOnDisk(root, db) {
		t.Fatal("GC removed a block protected by a recently crashed session")
	}
	if res.Protected != 1 {
		t.Fatalf("GC protected %d blocks, want 1", res.Protected)
	}
	s2.Close()

	// Advance past the timeout: the registration is stale, the block goes.
	clk.Advance(2 * time.Hour)
	log3 := &testLogger{}
	s3 := openStoreAt(t, root, clk, log3)
	res, err = s3.GC()
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if blockOnDisk(root, db) {
		t.Fatal("GC kept a block whose protecting session expired long ago")
	}
	if len(res.Deleted) != 1 || res.Deleted[0] != db {
		t.Fatalf("GC deleted %d blocks, want the expired session's block", len(res.Deleted))
	}
	if n := len(sessionFiles(t, root)); n != 0 {
		t.Fatalf("%d session registrations remain after expiry", n)
	}
	if log3 == nil {
		t.Fatal("nil logger")
	}
}

// ---------------------------------------------------------------------------
// Failure paths
// ---------------------------------------------------------------------------

// interruptedReader returns its data together with a non-EOF error after
// delivering the whole buffer.
type interruptedReader struct {
	data []byte
	pos  int
	err  error
}

func (r *interruptedReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	if r.pos >= len(r.data) {
		return n, r.err
	}
	return n, nil
}

func TestBackupInputErrorKeepsOrphanBlocksAndCancelsSession(t *testing.T) {
	s, _, _, root := openStore(t)
	in := xorshift64Stream(120000)
	r := &interruptedReader{data: in, err: fmt.Errorf("input device failed")}

	_, err := s.Backup("broken", r)
	if err == nil {
		t.Fatal("Backup returned nil for a failing reader")
	}
	var be *BackupError
	if !errors.As(err, &be) {
		t.Fatalf("error is %T, want *BackupError", err)
	}
	if be.Bytes != int64(len(in)) {
		t.Fatalf("BackupError.Bytes = %d, want %d", be.Bytes, len(in))
	}
	if be.Snapshot != "broken" {
		t.Fatalf("BackupError.Snapshot = %q, want broken", be.Snapshot)
	}
	if !strings.Contains(be.Error(), fmt.Sprint(len(in))) {
		t.Fatalf("error text omits the byte count: %s", be.Error())
	}

	if names, _ := listManifestNames(root); len(names) != 0 {
		t.Fatalf("a failed backup published manifests: %v", names)
	}
	if n := len(blockFileNames(t, root)); n == 0 {
		t.Fatal("no blocks were written before the failure; the fixture is too small")
	}
	if n := len(sessionFiles(t, root)); n != 0 {
		t.Fatalf("%d session registrations remain after a failed backup, want 0", n)
	}
	// The orphan blocks are collectable.
	res, err := s.GC()
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if len(blockFileNames(t, root)) != 0 {
		t.Fatalf("%d orphan blocks remain after GC", len(blockFileNames(t, root)))
	}
	if res.FreedBytes == 0 {
		t.Fatal("GC freed nothing after a failed backup")
	}
	// The freed bytes equal the size of the blocks actually written, which is
	// the input minus any trailing partial chunk that was still buffered when
	// the reader failed.
	written := completeChunkBytes(t, in)
	if res.FreedBytes != int64(written) {
		t.Fatalf("GC freed %d bytes, want %d bytes of written chunks", res.FreedBytes, written)
	}
}

// completeChunkBytes returns the total size of the chunks a backup of in writes
// before its reader fails at the very end: every complete chunk, but not a
// trailing partial chunk that is still buffered.
func completeChunkBytes(t *testing.T, in []byte) int {
	t.Helper()
	// Mirror the failing reader: it delivers every byte together with its
	// error, and the splitter reports the error without flushing the trailing
	// partial chunk.
	r := &interruptedReader{data: in, err: fmt.Errorf("input device failed")}
	spl := NewSplitter(r)
	var total int
	for {
		c, err := spl.Next()
		if err != nil {
			break
		}
		total += len(c)
	}
	return total
}

func TestConcurrentBackupsWritingSameBlock(t *testing.T) {
	// Two independent stores back up the same new block at the same time.
	// Temporary names differ, the rename to one final name is idempotent, no
	// half block is ever visible, and both snapshots restore.
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	s1 := openStoreAt(t, root, clk, log)
	s2 := openStoreAt(t, root, clk, log)

	shared := bytes.Repeat([]byte{0x51}, 8192)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var snap1, snap2 Snapshot
	var err1, err2 error
	wg.Add(2)
	go func() { defer wg.Done(); <-start; snap1, err1 = s1.Backup("one", bytes.NewReader(shared)) }()
	go func() { defer wg.Done(); <-start; snap2, err2 = s2.Backup("two", bytes.NewReader(shared)) }()
	close(start)
	wg.Wait()

	if err1 != nil {
		t.Fatalf("backup one: %v", err1)
	}
	if err2 != nil {
		t.Fatalf("backup two: %v", err2)
	}
	if n := len(blockFileNames(t, root)); n != 1 {
		t.Fatalf("store holds %d blocks, want 1", n)
	}
	path := filepath.Join(root, blockDirName, digestOf(shared).String())
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the shared block: %v", err)
	}
	if !bytes.Equal(data, shared) {
		t.Fatal("the stored block is not exactly the input; a half file was visible")
	}
	for _, snap := range []Snapshot{snap1, snap2} {
		if snap.LogicalLength != int64(len(shared)) {
			t.Fatalf("snapshot %q logical length = %d, want %d", snap.Name, snap.LogicalLength, len(shared))
		}
	}
	for _, name := range []string{"one", "two"} {
		if got := restoreAll(t, s1, name); !bytes.Equal(got, shared) {
			t.Fatalf("snapshot %q does not restore", name)
		}
	}
	// After both commits the block is referenced by two snapshots. The cache
	// is per-process and advisory, so observe it through a freshly opened
	// store, which reconciles against every manifest on disk.
	s3 := openStoreAt(t, root, clk, log)
	refs, err := s3.RefCount(digestOf(shared))
	if err != nil {
		t.Fatal(err)
	}
	if refs != 2 {
		t.Fatalf("block refcount = %d, want 2", refs)
	}
}

func TestNoTemporaryFilesAfterSuccess(t *testing.T) {
	s, _, _, root := openStore(t)
	if _, err := s.Backup("ok", bytes.NewReader(xorshift64Stream(50000))); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{blockDirName, manifestDirName, sessionDirName, ""} {
		entries, err := os.ReadDir(filepath.Join(root, sub))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if isTempName(e.Name()) {
				t.Fatalf("temporary %s survived in %q", e.Name(), sub)
			}
		}
	}
	if n := len(manifestFileNames(t, root)); n != 1 {
		t.Fatalf("%d manifest files, want 1", n)
	}
}

// ---------------------------------------------------------------------------
// Manifest versions
// ---------------------------------------------------------------------------

func TestManifestVersionOneDerivesLogicalLength(t *testing.T) {
	// A version-1 manifest has no logical_length field. Reading it must derive
	// the logical length as the sum of block lengths, and restoring it must
	// still reproduce the input.
	s, _, _, root := openStore(t)
	in := xorshift64Stream(40000)
	if _, err := s.Backup("modern", bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	modernData, err := os.ReadFile(manifestPath(root, "modern"))
	if err != nil {
		t.Fatal(err)
	}
	var w wireManifest
	if err := json.Unmarshal(modernData, &w); err != nil {
		t.Fatal(err)
	}
	logicalV2, _ := s.List()
	wantLogical := logicalV2[0].LogicalLength

	// Re-encode the same manifest without the logical_length field and under a
	// new name.
	type v1Manifest struct {
		Version int             `json:"version"`
		Name    string          `json:"name"`
		Created time.Time       `json:"created"`
		Blocks  []manifestBlock `json:"blocks"`
	}
	v1 := v1Manifest{Version: 1, Name: "legacy", Created: w.Created, Blocks: w.Blocks}
	raw, err := json.Marshal(v1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath(root, "legacy"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syncDir(filepath.Join(root, manifestDirName)); err != nil {
		t.Fatal(err)
	}

	ls, err := s.List()
	if err != nil {
		t.Fatalf("List with a version-1 manifest: %v", err)
	}
	var legacy *Snapshot
	for i := range ls {
		if ls[i].Name == "legacy" {
			legacy = &ls[i]
		}
	}
	if legacy == nil {
		t.Fatal("version-1 manifest was not listed")
	}
	if legacy.LogicalLength != wantLogical {
		t.Fatalf("derived logical length = %d, want %d", legacy.LogicalLength, wantLogical)
	}
	if got := restoreAll(t, s, "legacy"); !bytes.Equal(got, in) {
		t.Fatal("version-1 snapshot does not restore")
	}
}

func TestManifestFutureVersionRejected(t *testing.T) {
	s, _, _, root := openStore(t)
	if _, err := s.Backup("v2", bytes.NewReader(xorshift64Stream(10000))); err != nil {
		t.Fatal(err)
	}
	future := `{"version": 3, "name": "future", "created": "2026-01-01T00:00:00Z", "logical_length": 0, "blocks": []}`
	if err := os.WriteFile(manifestPath(root, "future"), []byte(future), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syncDir(filepath.Join(root, manifestDirName)); err != nil {
		t.Fatal(err)
	}

	if err := s.Restore("future", io.Discard); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("Restore of a version-3 manifest: err = %v, want ErrUnsupportedVersion", err)
	} else if !strings.Contains(err.Error(), "version 3") {
		t.Fatalf("error does not name the offending version: %s", err)
	}
	if _, err := s.List(); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("List with a version-3 manifest: err = %v, want ErrUnsupportedVersion", err)
	}
}

func TestStaleTemporaryManifestCleanedOnOpen(t *testing.T) {
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	s := openStoreAt(t, root, clk, log)
	in := xorshift64Stream(30000)
	if _, err := s.Backup("existing", bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// A half-written manifest left before its rename.
	tmp := filepath.Join(root, manifestDirName, ".tmp-interrupted")
	if err := os.WriteFile(tmp, []byte(`{"version": 2, "name": "half`), 0o644); err != nil {
		t.Fatal(err)
	}

	s2 := openStoreAt(t, root, clk, log)
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("the stale temporary manifest was not removed on open")
	}
	ls, err := s2.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(ls) != 1 || ls[0].Name != "existing" {
		t.Fatalf("the stale temporary changed the snapshot list: %+v", ls)
	}
	if got := restoreAll(t, s2, "existing"); !bytes.Equal(got, in) {
		t.Fatal("the existing snapshot no longer restores")
	}
}

// ---------------------------------------------------------------------------
// Verify, corruption, missing blocks
// ---------------------------------------------------------------------------

func TestVerifyReportsCorruptBlockAndDoesNotDelete(t *testing.T) {
	s, _, _, root := openStore(t)
	// A distinctive first block so its digest is stable and known.
	in := concat(bytes.Repeat([]byte{corruptMarker[0]}, 1000), xorshift64Stream(60000))
	if _, err := s.Backup("target", bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	names := blockFileNames(t, root)
	if len(names) < 2 {
		t.Fatalf("expected several blocks, got %d", len(names))
	}
	corrupt := names[0]
	path := filepath.Join(root, blockDirName, corrupt)
	if err := os.WriteFile(path, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := s.Verify("target")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.OK() || len(res.Failures) != 1 {
		t.Fatalf("Verify returned %d failures, want exactly 1", len(res.Failures))
	}
	f := res.Failures[0]
	if f.Snapshot != "target" {
		t.Fatalf("failure names snapshot %q, want target", f.Snapshot)
	}
	if f.Digest.String() != corrupt {
		t.Fatalf("failure names digest %s, want %s", f.Digest.Short(), corrupt[:8])
	}
	if !strings.Contains(f.Error(), corrupt[:8]) {
		t.Fatalf("failure text lacks the digest prefix: %s", f.Error())
	}
	if !strings.Contains(f.Error(), "target") {
		t.Fatalf("failure text lacks the snapshot name: %s", f.Error())
	}
	// Verify must not repair or delete.
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("Verify removed the corrupt block file: %v", err)
	}
	// Restore refuses to emit the tampered bytes.
	var buf bytes.Buffer
	err = s.Restore("target", &buf)
	if err == nil {
		t.Fatal("Restore accepted a corrupt block")
	}
	if !errors.Is(err, ErrBlockCorrupt) {
		t.Fatalf("Restore error = %v, want ErrBlockCorrupt", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("Restore wrote %d bytes before failing; corrupt data must not be emitted", buf.Len())
	}
}

func TestVerifyCleanSnapshot(t *testing.T) {
	s, _, _, _ := openStore(t)
	in := xorshift64Stream(50000)
	if _, err := s.Backup("clean", bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	res, err := s.Verify("clean")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.OK() {
		t.Fatalf("Verify reported failures for a clean snapshot: %v", res.Failures)
	}
}

func TestRestoreMissingBlockNamesDigestAndSnapshot(t *testing.T) {
	s, _, _, root := openStore(t)
	in := xorshift64Stream(60000)
	if _, err := s.Backup("victim", bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	names := blockFileNames(t, root)
	gone := names[0]
	if err := os.Remove(filepath.Join(root, blockDirName, gone)); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	err := s.Restore("victim", &buf)
	if err == nil {
		t.Fatal("Restore succeeded with a missing block")
	}
	var me *MissingBlockError
	if !errors.As(err, &me) {
		t.Fatalf("error is %T, want *MissingBlockError", err)
	}
	if !errors.Is(err, ErrBlockMissing) {
		t.Fatalf("error does not match ErrBlockMissing: %v", err)
	}
	if me.Snapshot != "victim" {
		t.Fatalf("missing block snapshot = %q, want victim", me.Snapshot)
	}
	if me.Digest.String() != gone {
		t.Fatalf("missing block digest = %s, want %s", me.Digest.Short(), gone[:8])
	}
	if !strings.Contains(err.Error(), gone[:8]) || !strings.Contains(err.Error(), "victim") {
		t.Fatalf("error must name the digest prefix and snapshot: %s", err)
	}
}

// ---------------------------------------------------------------------------
// Names, deleting, listing
// ---------------------------------------------------------------------------

func TestSnapshotNameValidation(t *testing.T) {
	s, _, _, _ := openStore(t)
	for _, name := range []string{"", ".hidden", "a/b", "a b", strings.Repeat("x", 129)} {
		if _, err := s.Backup(name, bytes.NewReader([]byte("x"))); !errors.Is(err, ErrInvalidSnapshotName) {
			t.Fatalf("Backup(%q) = %v, want ErrInvalidSnapshotName", name, err)
		}
	}
	for _, name := range []string{"ok", "snap-1", "snap_1", "2026.01.01"} {
		if _, err := s.Backup(name, bytes.NewReader([]byte("x"))); err != nil {
			t.Fatalf("Backup(%q): %v", name, err)
		}
	}
}

func TestDuplicateSnapshotNameRejected(t *testing.T) {
	s, _, _, _ := openStore(t)
	if _, err := s.Backup("dup", bytes.NewReader([]byte("hello"))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Backup("dup", bytes.NewReader([]byte("hello"))); !errors.Is(err, ErrSnapshotExists) {
		t.Fatalf("second Backup: err = %v, want ErrSnapshotExists", err)
	}
	// The duplicate attempt must not have cancelled or corrupted the first
	// snapshot.
	if got := restoreAll(t, s, "dup"); string(got) != "hello" {
		t.Fatalf("the original snapshot changed: %q", got)
	}
}

func TestDeleteAndRestoreUnknownSnapshot(t *testing.T) {
	s, _, _, _ := openStore(t)
	if err := s.Delete("nope"); !errors.Is(err, ErrSnapshotNotFound) {
		t.Fatalf("Delete(unknown) = %v, want ErrSnapshotNotFound", err)
	}
	if err := s.Restore("nope", io.Discard); !errors.Is(err, ErrSnapshotNotFound) {
		t.Fatalf("Restore(unknown) = %v, want ErrSnapshotNotFound", err)
	}
}

func TestListOrdersSnapshotsByName(t *testing.T) {
	s, _, _, _ := openStore(t)
	for _, name := range []string{"c", "a", "b"} {
		if _, err := s.Backup(name, bytes.NewReader([]byte("payload"))); err != nil {
			t.Fatal(err)
		}
	}
	ls, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{ls[0].Name, ls[1].Name, ls[2].Name}
	if got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("List order = %v, want [a b c]", got)
	}
}

// ---------------------------------------------------------------------------
// Reference-count cache: crashed update repaired from manifests
// ---------------------------------------------------------------------------

func TestReferenceCountCacheRepairedFromManifests(t *testing.T) {
	// Simulate the crash window after the manifest became durable but before
	// the count cache was written: the cache claims zero references. Opening
	// must rebuild it from manifests and log one Warn.
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	s := openStoreAt(t, root, clk, log)
	in := xorshift64Stream(30000)
	if _, err := s.Backup("snap", bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	s.Close()

	stale := refcountsFile{Version: refcountsVersion, References: map[string]int{}, Updated: clk.Now()}
	raw, _ := json.Marshal(stale)
	if err := os.WriteFile(filepath.Join(root, refcountsFileName), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	log2 := &testLogger{}
	_ = openStoreAt(t, root, clk, log2)
	// Open ran reconciliation; a Warn must have been emitted.
	found := false
	for _, w := range log2.warnings() {
		if strings.Contains(w, "reference counts disagree") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no reconciliation warning was logged: %v", log2.warnings())
	}
	// The cache now mirrors the manifest.
	raw, err := os.ReadFile(filepath.Join(root, refcountsFileName))
	if err != nil {
		t.Fatal(err)
	}
	var rc refcountsFile
	if err := json.Unmarshal(raw, &rc); err != nil {
		t.Fatal(err)
	}
	if len(rc.References) == 0 {
		t.Fatal("the stale cache was not repopulated")
	}
	for k, v := range rc.References {
		if v != 1 {
			t.Fatalf("block %s cached count = %d, want 1", k[:8], v)
		}
	}
}

func TestSurplusCacheEntryRemovedOnOpen(t *testing.T) {
	// A cache that holds a reference no manifest supports ("more references
	// than manifests") must be corrected towards the manifests.
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	s := openStoreAt(t, root, clk, log)
	if _, err := s.Backup("snap", bytes.NewReader(xorshift64Stream(20000))); err != nil {
		t.Fatal(err)
	}
	s.Close()

	raw, err := os.ReadFile(filepath.Join(root, refcountsFileName))
	if err != nil {
		t.Fatal(err)
	}
	var rc refcountsFile
	if err := json.Unmarshal(raw, &rc); err != nil {
		t.Fatal(err)
	}
	rc.References[strings.Repeat("0", 64)] = 7
	newRaw, _ := json.Marshal(rc)
	if err := os.WriteFile(filepath.Join(root, refcountsFileName), newRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	log2 := &testLogger{}
	_ = openStoreAt(t, root, clk, log2)
	raw, err = os.ReadFile(filepath.Join(root, refcountsFileName))
	if err != nil {
		t.Fatal(err)
	}
	var rc2 refcountsFile
	if err := json.Unmarshal(raw, &rc2); err != nil {
		t.Fatal(err)
	}
	if _, ok := rc2.References[strings.Repeat("0", 64)]; ok {
		t.Fatal("a surplus cache entry survived reconciliation")
	}
	if len(log2.warnings()) == 0 {
		t.Fatal("no warning was logged for the surplus entry")
	}
}

// ---------------------------------------------------------------------------
// Log hygiene and closed store
// ---------------------------------------------------------------------------

func TestWarningsNeverLeakBlockContents(t *testing.T) {
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	s := openStoreAt(t, root, clk, log)
	blk := append([]byte(corruptMarker), bytes.Repeat([]byte{0x71}, 4096-len(corruptMarker))...)
	sess, err := s.Begin("secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sess.AddChunk(blk); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Expire the registration so GC emits a warning about it.
	clk.Advance(2 * time.Hour)
	log2 := &testLogger{}
	s2 := openStoreAt(t, root, clk, log2)
	if _, err := s2.GC(); err != nil {
		t.Fatal(err)
	}
	for _, w := range log2.warnings() {
		if containsMarker(w) {
			t.Fatalf("a warning leaked block content: %s", w)
		}
	}
}

func TestOperationsOnClosedStore(t *testing.T) {
	s, _, _, _ := openStore(t)
	if _, err := s.Backup("x", bytes.NewReader([]byte("y"))); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := s.Backup("z", bytes.NewReader([]byte("y"))); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("Backup on a closed store = %v, want ErrStoreClosed", err)
	}
	if err := s.Restore("x", io.Discard); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("Restore on a closed store = %v, want ErrStoreClosed", err)
	}
	if _, err := s.List(); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("List on a closed store = %v, want ErrStoreClosed", err)
	}
	if _, err := s.GC(); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("GC on a closed store = %v, want ErrStoreClosed", err)
	}
}

// ---------------------------------------------------------------------------
// Streaming session and GC interleaving under locks (no sleeps)
// ---------------------------------------------------------------------------

func TestGCWithUncommittedSessionKeepsItsBlocks(t *testing.T) {
	s, _, _, root := openStore(t)
	sess, err := s.Begin("live")
	if err != nil {
		t.Fatal(err)
	}
	block := bytes.Repeat([]byte{0x61}, 4096)
	if _, _, err := sess.AddChunk(block); err != nil {
		t.Fatal(err)
	}
	// AddChunk has returned, so protection is durable. A GC started now must
	// see it, by lock ordering alone; no sleep is needed.
	res, err := s.GC()
	if err != nil {
		t.Fatal(err)
	}
	if res.Protected != 1 {
		t.Fatalf("GC protected %d blocks, want 1", res.Protected)
	}
	if !blockOnDisk(root, digestOf(block)) {
		t.Fatal("GC removed a block added by a live session")
	}
	if _, err := sess.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := restoreAll(t, s, "live"); !bytes.Equal(got, block) {
		t.Fatal("the committed session does not restore")
	}
}

func TestSessionCanStreamManyChunksAndCountHits(t *testing.T) {
	// Every block in a first-ever session is new; a second session over the
	// same input sees every block as a hit and writes nothing new.
	s, _, _, root := openStore(t)
	in := xorshift64Stream(200000)

	sess, err := s.Begin("first")
	if err != nil {
		t.Fatal(err)
	}
	spl := NewSplitter(bytes.NewReader(in))
	var firstHits int
	for {
		c, err := spl.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		_, hit, err := sess.AddChunk(c)
		if err != nil {
			t.Fatalf("AddChunk: %v", err)
		}
		if hit {
			firstHits++
		}
	}
	if firstHits != 0 {
		t.Fatalf("a fresh store reported %d hits, want 0", firstHits)
	}
	if _, err := sess.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if n := len(blockFileNames(t, root)); n != 30 {
		t.Fatalf("%d blocks stored, want 30", n)
	}

	sess2, err := s.Begin("second")
	if err != nil {
		t.Fatal(err)
	}
	spl = NewSplitter(bytes.NewReader(in))
	var hits int
	for {
		c, err := spl.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		_, hit, err := sess2.AddChunk(c)
		if err != nil {
			t.Fatal(err)
		}
		if hit {
			hits++
		}
	}
	if hits != 30 {
		t.Fatalf("the second session reported %d hits, want 30", hits)
	}
	if _, err := sess2.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if n := len(blockFileNames(t, root)); n != 30 {
		t.Fatalf("%d blocks stored, want still 30", n)
	}
	if got := restoreAll(t, s, "second"); !bytes.Equal(got, in) {
		t.Fatal("the deduplicated snapshot does not restore")
	}
}

func TestCancelReleasesProtection(t *testing.T) {
	s, _, _, root := openStore(t)
	sess, err := s.Begin("doomed")
	if err != nil {
		t.Fatal(err)
	}
	block := bytes.Repeat([]byte{0x81}, 4096)
	if _, _, err := sess.AddChunk(block); err != nil {
		t.Fatal(err)
	}
	if err := sess.Cancel(); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if n := len(sessionFiles(t, root)); n != 0 {
		t.Fatalf("%d session registrations remain after cancel", n)
	}
	res, err := s.GC()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Deleted) != 1 || res.Deleted[0] != digestOf(block) {
		t.Fatalf("GC deleted %d blocks, want the cancelled session's block", len(res.Deleted))
	}
}

// ---------------------------------------------------------------------------
// Verify across snapshots, and a configurable session timeout
// ---------------------------------------------------------------------------

func TestVerifyAllReportsEveryAffectedSnapshot(t *testing.T) {
	// One shared block, corrupt. Verify("") must report the block digest once
	// per snapshot that references it, so a caller can see every affected
	// snapshot. Verify never deletes anything.
	s, _, _, root := openStore(t)
	chunks, err := SplitBytes(xorshift64Stream(200000))
	if err != nil {
		t.Fatal(err)
	}
	shared := chunks[2]
	other := chunks[3]
	if _, err := s.Backup("alpha", bytes.NewReader(concat(shared, other))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Backup("beta", bytes.NewReader(shared)); err != nil {
		t.Fatal(err)
	}
	d := digestOf(shared)
	path := filepath.Join(root, blockDirName, d.String())
	if err := os.WriteFile(path, []byte("broken"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := s.Verify("")
	if err != nil {
		t.Fatalf("Verify(\"\"): %v", err)
	}
	affected := map[string]bool{}
	for _, f := range res.Failures {
		if f.Digest != d {
			t.Fatalf("a failure names block %s, want the corrupt %s", f.Digest.Short(), d.Short())
		}
		affected[f.Snapshot] = true
	}
	if !affected["alpha"] || !affected["beta"] {
		t.Fatalf("Verify reported affected snapshots %v, want both alpha and beta", affected)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("Verify removed the corrupt block: %v", err)
	}
}

func TestConfigurableSessionTimeout(t *testing.T) {
	// The timeout is configurable, not a fixed constant: a five-minute
	// timeout must invalidate a six-minute-idle registration while a
	// four-minute one survives.
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	s, err := Open(Options{Root: root, Clock: clk.Now, Logger: log, SessionTimeout: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	block := bytes.Repeat([]byte{0x91}, 4096)
	db := digestOf(block)
	sess, err := s.Begin("crash")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sess.AddChunk(block); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Four minutes: still inside the five-minute window.
	clk.Advance(4 * time.Minute)
	s2, err := Open(Options{Root: root, Clock: clk.Now, Logger: log, SessionTimeout: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.GC(); err != nil {
		t.Fatal(err)
	}
	if !blockOnDisk(root, db) {
		t.Fatal("a session idle for less than the timeout was treated as dead")
	}
	s2.Close()

	// Six minutes total: past the window, so the block is collectable.
	clk.Advance(2 * time.Minute)
	s3, err := Open(Options{Root: root, Clock: clk.Now, Logger: log, SessionTimeout: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	if _, err := s3.GC(); err != nil {
		t.Fatal(err)
	}
	if blockOnDisk(root, db) {
		t.Fatal("a session idle past the configured timeout still protects its block")
	}
}

func TestTwoStoresRacingOnSameSnapshotName(t *testing.T) {
	// Two independent stores back up under the same name at once. Exactly one
	// must win; the loser must report ErrSnapshotExists rather than silently
	// replacing the winner's manifest.
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	a := openStoreAt(t, root, clk, log)
	b := openStoreAt(t, root, clk, log)

	payloadA := bytes.Repeat([]byte{0xA1}, 4096)
	payloadB := bytes.Repeat([]byte{0xB2}, 4096)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() { defer wg.Done(); <-start; _, errA = a.Backup("same", bytes.NewReader(payloadA)) }()
	go func() { defer wg.Done(); <-start; _, errB = b.Backup("same", bytes.NewReader(payloadB)) }()
	close(start)
	wg.Wait()

	okCount := 0
	for _, err := range []error{errA, errB} {
		if err == nil {
			okCount++
		} else if !errors.Is(err, ErrSnapshotExists) {
			t.Fatalf("losing backup failed with %v, want ErrSnapshotExists", err)
		}
	}
	if okCount != 1 {
		t.Fatalf("%d backups succeeded under the same name, want exactly 1", okCount)
	}
	// The winning snapshot must restore one of the two payloads intact.
	got := restoreAll(t, a, "same")
	if !bytes.Equal(got, payloadA) && !bytes.Equal(got, payloadB) {
		t.Fatal("the surviving snapshot is not either complete payload; a manifest was overwritten")
	}
}

func TestSessionJournalTornAndCorrupt(t *testing.T) {
	// A torn final append (a line with no newline / invalid JSON) must be
	// ignored, while the intact header and earlier block lines still protect
	// their blocks. A journal whose header is missing or invalid must be
	// discarded entirely.
	root := t.TempDir()
	clk := newTestClock()
	log := &testLogger{}
	s := openStoreAt(t, root, clk, log)

	good := bytes.Repeat([]byte{0xC1}, 4096)
	torn := bytes.Repeat([]byte{0xC2}, 4096)
	sess, err := s.Begin("torn")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sess.AddChunk(good); err != nil {
		t.Fatal(err)
	}
	journal := s.sessionFilePath(sess.id)
	// Write a block directly (so it is on disk) but append only a torn,
	// unparsable journal line for it, as if the process died mid-write.
	if err := writeFileAtomic(s.blockDir(), digestOf(torn).String(), torn); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(journal, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"t":"block","d":"` + digestOf(torn).String() + `","at":"2026-01-01T00:00:0`); err != nil {
		t.Fatal(err)
	}
	f.Close()
	s.Close() // crash: journal stays on disk

	s2 := openStoreAt(t, root, clk, log)
	// The intact block (good) is protected; the torn block (torn) is not.
	res, err := s2.GC()
	if err != nil {
		t.Fatal(err)
	}
	if !blockOnDisk(root, digestOf(good)) {
		t.Fatal("the intact journal line's block was collected")
	}
	if blockOnDisk(root, digestOf(torn)) {
		t.Fatal("a torn journal line still protected its block")
	}
	if res.Deleted == nil && len(blockFileNames(t, root)) != 1 {
		t.Fatalf("unexpected block state: %v", blockFileNames(t, root))
	}
	s2.Close()

	// Now a journal with an invalid header must be discarded entirely, and its
	// protected block becomes collectable.
	bad := filepath.Join(root, sessionDirName, "deadbeef"+sessionSuffix)
	if err := os.WriteFile(bad, []byte("not a header\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s3 := openStoreAt(t, root, clk, log)
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("a journal with an invalid header survived Open")
	}
	s3.Close()
}
