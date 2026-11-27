# dedup-chunk-backup

A small, dependency-free Go library for a local, content-defined, deduplicating
backup store. It splits an arbitrary byte stream into chunks by a fixed gear
hash, stores each distinct chunk once under its SHA-256 digest, records each
backup as a versioned snapshot manifest, and collects unreferenced chunks with a
crash-safe garbage collector.

Only the Go 1.27 standard library is used. Time comes from an injected clock.

## API

```go
store, err := backup.Open(backup.Options{Root: "/var/lib/backup"})
defer store.Close()

snap, err := store.Backup("nightly-2026-11-28", reader) // io.Reader
err = store.Restore("nightly-2026-11-28", writer)       // io.Writer
snaps, err := store.List()
err = store.Delete("nightly-2026-11-28")
result, err := store.GC()
```

Extras: `Begin` returns a `*Session` for streaming an arbitrarily large input
chunk by chunk; `Verify` re-hashes every block of one snapshot or of all of
them and reports damage without repairing it.

## Properties

- **Content-defined chunking.** Gear hash, min 2048, max 16384 bytes, cut when
  the top 12 bits of the rolling hash are zero.
- **Deduplication.** Chunks are stored once per SHA-256 digest; a hit compares
  only the digest (the file name), never the contents.
- **Crash safety.** Every final file is written to a temporary file, synced,
  renamed into place, and its directory synced. A final name therefore exists
  only for a complete file.
- **Reachability GC.** Collection is driven by which blocks the manifests reach,
  never by a reference count. Counts are a cache, reconciled from manifests on
  open, and would be unsafe to trust across the commit crash window.
- **Session protection.** A running backup registers itself and protects every
  block it writes or hits until it commits or cancels. A crashed registration
  keeps protecting its blocks until it ages past a configurable timeout.
- **Errors name the block, not its bytes.** Failures carry the snapshot name and
  at most the first 8 hex characters of a block digest.

## Documentation

See [`docs/DESIGN.md`](docs/DESIGN.md) for the disk format, the commit ordering,
the crash matrix, the exact sequence under which reference counting alone would
delete a live block, the chosen one-file-per-block layout and the cost of the
rejected container layout, and the fixed chunking test vectors.

## Tests

```sh
go test ./...
go test -race ./...
```

The suite is offline and uses a temp directory plus a manual clock. It asserts
the fixed vectors: 30 chunks for the xorshift64 input, the first five lengths
(11817, 16384, 10342, 10955, 3684), the last chunk 5297, the two forced cuts at
chunks 2 and 21, the `b690e043` digest prefix, the leading-zero shift, 40000
zeros, the repeated-block dedup case, the empty input, input-read failures, GC
reachability, the session/delete/GC adversarial order (barriers, no sleeps),
concurrent same-block and same-name races, manifest versions, corruption, and
log hygiene.
