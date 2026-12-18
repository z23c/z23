# zreload

Migrate byte-backed application state one revision at a time with ISO C23
and caller-owned storage. See `app/main.c` for a slot allocator that keeps
its usage across a layout change and rejects an excessive reservation.

Describe each layout with its struct size and fields using `offsetof` and
`sizeof`. Use unique nonempty names and stable application-defined numeric
type tags. Each optional default points to exactly one field's value.
Tables may be unordered. Fields must have positive sizes, fit completely
and never overlap. A schema with no fields resets the object to zero.

- `zreload_checkpoint` copies the active object including padding and records
  its FNV-1a-64 digest. Initialize all bytes for repeatable results. The
  digest detects accidental byte changes and provides no authentication.
- `zreload_migrate` checks the digest, both layouts and the entire mapping
  before writing. Names match case-sensitively. A retained field must keep
  both tag and size. Removed fields disappear. New fields use defaults or
  zero bytes, and gaps become zero. Failure leaves the destination intact.
- Initialize `zreload_supervisor` with zeroed stats and disjoint live and
  backup buffers, each covering the live capacity. `zreload_apply` stages
  the full buffer, activates the new layout and calls the invariant once.
  A failed migration skips the callback. Either failure restores every
  live byte and the previous schema. A staging error leaves live state and
  counters untouched. Telemetry retains the last result, latest staged
  object digest and saturating commit and rollback counts.

Hold exclusive access throughout each call. Atomicity covers live bytes and
schema at the call boundary. The callback must be read-only with respect to
state and supervisor, must return normally and must avoid reentry. External
side effects cannot be undone. Keep metadata, names and defaults immutable,
separate from writable buffers and valid throughout use, including after a
commit. Supply valid buffer lengths and keep snapshots and their storage
intact. Use byte-copyable values with valid defaults on the same ABI.
Copy byte storage into a local typed object before accessing its members.

## Build from the package directory

```sh
cc -std=c23 -Iinclude src/zreload.c tests/test_zreload.c -o test_zreload
./test_zreload
cc -std=c23 -Iinclude src/zreload.c app/main.c -o demo
./demo
```
