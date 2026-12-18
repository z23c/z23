# zobjectstate

Persistent world object state registry with versioned binary serialization and schema migration.

A caller-owned ISO C23 store for doors, switches, containers, lights,
furniture and vehicles. Every object has a stable `object_uid`, a typed
property bag, a monotonic revision and a generational handle. Nothing is
allocated: the caller passes an array of `struct zobjectstate_object` and
every buffer the store writes into.

## Pieces

| File | Role |
| --- | --- |
| `include/zobjectstate/zobjectstate.h` | Public contract |
| `src/zobjectstate.c` | Store lifecycle, handles, migration steps |
| `src/zobjectstate_props.c` | Kind tables, typed get/set, dirty tracking |
| `src/zobjectstate_codec.c` | Blob encoding (snapshot, delta, object) |
| `src/zobjectstate_decode.c` | Blob decoding, migration, fail-closed apply |
| `src/zobjectstate_checkpoint.c` | Dual-bank flush, checkpoint, recovery |
| `tests/test_zobjectstate.c` | Acceptance scenario with a pinned digest |
| `app/main.c` | Small walk through the same capability |

## Handles

A handle packs the slot index, a generation and the kind of its object.
Removing an object advances the generation, so every handle held before
the removal is reported as `ZCONTRACT_STALE_HANDLE` even after the slot
is reused. The kind is the type tag: a door handle never addresses a
container.

## Properties and revisions

Each kind fixes its keys and their types. Setting a value equal to the
stored one changes nothing. Any other set marks the property bit in
`dirty_mask` and advances both the object revision and the store
revision, so only modified objects need a flush.

## Blobs

A blob is a 24 byte header (magic, schema version, entry count, a zero
word and the store revision), entries sorted by ascending `object_uid`,
then the FNV-1a-64 checksum of every preceding byte.

| Magic | Holds |
| --- | --- |
| `ZOST` | Every object: a snapshot |
| `ZOSD` | Only the dirty objects: a delta |
| `ZOSO` | One object |

Decoders validate the whole blob before touching the store: checksum,
structure, ascending uids, the declared count, handle against kind and
the record against the table of its kind. A blob is rejected without any
store mutation when it is torn or tampered, carries an unknown kind or
schema, or needs more slots than the store has spare. An entry whose
revision is not newer than the live object is skipped, so applying the
same delta twice changes nothing the second time.

## Schema migration

Schema 1 doors had an angle and a locked flag. Schema 2 added the lock
code and schema 3 the wear counter. Each kind owns a `zpers_migrator`
whose steps are registered in chain order; a door record at schema 1
walks v1 to v2 to v3 and gains the defaults `0000` and `0`, while the
other kinds keep their fields. A schema with no path is reported as
`ZCONTRACT_UNSUPPORTED`.

## Durability

Each object owns a `zpers_slot`, a dual-bank image of its record with the
identity and the store revision stored above the property keys.
`zobjectstate_checkpoint` commits every dirty object through the slot
backend, optionally calling a writer to persist each range. A failed
write leaves the object dirty. `zobjectstate_recover` rebuilds an empty
store from index-aligned images and restores the persisted store revision.
It skips torn banks, rejects duplicate object identifiers and restores the
next handle generation or retired status from each new tombstone.

## Verification

Package verification builds the test with two compilers, one run under address and
undefined-behavior sanitizers, folds every check and blob into one
FNV-1a-64 digest and refuses to pass unless the digest equals the golden
value pinned in the test.
