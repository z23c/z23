# zanireg

Animation resource registry for clips, skeletons, morph targets, and material bindings

`zanireg` keeps four fixed-capacity tables in one caller-provided buffer:
skeletons, morph-target sets, material-binding slots and clips. Every record
is resolved in constant time through a 64-bit handle that carries a table
kind, a slot index and a generation, so a freed or never-issued handle names
nothing. The registry allocates nothing and holds no state outside its object.

## Model

- A **skeleton** holds a parent index per bone, in any order, and the digest
  of its bind pose. A parent chain that never reaches a root is rejected. The
  registry also derives each bone's depth below its root.
- A **morph-target set** rests on one skeleton: it counts its targets and
  carries a caller-chosen name digest and a content digest.
- A **material-binding slot** is a named, layered attachment point on the mesh
  of one skeleton. A none digest leaves it unbound.
- A **clip** names one skeleton, a frame count, a frame rate in thousandths
  of frames per second, a root-motion flag, a content digest, and up to four
  morph-target sets and four material-binding slots of that same skeleton. The
  links are stored sorted by slot.

A record that another live record still names cannot be removed. A slot whose
generation reaches its maximum is retired and never reused, so an old handle
can never alias a later record.

## Storage

```c
#include "zanireg/zanireg.h"

struct zanireg_limits limits = { 16, 128, 32, 32, 64 };   /* skeletons, bones, morphs, materials, clips */
static _Alignas(16) uint8_t storage[65536];               /* at least zanireg_bytes_needed(&limits) */
struct zanireg reg;
zanireg_init(&reg, storage, sizeof storage, &limits);

struct zanireg_skeleton rig = { .bones = 3 };
struct zanireg_morph jaw = { .targets = 4 };
struct zanireg_clip walk = { .frames = 24, .fps_milli = 30000, .flags = ZANIREG_CLIP_ROOT_MOTION };
const uint32_t parents[] = { ZANIREG_PARENT_NONE, 0, 1 };
zanireg_handle rig_id, jaw_id, walk_id, deps[9];
size_t count;

zanireg_hash_of(&rig.bind_pose, ZANIREG_HASH_SHA3_256, "rig", 3);
zanireg_skeleton_add(&reg, &rig, parents, &rig_id);
jaw.skeleton = walk.skeleton = rig_id;
zanireg_morph_add(&reg, &jaw, &jaw_id);
walk.morph_count = 1, walk.morph[0] = jaw_id;
zanireg_clip_add(&reg, &walk, &walk_id);
zanireg_deps(&reg, walk_id, deps, 9, &count);   /* rig_id, jaw_id */
```

`zanireg_bytes_needed` includes two equal banks for live tables and decode
staging. Decode clears the staging bank before returning.

Every function returns a `zanireg_status` value; `zanireg_strerror` names it.
Arguments that are null, misaligned, aliasing the registry object or its
storage, or overflowing `size_t` are refused before anything is read.

## Dependencies

`zanireg_deps` lists a clip's skeleton, morph-target sets and material-binding
slots in table and slot order. Each set or slot reports its skeleton. A
skeleton lists its bound sets and slots. `zanireg_dependents` lists the live
records that reference a handle and prevent its removal. Both always report the full count and write only
what fits, so a first call with a null array sizes the second.

## Image

`zanireg_encode` writes one canonical image for a registry state, all fields
little-endian, records in ascending slot order. The output buffer and length
pointer must be disjoint.

| Offset | Size | Content |
| --- | --- | --- |
| 0 | 8 | magic `ZANIREG\n` |
| 8 | 2 | version |
| 10 | 2 | header size (104) |
| 12 | 4 | bones per skeleton |
| 16 | 16 | slot capacities: skeletons, morphs, materials, clips |
| 32 | 16 | live counts, same order |
| 48 | 16 | free-list lengths, same order |
| 64 | 8 | payload size |
| 72 | 32 | SHA3-256 of every other byte of the image |
| 104 | | payload |

The payload starts with all live records in table order. Each starts with
its slot index and generation. Clip links must increase strictly by slot
within each link type. Each hash contains a kind byte and 32 digest bytes.

All free lists follow in table order, head first, with a 32-bit slot index
and generation per entry. Every reusable slot must appear exactly once.
Finally, each retired slot has an explicit 32-bit index in ascending table
and slot order. Each table has capacity minus live minus free such indices.

`zanireg_peek` checks the header, length and checksum. `zanireg_decode` also
validates every record, reference, parent chain and slot before replacing
the live tables. Success restores the saved handles and free-list order.
Any failure leaves the entire registry unchanged.

`zanireg_digest` is the SHA3-256 of the canonical image and equals the stored
checksum, so two registries can be compared without encoding either.

## Digests

`zanireg_fnv1a64` and `zanireg_sha3_256` are self-contained. `zanireg_hash_of`
packs either into the `struct zanireg_hash` records carry: a 64-bit FNV-1a
value big-endian in the first 8 bytes, or a 32-byte SHA3-256 value.

## Tests

`tests/test_zanireg.c` holds the suite and includes its fixtures and the
record, image and random cases from `tests/zanireg_fixture.h`,
`tests/zanireg_record_cases.h`, `tests/zanireg_image_cases.h` and
`tests/zanireg_fuzz_cases.h`. Assertions stay active because `NDEBUG` is
undefined before `<assert.h>`. The cases cover digest known answers
(block-boundary lengths included), storage sizing and argument guards, the
empty registry, full tables, skeleton parent validation and cycle rejection
with non-hierarchical bone order, every descriptor field, stale, wrong-kind
and unissued handles, sorted dependency enumeration both ways, referential
removal, the canonical round trip with byte-identical re-encoding and
free-list order, the state digest, more than sixty malformed or truncated
images, and slot retirement. A final random case runs 3000 operation
sequences with mutated parent arrays, stale handles and clears, checking the
invariants and a full round trip after every step. The program prints one
deterministic digest.

## License

Apache-2.0. See `LICENSE`.
