# znpcidentity

Persistent, deterministic resident identities for a living city. The registry
keeps a stable 64-bit resident ID across district streaming, population-level
simulation, and process restarts. Runtime handles add slot generations so a
removed resident cannot be confused with a later arrival reusing that slot.

## Profiles and households

`zni_generate` synthesizes a resident from a world seed and resident ID. A
profile contains ASCII name indices and display text, age, occupation, five
personality traits, appearance and voice seeds, home and workplace building
IDs, a household ID, and wealth and reputation baselines. The same input pair
produces identical profile bytes.

All registry storage is supplied by the caller. `zni_arrive` adds a generated
resident, while `zni_add` admits a validated profile. ID lookup uses an open-
addressed index and handle lookup uses a direct sparse slot. Queries filter by
home, workplace, household, or occupation and return handles in ascending
resident-ID order. Household moves are atomic across all members; individual
relocations are rejected if they would split a household across homes.

`zni_set_workplace`, `zni_relocate`, `zni_relocate_household`, and
`zni_update_baselines` preserve IDs and handles. `zni_retire` removes a
resident and advances the slot generation. Invalid profiles, stale handles,
duplicates, conflicts, and exhausted capacity do not change registry state.

## Snapshots

`zni_encode` writes a versioned canonical binary image ordered by resident ID.
The image includes the world seed, active residents, and every slot's next
handle generation, followed by an FNV-1a 64-bit checksum. Encoding the same
registry state produces the same bytes.

`zni_decode` requires an initialized scratch registry with the same storage
geometry and disjoint arrays. It validates the complete image, including
record schemas, household consistency, duplicate IDs, handle ownership, and
checksum, before replacing the target. Truncation, trailing bytes, corruption,
unsupported versions, and capacity mismatches leave the target untouched.

See `include/znpcidentity/znpcidentity.h` for the complete API and storage
requirements. `tests/test_znpcidentity.c` contains deterministic neighborhood,
round-trip, corruption, stale-handle, and non-mutation qualification.
