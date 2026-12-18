# zslotmap

A dense generational resource slot map in strict ISO C23. No heap, no
global state, no clock, no dependencies: the caller owns every byte of
storage, and the map never allocates.

It is the table an engine uses when a raw pointer would dangle: entities,
GPU resources, jobs, handles into anything that outlives a reuse of the
same slot. A freed handle misses instead of resolving to a new occupant.

```c
#include "zslotmap/zslotmap.h"

unsigned char storage[256];
zslotmap m;
zslotmap_init(&m, storage, sizeof storage, sizeof(uint32_t));

uint32_t v = 7;
zslotmap_handle h = zslotmap_insert(&m, &v);
*(uint32_t *)zslotmap_get(&m, h);   /* 7 */
zslotmap_erase(&m, h);
zslotmap_get(&m, h);                /* NULL: stale */
```

## Layout

`zslotmap_init` carves the caller's 8-byte-aligned buffer into three
arrays of `capacity` elements and threads a free list through the slots
themselves, so there is nothing else to allocate:

| array    | element                        | indexed by      |
|----------|--------------------------------|-----------------|
| `slots`  | `{ generation, dense }`        | handle index    |
| `handles`| `zslotmap_handle`              | dense position  |
| `values` | `value_size` bytes             | dense position  |

A handle is a 32-bit slot index in its low half and a 32-bit generation in
its high half. Lookup is two dependent loads: the slot names the dense
position, and the handle stored there must equal the handle being
resolved. Insert appends to the dense arrays; erase moves the last dense
entry into the hole. Both are constant time.

Because the dense arrays are packed, iteration is a linear walk over
`handles[0 .. count)` and `values[0 .. count)` with no holes and no
indirection:

```c
const zslotmap_handle *handles = zslotmap_dense_handles(&m);
const unsigned char *values = zslotmap_dense_values(&m);
for (uint32_t i = 0; i < zslotmap_count(&m); i++) {
    uint32_t value;
    memcpy(&value, values + i * zslotmap_value_size(&m), sizeof value);
    use(handles[i], value);
}
```

`zslotmap_each` does the same through a callback. The callback must not
insert into or erase from the map.

## Generations

A free slot holds an even generation and a live slot an odd one, so
generation 0 is never live and `ZSLOTMAP_HANDLE_NONE` never resolves.
Erasing advances the generation: when the slot is reused, the new handle
differs from every earlier handle for that slot, and the earlier ones
miss. A slot whose generation has reached `UINT32_MAX` is retired when
erased: it leaves the free list for good, so its last handle can never
resolve again either. `zslotmap_retired` counts such slots.

Handles are a pure function of the generation floor and the operation
sequence, so the same sequence on the same floor yields the same handles
on every host. `zslotmap_init_at_generation` sets the floor (it must be
even). Raising it when a buffer is rebound keeps the handles of the
previous binding stale.

## Guards

Every refusal changes nothing and is reported through the return value.

- `NULL` map, storage or value (a `NULL` value is allowed only when
  `value_size` is 0): `zslotmap_init` returns `false`, lookups return
  `NULL`, `zslotmap_insert` returns `ZSLOTMAP_HANDLE_NONE`.
- Capacity: a buffer that holds fewer than one entry is refused; a full
  map (every slot live or retired) refuses an insert.
- Aliasing: the `zslotmap` object must not overlap its storage; the
  storage must be 8-byte aligned; an inserted value must not point into
  the map's storage.
- Overflow: `zslotmap_storage_bytes` returns 0 when the capacity exceeds
  `ZSLOTMAP_MAX_CAPACITY`, the value size exceeds 32 bits, or the byte
  count would overflow `size_t`. Generation exhaustion retires the slot
  instead of wrapping.
- Stale handles: a handle that was never issued, is out of range, carries
  an even or wrong generation, or names a retired slot misses. A double
  erase is a miss.

## Digest

`zslotmap_digest` is an FNV-1a-64 over the dense entries: each handle in
little-endian byte order followed by its value bytes. Two maps that
received the same sequence of operations have the same digest, whatever
their capacity, the host byte order, or the addresses involved.

## Tests

`tests/test_zslotmap.c` asserts `NULL` guards, the empty map, insert,
lookup and erase, forged handles, a full map, generation exhaustion and
retirement, rebinding with a raised floor, aliased and misaligned buffers,
size overflow, zero-size values, and deterministic dense iteration on two
maps of different capacity. It mixes what it observes into an FNV-1a-64
witness, pins it as a known answer and prints it, so two builds of the
same sources must print the same line.

Build and run with `-std=c23 -Wall -Wextra -Werror -pedantic`, and with
`-fsanitize=address,undefined -fno-sanitize-recover=all`:

```
cc -std=c23 -Iinclude src/zslotmap.c src/zslotmap_ops.c src/zslotmap_iter.c tests/test_zslotmap.c -o test_zslotmap
./test_zslotmap
```

`app/main.c` binds a six-slot arena, inserts, erases a middle entry,
shows the stale handle missing and the slot returning under a new
generation, prints the dense array, and ends with the digest.

## License

Apache-2.0. See `LICENSE`.
