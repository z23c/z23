# zprefab

Canonical little-endian binary component serialization, a bounded prefab
registry with inheritance override resolution, and a prefab dependency graph
with a deterministic topological instantiation order.

Pure ISO C23 (`cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic`),
Apache-2.0, zero heap allocations: every buffer, slot array and workspace is
owned by the caller. `HASH_PQ_ONLY`: no cryptographic primitive is used;
FNV-1a-64 is a non-cryptographic integrity checksum and the 32-byte asset
hash is opaque caller data. One public header: `zprefab/zprefab.h`.

## Layout

| File | Contents |
| --- | --- |
| `include/zprefab/zprefab.h` | The whole interface. |
| `src/comp_codec.c` | Writer and reader primitives, the `ZPFB` record envelope, FNV-1a-64. |
| `src/zprefab.c` | Registry, inheritance chains, component override resolution. |
| `src/prefab_graph.c` | Kahn's topological sort and the registry state digest. |
| `app/main.c` | Demo program. |
| `tests/test_zprefab.c` | Acceptance test driver: harness plus `main`. |
| `tests/zprefab_codec_cases.inc` | Codec cases, included by the driver. |
| `tests/zprefab_world_cases.inc` | Registry, graph and digest cases, included by the driver. |

## Wire format

Integers are little-endian; floats are their IEEE-754 binary32 / binary64
bit patterns in little-endian order. A strict float write rejects NaN and
infinities (`ZPFB_ERR_FLOAT`) so every accepted value has exactly one
canonical encoding; readers are bit-exact.

A component record is 22 bytes plus its payload:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `ZPFB` |
| 4 | 2 | `schema_ver` |
| 6 | 4 | `type_id` |
| 10 | 4 | `payload_len` |
| 14 | N | payload |
| 14+N | 8 | FNV-1a-64 over every preceding byte of the record |

Writers and readers are fail-sticky: the first error is recorded and
replayed by every later call. A truncated, corrupt or foreign record fails
closed and leaves the caller's record untouched.

## Registry and graph

`zpfb_registry` holds up to `cap` prefabs in caller-owned slots. Each prefab
has an id, an optional parent, a 32-byte asset hash and up to 8 typed
component blobs (at most 1024 bytes each, referenced in place). A parent may
be declared before it is registered.

- `zpfb_reg_resolve_chain` walks parent links root-first and fails closed on an
  unregistered ancestor, a revisit (`ZPFB_ERR_CYCLE`) or more than 16 parent
  hops (`ZPFB_ERR_DEPTH`).
- `zpfb_reg_resolve` flattens a chain into one component set sorted by type:
  the most derived definition of a type wins, inherited types are preserved.
- `zpfb_graph_toposort` runs Kahn's algorithm over every registered prefab
  with edges from each parent to its child plus caller `zpfb_edge` pairs
  (`before` instantiates before `after`). Among ready prefabs the smallest id
  is emitted first, so the order is deterministic. It needs a workspace of
  `reg->count` words and fails closed on a missing reference or a cycle.
- `zpfb_digest` is a deterministic FNV-1a-64 over every prefab's canonical
  field encoding in prefab-id order; insertion order never changes it.

## Build and test

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Icontexts/commons/packages/zprefab/include \
   contexts/commons/packages/zprefab/src/*.c contexts/commons/packages/zprefab/app/main.c -o zprefab_demo
clang -std=c23 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror \
   -Icontexts/commons/packages/zprefab/include contexts/commons/packages/zprefab/src/*.c \
   contexts/commons/packages/zprefab/tests/test_zprefab.c -o zprefab_test && ./zprefab_test
```
