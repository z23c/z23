# zdrawstream

zdrawstream compiles worker-produced indexed draw items into a stable draw
order, a dense table of instance IDs, and batches of 20-byte indexed-indirect
arguments. The library uses only ISO C23 and caller-owned memory.

## Build and run

From the package directory, compile the three source files with the application
or the standalone test.

```sh
gcc -std=c23 -Wall -Wextra -Werror -O2 -Iinclude src/*.c app/main.c -o zdrawstream
./zdrawstream
gcc -std=c23 -Wall -Wextra -Werror -O2 -Iinclude src/*.c tests/test_zdrawstream.c -o test_zdrawstream
./test_zdrawstream
```

The Open World city benchmark generates 16,384 draws across four simulated
workers. It reports sort CPU time, PSO transitions, compaction and a
deterministic FNV-1a fingerprint over the command, instance and batch fields.

## Record and compile a frame

1. Give each worker an exclusive draw-item array. Supply finite normalized
   depth to `zds_encode_depth`. Standard Z uses 0 near and 1 far. Reversed Z
   uses 1 near and 0 far. The result is a 28-bit, near-to-far quantization in
   either convention. Invalid depths and overflowing key fields are rejected.
2. Pack the key and fill in the draw item. The layout, high to low, is pass
   (4), layer (2), blend (2), PSO (14), material (14), depth (28). A blend
   value of zero is opaque. Each nonzero value identifies a transparent mode.
3. After synchronizing the workers, pass their arrays to `zds_compile` in a
   fixed worker order. Provide distinct work and scratch arrays of total draw
   count. Equal sort ranks preserve worker order, then item order within each
   worker. The original streams are read-only and sorting takes at most eight
   stable radix passes, skipping constant bytes.
4. Bind the state from each output batch, submit its contiguous indirect
   records in order, and index the `instance_ids` table with the command's
   `first_instance` plus the local instance index. Each ID addresses caller
   data such as transforms and material indices. The geometry ID covers
   shared buffer bindings and index type. Include all other draw-varying
   pipeline and descriptor state in the PSO and material identities.

Pass and layer establish explicit ordering partitions. Within each partition,
opaque draws come first and group by PSO then material, with front-to-back order
inside each group. Transparent draws sort back-to-front at quantized depth
precision across all transparent modes, with PSO, material and blend breaking
depth ties. Use `zds_sort_rank` when comparing packed keys outside the sorter.

Compaction preserves the sorted instance sequence and merges adjacent items
that share the batch, mesh ID and indexed arguments. Use pipelines where
instancing preserves the intended draw semantics, including blend order.
A batch may contain several meshes that share its bindings. Vulkan can use the
arguments with `vkCmdDrawIndexedIndirectCount` when device features and limits
permit, including `drawIndirectFirstInstance`. D3D12 can use a draw-indexed
command signature with `ExecuteIndirect`. On Metal, use the indexed indirect
argument layout for indirect buffer draws or encode the arguments through the
renderer’s ICB adapter. The caller manages GPU resources, synchronization and
per-batch draw count buffers.

Provide one instance slot per input item and up to one command and batch slot
per input item. Smaller command and batch buffers work if the exact compacted
counts fit. All writable spans must be disjoint from inputs, metadata and
each other. A failed call leaves output buffers and result metadata unchanged.
A failed compile may update work or scratch. Empty arrays may be null.
`zds_compact` also accepts independently sorted arrays and validates their order.

PSO telemetry counts changes in adjacent PSO IDs, excluding the initial bind.
Standalone compaction reports its input order for both PSO counts. Compilation
compares original worker order with sorted order. Merged instances counts the
input draws absorbed into earlier indirect records.
