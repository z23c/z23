# zshadercache

A dependency-free C23 cache for opaque GPU shader or pipeline binaries.
Hash the complete source (including transitive inputs) and canonical compile
options separately with `zsh_hash`. Include stage, entry point, compiler,
backend and pipeline state in the options where applicable. `zsh_address`
hashes ZSH1, a one-byte pipeline flag, both SHA3-256 digests, 32-bit vendor
and device IDs and a 64-bit driver version, all integers little endian.

Use an existing private directory on a filesystem supporting atomic replacement
by rename. Each lowercase hex key names one .zsh file containing ZSB1, the
32-byte key, little-endian 64-bit payload length, SHA3-256 payload digest and
exact payload. Writers exclusively create a sibling temporary file, close it
and rename it over the target. Readers see one complete version. This assumes
POSIX rename semantics and does not guarantee durability across power loss.
Checksums detect damage but cannot authenticate a writer.

Call `zsh_load` on a worker using fresh caller-owned storage. A miss returns
an empty entry. Capacity limits bound reads. Publish successful entries to
the renderer with application synchronization and keep the backing bytes
immutable until all readers finish. Precompute the requested key on changes.
`zsh_lookup` compares that key against one resident entry and immediately
returns a caller-supplied fallback on mismatch. Schedule recompilation outside
the render loop. Use separate zeroed statistics per thread and per tier.
Corrupt reads count as misses. Oversized entries count as capacity misses.

Run in an isolated writable directory. The test measures process CPU time
for a million resident probes per case and 2000 warm file reads with digest
verification. Timing is diagnostic and excludes compilation and GPU work.

    cc -std=c23 -O2 -Iinclude src/*.c tests/test_zshadercache.c -o test_cache
    ./test_cache

Replace the test source with app/main.c for a driver-change example.
