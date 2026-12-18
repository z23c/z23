# zspatialhash

A compact 3D grid for fixed-radius particle searches. See `app/main.c` for a
complete example.

Pass `zsh_build` a grid, N points, a positive finite cell width, M buckets
and at least N index slots. These regions must be disjoint. M must be positive.
N and M fit in 32 bits. For N = 0 the points and indices may be null.
Each finite coordinate divided by the width must floor to a signed 32-bit
integer. A failed build may change workspace contents. Query only after a
successful build and keep all inputs and workspace unchanged until rebuilding.

For indexing only, the grid scales the coordinate quotient by (1 - 2^-20)
before flooring. This small widening covers double rounding across the
32-bit cell range. The distance test uses the original radius and points.

The first pass counts particles by prime-XOR hash. A prefix sum assigns
half-open bucket ranges. The second pass scatters particle indices in input
order. Build time is O(N + M). The grid reports occupied buckets, maximum
bucket length, load factor N/M and collisions N minus occupied buckets.
Collisions include particles sharing a cell.

Choose a finite radius greater than zero and at most the cell width.
`zsh_neighbors` visits each other particle within that inclusive radius
in ascending index order. `zsh_pairs` visits all such pairs in lexicographic
order with i < j. The visitor receives both indices and the supplied context.
A null visitor computes only the result. Check `ok` before reading the count
and digest. The digest starts at 14695981039346656037 and applies FNV-1a
to each index in turn as four bytes, least significant first.

Each search merges up to 27 distinct bucket ranges and checks squared
distances in double precision. Hash collisions increase candidate work
without duplicating results. A dense grid can take O(N²) time for all pairs.
