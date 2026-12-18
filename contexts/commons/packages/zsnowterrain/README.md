# zsnowterrain

Persistent snow on a regular square grid. Supply a contiguous row-major array
of width × height cells. Each stores mass as the equivalent depth in micrometres
at a reference density. Multiply summed depth in metres by cell area and
reference density for kilograms. Compaction scales density from 1× to 2×.
Wetness is a material fraction independent of density.

`zst_plow` sweeps a blade along increasing rows with a projected span of
2 × radius + 1 columns. Yaw ranges from −60 to +60 degrees. Each blade column
is shifted by round(−offset × tan(yaw)) rows. Leave that margin at both ends,
including the adjacent berm columns. The blade cuts to physical clearance and
sends (1 + sin(yaw))/2 of displaced mass right, rounded to basis points.
The left berm takes the exact remainder. Berm wetness is mass weighted and
incoming snow is loosened. A clipped sweep or overflowing berm fails unchanged.

`zst_drive` applies two separated tracks with a repeating three-cell tread.
Pressure from 0 to 255 consumes a fraction of remaining pore space each pass.
Ruts persist until the cells are modified. `zst_sample` returns a normalized
Sobel normal and the five-point height Laplacian (curvature approximation in
inverse metres), with clamped edges and pitch from 1 µm through 1000 km.

Snapshots use ZST1, two little-endian 16-bit dimensions and six bytes per cell
(little-endian 32-bit loose depth, compaction, wetness). Supply a separate
buffer of exactly `zst_bytes` bytes and a matching destination grid. The
format checks framing only. Use an outer checksum for untrusted storage.

Build from this directory with a C23 compiler and libm.

    cc -std=c23 -O2 -Iinclude src/*.c tests/test_zsnowterrain.c -lm -o test_snow
    ./test_snow

Replace the test source with app/main.c for a road cross section.
