# zsnowfield

Persistent deformable snow heightfield on caller-owned tile/cell storage with
`zsnowcover` thermodynamics, exact mass ledger, road exposure mask, and
deterministic RLE/delta-quantized binary serialization in pure ISO C23.

## Highlights

- Per-cell snow depth (m), bulk density (kg/m^3), compaction [0, 1],
  temperature (C), liquid water fraction [0, 1], albedo, and road/curb/exposed
  surface flags.
- Compensated (Kahan) mass ledger tracking initial, current, snowfall, melt
  runoff, and exported mass for strict conservation proofs.
- Integrates `zsnowcover` (`zsc_step`) for snowfall accumulation, radiative and
  sensible melt, plus sub-zero refreezing of wet snowbanks.
- Deterministic RLE + delta-quantized binary codec for streaming tiles and
  save/restart persistence using caller-owned buffers. Zero dynamic allocation.
