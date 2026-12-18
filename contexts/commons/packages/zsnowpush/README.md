# zsnowpush

Mass-conserving snowplow blade displacement solver coupled to `zsnowfield`,
`zplow`, and a near-blade `zmpmsnow` plastic shear/compaction kernel in pure
ISO C23.

## Highlights

- Sweeps `zplw_footprint` across `zsnowfield` cells, cleanly exposing wet
  asphalt under the cutting edge while casting displaced snow laterally (along
  blade angle) and forward into curb windrow banks.
- Local mass-conserving angle-of-repose avalanche relaxation prevents
  unphysical vertical walls while keeping realistic windrow slopes.
- Near-blade `zmpmsnow` 2D MPM kernel evaluates snow plastic hardening and
  shear compaction density boost in caller-owned fixed storage.
- Computes physical snow drag, lateral reaction, vertical wedge lift, and
  yawing torque for `zplow` / `ztruck`.
- Strict mass conservation (`|mass_after - mass_before - snowfall + melt + export| < 1e-6`)
  verified over 500 m+ of continuous plowing. Zero dynamic allocation.
