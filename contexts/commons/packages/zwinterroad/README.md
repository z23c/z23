# zwinterroad

Pure ISO C23 caller-owned winter road treatment and thermodynamics simulation.
Sole package dependency: `zcontract/zcontract`.

## Capabilities

- **Salt spreader fan distribution (`zwrd_grid_apply_spreader`)**: projects
  `Salt_Spreader` hopper flow behind the plow using spinner RPM, fan angle,
  and cosine-weighted lateral spread in `g/m^2`.
- **NaCl eutectic thermodynamics (`zwrd_nacl_freezing_point_c`,
  `zwrd_cell_step`)**: computes brine mass fraction and freezing-point
  depression down to the NaCl eutectic (`23.3%`, `-21.1 C`), melts snow and ice
  into slush and water above the depressed freeze point, drains runoff water
  and dissolved salt, and refreezes liquid water into black ice during cold
  snaps.
- **Coupled physics and shader outputs (`zwrd_cell_eval_surface`,
  `zwrd_grid_sample`)**: produces tire grip (`mu_peak`, `mu_slide`,
  `rolling_resistance_crr`, `wetness`, `snow_cover`, `water_depth_mm`) aligned
  with `zsurfacegrip`, alongside wet-asphalt reflection shader parameters
  (`albedo`, `roughness`, `specularity`, `puddle_reflectivity`,
  `salt_frost_mask`).
- **Deterministic digests (`zwrd_grid_digest`)**: FNV-1a-64 digest over
  quantized grid state without struct padding.
