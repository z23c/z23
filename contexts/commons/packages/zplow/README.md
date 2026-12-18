# zplow

Articulated municipal snowplow blade controller, hydraulic cylinder kinematics,
terrain contact solver, spring-loaded trip-edge obstacle protection, swept
footprint generator, and chassis wrench feedback in pure ISO C23.

## Highlights

- Canonical GLB scene-graph node names exposed in `zplow.h`: `Blade_Pivot`,
  `Blade_Lift`, `Blade_Angle`, `Hydraulic_L`, and `Hydraulic_R`.
- Hydraulic lift (`Blade_Lift`), ±35° blade angling (`Blade_Angle`) about
  `Blade_Pivot`, and dual angle cylinder extension/pressure telemetry
  (`Hydraulic_L` / `Hydraulic_R`).
- Stowed, float (gravity-following), and active down-pressure operating modes.
- Continuous 3-station terrain/asphalt contact solver with steel/carbide
  scraping friction and roll-following contact.
- Spring-loaded trip-edge torsional safety mechanism that deflects on hidden
  curb/manhole impacts, caps transmitted truck shock, and resets cleanly.
- Swept blade footprint polygon (`zplw_footprint`) for mass-conserving snow
  displacement (`zsnowpush`) and body-frame wrench feedback for `ztruck`.
- Caller-owned state, zero dynamic allocation, deterministic FNV-1a digest.
