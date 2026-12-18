# zskyframe

Use one WGS-84 anchor for a terrain heightfield, aircraft state, scene and
physics region. Coordinates are double-precision metres and geodetic angles
are radians. The anchor defines a fixed tangent frame. ENU components
`(east, north, up)` map to engine coordinates `(east, up, -north)`.

- Initialize a `zsf_frame` with the terrain datum's geodetic position. Convert
  ECEF positions through its orthonormal basis and its transpose. Use
  `zsf_aircraft_to_yup` for aircraft state in the same tangent frame. Attitude
  conversion re-expresses the body axes as well as the world axes. Engine
  geometry using a different body convention needs its own mesh transform.
- Keep render positions in double precision through `zsf_camera_rel`.
  Pass the resulting positions to the scene and apply the rotation-only
  `zsf_camera_view` matrix before projection. Float precision depends on
  distance from the camera, so nearby objects keep their precision at large
  world offsets.
- At a physics step boundary, supply the current world-space position of
  every active body to `zsf_region_rebase`. The focus becomes the new region
  origin when it moves outside the configured radius. The operation validates
  the whole batch before replacing local positions. Keep directions,
  velocities and the geodetic anchor fixed across a translation. Callers
  own synchronization and any region-local physics caches.
- Query terrain clearance in tangent-frame coordinates. Query atmospheric
  altitude relative to a caller-supplied ellipsoidal datum, within the
  supported atmosphere range of 0–20 km. The horizon query gives geometric
  line-of-sight distance using the local ellipsoid curvature at a given
  bearing. It excludes relief and atmospheric refraction.

From the checkout root, run `./build/bin/z23-capsule check zskyframe --root=.`.
The test and example app run the same deterministic scenario. It checks
geodetic round trips, terrain-to-flight alignment, two high-offset camera
positions, and 128 rebases including a 32 km flight leg.
