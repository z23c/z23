# zwheelcontact

Four-wheel terrain contact for a chassis driving on a heightfield. The solver
reads `ztl_grid` height and normals, per-cell surface friction, suspension
travel, and tire force limits. It keeps a planar `zchassis_state` and adds
altitude, vertical speed, airborne flight, and per-wheel contact telemetry.

World space is Y-up: `+X` and `+Z` are horizontal and `+Y` is up. Chassis `x`
is world X and chassis `y` is world Z. Heading `0` faces `+X`; positive heading
yaws toward `+Z` (left). Body offsets are forward, left, and up. Positive pitch
is nose-up. Positive roll lifts the left side. `z_height` is the centre of
gravity. Wheel order is front-left, front-right, rear-left, rear-right.
Compression is metres and is positive in bump.

`zwc_query_wheels` places each hub from the chassis pose, samples the
heightfield, casts a downward ray, and sweeps a wheel sphere against the local
ground cell. A wheel inside droop travel and on an upward normal is grounded.
Past full droop its normal load is zero. Compression is held at the bump-stop
travel on a hard landing.

`zwc_step` integrates contact at a fixed step from 1/120 s through 1/60 s.
Grounded motion uses chassis, suspension, and tire forces, including gravity
along the slope. When every wheel leaves the ground the body follows a
ballistic fall and returns to the chassis step on touchdown.

The course used by the digest is a dry flat, an uphill ramp, a crest, a drop,
a gravel landing, and an ice patch. `zwc_course_digest` prints a stable
FNV-1a-64 of that run.

```sh
./build/bin/z23-capsule check zwheelcontact --root=.
```

Apache-2.0. See [LICENSE](LICENSE).
