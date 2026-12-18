# zcontactmotion

Post-collision displacement-driven character locomotion: a grounded contact
solver on top of `zcharacter` whose animation is driven by where the capsule
ends up after collision resolution. It measures foot slip from the solved
ankles in world space.

## What it adds

`zcharacter`, `zfootik`, `zmotionmatch` and `zpuppetmotion` exist on their
own, but nothing measured the capsule's real post-collision displacement and
fed it to the gait. This package provides:

- `zcm_platform`: a moving-platform descriptor (pivot, per-tick translation,
  yaw rate, bounds) integrated with `zchar_world`.
- `zcm_step`: one fixed tick. The body carries with its platform, accelerates
  and brakes with separate budgets, resolves collisions through `zchar_step`,
  steps up risers up to `max_step_height`, keeps ground adhesion within
  `snap_distance` on the way down, and classifies the support as flat, slope,
  stair, steep or platform against `max_slope_rad`.
- `zcm_contact`: the features measured from the tick: total displacement,
  platform carry, contact-relative displacement and planar velocity, true
  ground speed, heading change, stride phase, slope, surface, per-foot IK
  targets with lock state and planted-foot slip.
- Displacement-driven gait: the stride phase advances by distance travelled
  over the contact surface (blocked bodies stop cycling and settle onto both
  feet), swing targets ease toward their predicted landing, planted feet are
  held in world space, `zmm_foot_lock` blends lift-off, `zfootik_contact`
  tilts each sole to the surface, `zfootik_drop` finds the pelvis drop needed
  to reach both targets, `zfootik_solve` produces the knee and ankle poses, and the
  procedural body (`zpm_step`) is driven by the measured contact velocity.

## How a tick is ordered

1. If the capsule stands on an active platform, carry the body, heading and
   planted feet by the platform translation plus the rotation of the body
   offset about the pivot, and simulate the body relative to the platform so
   standing still is exactly zero contact-relative velocity. A platform that
   speeds up carries the body; leaving it keeps the momentum.
2. Lift onto a climbable riser before the round capsule can touch its edge,
   hold the lift with that box out of the physics view until the axis crosses
   the riser, and suspend gravity while crossing an edge so the descent
   follows the capsule's clearance curve.
3. `zchar_step` sweeps and slides the capsule.
4. Adhesion: find the highest walkable surface within `snap_distance`, stick
   to it, and mark steep planes as steep without pulling the body onto them.
5. Measure `delta_pos = pos_after - pos_before - carry`, derive the contact
   velocity, turn the heading within `turn_rate`, spring-damp speed and lean,
   advance the stride, update foot locks and targets, solve the legs and the
   procedural pose.

Every step is validated: non-finite or out-of-range configuration, input,
world, platform or `dt` is rejected without touching the state.

## Acceptance scenarios

`tests/test_zcontactmotion.c` and `app/main.c` share `tests/scenarios.h`:

- Wall block: walk into a solid box, then push for sixty ticks. Displacement
  is below 1e-6 m, animation speed falls below 0.01 m/s, measured contact
  speed is zero and planted-foot slip is exactly zero.
- Stairs and slope: five 0.20 m risers, a landing and a twenty degree ramp,
  up and back down. No airborne ticks, landing height 1.0 m, pelvis moves
  under 0.06 m per tick, each foot target under 0.16 m per tick, zero slip.
- Moving platform: 120 ticks on a platform that translates, rises and
  rotates. Carry error under 1e-4 m, relative speed zero, heading follows the
  yaw, and stepping off keeps the platform's velocity in both horizontal axes
  before landing.

Every tick checks both leg lengths, and grounded ticks also check target
reach and planted-ankle drift, accounting for platform motion. The test pins
the FNV-1a/64 digest of the quantized per-tick state, including both solved
legs. The app prints every measured bound and the same digest.

## Build

The package is checked with `./build/bin/z23-capsule check zcontactmotion
--root=.`: the sanitized and optimized test runs must print the same digest,
the app must build, and
the anatomy, complexity, raw-malloc and operator-path lints must pass.
