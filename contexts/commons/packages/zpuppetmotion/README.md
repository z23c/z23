<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# zpuppetmotion

A caller-owned ISO C23 humanoid motion controller. Compile the single source
into a game and keep one state per actor. The library uses standard math,
fixed-size storage and no shared mutable state. Only the demo and tests use
standard I/O.

## Drive a rig

Initialize once with `zpm_init(&state)`. The initial standing pose is in
`state.last_pose`. On each simulation tick, supply a complete input and use
a separate output object.

```c
struct zpm_input input = {
    .move_z = 1.5f,
    .ground_y_left = .08f,
    .gesture = ZPM_GESTURE_WAVE,
    .emotion = ZPM_EMOTION_HAPPY, .emotion_weight = .8f,
    .has_look_target = true, .look_target = {2, 1, 4}
};
struct zpm_pose pose;
if (zpm_step(&state, &input, 1.f / 60, &pose)) {
    /* Apply the channels to the rig's bind transforms. */
}
```

- Use metres, seconds and radians. Y is up. At zero yaw the actor faces +Z.
  Positive yaw turns toward +X. Supply world velocity and facing each tick.
  The host moves the root and applies body yaw. The pose adds local offsets.
  Gaze uses the vector from root_pos to look_target. Positive gaze pitch is up.
- Ground samples are elevations relative to the actor's floor datum. Subtract
  the datum from world-space hits. Air height is nonnegative and separate.
  The reference hip is 0.85 m above the floor with two 0.45 m links per leg.
  For a different scale, convert distances and speeds to reference units and
  scale the pelvis translations back. For different link proportions, use
  `zpm_leg_ik_2bone` with the measured lengths. Hip pitch lifts the thigh
  forward. Shin pitch relative to vertical is hip pitch minus knee flexion.
- Stance compensates for filtered travel up to 9 m/s. Contact weights fade
  through swing and drop to zero in air. The solver clamps unreachable goals.
  Changes of direction, acceleration and moving surfaces can leave residual
  slip. Use the contact weights for any additional world-space foot locks.
- On compact rigs map pelvis, spine, chest, neck, head and paired limbs to
  local axes, folding missing clavicle or toe channels into the adjacent joint
  if needed. Index 0 is left and 1 is right. On detailed rigs distribute
  thumb-to-pinky curl over each digit's joints and apply spread across the
  hand. Map blink, brow_up, smile, frown, pucker and press to morph weights.
  These channels, chest_breath, contact, curl and spread are normalized.
  The host supplies bone indices, bind-axis conversions and morph indices.

## Contracts and replay

Pass distinct valid objects and finite numbers, including inactive target
coordinates. Use declared enum values below COUNT and weights in [0, 1].
A step outside (0, 0.25] seconds or with invalid input clears the supplied
pose and leaves history untouched. Reinitialize after teleporting. The spring
helper requires positive angular frequency and clears its object on failure.
A constant target approached from rest converges without overshoot. Initial
momentum can carry the spring through a changed target. IK clears both
available outputs on failure.

The digest visits all 60 floats in declaration order, rounding to signed
32-bit ten-thousandths with saturation. It hashes low byte first using
FNV-1a-64. A missing or nonfinite pose returns zero. Replay comparisons
assume consistent math functions and floating-point settings.

## Local qualification

Run from this directory with either compiler.

```sh
flags="-std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude"
cc $flags src/zpuppetmotion.c tests/test_zpuppetmotion.c -lm -o test_zpuppetmotion
./test_zpuppetmotion
cc $flags src/zpuppetmotion.c app/main.c -lm -o demo
./demo selftest
```

The test hashes 180 successive pose digests and repeats the choreography.
The demo reports the final pose of a separate walk, turn and wave sequence.
