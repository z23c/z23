# zragblend

A caller-owned C23 controller for the 16-node humanoid. It tracks animation
momentum, drives partial hit reactions, runs passive falls against a horizontal
floor, and blends settled characters into a get-up clip.

Pass world-space `zanim_trs` samples in `zrg_node` order. Initialize with the
first sample, then tick with the elapsed time between samples. Two successive
animation samples establish linear and angular momentum. Positions use metres,
time uses seconds, and rotation uses radians. The humanoid uses +Y up. At the
pelvis, +X points left and +Z points out of the chest. The skeleton uses the
solver's standard segment lengths, collision radii and joint limits.

- **Kinematic** returns the sampled animation with normalized rotations.
- **Partial active** adds the impulse after seeding physics with the tracked
  pose and velocities. Zero-weight nodes follow animation exactly, including
  when adjacent nodes are driven by physics. Per-node angular PD accelerations
  produce force couples for swing and an axial spin update. A positional drive
  keeps active nodes near their animated targets and supports them against
  gravity. The weight sets how much of each simulated pose reaches the output.
- **Full ragdoll** uses the passive solver until ground contact and sufficiently
  low total kinetic energy persist for the configured rest time. Read
  `state.settled` and `state.energy` to decide when to start recovery.
- **Recovery get-up** takes the first ground-relative sample of each get-up
  clip. The direction of the settled pelvis's chest axis selects the clip.
  The transition returns the held physics pose at entry and fits the chosen
  clip's yaw and horizontal pelvis position to the settled character. The
  clip's ground plane maps to the configured floor. Tick with the chosen
  clip's subsequent samples. The quintic weight starts at one and reaches zero
  with zero slope at either end. Continue supplying locomotion in that same
  clip coordinate frame after recovery, or reinitialize from the resulting
  world-space pose to establish a new frame.

The caller retains the controller and supplies disjoint input and output
buffers. Calls return a contract status and preserve all buffers on error.
The controller's fields are read-only to callers after initialization.

The program runs a moving impact, both recovery directions, and a partial
reaction. The package test adds invalid-input and angular-handoff coverage and
checks a golden digest over quantized pose samples.
