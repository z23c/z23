# zblendshape

Use `include/zblendshape/zblendshape.h` with `src/zblendshape.c` and link
the math library. All storage belongs to the caller. Supply actual array
lengths, keep output spans separate from inputs and discard results on
failure. The demo animates one lip vertex over thirteen frames.

1. Map each phoneme to one or more channel cues. Give each cue a start,
   peak and end in strictly increasing order and a strength in [0,1].
   `zb_visemes` clears the channel array before sampling. Each cubic ramp
   has zero endpoint slope. Repeated cues add a fraction of the remaining
   channel range, so overlap preserves smoothness. Add expression controls
   in reserved channels after sampling.
2. Give `zb_compose` a neutral mesh with unit normals. Store one delta
   per affected vertex, omitting unchanged vertices. A single driver
   selects a channel. Multiple drivers apply a residual corrective sculpt
   using the product or minimum of their clamped weights. For example,
   index a cheek correction by both smile and jaw opening. Zero influence
   skips the delta records, including index and offset checks. Evaluation
   visits the mesh, driver lists and active records once each in order of
   growth. Changed normals are normalized after all additions.
3. For each saccade, retain the initial eye angles and advance progress
   from zero to one. Use the same units for target and eye separation.
   The left eye starts at negative X. For `z > 0`, each eye aims independently
   with yaw limited to ±35 degrees. For `z <= 0`, both eyes use the target's
   X coordinate relative to the eye midpoint. Their target yaw is zero for
   `|x| <= 1e-12` (including both signed zeros) and `copysign(35, x)` degrees
   otherwise. A target coincident with either eye is invalid.
   Each eye limits pitch to ±25 degrees. Closure follows
   pitch and a blink closes in 50 ms and reopens in 150 ms. Pass elapsed
   seconds since blink onset, or a negative value between blinks.
4. `zb_digest` folds vertex count, positions, normals and both eyes into
   a 64-bit pose fingerprint. It uses binary64 fields in low-byte-first
   order with both signs of zero treated alike. Identical numeric inputs
   give identical results. Changes in math rounding can change the digest.
