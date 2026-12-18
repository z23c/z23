# Facial action-unit rig

The rig blends bilateral expression and speech targets into per-side morph
weights and joint angles. Zero-initialize a `zfr_rig` once. On each frame, fill
a `zfr_controls` value and call `zfr_step` with elapsed seconds, a
`zfr_joints` output and at least `ZFR_WEIGHT_COUNT` doubles. The rig, controls,
joints and weights are caller-owned and must occupy disjoint storage.
An invalid call leaves all state and outputs unchanged.

The action-unit families include inner and outer brow raise (AU1 and AU2),
brow lower and furrow (AU4), upper lid raise (AU5), cheek raise (AU6), lid
tightening (AU7), nose wrinkle (AU9), upper lip raise (AU10), smile (AU12),
dimple (AU14), frown (AU15), lower lip depress (AU16), chin raise (AU17),
pucker (AU18), lip stretch (AU20), funnel (AU22), lip tighten (AU23), lip
press (AU24), lips part (AU25), jaw drop and stretch (AU26 and AU27), jaw
protrusion and shift (AU29 and AU30), and blink (AU45). Additional controls
cover cheek puff and suck, tongue and lip articulation, and directional eye movement.
Give a symmetric action the same value on both sides.

## Layer composition

`zfr_emotion` expands an emotion preset into base targets. `zfr_visemes`
maps speech weights into mouth, jaw and tongue targets. Both initialize
their destination layer with weight one. The base, speech and gaze layers
add their weighted targets. The micro layer also adds by default. Set its
`override[au][side]` to give that side priority. The micro layer weight then
interpolates from the saturated lower-layer result to the selected target,
including a target of zero. Each target and layer weight is in [0, 1].

Gaze target angles are in degrees, positive upward and toward the subject's
right. They contribute through the gaze layer and saturate at 25 degrees of
pitch and 35 degrees of yaw. The four directional eye targets can also be
authored directly. Set the gaze layer weight to one to use the full input.

## Dynamics and morph binding

Controls follow an exponential response with separate onset and release
time constants. Blink uses 60 and 120 milliseconds, speech articulation
uses 80 and 120 milliseconds, and brows and smiles use 180 milliseconds.
The rig reports the resulting per-action velocities in normalized units
per second.

Use `zfr_channel(shape, side)` to bind morph drivers to the contiguous
output weights. Full blink removes the eye-wide influence on that side.
Open jaw attenuates lip press and seal, and activates a jaw-smile correction
proportional to the opening and the smile on each side. Author that
corrective as a residual delta for the combined pose. Gaze pitch drives
upper and lower lid tracking, which fades as the eye closes. The final
weights are in [0, 1].

The jaw joint uses the mean opening of both sides for pitch and the
right-minus-left jaw shift for yaw. Positive jaw pitch opens the mouth.
Lid angles are positive upward. Use the lid angles for a skeletal lid rig
or the corresponding channels for morph-driven lids, according to how the
mesh is bound.
