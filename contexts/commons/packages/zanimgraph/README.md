# Skeletal animation state graph

Initialize a caller-owned `zag_runtime` with an immutable `zag_definition`.
Set blackboard values with the typed setters and pass elapsed seconds and
preallocated output arrays to `zag_step`. A successful step writes rigid local
and world transforms, a bind-model-to-animated-model skinning palette, and
events crossed during the step. Runtime and output ranges must be disjoint
from one another and from the definition and its referenced arrays.

## States and transitions

Each state plays one clip or a two-dimensional blend space. Blended clips
sample the same normalized phase, advanced by the weighted sum of their cycle
rates. Author corresponding contacts at matching phases and close looping
poses at the seam. Sync group zero starts a state at phase zero. A nonzero
group preserves fractional phase within that group or when joining a group
that already has a layer clock.

A state's parent must precede it in the state table. Rules are inherited
through the ancestor chain. The eligible rule with the largest priority wins,
with declaration order breaking ties. All its predicates must match. A
trigger remains set until a selected rule consumes it. An exit gate becomes
eligible when playback reaches its phase during the visit. A
non-interruptible transition defers other rules until its fade ends. Timed
exits and fade boundaries can split a step so the new state plays for the
remaining time.

A positive-duration transition applies a decaying quintic correction to the
incoming base pose. The correction starts at the outgoing pose and estimates
relative velocity with short one-sided samples, including the running
correction when interrupted. At a clip key, loop seam, or another derivative
discontinuity, continuity depends on the authored motion. Transitions of zero
duration switch immediately. More than 16 transitions in one step returns
`ZCONTRACT_CORRUPT` with runtime and output buffers intact.

## Layers and events

Layers apply in declaration order and take a [0, 1] float parameter for weight.
Each mask entry multiplies its parent's effective weight. Give a mask branch
its own root to leave ancestors unaffected. Additive layers extract a delta
against the local bind pose. Layer clocks advance at zero weight while
emission is muted. A nonzero group follows the active base state when its
group matches, or the first layer in the group otherwise.

Markers use phases in (0, 1], where 1 marks a loop seam or clip end. A blend
state emits its shared timeline once per crossing. Events come from the
active base state and weighted layers. End-of-step crossings belong to that
step. Events are sorted by time relative to step start, with track order
breaking ties. Track zero is the base and layers start at track one.

Skeleton and clip keys use unit scale and unit rotations. Channels have at
least one key and strictly increasing times within the clip duration. Limits
are 64 bones, 64 parameters, 32 samples per blend, eight layers, and 256
events per step. A capacity or validation error leaves runtime and output
buffers intact.

The demo and tests share an eight-bone, 180-tick scenario with locomotion,
an interrupted jump, automatic landing exit, masked waving, additive
breathing, and synchronized footstep markers.
