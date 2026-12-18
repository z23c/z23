# zclimb

A caller-owned C23 traversal solver for an upright character capsule in a
right-handed, Y-up world. Distances are metres. The pelvis is a world-space
rigid transform with local forward along −Z.

Zero-initialize a state and call `zclimb_begin` using your current character
controller and a horizontal approach direction. `AUTO` selects a stair step,
vault, or mantle from a forward geometry probe. Request a ladder or ledge shimmy
explicitly. Keep supplying the complete set of collidable boxes on each tick.

Advance with `zclimb_tick` at the simulation tick rate. One tick advances at
most to a phase boundary. Ladder drive is signed along the rising axis and
shimmy drive is signed from the first ledge endpoint toward the last. Positive
drive at the top rung requests a dismount. A denied dismount leaves the climber
attached. Zero stamina or explicit cancel releases at the last clear capsule
position. Apply the release pose with `zclimb_handoff` before resuming ordinary
character movement. An error preserves both the state and output.

Each limb target has a world-space point, normal, and plant flag. A planted
ladder target sits on a rung. A planted ledge hand sits on the rim, and a foot
can brace against the face when the wall extends down to it. Pass the targets
and plant flags to the pose solver. The caller owns limb lengths, blending and
the animation used to reach each target.

Geometry uses solid, nondegenerate boxes. The sweep tests the full upright
capsule between poses and permits tangency. Landing requires a single box
supporting the full horizontal capsule footprint. A ledge descriptor
represents a single straight rim on one box face.
Shimmying stops with the hands still on that rim. Set separate descriptors at
gaps and turns. Use local coordinates within one million metres and a capsule
height up to 20 metres. Ladder spacing is positive and at most one metre.

The sample program and test share the same obstacle course. The test checks
capsule clearance, rung alternation, release, denial and a digest over
quantized poses.
