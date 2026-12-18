# zseatbind

Caller-owned seating and occupant binding for chairs, couches, benches,
road vehicles, and aircraft. Each registered slot represents one place to
sit. A couch or bench can register several slots with separate hip anchors.

Allocate an array of `zsb_slot`, initialize it with `zsb_init`, and register
local geometry with `zsb_register`. Give each actor a unique live handle
packed with `ZSB_ACTOR_TAG`. Initialize its seating state from the avatar
and character controller with `zsb_actor_init`. Seat handles belong to
their issuing registry. Unregistering a vacant seat invalidates its handle.
Serialize calls and keep the caller-owned storage alive throughout use.

## Choreography

Send `ZSB_ENTER` to reserve a seat and begin approaching. Feed fresh parent
pose and controls on each `ZSB_TICK` at 60 Hz. The actor walks directly to the
approach point at up to 1.8 m/s and aborts if its standing clearance is
blocked. Route the actor to a clear approach first when the level requires
waypoints. A linked door opens over 12 ticks, alignment takes 10 ticks,
and the transfer to the hip anchor takes 18 ticks. A linked door closes
before the phase becomes `ZSB_SEATED`. Seats sharing a door handle reserve
it exclusively while their door cycle is active. Drive the door animation
from the binding's `door_open` fraction.

Use the actor output as the character pose during binding. Apply its
`posture` to the avatar and its `root.position` and `character_state` to
the character controller. Skip independent character motion while the
binding owns the pose. Disable world collision when `world_collision` is
false. On release, resume the character controller at the returned root
with its prior movement inputs and velocity cleared. The root uses -Z
forward. Add pi modulo one turn when mapping its yaw to a +Z-forward rig.

Abort during approach, door opening, or alignment to stand at the current
position and release both locks. Exiting requires a parent speed of at
most 1 m/s and a clear standing-sized sweep to the primary approach or
the first clear alternate. If access becomes unsafe during exit, the
binding returns to seated. If speed rises during entry after collision
has been disabled, the actor returns to the last standing position when
it has clearance and settles into the seat otherwise.

Author floor-supported, world-accessible approach and alternate anchors,
including for aircraft. The speed check uses the supplied parent velocity.
Callers determine when a vehicle is parked or an aircraft is on the ground.
The clearance test uses the standing capsule's enclosing AABB against the
supplied boxes and planes. Its sweep follows the transfer with clearance
clamped to the lower access floor. Omit the parent vehicle or seat mesh
from the supplied obstacles and include the surrounding terrain and walls.

## Frames and controls

Outputs use right-handed Y-up meters. Furniture takes a Y-up parent pose.
Road position maps forward and left to -Z and -X, with caller-supplied
ground elevation. Supply the chassis state and input for both road roles.
Heading, pitch, and roll contribute to the seat pose. Steering angle in
radians times the configured steering ratio rotates the two wheel grips.
Height and limb ratio adjust their angles while preserving the wheel radius.
Road brake input takes priority for the right foot. The left foot rests
at its configured anchor.

Author cockpit anchors in body coordinates with +X nose, +Y left wing,
and +Z up. Supply the aircraft state and controls for both cockpit roles.
The ENU conversion maps `(x, y, z)` to `(x, z, -y)` and maps the vector
part of each quaternion the same way. Apply it to local geometry and the
aircraft pose before composing world targets. Elevator and aileron rotate
the grip poses about the stick pivot. Throttle and differential rudder
move their targets along their configured travel vectors. Bind the right
hand to the throttle with `right_hand_on_throttle`, or use the separately
reported throttle target to animate reaching.

The backrest normal faces forward and can tilt the seated pelvis. The
pelvis lands at the exact hip anchor. The virtual root sits below it by a
height derived from torso and limb proportions. Each configured control
fit offset is evaluated in the contact's neutral axes. Consume world-space
positions and orientations only for bits set in the target mask.

The capsule checks the example builds and replays the three scenarios under
two compiler configurations. The test pins a digest over little-endian
transition and pose samples quantized to millionths.

```sh
./build/bin/z23-capsule check zseatbind --root=.
./build/bin/z23-lint check-zcode-package-registry
```
