# zcamrig

A caller-owned camera rig for first-person, over-the-shoulder, vehicle chase,
and cinematic shots.

Zero-initialize a `zcamrig_state`, take `zcamrig_defaults()`, and call
`zcamrig_step` with the current eye anchor, world velocity, yaw and pitch,
and a borrowed array of solid world boxes. Exclude the tracked character or
vehicle collider from this array. Distances use metres, angles and vertical
FOV use radians, and time steps use seconds. The camera uses +Y up and local
−Z forward. Its row-major view matrix transforms world column vectors into
camera coordinates. The rotation quaternion is exposed as named w, x, y, z
fields.

- First-person blends to the eye. A caller can supply a signed vertical head
  bob displacement. The rig sweeps the bob displacement before placing the
  camera.
- Third-person sweeps the full shoulder-offset arm against the supplied boxes.
  Obstructions shorten the arm on contact. On a cleared sweep, the arm
  extends monotonically toward the requested length at a bounded rate.
- Chase aligns with vehicle velocity, adds bounded lead and damped follow lag,
  and widens FOV with speed. At rest it uses the supplied yaw and pitch.
- Enter cinematic mode to cut to an authored eye and orientation. Set
  `input.cut` for one tick to cut in any mode, including a teleport. Consume
  `pose.camera_cut` to reset temporal history.

The eye must have room for the probe. Boxes must have positive extent on
each axis. Blocked eye anchors and invalid input
return an error and leave the state and output untouched. Effective arm is the
realized distance along the swept segment. Obstruction ratio measures the
fraction removed by collision, independent of how far recovery has advanced.

Optionally pass a successful pose to `zcamrig_sync_scene` to write the local
transform of a root camera node. Update scene world transforms before reading
its world pose.

The package program traces a room-to-road traversal. The test checks clearance,
camera pose and transforms, transition and recovery rates, vehicle framing,
single-tick cuts, failure atomicity, and a repeatable pose digest.
