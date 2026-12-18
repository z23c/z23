# zroomview

Compute indoor room scissors, object visibility, shadow page demand, and
planar reflection passes in caller-owned storage.

Build the scene graph using the portal package. Assign each object AABB and
convex reflector quad to a room. Supply a rigid view, its world-space eye,
a perspective projection, and an NDC viewport. Populate the room, object,
and reflector arrays for each available pass. The solver derives the
view-projection matrix and indexes visibility results by scene ID. Update
doors through the graph's open-state setter before solving.

An open doorway intersects its projected scissor with the incoming room
scissor. Near the opening, the doorway admits both rooms to preserve
threshold continuity. Multiple routes into a room contribute to a
conservative rectangle. A depth bound that would discard an additional
room or scissor expansion sets `portal_limit_hit`. The renderer draws opaque
room geometry and masks reflection compositing to the reflector polygon.

Each planar pass starts in the reflector's room. Its camera reflects the eye
and view basis, flips winding parity, and looks through its own aperture.
Oblique clipping moves the near plane onto the reflector. It keeps
perspective division and projected XY coordinates intact, with a revised
far plane. The signed clip-space near distance is `z + w`, which is negative
on the discarded side. The planar budget is shared across the view tree.
Passes are assigned breadth-first in reflector input order. Depth, budget,
and back-face limits yield a probe tier. Rough surfaces can use the
screen-space tier when enabled.

For shadow demand, provide directional clipmap cascades and a Boolean page
grid. A visible object's projected AABB marks covered pages, including
receivers visible only in a reflection. Convert local grid coordinates to
absolute page keys by adding the cascade origin. Submit those keys to the
shadow cache.

The doorway metric takes before/after cameras for each crossing direction.
It reports room and object membership changes for each pair. Hold gaze
steady within a pair to isolate the threshold transition from camera
rotation. The fixture checks wall and furniture visibility with a forward
gaze on both crossings.

Algorithm references

- [Portal culling with screen-space boxes](https://luebke.us/publications/pdf/portals.pdf)
- [Oblique near-plane clipping](https://terathon.com/lengyel/Lengyel-Oblique.pdf)
