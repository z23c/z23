# zflocking

Supply a separate `zf_workspace`, an array of up to 128 agents and up to
128 obstacles. Each step reads one snapshot and updates the array in
place. A false result leaves agents unchanged. Zero counts permit null
arrays. Keep all three storage regions disjoint.

## Steering

`zf_boids` hashes positions into cells of width `range`. It checks
27 cells, matching full coordinates within each bucket. Set `view_cos`
to the cosine of the cone half-angle or −1 for all directions. The gains
scale inverse-square repulsion, mean velocity difference and displacement
to the neighborhood center. Containment is a soft restoring force within
one range of a box face. Acceleration is limited before integration and
speed afterwards.

`zf_orca` takes dimension 2 or 3. Use zero z components in the plane.
Equal obstacle endpoints describe a disk or sphere. Distinct endpoints
describe a planar segment with optional thickness given by its radius.
Agents divide each pair correction equally and take full responsibility
for stationary obstacles.

Use `goal` for the next waypoint and `offset` for a formation slot.
Desired velocity fades over the response time. Bias in [0,1] adds
lateral motion near other agents ahead. Under congestion, steering
eases forward demand and projects again. Set bias to zero for direct
projection. See `app/main.c` for a crossing example.

The solver clips the speed ball against half-spaces. Infeasible steps
minimize the largest velocity shortfall while retaining feasible obstacle
constraints. The workspace reports the affected agent count in
`fallbacks`. Local steering cannot ensure progress through a blocked
route or prevent overlap when constraints are incompatible.

## Numeric limits and replay

Use consistent length and time units. Vector components have magnitude
at most 10⁶. Agent radius, time step, speed, horizon, response, range and
acceleration lie in [10⁻⁶,10⁶]. The horizon must cover one step. Gains
and obstacle radii lie in [0,10⁶]. Cell indices are limited to ±10⁹.
Both modes validate the shared motion parameters.

Start `zf_digest` with 14695981039346656037 and feed its result into
the next call after each step. It folds the count and ordered positions
and velocities rounded to millionths into a 64-bit FNV-1a digest.

Build from this directory with the math library.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm
```
