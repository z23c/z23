# zactorlod

A caller-owned C23 engine for individual, simplified, and statistical
residents. Step the engine once per 60 Hz simulation tick with the player pose,
clock minute, scene inputs, and frame-pressure governor.

## Storage and identity

Provide immutable district definitions, one ledger per district, and storage for
the active actors and crowd workspace. Set the two active caps and the maximum
number of new materializations per tick. The active pool supports up to 1,024
slots. The crowd workspace uses one agent and velocity per slot and at least
`max(1, 2 * (hero_cap - 1 + wall_count))` constraint planes. Storage spans
must be disjoint, including scene arrays. Invalid arguments leave state and
workspaces unchanged. The public header defines the clock and tick bounds.

Districts supply counts for four occupation archetypes. Initialization assigns
each home district and archetype a contiguous range of stable IDs. An occupied
actor slot reserves one ID from that range. Its cohort counts the remaining
IDs. Removing the slot returns the same ID to the range. An active slot can
change tiers without changing ID, occupation, or pose.

## Stepping

- **HERO** updates sight and sound, selects a utility action, and applies
  reciprocal collision avoidance in the horizontal plane every tick. Pose and
  velocity retain all three components.
- **MID** updates its waypoint velocity and local separation on staggered
  15 Hz or 10 Hz ticks, then integrates that velocity every tick. A swept
  clearance check covers motion across both active tiers.
- **STAT** moves integer counts between district activity bins. Each cohort has
  one daily schedule, offset by occupation, and a stable lattice position for
  each ID along its current route. This takes constant time per district for
  the fixed number of archetypes. Materialization searches a bounded
  neighborhood of the player's position.

Use separate entry and exit radii for hysteresis. Player view and an optional
active interaction ID affect priority. Pressure reduces the active caps, with
space for at least one actor in each tier. Every new active resident begins in
MID. A departing HERO can spend a tick in MID when the cap and nearby
residents leave room. STAT preserves identity and schedule through the cohort
and derives pose from the route when an actor reappears. A consumer can use the
tier changes and per-tick admission limit to present gradual transitions.

## Reproduce

From the repository root, run
`./build/bin/z23-capsule check zactorlod --root=.`. The package test runs the
same 16-district, 100,000-resident, 240-tick tour as the executable. It checks
counts every tick and replays the tour against a pinned 64-bit digest. It also
exercises hysteresis, load shedding, invalid arguments, and identity after a
player teleport.
