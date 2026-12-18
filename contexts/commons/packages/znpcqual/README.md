# znpcqual

M8 T4 exercises twelve NPCs in a 36 × 24 metre courtyard for 180 ticks at
60 Hz. Call `znq_run_suite(&report)` with a caller-owned `struct znq_report`.
A false return clears a non-null report. All working storage is automatic.
The app prints the measurements and returns nonzero on failure.

1. **Routes.** Six pairs approach perpendicular crossings. Each paved lane
   has a blocked cell beyond its crossing. The route must connect all
   12 cells including both ends, two steps beyond the direct distance.
   Every controller sweep must clear the expanded walls.
2. **Separation.** The crowd steers all twelve agents together. Each tick
   starts from actual character positions and velocities. The minimum
   distance along relative motion segments must exceed the collision
   threshold of 0.40 m. All twelve must finish idle within 8 cm
   of their goals by the deadline.
3. **Decisions.** A behavior selector starts in patrol at 2 m/s, sprints
   away from a threat behind the patrol at tick 12 (6 m/s), recovers at
   tick 54 (2 m/s), then pursues the goal at tick 66 (5 m/s). The goal
   event at tick 30 competes with both higher priority actions.
4. **Replay.** The character controller applies velocities on the XZ plane.
   Two fresh simulations must agree. FNV-1a-64 consumes mode, locomotion
   state, X and Z in that order per tick then agent. Each field is a
   little-endian 32-bit word with coordinates rounded to millimetres.
   The test pins the digest to `5dcb490f7b8e50fb`.

## City population

Call `znq_run_city_scale(&cfg, &workspace, &report)` with space for
`cfg.active_agent_count` agents. Valid counts are 1 through
`ZNQ_CITY_MAX_ACTIVE`. Invalid input returns false, clears a supplied report,
and leaves the workspace untouched. A valid run writes only the configured
prefix of the agent array and returns measurements even when qualification
fails.

Each nearby district has independent one-way corridor loops. Agents move
from home through transit to work and commerce, then return home. They
yield to the agent ahead using a grid indexed by corridor and metre cell
to limit neighbor searches. The report measures the swept distance along
each corridor and counts contacts at or below 0.40 m. A zero minimum
indicates no same-corridor pair if the collision count is zero. Movement
uses whole millimetres and caps the movement time per tick at 0.125 seconds.

Sixteen districts maintain integer counts for home, transit, work and
commerce. Bidirectional flows between neighboring schedule phases use
pre-tick counts. The observer moves to the next district every 256 ticks
and swaps the active population when the incoming district has enough
statistical residents. Demotion contributes each agent's current schedule
phase. Promotion draws from those phase counts and places agents in the
corresponding corridor sections. The model preserves phase and district
population across handoffs. Statistical residents share cohort counts.

The gate requires conserved district and global populations on every tick,
zero collisions, and observed arrivals, avoidance, promotions and demotions.
The digest uses FNV-1a-64 over configuration, tick-by-tick agent and district
state, and final counters, with each value encoded as an eight-byte
little-endian word. The three reference runs each span 4,097 ticks of
0.125 seconds with 100,000 distant residents.

| Active agents | Replay digest |
| ---: | :--- |
| 100 | `2963ae7e332abf5d` |
| 500 | `09f95a497b40af7b` |
| 1,000 | `9c436f8710a6abb5` |

From the repository root run `make t-fast-exact ONLY=commons_package_tests`.
For a standalone build use the include and source directories of this
package and its four pinned dependencies, one app or test entry point,
and the system math library.

Apache-2.0
