# ztraffic

Urban traffic flow in pure C23: IDM car following with an emergency clamp,
MOBIL lane-change decisions, a two-axis signal with all-red clearance and
conflict-zone reservation, and stop-line yielding for pedestrians.

All storage is caller-owned; the package never allocates. Every call validates
its inputs first and changes nothing when it refuses.

## Model

- A car's `pos` is its front bumper, in metres along the lane.
- A lane array is ordered front first: `cars[0]` leads.
- A red light or an occupied crosswalk is a stopped virtual leader at the
  stop line.
  A car that has not passed the line always stops for either, however close
  and fast it is (b_max braking, then a counted clamp).
- On an unoccupied yellow a car stops only if it can do so at its comfortable
  deceleration.
  Choose `yellow_s >= v0 / (2 * b_comf)` so a car that goes clears the line.
- If the smooth model would let a car pass the minimum gap or a held stop
  line, the step holds it there and counts a clamp. Treat a nonzero count as
  harsher braking than the model asked for.

`ztrf_digest` is a determinism check, not a cryptographic hash.
