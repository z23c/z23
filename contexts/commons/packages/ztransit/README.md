# ztransit

Simulate loop and out-and-back public transit lines and plan journeys with
up to one transfer. Each line defines an ordered list of stops, travel times,
capacity, dwell parameters, timing points, and a service window. Out-and-back
lines use the same travel times in both directions.

Fill a caller-owned `ztr_config` and initialize a separate `ztr_state`.
The state keeps its own copy of the configuration. Stops may serve multiple
lines. A line visits each stop once in its configuration. Set the last
call's travel time to zero on an out-and-back line. On a loop it supplies
the travel time back to the first stop.

## Service and fleet

Each off-peak or peak band starts with a departure and repeats at its
headway up to its exclusive end. Set the peak endpoints equal for an
all-day off-peak schedule. Configured vehicles rotate through the slots
for their line in fleet array order. The last run can finish after service
closes, including when traffic delays its departure.

Queue passengers by line, boarding stop, and destination. Vehicles alight
first, then board waiting passengers up to capacity in destination call
order. The excess stays in the queue. On a shuttle, a passenger boards
only when the vehicle serves their destination by the next terminal.
Dwell is the base dwell plus the per-passenger time for each boarding and
alighting. The first stop and marked timing points hold departures until
both the scheduled time and the minimum spacing after the previous
departure. Timing on opposite shuttle directions is tracked separately.

`ztr_step` advances the fleet in chronological order and includes events
at the target time. A zero-length step processes events due now.
`ztr_set_delay` applies to one vehicle and one directed segment. An update
during travel preserves the fraction already traversed. Both
`ztr_progress` and `ztr_next_arrival` leave the live fleet unchanged. ETA
uses the current queues and delays and assumes they receive no further
updates. A vehicle already dwelling or holding at the queried stop gives
an arrival of the current time.

## Journeys

`ztr_plan_trip` uses the published timetable and base dwell. It selects
the earliest destination arrival among direct journeys and journeys with
a single cross-line transfer at a shared stop. It reports the initial
wait, timed legs, minimum transfer walk, and wait after the walk. A loop journey through
the first stop can stay aboard when the vehicle has another scheduled
run. Lines can publish timetables independently of a simulated fleet.

Configuration and planner inputs use finite seconds up to 1,000,000,000,
with headways and running times of at least one microsecond. A delayed
segment and the maximum dwell must fit within the same time bound. A
failed operation preserves caller objects. Use disjoint objects for input
and output and access the simulation state through the API between steps.
