# zflightqual

Four deterministic simulation checks compose the trainer flight dynamics and RK4
integrator with four feedback controllers at 50 Hz. This package exercises a model
and provides no real-world flight assurance.

The initial level trim is 1,000 m, 55 m/s and 80 kg fuel. The altitude PID
commands a pitch offset with pitch-rate damping on the elevator. The speed
PID adjusts trim throttle. Bank and heading drive aileron and rudder.
Each PID uses bounded integration and actuator tracking.

| Mission | Input | Qualification |
| --- | --- | --- |
| Cruise | 30 s at trim | Peak absolute altitude and speed errors below 2 m and 1.5 m/s |
| Climb | Immediate 100 m step | Overshoot below 3 m, vertical speed below 7 m/s and speed error below 2 m/s |
| Gust | From 5 to 7 s, wind of 5 m/s up and 3 m/s north | Peak absolute altitude error from 27 s onward below 1 m with feedback and above 5 m at fixed trim, peak bank below 0.05 rad and final heading error below 0.001 rad |
| Stall | 31 m/s, 0.34 rad incidence, confirmed stalled | Full initial throttle, nose drops over 0.2 rad in one second, stall clears within 2 s, speed above 25 m/s and altitude error below 60 m |

The last three missions run for 90 s. All must settle by 40 s and finish
with vertical speed below 0.1 m/s in magnitude. Settling time is the first
sample after the last stall or excursion outside the cruise error bounds,
zero if always inside. Climb error includes the initial 100 m command.
Stall recovery freezes the altitude and speed PIDs and targets a nose-down
attitude until airspeed reaches 46 m/s.

## API and replay

Include `zflightqual/zflightqual.h`. Pass caller-owned storage to
`zfq_run_mission` or `zfq_qualify_all`. False means an invalid request or
simulation failure and clears the supplied output. On success inspect
`passed`. Errors and final vertical speed are magnitudes. The gust fields
`gust_recovery_m` and `open_loop_err_m` cover the same recovery window.

Each mission starts FNV-1a-64 with its ID, then samples altitude error,
airspeed, vertical velocity, pitch, bank, heading, the four applied controls
(elevator, throttle, aileron, rudder) and the stall flag before each update
and at the endpoint. Physical values are rounded to millionths. Integers
are encoded modulo 2^64, low byte first. The gust hash also incorporates
the fixed-trim hash. The report hashes the four mission hashes in ID order.
The reference digest is `8ca00464e3997a34`.

## Airport-to-airport qualification

The default route runs 25 km east from a 120 m origin with a 1,500 m
runway to a 260 m destination with a 1,600 m runway. The aircraft climbs
to 1,800 m and holds 55 m/s airspeed as it crosses a 1,250 m ridge in a
6 m/s crosswind. Wind tapers near both thresholds. Runway headings are
clockwise from north and airport positions mark the runway thresholds.

At 50 Hz, lift, thrust and rolling resistance determine acceleration
until rotation unloads the wheels. In flight, feedback controls pitch,
power, bank and yaw. The approach closes on the destination centerline,
deploys drag during descent, and progressively reduces the commanded sink
rate in the flare. At contact, the simulation samples sink rate and
transfers forward velocity to a braking model that uses the remaining
wheel load. The report records entry times for takeoff roll, climb,
cruise, descent, approach and flare, rollout, and parked.

Use `zfq_default_mountain_route` to initialize a caller-owned configuration
and pass it to `zfq_run_airport_to_airport` with caller-owned report storage.
The report measures terrain clearance over the ridge corridor and captures
actual contact position, roll distances and fuel use. A runway length
fault can still produce a full phase record. The runway model continues
its roll on a flat extension to measure the distance required to take
off or stop. Qualification checks the requested clearance, positive fuel
remaining after consumption, landing alignment, touchdown sink at most
3 m/s, and both runway limits. Cruise must last at least five seconds
with peak altitude error below 8 m, speed error below 3 m/s and lateral
track error below 70 m. Invalid requests clear the output and return false.
A reported outcome can contain fault bits, including an incomplete flight.

The route digest uses FNV-1a-64 with the phase and aircraft state sampled
at the start and after each step, followed by the final fault mask.
Position, velocity, quaternion components and fuel are rounded to
thousandths and encoded as eight octets, low byte first.
The reference route digest is `5bcaf6fb1118c42d`.

From the package directory, build the test with the two pinned libraries.
Use `app/main.c` in place of the test for a readable report.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -Iinclude \
  -I../zaircraft/include -I../zcontrol/include \
  src/zflightqual.c src/zfq_airport.c src/zfq_guidance.c ../zaircraft/src/zaircraft.c \
  ../zcontrol/src/zcontrol.c tests/test_zflightqual.c -lm -o flight-test
./flight-test
```

Licensed under Apache-2.0.
