# zvehicle

Isolated C23 simulation kit for a character controller, a four-wheel
ground vehicle, a fixed-wing aircraft, an integer shop ledger, and a
caller-owned replay ring. No heap allocation. A false return leaves the
caller's structs unchanged.

Sky Combat can step `zveh_aircraft`. Racing can step `zveh_car`.

## Character

`zchar_step` integrates one fixed timestep. Walkable ground refreshes
coyote time. A jump press is remembered until `jump_buffer_time`. Slopes
steeper than `slope_limit_cos` reject footing and accelerate downhill.
`dt` must be finite and in `(0, 1]`.

## Vehicles

`zveh_car_step` drives a bicycle model with Ackermann steering, brakes
that do not reverse the car, lateral cornering stiffness, quadratic
drag, and four spring-damper wheels. Speed stays within `max_speed`.

`zveh_aircraft_step` applies lift from angle of attack, parasitic drag,
thrust along the nose, gravity, and damped pitch, roll, and yaw rates.
Lift collapses when speed is below `stall_speed` or angle of attack
exceeds `stall_aoa`.

## Economy

Balances are `int64_t`. `zecon_transfer` keeps the currency sum exact.
`zecon_quote_buy` prices a constant-product pool (rounded so the product
never falls) or a linear price. `zecon_execute_trade` moves payment and
goods together or not at all.

## Replay

`zreplay_stream` stores fixed frames and checkpoints in caller arrays.
Ticks must increase. `zreplay_seek_tick` finds a frame, and
`zreplay_verify_digest` checks an FNV-1a over the chronological ring.

## Build

```
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/zvehicle.c tests/test_zvehicle.c -lm
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/zvehicle.c app/main.c -lm -o zvehicle
./zvehicle selftest
```

## License

Apache-2.0. See `LICENSE`.
