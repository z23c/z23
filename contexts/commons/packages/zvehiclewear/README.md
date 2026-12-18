# zvehiclewear

Caller-owned vehicle condition. Four corners, in order front-left, front-right,
rear-left, rear-right. Distances are metres, forces newtons, speeds metres per
second, angles radians, temperatures degrees Celsius, and time seconds.
Fractions run from 0 to 1. Storage stays with the caller.

`zvw_init` sets fresh tread, pads, dampers, oil and clutch, with rotors at
20 C. `zvw_step` advances one interval. `zvw_evaluate` reports the scales a
tire model and a brake model should apply. A rejected call leaves the vehicle
and every output byte unchanged.

## Wear

Tread starts at 1, a fresh 8 mm depth, and falls toward 0 as the tire goes
bald. Carcass rises from 0 as flat spots accumulate. The rate grows with the
absolute slip ratio, the absolute slip angle, normal load, speed, and surface
abrasiveness. Gravel and a prepared track abrade faster than asphalt. Ice
abrades slower. Hard braking or a large slip angle on gravel removes tread
faster than a small-slip highway cruise on asphalt.

`tread_factor` is `0.45 + 0.55 * tread`. `grip` multiplies that by
`1 - 0.40 * carcass`. Fresh rubber reports 1. `zvw_scale_tire` multiplies
both peak coefficients of a tire model by that grip. `zvw_export_tread`
writes fraction-lost wear for a chassis tread record.

Brake lining starts at 1 and is consumed by brake pressure, speed, and load.
Rotor temperature rises with brake pressure times speed squared and falls
toward ambient by airflow that grows with speed, plus a small still-air term.
Above 450 C the corner torque scale is `1 / (1 + (rotor - 450) / 220)`, then
multiplied by `0.20 + 0.80 * pad`. `brake_torque_scale` is the minimum of the
four corners. It recovers smoothly as the rotors cool. The response is
continuous at 450 C.

Oil life falls faster near redline and when coolant exceeds 105 C. Coolant
stress accumulates above 95 C and above 85 percent of redline. Together they
lower `power_scale` from 1 toward about 0.84 and raise `friction_scale`
slightly. Damper health falls with jounce, load, and surface abrasiveness.
`damping_scale` is `0.25 + 0.75 * damper`. Clutch health falls with slip,
throttle, and engine speed.

## Service

`zvw_service_tires`, `zvw_service_brakes`, `zvw_service_oil`,
`zvw_service_suspension`, `zvw_service_clutch`, and `zvw_service_all` restore
only their parts and return cost units for the work just done. Oil service
also clears coolant stress. Unserviced fields stay as they were. Costs are
80 per unit of missing tread, 45 per unit of carcass wear, 25 per unit of
missing pad, 15 per unit of missing oil, 10 per unit of coolant stress, 60
per unit of missing damper health, and 50 per unit of missing clutch.

## Snapshot

`zvw_encode` writes a little-endian image: four bytes `ZVW1`, a version of 1,
the payload length, an FNV-1a-64 checksum, then a typed record. The checksum
covers the first twelve bytes and the payload. The record holds schema 1 and
three byte groups (tread and carcass, pad and rotor temperature, damper plus
oil, coolant stress, and clutch). `zvw_decode` accepts only a complete image
of this version. A short buffer, a flipped byte, or a value outside its legal
range returns false and does not change the destination. Hosts must use
binary64 with the same byte order as uint64_t.

Inputs are rejected when a pointer is null, a number is not finite, `dt` is
negative, load, speed, brake, throttle, jounce, or rpm is negative, a fraction
is outside `[0, 1]`, redline is not positive, or the surface is not asphalt,
gravel, track, or ice. `dt` of zero is a successful no-op.

Build from this directory with the neighboring package headers and sources on
the search path.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Iinclude -I../zcontract/include -I../zpersistence/include \
  -I../zchassis/include -I../ztire/include \
  src/*.c ../zcontract/src/zcontract.c ../zcontract/src/coords.c \
  ../zpersistence/src/zpersistence.c \
  tests/test_zvehiclewear.c -o test_zvehiclewear
./test_zvehiclewear
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Iinclude -I../zcontract/include -I../zpersistence/include \
  -I../zchassis/include -I../ztire/include \
  src/*.c ../zcontract/src/zcontract.c ../zcontract/src/coords.c \
  ../zpersistence/src/zpersistence.c \
  app/main.c -o demo
./demo
```
