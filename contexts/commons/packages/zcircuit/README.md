# zcircuit

A standalone ISO C23 circuit-topology library with caller-owned storage. It
provides SI-valued components, temperature drift and tolerance calculations,
electrical rule checks, and deterministic SPICE text. Link with `-lm`.

## Netlist model

Include `zcircuit/zcircuit.h`. A `struct zcir_netlist` points to a component
array owned by the caller. `ground_net` must be `ZCIR_GROUND_NET` (zero), and
at least one used pin must reference that net. Net IDs are unsigned integers;
nonzero IDs need not be contiguous. Component IDs are reported in ERC issues.

The primary `value` uses ohms, farads, henries, volts, amps, forward voltage,
threshold voltage, gain, output voltage, and on-resistance respectively for
`ZCIR_RES`, `ZCIR_CAP`, `ZCIR_IND`, `ZCIR_VSRC`, `ZCIR_ISRC`, `ZCIR_DIODE`,
`ZCIR_MOSFET`, `ZCIR_OPAMP`, `ZCIR_REGULATOR`, and `ZCIR_SWITCH`.
`tolerance_frac` is a nonnegative fraction, `tempco_ppm_per_k` is the linear
temperature coefficient, and `max_rating_val` stores the caller's rating in
the corresponding SI unit.

Pin conventions are:

- Passive devices, independent sources, and diodes use pins 0 and 1.
- MOSFETs use drain, gate, source, and optional bulk; a three-pin device ties
  bulk to source in the export.
- Op-amps use output, noninverting input, inverting input, or output+,
  output-, input+, input- for a four-pin device.
- Regulators use output and ground, or input, output, and ground. The export
  is an ideal output source; the input remains part of the checked topology.
- Switches use two pins for a fixed on-resistance, or two switched pins and
  two control pins for a voltage-controlled switch.

Refdes strings contain one to fifteen ASCII letters, digits, or underscores
plus NUL. The exporter supplies a SPICE element prefix when the refdes does
not already have the required one. Diode, MOSFET, and controlled-switch model
names derive from the refdes. Diode forward voltage is preserved in a comment.

## Checks and calculations

`zcir_erc` returns the total number of issues and optionally writes up to the
supplied capacity; pass NULL and zero to count only. Component findings follow
sorted refdes, source-pair findings follow sorted refdes pairs, and floating
nets follow ascending net ID. Checks
cover malformed shapes, missing ground, non-ground nets with degree below
two, duplicate refdes strings, shorted and parallel voltage sources,
non-finite values, non-positive R/C/L values, and invalid tolerances.

`zcir_value_at_temp` computes
`value * (1 + tempco_ppm_per_k * 1e-6 * (temp_k - 298.15))`.
`zcir_tolerance_bounds` applies plus/minus tolerance at 298.15 K;
`zcir_tolerance_bounds_at_temp` first applies drift. They return false and
zero their outputs for non-finite or overflowing input and output. Physical
temperatures below zero kelvin are refused.

`zcir_export_spice` first requires a clean ERC. It emits a sorted net-ID
comment, components sorted by bytewise refdes, and model rows in the same
component order. Floating-point text uses 17 significant digits and replaces
the active locale's `localeconv()->decimal_point` with `.`. The return value
is the byte count excluding NUL. Invalid input, formatting failure, or a
short buffer returns zero and clears `out[0]`; no partial document is
reported. No function allocates heap memory.

## Run locally

From this directory run:

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zcircuit.c tests/test_zcircuit.c -lm -o test_zcircuit
./test_zcircuit
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zcircuit.c app/main.c -lm -o demo
./demo
```

The demo checks a regulator feeding an RC-filtered MOSFET driver, verifies
1000 ohms at 100 ppm/K and 348.15 K as 1005 ohms, exports the canonical
netlist, and prints its FNV-1a-64 digest.
