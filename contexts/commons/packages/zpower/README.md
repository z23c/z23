# zpower

ISO C23 model of a lithium-ion pack, a switching DC-DC converter and a
small power bus. Storage belongs to the caller. The library does not
allocate. Quantities are SI: volts, amperes, watts, joules, ohms, farads,
seconds and kelvin.

A rejected call returns `ZPOW_ERR` (0) and writes zeros through output
pointers. A failed step or bus solve leaves the battery state as it was.

## Battery

`zpow_batt_init` builds a series/parallel pack. Resistance scales by
`cells_s / cells_p`. Polarization capacitance scales by
`cells_p / cells_s`. Capacity in coulombs is
`cell_cap_ah * cells_p * 3600`.

Open-circuit voltage is a monotonic piecewise-linear cell curve, state of
charge 0.0..1.0 mapping to 3.0..4.2 V, multiplied by `cells_s`. A 4-series
nameplate is 14.8 V. Knots are listed in `include/zpower/zpower.h`.

`zpow_batt_step` holds current constant for `dt_s`. Positive current
discharges. Coulomb counting is `dSoC/dt = -I / Q` on discharge. Charge
current is scaled by `coulomb_eff` first. A step that would leave
state of charge outside [0, 1] is rejected. The 1-RC polarization voltage
uses the exact exponential update. Afterwards

```
V_term = V_ocv(SoC) - I * R0 - V_rc
```

Joule heat is `I^2 * R0 + V_rc^2 / R1` at the polarization voltage from
the start of the step. Terminal voltage below `v_cutoff`, or current
beyond `i_max_a` in either direction, latches a trip flag. The step still
completes.

## Converter

`zpow_dcdc_eval` covers a buck (`V_out <= V_in` while regulating) and a
boost (`V_out >= V_in`). Loss and input current are

```
P_loss = P_quiescent + I_out^2 * R_sw + k_sw * V_in * I_out
I_in = (P_out + P_loss) / V_in
```

`k_sw` is dimensionless. Input below the buck setpoint, or above the boost
setpoint, sets `dropout`. Input below `v_uvlo` sets lockout and delivers
no output. Current above `i_max_a` sets overcurrent and is clamped.

## Bus

`zpow_bus_solve` takes the battery, one converter and up to 16 loads.
A load is resistive (ohms), constant-power (watts) or constant-current
(amperes). The solver finds the battery input voltage that matches
converter loss and the Thevenin drop, then sheds the highest priority
number until the point is inside cutoff, current limit, lockout and the
converter's regulation region. Priority 0 is critical and is never opened.
Equal priorities shed the higher index first.

Each accepted step reports joules satisfying

```
E_batt_drawn = E_loads + E_dcdc_loss + E_batt_heat + dE_rc
```

`dE_rc` is the RC-branch energy change at the frozen start-of-step
polarization voltage. The state itself is then advanced with the exact
exponential.

## Run locally

From this directory:

```sh
cc -std=c23 -O2 -Iinclude src/zpower.c tests/test_zpower.c -lm -o /tmp/zpower-test
/tmp/zpower-test
cc -std=c23 -O2 -Iinclude src/zpower.c app/main.c -lm -o /tmp/zpower-demo
/tmp/zpower-demo
```

Both programs print `zpower fnv1a64` and a 16-digit FNV-1a-64 digest of a
fixed 4S2P discharge plus a 600-step bus trace. Clang with ASan/UBSan and
GCC `-O2` produce the same digest on x86-64 Linux: `5d0b77fb0f72cf8c`.
Remove the `/tmp` binaries after the run.
