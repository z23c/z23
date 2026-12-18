# zmotor

Isolated ISO C23 brushed-DC and BLDC motor simulation with caller-owned
storage and no heap allocation. The coupled model integrates armature
current, rotor speed and angle, and winding temperature. All public values
use SI units.

## Models

`ZMOT_DC_BRUSHED` uses the classical armature equation. `ZMOT_BLDC_DQ` is a
surface-permanent-magnet dq approximation with `i_d = 0`; `current_a` is the
q-axis current, scalar voltage command is the q-axis terminal command, and
pole-pair and dq scaling are folded into `kt_nm_per_a` and `ke_v_per_rad_s`.
The two constants must be equal in SI units so electrical and mechanical
power use the same conversion factor.

Copper resistance is `R(T) = R_ohm * (1 + tempco_copper_per_k *
(T - ambient_k))`. The thermal state receives copper and friction heat and
loses heat through `thermal_res_k_per_w`. Above `max_winding_k`,
`thermal_derated` is set and voltage/current limits scale by
`max_winding_k / T`.

`zmot_steady_state` evaluates the ideal analytical curve without applying
voltage or current saturation. It includes stall electromagnetic torque and
no-load speed, including friction when present. With zero friction these
reduce exactly to `Kt * V / R` and `V / Ke`.

`zmot_step` performs classical RK4 with substeps no larger than 0.0005 s.
The accepted outer timestep is `(0, 0.1]` s. Voltage commands saturate at
`max_voltage_v`; current limiting is part of every derivative evaluation and
the substep projection enforces the final bound exactly. Magnetic energy
removed by that projection is returned to the electrical energy ledger.
The update is transactional: invalid input or a non-finite result leaves the
state untouched. Query outputs are zeroed on failure.

## Energy audit

Each RK4 stage integrates electrical input, external mechanical output,
copper heat, and friction heat. `zmot_energy_audit` compares their totals
between snapshots with changes in kinetic and magnetic stored energy:

```
E_elec_in = E_mech_out + E_copper_heat + E_friction_heat
            + dE_kinetic + dE_magnetic
```

Thermal storage and ambient heat rejection determine winding temperature;
they do not alter this electromechanical conversion audit. `balanced` uses a
relative residual threshold of `1e-3`. `zmot_digest` provides canonical
FNV-1a-64 state digests without hashing structure padding.

## Build

```
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/zmotor.c tests/test_zmotor.c -lm -o zmotor_test
./zmotor_test
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/zmotor.c app/main.c -lm -o zmotor
./zmotor selftest
```

## License

Apache-2.0. See `LICENSE`.
