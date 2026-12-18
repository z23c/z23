# zmodel

Caller-owned universal physical model contract for multi-domain plants.

The library allocates nothing. Every descriptor, port, policy, and instance
state buffer belongs to the caller. A function that returns false leaves
every output and every instance field unchanged.

## Ports

`enum zmod_domain` names the conjugate pair a port carries:

| Domain | Effort | Flow |
| --- | --- | --- |
| Electrical | V | A |
| Translational | N | m/s |
| Rotational | N·m | rad/s |
| Thermal | K | W |
| Hydraulic | Pa | m³/s |
| Logic | discrete 4-state | discrete 4-state |
| Acoustic | Pa | m³/s |

`si_exp[7]` is the effort dimension in SI base order (m, kg, s, A, K, mol, cd).
`zmod_port_can_connect` accepts a pair only when the domain, the direction
(in with out, or either side bidirectional), and all seven exponents agree.

## Fidelity

Profiles are deterministic, interactive, and engineering. Fidelity levels
are L0 dormant, L1 behavioral, L2 component, L3 engineering, and L4
scientific. `zmod_fidelity_select` steps at most one level toward the
distance band and holds while `dwell_s` is below `min_dwell_s`. An
engineering request never returns below L3: a short dwell, a far
distance, or a missing intermediate edge cannot keep or demote under
that floor, and the call fails when L3 is unsupported.
`zmod_fidelity_transition` refuses an unsupported level, a missing edge in
`allowed_transitions`, a short dwell, and any downward step that has no
state-transfer callback.

## Sample

`zmod_sample_desc` is an RC bus feeding a DC actuator, with a thermal node
driven by copper loss at L3. Integration is integer and sequenced so a
Clang build and a GCC build hash the same FNV-1a-64 state digest.

## Build

```sh
cc -std=c23 -Wall -Wextra -Werror -pedantic -I include \
    src/zmodel.c tests/test_zmodel.c -lm -o /tmp/zmodel-test
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
    src/zmodel.c app/main.c -lm -o /tmp/zmodel-app
```
