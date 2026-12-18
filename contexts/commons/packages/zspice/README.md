# zspice

A fixed-capacity analog circuit solver in ISO C23. The caller owns the
circuit. A solve uses about 80 KiB of automatic storage and no heap.

```c
#include <zspice/zspice.h>

zsp_circuit c = {0};
if (zsp_add(&c, 'V', 1, 0, 5) == ZSP_OK &&
    zsp_add(&c, 'R', 1, 2, 1000) == ZSP_OK &&
    zsp_add(&c, 'C', 2, 0, 1e-6) == ZSP_OK &&
    zsp_step_transient(&c, 1e-6) == ZSP_OK) {
    double output = c.voltage[2];
    (void)output;
}
```

## Circuit and results

Use up to 64 elements including at most eight voltage sources. Node zero
is ground. Other node numbers range from 1 through 32 and may have gaps.
Finish construction before stepping. For terminals a and b, voltage is
V(a) minus V(b) and positive current flows from a to b.

| Kind | Value in SI units |
| --- | --- |
| R | Positive resistance in ohms |
| C | Positive capacitance in farads |
| L | Positive inductance in henries |
| V | Signed voltage in volts |
| I | Signed current in amperes |
| D | Saturation current in amperes, or zero for an ideal diode, anode at a |

For a pulse, supply low and high voltages followed by delay, high width
and period in seconds. Delay is nonnegative and 0 < width <= period.
The source goes high at delay and returns low at the end of each high
interval. Steps sample the endpoint. Choose steps that resolve edges.

Read voltage by node, current by element insertion order and source_current
by voltage source insertion order. Both current arrays start at index zero.
A supply delivering power at positive voltage has negative current.
The kcl_max field gives the largest absolute sum of signed device currents
at any node, including ground, in amperes.

## Numerical behavior

The dense modified nodal system uses partial pivoting. A DC solve evaluates
sources at time zero with capacitors open and inductors shorted. It resets
time and establishes history for subsequent steps. Alternatively, step a
fresh circuit for zero initial history. The default is backward Euler.
Set method to ZSP_TRAP for trapezoidal integration, which uses previous
capacitor current and inductor voltage as well. Zero history then gives
a half-weight first input sample. Use a DC solve for consistent initial
conditions before applying a delayed pulse.

An ideal diode switches between an open and a short. The solver closes the
most forward-biased junction first. For positive saturation
current Is, the model is Is times expm1(V / 0.02585). Newton iteration limits
forward changes of the linearization voltage and checks the final current
against the original equation. Convergence depends on circuit and scaling.
Use finite inputs and well-conditioned component values.

Invalid input and exhausted capacity have separate errors. Floating nodes
and singular constraints return ZSP_ERR_SINGULAR. Numerical range errors
return ZSP_ERR_NUMERIC. The solver returns ZSP_ERR_CONVERGENCE after 128
unsuccessful iterations or if the final imbalance reaches 1e-6 A. Failed
solves leave time, results and integration history unchanged.

## Build and run

```sh
cc -std=c23 -O2 -Iinclude src/zspice.c tests/test_zspice.c -lm -o check
./check
cc -std=c23 -O2 -Iinclude src/zspice.c app/main.c -lm -o demo
./demo
```
