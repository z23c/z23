# zthermal

Model a motor winding and housing, a circuit and heat sink, battery cells
or building zones with up to 64 isothermal nodes and 192 undirected links.
The C23 solver uses caller storage and fixed-size local arrays. It performs
no heap allocation and has no mutable global state.

## Run the example and tests

From this directory, run

```sh
cc -std=c23 -O2 -Iinclude src/zthermal.c app/main.c -lm -o demo
./demo
cc -std=c23 -O2 -Iinclude src/zthermal.c tests/test_zthermal.c -lm -o test_thermal
./test_thermal
```

The example prints a 24 W component warming in 300 K air. Its 2 W/K
convection link gives a final temperature of 312 K. With 120 J/K of heat
capacity, it covers about 63% of the rise in the first 60 seconds.

## Build a network

Start with `zthermal net = {};`. Add nodes with `zthermal_add_node` and
check for a negative result before using the returned index. Temperatures
are absolute (K). A free node needs positive heat capacity (J/K). A fixed
node represents an external reservoir and can have zero capacity. Its
temperature stays constant and any source on it is absorbed by the reservoir.
A positive source adds watts and a negative source removes them.

Each link connects distinct indices. Parallel links add. For temperatures
a and b, positive flow goes from the first node to the second.

| Link | Flow in W | Parameters |
| --- | --- | --- |
| Conduction | k A (a − b) / L | conductivity in W/(m K), area in m², length in m |
| Convection | h A (a − b) | film coefficient in W/(m² K), area in m² |
| Radiation | ε σ A (a⁴ − b⁴) | effective emissivity in (0, 1], area in m² |

All link parameters are positive. Omit a disabled link. The radiation
constant is 5.670374419 × 10⁻⁸ W/(m² K⁴).

## Integration and diagnostics

`zthermal_step` advances all free nodes together by the requested seconds
using fourth-order RK4 integration. Each substep is limited to
one quarter of the smallest local capacity divided by summed conductance.
For radiation the bound uses 4 ε σ A times the hotter temperature cubed.
Intermediate stages can trigger a smaller retry. This limits instability.
For accuracy, compare results with a smaller requested interval.

`zthermal_residual` returns the largest absolute net power in W among free
nodes. Use a tolerance appropriate to the model when checking equilibrium.
`zthermal_energy` returns Σ C T in J relative to 0 K for free nodes with
constant capacity. Internal transfers cancel. Sources and heat exchange
with fixed boundaries can change the total.

Use finite inputs and nonnegative temperatures and durations. A zero
duration succeeds on a valid nonempty network. Boolean functions return
false on failure and leave results unchanged. Integration fails if it
cannot advance within 100000 attempts, including retries, or encounters
an unrepresentable state. Check sinks for cooling below 0 K and split long
intervals for stiff networks. Repeated runs with identical inputs and
floating-point settings are deterministic.
