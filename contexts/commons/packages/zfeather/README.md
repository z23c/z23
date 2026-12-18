# zfeather

This fixed-base dynamics library uses double precision and one coordinate per
body. Forward dynamics (ABA) and inverse dynamics (RNEA) take linear time.
The composite rigid-body algorithm (CRBA) fills a dense symmetric mass matrix
in quadratic time. All three use the same linear workspace.

## Frames and inputs

Give each body a parent index or −1 for the fixed base. Bodies can appear in
any order. Gravity is a base-frame acceleration. At zero displacement,
`rotation` maps parent coordinates into child coordinates and `offset` locates
the joint origin in the parent frame. Supply a proper orthogonal rotation.
The unit joint axis is in child coordinates. Positive angles follow the
right-hand rule in radians. Positive translation follows the axis.

Supply a positive mass, a center of mass relative to the joint origin and a
symmetric positive definite inertia tensor about that center in body axes.
Motion vectors store angular then linear velocity. Forces store moment then
force. The value functions assume valid inputs. For a motion transform X,
`zf_apply` maps parent motion to child motion and `zf_pull` maps child force
back using the transpose. For symmetric inertia H, `zf_congruence` returns
Xᵀ H X.

## Calls

Provide n bodies and at least n writable `zf_work` entries. Each input vector
holds n doubles in body order. Pass the output capacity in doubles as the
last argument. Keep workspace and output separate from each other and all
inputs. Read-only inputs may overlap. Use separate workspace for each
concurrent call.

- `zf_aba` takes position, velocity and applied effort and returns acceleration.
- `zf_rnea` takes position, velocity and acceleration and returns required effort.
- `zf_crba` takes position and returns n × n doubles in row-major order.

Discard results on false. A numerical failure can leave a partial matrix.
The workspace is scratch throughout. See [the demo](app/main.c) for a swing
from rest.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zfeather.c -lm -o test_zfeather
./test_zfeather
```

The tests check analytical accelerations at every integration stage and
energy after each millisecond for five seconds. A branching tree exercises
both joint types and compares forward dynamics with a Cholesky solve.
The digest uses rounded values at six decimal places after the tighter
numerical checks.
