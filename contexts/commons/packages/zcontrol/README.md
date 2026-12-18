# zcontrol

Fixed-size C23 feedback and state estimation primitives. Link with libm.
The example tracks a one-metre step at 100 Hz using all four components.
All state belongs to the caller. Initialize structs with designated initializers
and zero unspecified fields. Use separate storage for inputs, outputs and state.

Each step yields true on success. On rejection the state is unchanged and
each supplied result is zero, including all four slots of a vector. A predict
and an update are separate steps. Active entries and samples must be finite.
Use seconds for positive time intervals, Hz for positive cutoffs, and
consistent SI units for state, control, sensor readings and covariance.

* **PID** uses nonnegative gains. The integral is in actuator units, with
  finite bounds spanning zero. Set ordered actuator bounds, a positive
  derivative cutoff and a positive tracking rate in reciprocal seconds.
  The first measurement seeds the differentiator. Subsequent steps filter
  measurement velocity and subtract its scaled value. The saturation flag
  reports clipping of the trial command. Integration stops at the rail when
  pushing outward. Back-calculation removes stored bias by a fraction
  min(1, tracking_rate × dt) of the excess, stopping at zero.
* **Low-pass** starts at the specified value and uses the exact exponential
  weight −expm1(−2π × hz × dt) for a held input.
* **State space** takes 1–8 states, 1–4 inputs and 1–4 outputs. Supply
  discrete matrices. The output is Cx + Du before advancing to Ax + Bu.
* **Kalman** uses 1–6 states and 1–4 observations. Configure the full
  model before either operation. Prediction computes Fx and FPFᵀ + Q.
  Update reports z − Hx, solves for the gain by Cholesky factorization
  of HPHᵀ + R, then forms (I − KH)P(I − KH)ᵀ + KRKᵀ symmetrically.
  Supply exactly symmetric positive definite P and R and positive
  semidefinite Q. The updated P also needs positive pivots. A pivot
  at or below 16 machine epsilons times its diagonal is treated as
  numerically singular for P, R and the innovation covariance. Scale
  the model appropriately. Roundoff can cause borderline models to be rejected.

From this directory, build the tests with
`cc -std=c23 -Iinclude src/zcontrol.c tests/test_zcontrol.c -lm -o test_zcontrol`.
Use app/main.c in place of the test source for the example. Both programs
hash rounded samples in millionths as eight little-endian bytes with FNV-1a-64.
The simulations exercise numerical behavior and do not qualify a physical plant.

Apache-2.0
