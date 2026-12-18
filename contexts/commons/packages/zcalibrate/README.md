# zcalibrate

C23 calibration for a scalar input x. All arrays belong to the caller.
The library uses fixed-size local scratch and links with libm.

## Evidence and validity

Every successful fit carries the smallest and largest observed x, signed
residual extrema (prediction minus observation), and the largest absolute
residual. These are empirical bounds over positive-weight samples only.
They give no error guarantee between samples or outside the measured range.
Call `zcal_validate_point` before using a model. The endpoints are inclusive.
ROM evaluation also returns `extrapolated` alongside its prediction.

## Fitting

Supply n finite x and y values and optionally n finite nonnegative weights.
A zero weight excludes that row. RSS is the weighted sum of squared errors,
RMS is the square root of RSS divided by total weight, and R² uses the
weighted mean. For constant observations R² is one for zero RSS and zero
otherwise. Use distinct input and output storage. Check the boolean return
before using a result. Failure clears the entire writable result.

- `zcal_fit_linear` accepts a dense row-major design with 1 to 16 columns.
  The separate x array identifies the measured domain even for a basis
  without a raw x column. Partial pivoting rejects pivots at or below
  1e-12 times the largest diagonal of the normal matrix. Scale columns
  comparably since normal equations square the condition number.
- `zcal_fit_lm` takes a deterministic callback, context, starting vector
  of 1 to 8 parameters and an iteration budget. Return NaN for undefined
  model values. Allow central perturbations of 6e-6 times max(1, |p|)
  and up to 12 successive halvings. Successive slopes must agree to
  1e-7 relative to the finer estimate plus a roundoff allowance before
  Richardson extrapolation.
  The solver increases diagonal damping for unsuccessful trials and reduces
  it after a strict RSS decrease. Each iteration checks the undamped
  Jacobian and Gauss-Newton step. Above relative residual 1e-12, the
  residual must also be nearly orthogonal to every Jacobian column
  (absolute weighted cosine at most 1e-8). Convergence is local. A rejected fit
  or exhausted budget returns false with a cleared convergence flag.
- `zcal_sensitivity` takes the same callback and in-domain inputs. Supply
  capacity in doubles for n rows of n_params columns. Each entry is
  (p_j / f) times the central derivative with respect to p_j. Outputs
  with magnitude below 1e-100 cannot normalize a row.
- `zcal_rom_poly_fit` uses ascending powers of the affine coordinate
  mapping the measured interval onto [-1, 1], for degrees 1 through 6.
  `zcal_rom_poly_eval` uses the same basis and summation order.

Use double precision with at least 15 decimal digits and exponent range
through 1e308. Rescale data, weights, coefficients and callback outputs
to magnitudes at most 1e30. The solver rejects extreme scales, including
normal matrices with maximum diagonal below 1e-100 and ROM spans below
1e-100. Evaluation permits distances from the lower endpoint up to
one million spans.

## Local checks

Run from the package directory with a C23 compiler.

```sh
cc -std=c23 -O2 -Iinclude src/zcalibrate.c tests/test_zcalibrate.c -lm -o test_zcalibrate
./test_zcalibrate
cc -std=c23 -O2 -Iinclude src/zcalibrate.c app/main.c -lm -o calibrate
./calibrate
```

The tests hash coefficients, predictions, RMS and sensitivity samples with
FNV-1a-64 after rounding to 1e-9 and encoding eight bytes least significant
first. Numerical assertions use the original floating-point results.
