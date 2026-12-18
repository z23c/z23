# zmagnet

All quantities use SI units with μ₀/(4π) = 10⁻⁷. Include
`zmagnet/zmagnet.h` and link the math library. The caller supplies all
storage. Each operation returns true on success and leaves outputs unchanged
on failure. Use distinct output objects and keep the segment array separate.

## Fields

- `zm_dipole` and `zm_pair` take displacement from source to target.
  The pair returns force and torque on the target. Equal axial moments
  attract with opposite poles facing. Parallel transverse moments repel.
- `zm_filament` sums the first count entries of an array of capacity segments.
  Positive current flows from first to last. Core radius squared adds to
  squared distance in the Biot–Savart kernel. A zero radius selects the ideal
  filament, singular on the segment.
- `zm_coil` models a circular loop or a finite cylindrical current sheet
  with uniformly distributed turns. Use total ampere-turns and coordinates
  relative to the center. Positive current circulates counterclockwise
  viewed from +z. Complete elliptic integrals give both cylindrical field
  components. Points on the winding are excluded. Short sheets use a symmetric
  second-moment limit. Very distant observations can lose precision
  through endpoint cancellation.

## Motion

For each `zm_boris` step sample E and B at time t + dt/2 and position
x + v dt/2. Two half drifts surround the electric kicks and magnetic
rotation. This volume-preserving method is symplectic for uniform magnetic
fields with constant electric fields. Spatially varying magnetic fields
generally lack that guarantee. In a uniform magnetic field alone, the
rotation angle has magnitude 2 atan(|q| B dt / (2m)) for positive dt.
The radius and speed are conserved even though the angle has phase error.

`zm_eddy` returns the instantaneous plate force. The effective area includes
the geometry factor. `zm_brake` holds the field constant and multiplies the
transverse velocity by exp(−area σ thickness |B|² dt / mass), leaving the
parallel component unchanged. This linear drag model neglects induction
delays and heating effects.
