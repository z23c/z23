# zflipfluid

A double precision particle and grid transfer library. The caller supplies both
arrays and keeps them disjoint. Initialize all fields to zero before use.
Use one to three dimensions, with axis zero varying fastest. Each active extent
has 3 to 1000000 nodes, starting at the origin. Choose a spacing from 1e-20
to 1e20 and scale particle fields and grid velocities to magnitudes at most
1e30. Leave headroom for affine velocities and reconstructed derivatives.
Use positive particle counts and nonnegative masses. Massless entries are inert.

1. Call zff_p2g to clamp centers to the interval from dx to (extent − 2) dx,
   reflect outward motion and rebuild the grid. Each node receives the weighted
   momentum of v + C r, where r points from the center to the node.
2. Modify node v for grid forces, leaving old intact. Supply velocities for
   empty nodes when advection reaches beyond the populated region.
3. Call zff_g2p with independent fractions `flip` and `apic`, each in [0, 1].
   Velocity becomes `(1 - flip) * PIC + flip * (v_old + delta)`, where PIC
   is the interpolated grid velocity and delta is the interpolated grid
   velocity change. The new C is `apic` times the reconstructed affine matrix.
   Start ordinary PIC and FLIP particles with zero matrices.
4. Call zff_advect with a time step from 0 to 1e20 for midpoint integration
   of the grid field. A wall impact reverses the normal velocity and maps
   C to `R * C * R`, where R is the identity with the normal diagonal entry
   set to −1. Wall impulses change momentum.

zff_kernel yields up to 27 samples with physical gradients at the clamped
center. The quadratic tensor product has second moment D = dx² I / 4.
APIC multiplies the weighted velocity and offset outer product by the
inverse of D. This preserves rigid rotation across transfers to roundoff.
General nonaffine flow can still lose energy.

zff_measure includes orbital and affine angular momentum and kinetic energy.
Its digest covers dimension, spacing and ordered particle fields using the
low byte first of each binary64 value, with both zeros treated alike.
