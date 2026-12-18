# zfftsea

A periodic deep-water surface and a floating rectangular hull. Use metres,
seconds and kilograms with positive z pointing up. See app/main.c for a
coupled simulation.

## Surface

Choose a power of two n of at least four. Supply n squared sea_point
elements and SEA_PLANES times n squared sea_complex elements in separate
arrays. Counts are in elements. Rows advance along y and columns along x.
The standalone sea_fft also accepts n equal to two. It transforms in place
with a negative forward phase and divides the inverse by n squared.

sea_frame evaluates absolute time. Heading is in radians from positive x.
The seed fixes each travelling wave phase. Scale multiplies spectral energy.
Phillips uses squared wind alignment. JONSWAP uses a peak factor of 3.3
and cosine squared directional spreading on the downwind half plane.
Conjugate pairs travel downwind. The mean and Nyquist lines vanish.

Chop scales the horizontal orbital motion. The normal is the unit cross
product of both spectral tangents. Foam marks a horizontal determinant at
or below foam_limit. Zero selects folds. A singular tangent frame fails.
sea_sample interpolates periodically in the undisplaced grid coordinates.
It blends vectors and the determinant linearly and takes the nearest foam
flag. Interpolated normals may need rescaling.

## Hull

The position is the centre of mass. Velocity uses world axes and spin uses
body axes. The scalar first quaternion maps body axes to world axes.
Start a level hull with q equal to {1,0,0,0}. A zero sea_water gives calm
water at z equal to zero.

sea_step clips a square grid of columns along the most vertical body axis.
Set divisions from 1 to 256 per side. Each column uses the water level at
its centre and applies lift and linear relative drag at the immersed
centroid. Horizontal inversion must reach a residual within 1e-8 grid
spacings in 24 iterations. Steep or folded waves may fail this test.
Increase divisions to resolve tilt and waves. Drag is a rate per second.
Added mass scales displaced water mass and uses the same inertia proportions
as the box. Use small positive time steps and check convergence by halving
the step.

A failed step preserves the body. Discard work arrays after a failed frame
or transform.
