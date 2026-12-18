# zmetropolis

A caller-owned primary sample space light transport sampler. Link the C23
source with the math library. See app/main.c for a slit of width 0.0001.

Give each worker its own chain, seed and zeroed array of double bins.
Keep the target and its read-only context fixed and separate from that
storage. A target returns finite nonnegative light and a bin index, such
as row times width plus column. Read axes with zm_get only during the call.
Repeated reads give the same value. The point cache may hold stale axes.

Use zm_start with 1 to 256 axes and up to UINT32_MAX seeds. The last flag
selects independent jitter in equal strips of axis zero. False selects
independent uniform points. The mean light b and a light-weighted draw
from that same set go together. Given the seeds, b times the expected
selected bin indicator equals the mean seed light in that bin. Averaging
over seeds thus yields the target measure, which each cold step preserves.
A batch with b equal to zero contributes zero even if a later step finds
light. Keep such batches in the average. Increase the fixed seed budget
or pool more independent batches for rare hits.

Set large in [0,1], and ordered sigma bounds in [2^-53,0.5]. Small moves
use a random sign and log-uniform size on a periodic 53-bit grid. An
accepted reset invalidates old axes. Other missed moves are applied on
demand. For a symmetric proposal the light times the acceptance is the
smaller of the two lights in either direction. Two dark states may mix.

For beta equal to one, zm_step adds b times the two transition weights
to the film. Divide by the number of successful film steps. At large
equal to one the film uses the fresh proposal light directly for plain
independent sampling. The chain still records Metropolis decisions.
The rate and digest include burn steps. Failed film steps leave both
chain and film intact.

For replica exchange use zm_burn at inverse temperatures in (0,1] and
zm_exchange on compatible pairs. False means no swap. Allow warm replicas
to equilibrate before measuring. Finite warm-up alone gives no guarantee
of equilibrium. Use separate cold chains without swaps for the weighted
seed argument above.

The test uses two Gaussian peaks of width 0.0001 cut at three standard
deviations, with a unit-mean factor from three other axes. Each half peak
has one quarter of the integral. The equal-cost comparison counts both
seed and film calls. Its total variance gain comes from the stratified
seed estimate. The two film weights sum to one, so more moves alone
cannot refine b. Define ZM_REPORT to print measurements.
