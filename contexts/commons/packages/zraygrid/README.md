# zraygrid

Store unit voxels in x-major order with x varying fastest. Supply one byte
per cell and one byte per brick, rounding each dimension up in groups of
four. Any nonzero cell is solid. Keep both buffers disjoint. Call zr_build
after each edit before using zr_cast with skipping enabled. Dense queries
need only the cell buffer.

A ray follows origin + t times direction through max_t inclusive. Use a
unit direction for physical distances. At a plane the forward cell owns
the crossing. Parallel axes use half-open intervals. Edge ties prefer x,
then y, then z. A solid start returns zero and the face entered along the
extended ray. Steps count cell or empty brick visits.

For zr_march supply a signed field with Lipschitz bound one, negative
inside. The absolute residual stops the walk at epsilon. Choose normal_step
for the local scale of the four tetrahedral samples. The budget counts
field evaluations along the ray including retries. A hit adds four normal
samples. Omega ranges from 1 to 1.6. A failed overlap test restores the
safe step and disables relaxation. Acceleration depends on incidence.
A residual bound alone gives no uniform distance accuracy at tangencies.

Use disjoint result storage. Only hits carry geometry. ZR_LIMIT indicates
budget exhaustion or stalled progress. ZR_INVALID leaves the result intact.
Fold successive results with zr_digest starting at 14695981039346656037.
The digest uses binary64 values and omits traversal costs.
