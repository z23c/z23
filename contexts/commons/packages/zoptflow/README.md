# zoptflow

Estimate motion between two row-major grayscale images. A vector at (x, y)
in the first frame points to (x + dx, y + dy) in the second. Coordinates
increase rightward and downward. Use double samples on the same intensity
scale in both frames. Link the math library.

Each frame and vector field holds width times height elements. Supply
disjoint buffers. Both dimensions must be between 2 and 1000000 and the
storage sizes must be representable. Sample magnitudes may reach 1e12.
The routines return false for invalid arguments.

## Local translation

Use zoptflow_workspace to size the double array passed to zoptflow_lk.
The two reduced pyramids share the first half. Each 2 by 2 Gaussian
kernel has four equal weights and drops any trailing odd row or column.
The second half holds the preceding level's displacement components.
The solver interpolates them at aligned pixel centers and doubles them
before refining the next level. The output needs no initialization.

Choose 1 to 20 levels including the original, a radius of 1 to 64 and
1 to 1000 iterations per level. Each reduced image needs at least three
rows and columns. Central differences come from the first frame. Each
update warps the second frame bilinearly and uses valid window samples.
Confidence is the smaller structure tensor eigenvalue per sample.
Choose a nonnegative threshold in squared intensity per squared pixel.
Rejected windows return zero displacement and zero confidence.

## Smooth flow

Start zoptflow_hs with a zero field or reuse the previous result.
Each sweep updates both components at each site in scan order. The
reported energy sums squared brightness residuals (Ix dx + Iy dy + It)
and alpha squared times squared vector differences over each horizontal
and vertical neighbor pair once. Zero sweeps measure the starting energy.
Use up to 1000000 sweeps and alpha from 1e-12 to 1e12. Larger alpha
favors smoother fields. This linearized model suits small motion.
Updated vectors carry a validity value of one.

## Visibility

Solve again with frames exchanged. Pass both fields to zoptflow_check
with a nonnegative tolerance in pixels. The mask marks an out-of-frame
endpoint, a nonpositive confidence at any contributing sample, or a
round-trip distance above tolerance. Exchange fields for the second
frame's mask. Inconsistency can also indicate estimation error.
