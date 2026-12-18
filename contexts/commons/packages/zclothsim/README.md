# zclothsim

Start with a zeroed `zc_cloth`. Set the counts and fill the corresponding
arrays using zero-based indices. Positions are in metres and inverse masses
in reciprocal kilograms. A zero inverse mass pins a vertex.

Use warp and weft links along the yarns and shear links on the diagonals.
Higher compliance gives more extension at equal tension. A seam link pulls
two vertices to its rest length, which may be zero. Choose a seam gap at
least as large as the contact thickness when both are active.

For two triangles sharing edge (a,b), give a fold the indices (a,b,c,d)
with c and d opposite that edge. The signed angle rotates the first radial
direction toward the negative second direction about a to b. A flat patch
has angle zero. Supply the rest angle in radians within ±π. Degenerate
hinges contribute no correction. Face forces use relative wind, projected
area and unit air density. Drag acts along the flow and lift across it.

Call `zc_step` with elapsed seconds, substeps and projection iterations.
Each substep predicts motion, resets multipliers, projects constraints and
updates velocities. Contact uses vertex pairs and a tangential displacement
limit equal to friction times normal correction. Zero thickness disables it.
Contacts are discrete. Use small substeps to avoid tunnelling and enough
iterations for coupled contacts. Faces and edges do not generate contacts.

The state holds up to 256 points, 1536 links, 512 faces and 768 folds.
A step uses a temporary state copy and bounded local arrays. Failure leaves
the caller's state intact. Substeps and iterations each range from 1 to 1024.
Substep duration ranges from 1e-9 to 1e3 seconds. Input magnitudes and cell
coordinates are capped at 1e12. Positive inverse mass and active thickness
must be at least 1e-12.

Build the example with `cc -std=c23 -Iinclude src/*.c app/main.c -lm`.
