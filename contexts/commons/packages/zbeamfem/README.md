# zbeamfem

Small-displacement, linear elastic 3D frames and axial trusses with nodal
loads. Compile both source files with the include directory and link the
math library. See app/main.c for a cantilever in metres and newtons.

## Model and solution

Use consistent units. Each node has global coordinates and six loads in
Fx, Fy, Fz, Mx, My, Mz order. Restraint bits impose zero motion. Use
ZB_FIXED for a clamp, ZB_PIN for three translations, or individual bits
for a roller. Restrain unused rotations at truss joints. A simply supported
spatial beam also needs a restraint against rigid twist.

Member indices start at zero. Local x runs from a to b. The projection
of local_y normal to x sets the section orientation. A zero vector selects
global Y unless the absolute Y direction cosine reaches 0.9, then global Z.
The cross product x times y defines z. Supply positive elastic and shear
moduli E and G, area A, torsion constant J, second moments Iy and Iz,
extreme fibre distances cy and cz, effective length multiplier K and
yield stress. Axial trusses omit G, J, cy and cz.

Give zb_solve four disjoint arrays. Reserve one result per member and
zb_workspace(node_count) doubles of working storage. Zero size indicates
an invalid count. On ZB_OK the first six doubles per node give global
translations followed by rotations in radians. Discard outputs on error.
The dense matrix uses quadratic storage. A cubic Cholesky pivot check
detects mechanisms before Jacobi-preconditioned conjugate gradients.
Very ill-conditioned frames may also return ZB_SINGULAR.

## Member checks

end contains local nodal actions at a then b in the same component order
as the loads. axial is positive in tension. normal takes the larger end
value of |N|/A + |My| cz/Iy + |Mz| cy/Iz. The mises estimate uses the
larger end value of sqrt(normal_end² + 3 tau²), with average transverse
shear hypot(Vy,Vz)/A plus a torsion estimate |T| hypot(cy,cz)/J.
This section envelope assumes extreme corner fibres. Actual peak shear
and torsion depend on section shape. A ratio below one cannot establish
section safety.

yield_ratio divides mises by yield stress. buckling_ratio divides
compression by the weak-axis Euler load π² E min(Iy,Iz)/(K L)².
Each flag trips at unity. For staged overloads, mark selected members
removed and solve again to redistribute load. Removed results are zero.
Loss of stability can end the sequence. This static procedure excludes
plasticity, geometric nonlinearity, impact and post-buckling motion.
