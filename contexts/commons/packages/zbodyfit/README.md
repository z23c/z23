# zbodyfit

Solve a standing human rig and fit layers of clothing in caller-owned storage.
Coordinates are right-handed, with metres and +Y up. The 15-joint T-pose
places the pelvis one leg length above the ground, both feet at ground level,
and the crown at the requested stature. Each joint has a parent-relative
rigid transform, its rest position, and a length and scale for the segment
ending at that joint. The pelvis length measures its height above ground.

The solver returns estimated mass and an upright movement capsule with a
ground-level bottom and a total height equal to stature. Its radius describes
the standing torso and build. Arms in the T-pose extend outside that capsule.
Morph channels follow the parameter order in the header. The weights linearly
interpolate from the low end of each parameter range to the high end.
Author the base mesh at the low ends and use the solved rig for joint placement.

To fit a garment, supply fitted skin sample positions and orthogonal unit
normals and tangents. Bind each garment vertex to a sample with its offset in
the tangent, bitangent, and normal directions. Supply indexed triangles with
outward winding. Fit layers from the skin out and pass any already fitted
inner layers back with their bindings. The farthest inner vertex at each
sample sets the local clearance envelope. An uncovered sample uses the skin.

The fitter smooths outward corrections across triangle neighbors, then checks
the final signed clearance against the local envelope at every vertex. This
clearance guarantee applies to the supplied surface correspondences. Choose
samples and tessellation to represent seams, folds, and curved surfaces
between vertices. The fitter recomputes area-weighted unit vertex normals
and uses the corresponding skin normal if adjacent faces have no net area.

Reserve one work vertex per garment vertex and one envelope value per skin
sample. Keep input, scratch, and output spans disjoint. A failed call leaves
the destination untouched.
