# zmanifold

A double precision contact patch for one pair of convex planar faces. All storage
belongs to the caller or lives on the stack. Link with the C math library.

## Geometry

Give each face 3 to 16 distinct local vertices in boundary order. The winding
of A sets its outward normal by the right hand rule. Each pose holds a world
origin and three orthonormal right handed basis columns. Use zm_identity()
for a shared local and world frame. Keep coordinates and distance thresholds
within 1e30 in magnitude.

zm_clip cuts B against each side plane of A. It returns the count of vertices
on or behind A, up to ZM_LIMIT (32). The a anchor is the projection onto A
and b is the incident point, each in its own local frame. Depth is positive
inside. The normal is in world space and local_normal is in A. Feature numbers
encode the two bounding edges, with separate ranges for each face. Keep vertex
indices stable and use one cache per face pair.

zm_reduce starts with the deepest point, the farthest point from it, the
largest signed triangle along the local normal and the largest projected
hull area. It checks every remaining triple with that deepest point, replacing
the greedy choice only for a strictly larger area. Ties keep the first choice.
The resulting order need not follow the perimeter. zm_measure returns the
mean of the A anchors, their greatest pair distance and projected hull area.

## Across frames

1. Call zm_refresh on the previous patch with both new poses. Separation and
   sideways drift each use the supplied breaking distance.
2. Clip and reduce into separate storage. Call zm_match with the fresh patch
   first. Equal nonzero features take priority, then both local anchors must
   be within the matching radius for proximity matches.
3. Each old point contributes its normal and two tangent impulses at most
   once. Use a consistent tangent basis. Store updated impulses in the patch
   after solving and retain it for the next frame.

Use distinct input and output buffers. Errors leave outputs unchanged and
return false or a negative clip count. zm_digest returns zero for invalid
patches. It hashes the ordered active fields as little endian binary64 and
integer words, treating both signs of zero alike.
