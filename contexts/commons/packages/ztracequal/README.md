# ztracequal

This CPU qualification uses the same indexed geometry for ray intersections
and a six-bounce path trace. A 16 by 16 concrete floor supports a gold cube
of side 2. The pinhole camera looks down from (0,4,0), with image up along
negative Z. The cube top is 2 units away. Rays to floor points at x = ±3,
z = 0 travel 5 units each.

The direct-light test casts toward (-0.8,0.6,0). From the positive X probe
the ray enters the cube after 2.5 units. The negative X probe is clear.
Visibility gates the incident intensity for the concrete PBR evaluation.
The shadow must be strictly darker.

The path tracer uses unit white sky illumination. With the cube removed,
the diffuse floor must return its albedo within 1e-6 in every channel.
With both surfaces present, the test bounds each single-sample increment
in linear RGB to [0,1]. It computes the sample variance across seeds 373
through 380 separately for every pixel channel and averages those variances.
The measured variance must decrease strictly at 1, 8 and 64 samples per
pixel for this fixture.

Call `ztq_qualify_all` with a caller-owned `zrt_bvh` and `ztq_report`.
Use static storage for the large scratch tree on small stacks. Both objects
are cleared on failure. The function allocates no heap memory.
The report includes seed 373's 16 by 16 resolved RGBA8 frame at 64 samples
per pixel. FNV-1a-64 over its 1024 bytes in row order gives
`2947f5ad9530f57d`.

Build the app or test with the source and include directories of this package
and all five dependencies in the manifest, using ISO C23 and linking libm.

Licensed under Apache-2.0.
