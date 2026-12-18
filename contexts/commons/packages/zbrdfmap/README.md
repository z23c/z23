# zbrdfmap

Split-sum specular lighting using double precision and caller storage.
Build with C23, the include directory and the math library. Run the demo
in app/main.c or the analytical checks in tests/test_zbrdfmap.c.

## Radiance

Supply one linear nonnegative channel at a time. Store six square faces
in +X, -X, +Y, -Y, +Z, -Z order, rows first with x varying fastest.
Texel centers map to (2i+1)/side-1 on each axis. The direction function
defines face orientation. Sampling projects bilinear taps onto neighboring
faces and averages the three corners at a vertex.

The mip baker writes successive faces for sides n, floor(n/2), down to 1.
Reserve the sum of six times each squared side in doubles. Use roughness
times the last level index to interpolate adjacent levels. The first level
copies the input. The filter also accepts an independent size and roughness.
Use disjoint input and output spans. Each filtered texel integrates the
original hemisphere with normalized cosine, reflected GGX density and
exact texel area. Work scales with input times output texel counts.
This favors small reference maps. Narrow lobes can be undersampled.
Roughness below 1e-8 uses mirror sampling.

## Reflectance

The lookup table stores (A,B) with view cosine across columns and perceptual
roughness down rows, including both endpoints. Each dimension needs at
least two entries. Supply width times height pairs. Integration uses
Hammersley points, GGX slopes with alpha equal to squared roughness,
correlated Smith visibility and Schlick weights. A separate two-dimensional
Sobol generator uses Gray order. The grazing calculation floors the view
cosine at 1e-15. Alpha below 1e-15 uses the analytic mirror limit.

Single scattering is F0 A + B. The compensation factor is 1/(A+B).
The lighting function blends between unity and this factor by F0, then
applies the filtered radiance. For unit reflectance the ratio reduces
exactly to one. The digest folds A, B and unit furnace output rounded
to billionths as little-endian words. Invalid bake requests return false.
Invalid sampling or lighting parameters yield NaN. Capacities count elements.
