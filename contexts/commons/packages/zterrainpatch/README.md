# Persistent terrain patches

A terrain layer keeps edits in revision order in caller-owned storage. Every
sample starts from the supplied base elevation. The layer caches an axis-aligned
bounding box for each stamp and skips geometry and blending outside that box.
Bake a bounded, row-major tile from a base height and material grid without
changing the base. A point query uses zero as its initial material.

- A flatten pad blends to `p0.y`. A road uses the elevation interpolated along
  the nearest point of the horizontal segment `p0` to `p1`, including its caps.
- A mound adds `delta_y`. A crater uses the magnitude of `delta_y` as its
  center depth and rises to a rim one fifth as high.
- Paint replaces the material anywhere its coverage is positive. The latest
  covering paint stamp wins.

With a positive skirt, the radius or road half-width defines the full-strength
core, and a cubic smoothstep tapers to zero over the skirt. The crater rim sits
at the radius where the outer taper begins. With a zero skirt, coverage tapers
across the radius itself, and the crater rim sits at three quarters of the
radius. Flattening with a positive skirt gives the pad a level interior and a
continuous first derivative across the skirt edges on a smooth base.

Use `ztp_init` before appending or loading. Undo discards the newest active
stamp. Removal compacts the ordered entries and preserves surviving handles.
Handles are local to the initialized layer and a successful reload invalidates
them. Keep layer storage and buffers disjoint and stable for a call. Failed
calls preserve the layer and outputs, including a tile whose final cell fails.

Version 1 starts with the four bytes `ZTPL`, a 32-bit version, and a 32-bit
stamp count. Each record contains a 32-bit kind and material, followed by nine
binary64 values for the two XYZ points, radius, skirt, and elevation delta.
A 64-bit FNV-1a checksum covers the header and records. Every number uses
little-endian byte order. Loading validates the complete image before replacing
the active stamps. Bounds and handles are reconstructed locally.
