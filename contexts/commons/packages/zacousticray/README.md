# zacousticray

Room acoustics in C23. The caller supplies separate input and output arrays.
Distances are metres, times are seconds, and speed is metres per second.
Band order is low, mid, high. Absorption is the fraction of energy removed
at a reflection, from zero to one. Air coefficients give exponential energy
decay per metre.

## Early reflections

Give `zar_images` a closed convex room with 4 to 1024 distinct faces.
Each outward unit normal bounds the half space `dot(normal, point) <= offset`.
For a box spanning 0 to L along x, use (-1,0,0) with offset 0 and (1,0,0)
with offset L. Repeat for y and z. Use distinct interior source and listener
positions. Keep coordinates near the room for best precision.

The solver mirrors the source through up to three planes and checks the
bounce points against every half space in reverse. Output starts with the
direct path. Each path lists wall indices in travel order and gives energy
relative to one metre, including inverse square spreading. A box needs
1, 7, 25 or 63 slots for orders 0 through 3. Invalid inputs or insufficient
capacity return zero and leave the array untouched.

## Late energy

`zar_decay` launches seeded uniform directions from the source and follows
specular reflections on two-sided triangles. Use a closed mesh. A ray with
no next intersection escapes immediately. Bin zero is unity. Subsequent
bins average surviving energy at multiples of the sample interval, including
air loss. A false return invalidates the curve. Increase the bounce budget
if a ray reaches the limit before the last sample.

`zar_rt60` takes volume, total surface area and area-weighted mean absorption
strictly between zero and one. It returns Sabine and Eyring times for that band.

## Stereo and edges

`zar_head` takes azimuth from front toward right in radians, head radius,
speed and frequency in hertz. Apply the returned amplitude gains per frequency
and delay the left ear for positive Woodworth ITD or the right ear for negative
ITD. The far ear uses a single pole magnitude response with time constant
`radius * abs(sin(azimuth)) / speed`.

`zar_loss_db` approximates single knife-edge diffraction from the distances
before and after the edge, signed height above the sight line and wavelength.
Positive height obstructs the path. The Fresnel parameter is height times
the square root of twice the sum of reciprocal distances divided by wavelength.
