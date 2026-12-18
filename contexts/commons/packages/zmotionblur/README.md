# zmotionblur

Reconstruct a centered exposure from row-major linear RGB, positive linear
depth (nearer is smaller), and camera and object motion in pixels per frame.
Supply finite doubles. The two vectors add at each pixel. Shutter angles
from 0 to 360 degrees scale their sum by angle / 720 for each half exposure.
The radius cap is in pixels, from zero through the tile width. Motion fades
smoothly to zero between one pixel and half a pixel.

Choose a square tile width of 1 to 65535 and 1 to 4096 symmetric tap pairs
per direction. A positive depth_range sets the soft transition in depth
units. A stationary foreground pixel rejects deeper samples completely
once the gap reaches that range.

Call zmb_workspace with the settings. A zero result indicates invalid
settings. Supply that many zmb_vec elements to zmb_render along with
width times height input pixels and output colors in separate arrays.
All counts are in elements. Invalid input returns false before writing.
The workspace retains the pixel vectors, tile peaks and 3 by 3 neighborhood
peaks in that order, including partial edge tiles.

The gather follows the neighborhood peak and also follows local motion
when it extends more than half a pixel across that direction. Symmetric
nearest-pixel taps clamp at image edges. Soft depth comparisons weight
the two cones, and overlapping cylinders reinforce shared motion.
An incremental weighted mean preserves constant HDR colors without clipping.
See app/main.c for a moving highlight crossing a tile boundary.
