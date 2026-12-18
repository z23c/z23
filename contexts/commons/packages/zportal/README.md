# zportal

Indoor room/portal visibility for worlds with furnished houses, halls and
multi-storey buildings: find which rooms the camera can see, and through
which screen rectangle, so the rest is never drawn.

## Model

- Rooms are axis-aligned boxes. Portals are planar polygons with 3 to 8
  vertices joining two rooms, open or closed, with an optional view distance.
- `zprt_traverse` returns, per room, a visibility flag and one NDC scissor
  rectangle: the union of every route into that room.
- `zprt_aabb_visible` tests an object box against its room's rectangle.
- Every buffer is caller-owned; nothing allocates.

## Conservative rules

- Portals are clipped against the eye plane, not the near plane, so standing
  in a doorway never hides the next room. Set `near_margin` to at least the
  renderer's near distance: within it a portal passes its whole parent
  rectangle and is not treated as backfacing.
- Loops settle to a fixed point, visiting a room again only when its
  rectangle grows.
- If the depth bound (at most 32 portals) cuts traversal short, every room
  behind an open portal gets the whole viewport and `truncated` is set.
- An object box straddling the eye plane counts as visible.

Portal view distance is a deliberate cull. The guarantee holds for sight
lines that leave a room only through its portals.

## Verify

    cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
        src/*.c tests/test_zportal.c -lm -o test_zportal && ./test_zportal

The test casts rays through 200 camera poses on two four-room rings and
requires zero hits on a room or screen point that traversal rejected.
