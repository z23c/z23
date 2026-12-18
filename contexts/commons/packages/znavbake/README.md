# znavbake

Bake triangle and box geometry into a tiled navigation mesh. Rebuild a bounded
number of tiles per frame as doors, temporary obstacles, and buildings change.

## Calling the baker

1. Allocate a cache, workspace, mesh, graph, graph tables, and obstacle slots.
   Call `znb_init` with the world dimensions and agent settings. Keep the
   supplied storage at stable addresses and serialize access to it.
2. Supply the triangle soup and static boxes to `znb_rebuild_dirty`.
   Initialization queues every tile. Subsequent calls process dirty tiles in
   row-major order, resuming after the last attempted tile until the queue
   clears. The budget counts attempts. The call returns the first error and
   reports how many tiles it rebuilt successfully. `znb_bake_tile` bakes an
   individual tile directly.
3. Use `znb_set_obstacle` and `znb_remove_obstacle` to manage obstacle slots.
   Boxes and buildings use AABBs. Cylinders use a square XY bounding box and
   vertical limits. A closed hinged or sliding doorway uses a blocking box.
   Opening it clears that obstruction. Supply updated bounds if a moving leaf
   also obstructs a different part of the floor.
4. If static geometry changes, call `znb_mark_geometry` on the old and new
   bounds of each changed triangle or box. Pass a vertical sheet on a tile
   seam with its own zero-width bound so it maps to the tile on the positive
   side. Supply the updated geometry to the next rebuild.
5. Use `znvm_path` on the installed mesh and `znavgraph_find_path` for polygon
   connectivity. Graph regions are tiles. A graph node ID is the row-major
   tile index times `ZNVM_POLYS` plus the current polygon index. Re-resolve
   nodes by position after rebuilding their tiles. Pending tiles retain their
   last baked geometry until their turn in the budget.

## Coordinates and limits

Geometry is in metres with Z up. Wind walkable triangles counterclockwise
when viewed from +Z so their normals point upward. Downward-facing triangles
can block clearance as ceilings. The world starts at XY (0, 0), supports up to
8 by 8 tiles, and uses one-metre voxels inside each 16-metre tile. Coordinates
are bounded to one billion metres from zero on each axis. Agent radius ranges
from zero to 128 metres. With stacked floors the planar mesh represents the
lowest support in each column, lifted out of static solids. A low ceiling
above that support can make the column unwalkable.

The baker filters steep surfaces and low headroom, erodes the resulting
heightfield using the agent radius, and merges compatible cells into convex
rectangles. It checks steps inside rectangles and on polygon links, including
tile seams. Rasterization can exclude valid sub-metre passages. A tile that
needs more than eight rectangles returns `ZNB_NO_SPACE`, retains its installed
polygons, and stays dirty for a retry. Other dirty tiles can still rebuild.

Dynamic edits invalidate tiles intersecting the old or new obstruction and its
horizontal agent-clearance footprint. Static edits also include the erosion
halo. Rebuilds replace the selected polygons and update their incident mesh
links and graph portals.
