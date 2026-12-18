# zaipath

Weighted grid navigation in ISO C23 under Apache-2.0. Link `src/zaipath.c` and
add `include` to the header search path. From the package directory run

```sh
cc -std=c23 -Iinclude src/zaipath.c app/main.c -o demo
cc -std=c23 -Iinclude src/zaipath.c tests/test_zaipath.c -o testsuite
./demo
./testsuite
```

Coordinates start at (0,0). Supply width × height bytes in row-major order,
1–128 per dimension and at most 4096 cells. Zero blocks movement. Entering
a cell costs its byte value times 10 cardinally or 14 diagonally. A diagonal
needs both side cells open. The starting cell costs nothing.

- `zap_astar` writes both endpoints. A true call with `found == false` means
  the open endpoints are disconnected. Blocked endpoints are input errors.
  Expansion counts include the goal. The heap compares estimated total cost
  then row-major index. Equal routes keep the first predecessor. Manhattan
  or octile distance times the minimum open weight bounds remaining cost.
- `zap_dijkstra_field` writes one uint32_t per cell. Reverse search charges
  entry into the current cell, so each value is the cheapest forward cost
  to any open goal. Duplicate and blocked goals are ignored. With no open
  goals every value is UINT32_MAX, also used for walls and disconnected cells.
- `zap_smooth_path` selects the farthest visible subsequent waypoint at each
  step. It checks the entire supercover, including corner contacts. Segments
  are geometric even on cardinal grids and may cross expensive terrain.
  Use the original path for tile movement or cost accounting.

Pass non-null pointers, positive counts and capacities, and in-bounds
coordinates. Capacities count coordinates. False indicates bad input,
insufficient space or no visible continuation. Discard output on false.
Keep buffers separate except that smoothing can overwrite its own input.
All outputs belong to the caller. Search uses bounded automatic storage
(about 56 KiB for A*, 40 KiB for the field). Smoothing uses constant scratch.
