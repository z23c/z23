# zpathfind

Pass a row-major byte grid with one byte per cell. Nonzero bytes mark
closed squares. Cell centers have integer coordinates. The cell count
must be positive and at most 2147483647. All arrays belong to the caller.
Supply disjoint buffers and capacities in elements.

## Routes

Give `zp_search` one node per cell and room for the returned indices.
A cell count of output slots suffices. Both endpoints are included.
Zero means invalid input, insufficient space, or no route. A* uses eight
neighbors and Euclidean edge lengths. Theta* tests the current parent
during relaxation and can bypass intermediate cell centers. Equal queue
priorities favor the lower index.

`zp_visible` visits every touched square, including both sides of an
exact corner crossing. `zp_clear` checks a route of one to cell count
indices. `zp_length` returns its Euclidean length or positive infinity
on failure. Expand obstacles beforehand for agents with a radius.

## Corridors

Supply ordered left and right endpoints facing forward in a simple
corridor with the positive y axis pointing up. Pass start and end
separately. Coordinates must be finite with magnitude at most 1e150.
`zp_funnel` tightens the two legs and restarts at each forced corner.
Point portals force passage through that vertex. Reserve the portal
count plus two points. A zero result invalidates any partial output.

## Crowds

Call `zp_integrate` with one field entry per cell and one or more
goal indices, up to the cell count. Rebuild after changing walls or
goals. Four-way unit costs allow Dijkstra integration with a single
queue in linear time. Blocked and disconnected cells retain infinite
cost. Duplicate goals share one entry.

`zp_steer` samples four directions in constant time. It normalizes the
bilinear blend when the ray exits safely toward the chosen lower-cost
neighbor. Otherwise it aims at that neighbor's center. Advance at most
0.1 cell per sample and clamp the last step to the goal center. Cost
drops on each cell transition. At the goal center velocity is zero.
Both field calls return false on failure, including unreachable samples.

## Run

    cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
    cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zpathfind.c -lm -o check
    ./demo
    ./check
