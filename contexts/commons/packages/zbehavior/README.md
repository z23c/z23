# zbehavior — grid paths, behavior trees, integer utility

Isolated C23 helpers for game AI. No heap allocation and no floating
point. The caller owns the grid mask, the search workspace, the tree
memory, and the consideration tables. Cardinal steps cost 10. Diagonal
steps cost 14. Equal A* keys break on `(f, h, cell index)`. Equal
utility scores keep the lower action index.

```c
uint8_t blocked[9] = {0};
struct znav_grid grid = {3, 3, blocked, sizeof blocked};
struct znav_cell cells[9];
uint32_t heap[9];
uint32_t path[9];
struct znav_query query = {
    &grid, 0, 0, 2, 2, ZNAV_CARDINAL, false,
    cells, 9, heap, 9, path, 9
};
struct znav_result result;
znav_grid_find_path(&query, &result);
```

`znav_workspace_bytes(width, height)` is 0 when `width * height`
overflows. The search reads `struct znav_cell` and `uint32_t` heap
arrays supplied by the caller. `blocked_len` must cover every cell.
Out of bounds, a blocked start or goal, a short mask, a short
workspace, and a short path buffer come back `rejected` with
`found == false`. An open goal that cannot be reached is
`found == false` and `rejected == false`.

`ZNAV_OCTILE` uses the octile heuristic. `no_corner_cut` refuses a
diagonal step unless both adjacent cardinal cells are open.

Behavior trees are a flat node array: `ZBT_SEQUENCE`, `ZBT_SELECTOR`,
`ZBT_INVERTER`, `ZBT_REPEAT_N`, and `ZBT_LEAF`. `zbt_validate` paints
each node white, gray, then black and memos its height. It rejects a
bad child index, a cycle, or a height above 32. Shared leaves are
visited once. `zbt_tick` returns `ZBT_SUCCESS`, `ZBT_FAILURE`, or
`ZBT_RUNNING` and resumes the running child slot on the next tick.

`zutil_select_best` scores each action as a weighted average of linear
integer axes, clamped to `0..10000`. Values outside `[min, max]`
saturate. An inverted range, a negative weight, or a weighted sum
that does not fit in `uint64_t` fails the selection.

## Tests

`tests/test_zbehavior.c` checks shortest paths around walls, 8-way
corner cutting, unreachable goals, rejected arguments, a 100x100 maze
against breadth-first search, behavior-tree resume and cycle rejection,
and utility tie-breaks plus saturation.

`zbehavior selftest` prints `ok` when the three subsystems agree.

## License

Apache-2.0. See `LICENSE`.
