# Parametric road network editor

Lay out roads by placing nodes, connecting cubic Hermite segments, bending
their tangents, and choosing lane templates. Coordinates and tangents use
metres, with Y up. A segment tangent is the derivative with respect to its
local parameter in [0, 1].

The interactive program reads one command per line. Enter `help` to list
commands and `validate` to see diagnostics and network totals. For example,
these commands split a 200 m arterial and connect a north branch at its
midpoint.

```text
node -100 0 0
node 100 0 0
connect 1 2 arterial 200 0 0 200 0 0
split 1 0.5
node 0 0 100
connect 3 4 residential 0 0 100 0 0 100
validate
```

Splitting replaces the old segment with two new IDs. Each child tangent is
scaled to its local parameter interval. The pieces share a position and a
derivative when expressed in the original parameter. Connect new streets to
the midpoint ID. A split fails if coordinate precision would materially
distort either child. The editor derives junction kinds from incident degree.
Degree four or higher uses the four-way kind, and an explicitly marked
roundabout keeps its kind until cleared.

| Template | Forward / reverse lanes | Lane width (m) | Sidewalk (m) | Speed (m/s) | Max grade |
| --- | ---: | ---: | ---: | ---: | ---: |
| Residential | 1 / 1 | 3.0 | 1.5 | 13.9 | 0.12 |
| Arterial | 2 / 2 | 3.3 | 2.0 | 22.2 | 0.08 |
| Highway | 3 / 3 | 3.6 | 0.0 | 33.3 | 0.06 |
| Ramp | 1 / 0 | 3.6 | 0.0 | 16.7 | 0.10 |

Initialize `zre_network` with distinct, caller-owned node, segment, and
history arrays. Edits store reversible graph changes. Undo restores graph
records and ID counters byte for byte. A new edit after undo discards the
redo path and can reuse IDs from that path. At history capacity, the next
edit evicts the oldest entry. Keep output pointers in separate storage.

Validation checks curvature against the minimum radius implied by a
2.5 m/s² lateral acceleration limit and checks longitudinal grade as
vertical rise per unit of centerline distance. It subdivides each cubic
until its derivative bounds establish feasibility or reports the relevant
check as failed. Junction angles compare outward tangents projected onto
the horizontal plane. Angles below 30 degrees between incident roads
produce a diagnostic naming the node and both segments. Junction totals
include nodes with three or more incident roads and marked roundabouts.
Lane-km uses the sum of forward and reverse lanes.

Diagnostics are emitted in segment slot order, then in pair order for each
segment. The total diagnostic count includes entries beyond the supplied
buffer. The FNV-1a-64 digest covers graph records and ID counters in slot
order, encoded independently of machine byte order and structure padding.
