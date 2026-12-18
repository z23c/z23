# zlayout

A caller-owned ISO C23 flexbox, box-model, clip/scroll viewport, focus and
hit-testing engine. It performs no heap allocation and has no platform or
rendering dependencies. `zcontract` supplies the canonical digest primitive.

## Construction

Provide arrays for nodes, rectangles and clips, all with the same capacity from
1 through 4096. Their byte ranges and the tree object must not overlap.
`zl_tree_init` leaves array contents untouched. Add the root with
`ZL_NO_PARENT`, then add children after their parents. The root has depth zero;
depths through 32 are accepted. Invalid input and full capacity are refused
without changing the tree or output identifier.

Padding and margins are ordered top, right, bottom, left. Width and height
include padding. Nonpositive preferred sizes are automatic, while nonpositive
minima and maxima are unconstrained. Negative margins are supported. Padding,
gap, grow and shrink must be nonnegative, and every numeric field must be
finite. A positive maximum must not be smaller than its corresponding minimum.

## Solving and queries

`zl_tree_solve` first measures intrinsic sizes bottom-up, then distributes main
axis space top-down. Grow shares use `flex_grow`; shrink shares use
`flex_shrink` multiplied by the base main size. Items that reach a minimum or
maximum are frozen and the remaining space is redistributed. Justification,
alignment, automatic cross-axis stretch, gaps, margins, padding and signed
scroll offsets are applied in that placement pass. The root rectangle uses the
supplied viewport. Set `tree.pixel_snap` to snap rectangle edges, or leave it
clear for continuous geometry.

A hidden node excludes its whole subtree and receives zero rectangle and clip.
Each clip starts as the node rectangle and is intersected with every clipping
ancestor. The engine stages all geometry and copies it to caller arrays only
after complete validation, so a rejected solve preserves every byte.

Hit-testing uses half-open rectangle edges and requires both rectangle and clip
containment. Depth-first paint order determines ties: children follow their
parent and later siblings win. Focus traversal cycles through visible focusable
nodes in depth-first pre-order. Pass `ZL_NO_NODE` to select the first target, or
the last target in reverse. A query with no result leaves the output untouched.

## Digest

`zl_tree_digest` hashes each solved rectangle followed by its clip in node
order. Components are quantized with round-half-away-from-zero to signed
1/1024-pixel integers, with both signed zero forms canonicalized to zero. Each
integer is encoded as eight little-endian bytes and fed to FNV-1a-64. Invalid
or out-of-range geometry returns zero.

The example and test share a multi-panel editor/HUD scenario covering a header,
sidebar, scrolled viewport, nested inspector clips, hit occlusion and forward
and reverse focus wrapping. From the checkout root run:

```sh
./build/bin/z23-capsule check zlayout --root=.
```
