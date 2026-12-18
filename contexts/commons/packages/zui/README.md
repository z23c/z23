# zui

A zero-dependency ISO C23 widget tree, deterministic flex layout solver,
accessibility-focused interaction layer, and backend-neutral draw-list builder.
All node and draw storage is owned by the caller; the library acquires no memory.

## Tree and layout

Zero-initialize a tree with `zui_tree_init`, create its root with
`zui_add(tree, ZUI_NONE, kind)`, then add descendants. A parent must be declared
before its children and may be a container, panel, or scroll view. The table
holds at most `ZUI_MAX_NODES` nodes with depth at most `ZUI_MAX_DEPTH`; excess
nodes and invalid hierarchies are rejected.

Widgets are container, label, button, slider, checkbox, progress bar, panel, and
scroll view. Containers use row or column direction and support wrapping, one
`gap` for both axes, left/top/right/bottom padding, cross-axis alignment, and
main-axis justification. Justification includes start, center, end, and the
three space-distribution modes.

`zui_layout(tree, viewport_w, viewport_h)` performs bottom-up measurement and
top-down placement. Each node receives its screen `rect`, intrinsic `measured`
size, and child `content` extent. Sizes are finite floats. Preferred size zero
means automatic, maximum size zero means unconstrained, and `flex_basis` zero
uses the measured main size. Positive `flex_grow` distributes remaining main
space by weight. Maximum constraints freeze a child and its unused share is
redistributed; minimum constraints are preserved even when content overflows.
The final growing child receives rounding residue, making results independent
of loop evaluation details.

Wrapping breaks before an item that no longer fits. Intrinsic wrapped content
uses max-content measurement; final line rectangles and scroll extents are
computed against the assigned width or height. Invisible nodes do not consume
space. A stretch alignment changes only children whose cross size is automatic.
Root minimum and maximum constraints apply to the supplied viewport.

Text measurement is deliberately backend-independent: each byte advances half
the rounded-up `text_size`, and line height is `text_size + 4`. Applications
needing font-specific metrics can set explicit preferred sizes.

## Themes, focus, and input

`zui_theme_preset` provides dark, light, and high-contrast palettes with border
and focus-ring widths. The high-contrast preset uses black, white, and yellow
with thicker focus indicators.

Buttons, sliders, and checkboxes are focusable by default; set `focusable` on a
scroll view to enable keyboard scrolling. Positive `tab_order` values come
first in numeric order, followed by zero-order widgets in declaration order.
Declaration order breaks numeric ties. `zui_focus_next` and `zui_focus_prev`
wrap and skip hidden or disabled subtrees.

`zui_hit_test` returns the deepest visible node in draw order. Scroll children
are tested only within the scroll view's padded content rectangle. Disabled
nodes can be hit for hover reporting but cannot be activated.

Initialize `zui_interaction` before passing it to pointer or key functions.
The returned `zui_event` reports focus changes, button activation, value
changes, or scrolling. Pointer press and release use the same
`zui_pointer_button` function with `down` true and false. Sliders drag while
pressed, checkboxes toggle on release or activation, and slider arrows use
`step` (one when zero). Tab, Shift-Tab, Enter, Space, arrows, Home, and End have
enum aliases suitable for keyboard input; next, previous, activate, and arrows
can be mapped directly from gamepad controls.

`zui_scroll_by` clamps offsets to the computed content extent. Run
`zui_layout` again after changing offsets to update child rectangles before
hit-testing or drawing.

## Draw lists and digests

Provide command storage with `zui_draw_list_init`, then call
`zui_build_draw_list` with a tree, optional interaction state, and theme.
Commands are rectangles, borders, text spans, and balanced clip push/pop pairs.
Text bytes are borrowed from the tree and must outlive the commands. Building
is transactional: invalid input or insufficient capacity returns false with an
empty list.

`zui_draw_list_digest` applies 64-bit FNV-1a to tagged scalar fields, RGBA bytes,
exact text bytes, and geometry quantized to 1/64 pixel. It does not hash object
padding, pointers, or host byte order. This makes identical command streams
stable across optimization levels and architectures with equivalent text and
layout inputs.

## Demo and verification

The demo builds a stretched HUD, mission menu, progress indicator, accessible
controls, and clipped telemetry view, then prints its focus and draw digest.

From this directory:

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zui.c tests/test_zui.c \
  -o /tmp/test_zui
/tmp/test_zui
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zui.c app/main.c \
  -o /tmp/zui_demo
/tmp/zui_demo

gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/zui.c tests/test_zui.c -o /tmp/test_zui_gcc
/tmp/test_zui_gcc
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/zui.c app/main.c -o /tmp/zui_demo_gcc
/tmp/zui_demo_gcc
```

Apache-2.0. See [LICENSE](LICENSE).
