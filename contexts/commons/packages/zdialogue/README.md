# zdialogue

Caller-owned dialogue graph for NPC lines and player choices. The caller
provides every node table and session. The runtime uses no heap storage.

Each node stores a speaker id, a line id, and a mood tag. The mood tag is
an expression index for facial blend weights and the line bubble. A node
either advances through `next_node` (zero ends the talk) or offers up to
four choices. When choices are present, `next_node` is ignored.

A choice is open only when every predicate passes: a flag is set, a flag
is clear, an integer slot is `>=`, `<=`, or `==` a threshold, or a node
id is absent from the visit mask. Integer slots are caller-defined skill,
chart, and standing values. `zdg_offers` lists locked choices with a
reason code, or omits them when `keep_locked` is zero.

`zdg_choose` copies the session, applies that choice's effects, then
enters the target. Entry effects of the target run on the copy. Additions
to integer slots clamp to the int32 limits. The visit bit is recorded on
entry. A zero target ends the talk. `zdg_advance` is the same transition
for a node that has no choices. On any error the caller's session is left
unchanged.

`zdg_validate` reports duplicate node ids, edges whose target id is
missing, nodes a forward scan from the start id cannot reach, and reached
nodes that have no route to an end. A zero target is an end. A cycle with
no end edge is reported for each reached member.

`zdg_digest` is FNV-1a-64 over the live session, least significant byte
first: node id (2), ended (1), flags (8), visit mask (8), eight int32
slots (4 each), and steps (4).

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zdialogue.c src/zdialogue_pred.c src/zdialogue_exec.c \
  src/zdialogue_check.c tests/test_zdialogue.c -o test_zdialogue
```

Apache-2.0.
