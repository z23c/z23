# zinventory

Deterministic C23 inventory, crafting, combat, cooldowns and match standings.
All state fits in caller-owned structs. The package uses integer arithmetic
throughout and has no dependencies beyond the C standard library.

## Inventory

Initialize a bag with `zinv_bag bag = {.capacity = 8};`. Capacity may be
0 through `ZINV_SLOT_LIMIT`. Quantity zero marks an empty slot. Item IDs,
operation quantities and stack caps must be positive. Add fills compatible
stacks before using empty slots, in slot order. Stacks are compatible when
both their item ID and their cap match.

Remove and transfer draw from matching item IDs in slot order. Transfer
preserves each moved stack's cap. A self-transfer succeeds without a write
when the requested stock exists. Add, remove, transfer and craft leave all
bags unchanged on failure. Callers synchronize shared bags.

A recipe consumes one through `ZINV_RECIPE_LIMIT` ingredient entries before
placing its output, so slots freed by the recipe can hold the output.
Repeated ingredient IDs consume the sum of their quantities.

## Combat and standings

`zcombat_resolve_hit` floors
`base_damage * crit_mult_bp * (10000 - armor_bp) / 100000000` once.
Use 10000 for a normal hit and armor from 0 through 9500. Damage goes to
shield, then health, then overkill. A kill requires positive starting health
and enough damage to reduce it to zero. Invalid inputs leave the result
unchanged.

Zero-initialize cooldowns. Start succeeds for a ready cooldown and a
duration of at most `INT32_MAX` ticks. Durations may be zero. The counter
wraps modulo 2³². Compare ticks within half a counter cycle of the start.
Earlier ticks and ticks at or beyond half a cycle fail closed. Start a fresh
tracker when changing tick epochs or after a gap beyond that window.

Zero-initialize a scoreboard and call `zteam_set` with absolute counters.
Use one board per ranking of teams or players. IDs are unique within a
board. Replacing an existing row works even at capacity. Rows are ordered
by descending score, objectives and kills, then ascending ID.

## Isolated build

From this package directory:

```sh
clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zinventory.c tests/test_zinventory.c -o /tmp/test_zinventory
/tmp/test_zinventory
clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zinventory.c app/main.c -o /tmp/zinventory
/tmp/zinventory selftest
```
