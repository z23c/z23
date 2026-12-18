# zquest

A deterministic ISO C23 quest engine, gameplay core and virtual market. All persistent
storage belongs to the caller. The library uses fixed-size local scratch,
integer arithmetic and standard headers only.

## Build and run

From this directory, run the example and the tests with a C23 compiler.

```sh
cc -std=c23 -Iinclude src/*.c app/main.c -lm -o demo
./demo
cc -std=c23 -Iinclude src/*.c tests/test_zquest.c -lm -o test_zquest
./test_zquest
```

## Quests and dialogue

Zero-initialize a graph and state. Fill the active array prefixes and set
their lengths. Objective bit i refers to objective index i. Give each
objective a positive goal. Validation rejects dangling prerequisites,
cycles, contradictory masks and invalid node references. A graph can
omit dialogue entirely. Keep the graph fixed while playing.

An event adds its amount to every matching, eligible counter up to its goal.
Eligibility uses the completed mask at event entry, so a newly unlocked
objective waits for another event. The result marks changed counters.
Zero also covers invalid input. Dialogue starts at node zero. Select a
choice by array index. Its source, prerequisites and flag conditions must
match before any flags or the node change. Dialogue can revisit nodes.
The host supplies text and maps game actions to numeric event IDs.

## Ledger, shop and limit orders

Zero-initialize the ledger, then seed opening balances directly. Use only
the API for later mutations. Each of 16 accounts holds up to eight assets,
which can represent currencies or goods. A transfer subtracts and adds
the same positive quantity, recording equal cumulative debits and credits
per asset. Overdrafts, self-transfers and overflow, including turnover
overflow, reject the operation without changing state.

A shop trades two distinct assets. Stock is the shop's item balance.
The next unit costs `base + step * (capacity - stock)`. A sale back to
the shop reverses the last price step. Bulk quotes sum those marginal
prices exactly. Quotes check stock bounds and arithmetic. Trades also
check available balances and commit both legs together.

Initialize a book with distinct item and currency indices and zero orders.
Keep each live book paired with its original ledger. Never replay a stale
book against current balances. Reservations are aggregated in the ledger.
Serialize mutations and use separate storage for quote output.

Orders reserve their full limit value for buys or quantity for sells.
The best crossing price wins, with earliest insertion breaking ties.
Fills use the resting order's price. Any remainder rests until filled or
cancelled by its current array index. Indices shift after removal.
A self-cross, arithmetic failure or insufficient space for a remainder
rejects the entire placement, including any earlier tentative fills.

## Open-world gameplay core

The `zqst_` calls are independent of the older `zquest_` graph above. All
state is caller-owned. Zero-initialize quests, zones and trackers, and use
`zqst_inventory_init` for an inventory. A refused mutation changes nothing.

Quests hold up to four counted steps. `zqst_quest_require` adds one
prerequisite edge and refuses cycles, duplicates and started quests. A quest
stays locked until every prerequisite completes. A failed prerequisite
leaves its dependents locked.

Dialogue nodes offer up to four choices gated by required and forbidden
flag masks. Choosing sets flags and moves to the next node or `ZQST_END`.
Hidden choices, bad indices and malformed graphs are refused.

Trigger zones are inclusive boxes or spheres. Each update reports enter,
stay and exit per zone, in zone order, against that entity's tracker.
Non-finite positions leave the tracker unchanged. Keep zone indices fixed
while trackers refer to them.

The inventory limits stack size, bag slots and total weight. Additions are
all or nothing. Equipped items still count toward weight, so equipping never
changes it. `zqst_digest` is a non-cryptographic FNV-1a-64 fingerprint of
quests and inventory for detecting divergence, not tampering.
