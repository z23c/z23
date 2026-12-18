# zeconomy

A deterministic ISO C23 game economy with caller-owned typed arrays.
Use separate storage for state, input and output parameters. A rejected
operation leaves state and outputs unchanged. IDs are opaque integers.

## Trading

Initialize the book with a nonempty array and let the book manage its active
prefix. Submit positive prices and quantities with distinct live order IDs.
Bids run highest first, asks lowest first, with FIFO ties. Matches skip the
same actor and execute at the resting price. This can leave an actor's own
orders crossed. The incoming quantity equals the sum of fills plus the
resting remainder. Cancellation removes a live ID.

Placement first checks fill capacity, space for the remainder and sequence
availability. A null fill buffer with zero capacity permits resting without
matches. Placement and cancellation take linear time and constant scratch.

## Pool

Use positive reserves and a fee from 0 through 1000 basis points. The pool
rounds down twice, first on effective input E = floor(input × (10000 − fee)
 / 10000), then on output Y = floor(E × B / (A + E)). It retains the full
input. Since (A + E)(B − Y) ≥ AB and input ≥ E, the reserve product cannot
decrease. Binary long division tracks the quotient and remainder of each
partial product, covering 128-bit numerators with ISO 64-bit operations.
Zero output, reserve overflow and quotes below the minimum are rejected.

## Crafting

Supply one positive stack per item ID in the active inventory prefix.
Recipes have one to four positive ingredients and one positive output.
Repeated ingredients are combined. Duplicate inventory stacks for touched
IDs are rejected. The engine checks batch scaling, balances, output headroom
and capacity before writing. Debits precede the credit, including when an
ingredient is also the output. Depleted stacks make room for a new item.
The count describes the compacted prefix after success.

## Run

```sh
cc -std=c23 -O2 -Iinclude src/zeconomy.c tests/test_zeconomy.c -o test_zeconomy
./test_zeconomy
cc -std=c23 -O2 -Iinclude src/zeconomy.c app/main.c -o zeconomy
./zeconomy
```

The demo buys five units, swaps for a second ingredient and crafts two
batches. It hashes the trade, pool and inventory values as little-endian
64-bit integers with FNV-1a-64. Expected digest: `25f952c8bb2cebde`.
