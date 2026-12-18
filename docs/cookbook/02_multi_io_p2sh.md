# Cookbook 02 — Multi-input/multi-output tx + P2SH spend

**Source:** [02_multi_io_p2sh.c](../examples/02_multi_io_p2sh.c)

## What it demonstrates

Builds two transaction shapes through the deterministic `simnet` harness
(`engine/modules/sim/`), which drives real transactions through the actual consensus
function `connect_block()` in RAM (no disk, no real funds). Its synthetic
checkpoint disables expensive PoW and script checks; this is not a full live
validation test. It exercises:

1. A **multi-input, multi-output transparent transaction** — two separate
   matured coinbases are consolidated as inputs and split across two
   recipient outputs (plus a change output) in a single transaction.
2. A **P2SH spend** — fund a hash-time-locked contract (HTLC) script (the
   same 97-byte contract shape ZSWP atomic swaps use), then redeem it with
   the real "reveal secret + sign" scriptSig builder from `core/modules/script/src/htlc.c`.

Everything is deterministic (one fixed seed tape drives both the wallet
keys and the virtual block clock), so the printed txids/fees/sizes are
byte-identical on every run.

## Build / run

Use the [Clang 23 and platform setup](../examples/README.md#quickstart). On macOS, use `gmake` in the command below.

```bash
make -j8 -C docs/examples run-02_multi_io_p2sh
```

## Expected output sketch

The output reports the fan-out, HTLC funding and redemption transaction IDs,
fees and sizes, then the tip and success. Fees use the simulator catalog rate;
see [transaction coverage](../quality/SIMULATOR_TXNS.md) for reference cases.

## Key APIs used

| API | File | Purpose |
|---|---|---|
| `seed_tape_open` / `seed_tape_install` | `engine/modules/sim/include/sim/seed_tape.h` | deterministic RNG + virtual clock |
| `simnet_init` / `simnet_use_seed_tape` | `engine/modules/sim/include/sim/simnet.h` | RAM-only chain harness bound to the seed tape |
| `simnet_wallet_create` / `simnet_wallet_fund` | `engine/modules/sim/include/sim/simnet_wallet.h` | deterministic P2PKH wallet; mint + mature a coinbase |
| `simnet_wallet_send_many` | `engine/modules/sim/include/sim/simnet_wallet.h` | build/fee/enqueue a multi-recipient fan-out (multi-input when funded UTXOs don't cover one input) |
| `simnet_wallet_send` | `engine/modules/sim/include/sim/simnet_wallet.h` | build/fee/enqueue a spend to an arbitrary script (used to fund the P2SH output) |
| `simnet_mempool_add` / `simnet_mempool_mint` | `engine/modules/sim/include/sim/simnet_mempool.h` | admit a manually-built tx (the HTLC redeem) and mint the held FIFO set through `connect_block()` |
| `htlc_build_script` / `htlc_build_redeem_scriptsig` | `core/modules/script/include/script/htlc.h` | build the 97-byte HTLC contract and its redeem scriptSig (production code — this example calls the exact functions the node calls) |
| `script_id_from_script` / `script_for_p2sh` | `core/modules/script/include/script/standard.h` | wrap the HTLC contract as a P2SH scriptPubKey |
| `transaction_alloc` / `transaction_compute_hash` / `transaction_serialize_size` | `core/modules/primitives/include/primitives/transaction.h` | manual tx assembly for the redeem spend (no `simnet_wallet_*` wrapper exists for P2SH redemption — it's protocol-specific, not a generic wallet op) |

## Production counterpart

- Multi-input/multi-output send: `wallet_create_transaction_selected()` in
  `contexts/wallet/modules/wallet/include/wallet/wallet.h`, reached through the typed
  `vault intent plan` → `vault intent commit` lifecycle in
  `contexts/wallet/controllers/src/vault_intent_controller.c`. That path binds exact
  outputs, inputs, fee, wallet identity, genesis, tip, custody snapshot and
  expiry before broadcast. The legacy `sendmany` RPC remains a guarded
  compatibility surface, not the recommended developer API.
- P2SH HTLC fund + redeem: `core/modules/script/include/script/htlc.h`'s builders are already
  production code (this example calls the same functions the node calls).
  Swap state lives in `engine/controllers/src/swap_controller.c`
  (`swap_initiate`, `swap_participate`); the typed `vault.swap.redeem` and `vault.swap.refund` routes provide
  plan/commit access to the node settlement RPCs. Inspect their current
  schemas and authorization; the simulator example does not prove a live
  funded settlement.

## Notes for the integrator

This example does not exercise the HTLC refund path or same-batch chained-spend
rejection. See `tests/harness/src/test_simnet_txkit.c` and
[transaction coverage](../quality/SIMULATOR_TXNS.md).
