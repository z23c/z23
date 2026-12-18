# zcapsule

A caller-owned C23 tournament and in-memory rollback ledger. Apache-2.0.
The library uses no heap and has no external dependencies.

## API

1. Set a permanent `struct zcap_contract`. Enable both requirement flags
   for independent audit and zero candidate allocations. Family IDs are
   canonical, case-sensitive, nonempty strings of at most 31 bytes.
   Use the same 64-bit digest convention for expected and observed tests
   (FNV-1a-64 or an agreed SHA3 prefix).
2. Call `zcap_admit_candidate` for each measured candidate. Supply positive
   line and complexity counts and a nonzero root. The caller verifies the
   underlying measurements, identities and content. Keep admitted entries
   intact. The library compares evidence and does not execute candidates.
3. Pass 1 to 16 admitted entries for the same contract to
   `zcap_select_winner`. Lower runtime, binary size, lines and unsigned
   root bytes win in that order. Exact ties keep the earliest index.
   GC marks apply to entries. Retain any content still referenced by
   a winner or ledger.
4. Initialize one `struct zcap_ledger ledger = {0};` per contract.
   Promote a winner with `zcap_ledger_promote`. Use `zcap_ledger_active`
   for a snapshot and `zcap_ledger_rollback` to pop the current generation.
   The ring retains the active root and up to 15 predecessors. Generation
   numbers never repeat after rollback. A C23 atomic spin lock serializes
   constant-time operations. Waiting under contention is unbounded.
   Never copy a live ledger or access its fields concurrently.

Functions return false on failure, clear separate output storage when
provided and leave the ledger and entry array unchanged. Check the return
value before using an index. Inputs must remain stable during a call.

## Build and test

```sh
cc -std=c23 -Iinclude src/zcapsule.c tests/test_zcapsule.c -o test_zcapsule
./test_zcapsule
cc -std=c23 -Iinclude src/zcapsule.c app/main.c -o demo
./demo
```

The example races Sol, Kimi, GLM and Grok, promotes GLM over Sol and
restores Sol. Both programs hash the 32 winning root bytes with FNV-1a-64.
The expected result is `11dac35ef0813626`.
