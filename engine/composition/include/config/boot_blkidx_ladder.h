/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * PURPOSE: Table-driven block-index load ladder for boot (engine/composition/src/boot.c
 * app_init). The ordered rungs are projection rebuild, verified snapshot,
 * flat file, sqlite cache, kill-9 projection rebuild, flat-union taint check,
 * blocks-table hydrate and LevelDB. Snapshot refusal leaves the older fallbacks
 * unchanged. Post-load structural repair lives beside the ladder. The
 * flat_union_tainted guard and per-rung counters are first-class context and
 * diagnostic state (see CLAUDE.md "Adding state introspection"). */
#ifndef CONFIG_BOOT_BLKIDX_LADDER_H
#define CONFIG_BOOT_BLKIDX_LADDER_H

#include <stdbool.h>
#include <stdint.h>

struct app_context;
struct main_state;
struct node_db;
struct chain_params;
struct block_tree_db;
struct json_value;

/* Shared mutable context threaded through every rung. The pointers are the
 * boot globals (static in boot.c, passed in by the caller); the three bool
 * fields carry the exact cross-rung state the original inline if/else ladder
 * kept in function locals:
 *   rebuilt_from_log   — the projection-as-authority path won; every later
 *                        rung is suppressed and the caller reads this back.
 *   loaded             — a rung populated the map; gates fall-through.
 *   flat_union_tainted — the loaded flat file is a corrupt union; the LevelDB
 *                        rung's mid-boot flat re-save is suppressed so the
 *                        poison record is not laundered into the next flat
 *                        generation (the shutdown save persists the healed
 *                        map instead). */
struct boot_blkidx_load_ctx {
    struct app_context        *ctx;
    struct main_state         *st;
    struct node_db            *ndb;
    const struct chain_params *params;
    struct block_tree_db      *block_tree;
    bool                       block_tree_open;

    bool rebuilt_from_log;
    bool loaded;
    bool flat_union_tainted;
    bool genesis_failed;
};

/* Run the block-index load ladder: iterate the const rung table in order,
 * firing each applicable rung's load (+ optional post) exactly as the prior
 * inline if/else chain did, and bumping that rung's fire counter. All context
 * mutation happens through `c`; the caller reads back c->rebuilt_from_log. */
void boot_blkidx_run_ladder(struct boot_blkidx_load_ctx *c);

/* The timed post-ladder steps (projection top-up, node.db top-up, nChainTx
 * propagation) plus a load_rest mark; t_load is the phase start clock. Returns
 * false when an allocation failure makes the loaded index unsafe to use. */
bool boot_blkidx_run_topups(struct boot_blkidx_load_ctx *c,
                            bool rebuilt_from_log, int64_t t_load);

/* Repair loaded heights and parent links, committing durable cursors only on success. */
bool boot_blkidx_repair_block_index(struct app_context *ctx, struct main_state *ms,
                                    struct node_db *ndb, const char *body_datadir,
                                    int *index_repaired_out);

/* dump_state entry: per-rung fire counters + last-run outcome flags. */
bool boot_blkidx_rungs_dump_state_json(struct json_value *out, const char *key);

#ifdef ZCL_TESTING
/* The flat rung alone, so a fixture can prove sidecar publish without the
 * later hydrate and LevelDB rungs. */
bool boot_test_rung_flat_load(struct boot_blkidx_load_ctx *c);
#endif

#endif /* CONFIG_BOOT_BLKIDX_LADDER_H */
