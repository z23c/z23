/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * bg_validation_authority — publish a completed background validation walk
 * into the durable Chain Evidence Controller without allowing a partial walk,
 * missing undo coverage, or a moving coins frontier to become “fully
 * validated”. */

#ifndef ZCL_BG_VALIDATION_AUTHORITY_H
#define ZCL_BG_VALIDATION_AUTHORITY_H

#include "base/result.h"

#include <stdbool.h>
#include <stdint.h>

struct bg_validation_service;
struct block_index;

/* Pure fail-closed predicate shared by production and the KAT. */
bool bg_validation_authority_claim_is_complete(
    int verified_height, int chain_height, int coins_height,
    int64_t script_skips, bool coverage_complete);

/* The part of that claim a cheap status read can actually check: the same
 * predicate with the coins-frontier equality satisfied by construction,
 * because deriving the frontier costs the process lock and a full scan.
 * A false is therefore a DEFINITE incompleteness (short walk, or a tx left
 * unverified for want of undo); a true means only that nothing visible
 * without that scan is missing — bg_validation_authority_publish remains
 * the only thing that may call a chain fully validated. */
bool bg_validation_authority_walk_is_complete(
    int verified_height, int chain_height, int64_t script_skips,
    bool coverage_complete);

/* True only when the sole thing keeping a complete walk from publishing is
 * that the live tip moved past the verified height: coverage complete, no
 * script skips, a started walk, and verified strictly below the tip. The
 * caller must verify the missing blocks with the walk's own block step
 * before publishing; a false here means the existing refusal stands. */
bool bg_validation_authority_catchup_wanted(
    int verified_height, int chain_height, int64_t script_skips,
    bool coverage_complete);

/* Recompute the authoritative coins SHA3 and bind a complete walk to CEC.
 * `external_seeded` selects the assisted-snapshot evidence preflight; false
 * requires a genuine no-snapshot genesis-history campaign. A non-ok result
 * raises bg_validation.full_history_unproven with the exact missing proof,
 * except BG_VALIDATION_AUTHORITY_CHECKPOINT_CHECKED and _CHECKING (below),
 * which raise nothing and page nobody. */
struct zcl_result bg_validation_authority_publish(
    struct bg_validation_service *svc, bool external_seeded,
    bool coverage_complete);

/* Record the block the walk just booked as verified at `height` (call it
 * immediately before storing progress.verified_height). The publisher binds
 * the active tip to this exact hash; a height alone cannot tell a same-height
 * reorg apart. */
void bg_validation_note_verified_tip(struct bg_validation_service *svc,
                                     int height,
                                     const struct block_index *pindex);

/* Copy the last noted verified tip; false when none was noted or a note raced
 * the copy. */
bool bg_validation_verified_tip(const struct bg_validation_service *svc,
                                int *height, uint8_t hash[32]);

struct block;
/* A private v6 block requires contextual coverage not yet available. */
bool bg_validation_private_v6_unavailable(const struct bg_validation_service *svc, const struct block *blk);

/* Internal private-genesis witness operations; a false result refuses reuse. */
bool bg_validation_private_profile(const struct bg_validation_service *svc);
bool bg_validation_restore_private_witness(struct bg_validation_service *svc,
                                           int cursor, int *height);
bool bg_validation_private_lineage(struct bg_validation_service *svc, int height,
                                    const struct block_index *block);
void bg_validation_save_private_witness(struct bg_validation_service *svc,
                                        int height, int64_t skips);

/* The non-publishing result code of bg_validation_authority_publish for a
 * node installed from a checkpoint compiled into this binary
 * (sovereignty_checkpoint_install_locked holds, no snapshot evidence) whose
 * walk checked every block from the checkpoint to the active tip. It is not
 * full-history authority: ok stays false so callers keep re-running the
 * publisher, CEC state and origin are untouched, and no operator is paged.
 * The predicate is re-evaluated on every pass; once it fails the ordinary
 * refusal and page return. */
enum { BG_VALIDATION_AUTHORITY_CHECKPOINT_CHECKED = 2 };

/* The same node while its walk is PAUSED on a coverage gap (no script
 * skips): the check is still running. Typed like CHECKED (ok false, CEC
 * untouched, no page), but it claims no checked range and withdraws any
 * earlier CHECKED outcome. A completed walk short of a moved tip and a
 * FAILED walk still refuse and page. */
enum { BG_VALIDATION_AUTHORITY_CHECKPOINT_CHECKING = 3 };

/* The typed outcome that code reports: blocks first_height..tip_height (the
 * checkpoint at checkpoint_height is the compiled commitment) were checked,
 * ending at the active tip whose hash is tip_hash. */
struct bg_validation_checkpoint_check {
    int32_t checkpoint_height;
    int32_t first_height;
    int32_t tip_height;
    uint8_t tip_hash[32];
};

/* The checkpoint-install predicate (sovereignty_checkpoint_install_locked),
 * supplied by the composition root because services may not include
 * controllers (lint gate #49). Called with progress_store_tx_lock held.
 * Unset (NULL) means no checkpoint path: every pass refuses and pages as
 * before. */
struct sqlite3;
typedef bool (*bg_validation_checkpoint_probe_fn)(struct sqlite3 *pdb,
                                                  int32_t *checkpoint_height);
void bg_validation_authority_set_checkpoint_probe(
    bg_validation_checkpoint_probe_fn fn);

/* Copy the last pass's checkpoint outcome; false when the last pass did not
 * produce one (or a pass raced the copy). */
bool bg_validation_checkpoint_check_get(
    const struct bg_validation_service *svc,
    struct bg_validation_checkpoint_check *out);

#ifdef ZCL_TESTING
typedef void (*bg_validation_authority_test_hook_fn)(void);
/* Runs in the genesis publish after the evidence is judged ready and before
 * the tip-bound mark: the window a same-height reorg must not slip through. */
void bg_validation_authority_test_set_before_mark_hook(
    bg_validation_authority_test_hook_fn fn);
#endif

#endif /* ZCL_BG_VALIDATION_AUTHORITY_H */
