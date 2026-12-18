/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Private block-index flat wire shape shared by its reader and writer. */

#ifndef ZCL_SERVICES_BLOCK_INDEX_FLAT_INTERNAL_H
#define ZCL_SERVICES_BLOCK_INDEX_FLAT_INTERNAL_H

#include "services/block_index_loader.h"

/* Final on-disk row format: height-sorted, packed, and covered by the
 * surrounding embedded SHA3 envelope. A single definition prevents reader /
 * writer layout drift; sizeof(struct block_index_flat) remains the canonical
 * payload-size term. */
struct __attribute__((packed)) block_index_flat {
    uint8_t hash[32];
    uint8_t prev_hash[32];
    int32_t height;
    uint32_t n_bits;
    uint32_t n_time;
    int32_t n_version;
    uint32_t n_status;
    int32_t n_file;
    uint32_t n_data_pos;
    uint32_t n_undo_pos;
    uint32_t n_tx;
    uint32_t n_chain_tx;
    uint8_t chain_work[32];
    uint32_t n_cached_branch_id;
    uint8_t sapling_root[32];
};

enum bif_inplace {
    BIF_INPLACE_DONE, BIF_INPLACE_DECLINED, BIF_INPLACE_FAILED,
    BIF_INPLACE_CRASHED /* ZCL_TESTING fault hook: leave the file as is */
};
struct block_index;
struct block_index_flat;
void block_index_flat_encode_row(const struct block_index *src,
                                 struct block_index_flat *out);
enum bif_inplace block_index_flat_save_inplace(
    const char *datadir, struct main_state *ms, struct block_index **sorted,
    size_t n, struct block_index_flat_identity *ident, uint64_t *rewritten);
#ifdef ZCL_TESTING
extern int g_block_index_flat_inplace_fault;
#endif

/* What the most recent in-place save changed: the proven file it replaced
 * (`base`) and every row hash at a position where the two differ, old and
 * new. Only a save that returns its identity and diffed against a file this
 * process fully hashed keeps one; every save replaces it. The hash list stays
 * owned here. */
struct block_index_flat_delta {
    struct block_index_flat_identity base;
    const uint8_t (*hashes)[32];
    size_t nhashes;
};
bool block_index_flat_delta_for(const struct block_index_flat_identity *saved,
                                struct block_index_flat_delta *out);
void block_index_flat_delta_forget(void);

void block_index_flat_identity_remember(
    const char *datadir, const struct block_index_flat_identity *identity);
void block_index_flat_identity_forget(void);

/* Canonical file-backed arena registered for the owning main_state.
 * False when ms is not that owner. */
bool bil_flat_arena_for_reclaim(const struct main_state *ms, void **base,
                                size_t *bytes);
bool bil_flat_arena_has_owner(void);
/* Register a resumed canonical file-backed arena without running
 * block_index_flat_cold_span_build(). */
void bil_flat_arena_register_resumed(struct main_state *ms,
                                     struct block_index *arena, size_t bytes);
#ifdef ZCL_TESTING
bool bil_flat_arena_detach_for_test(const struct main_state *ms,
                                    void **base_out, size_t *bytes_out);
#endif

/* Cold-span restore helper for verified arena resume (no cold-prefix scan). */
size_t block_index_flat_cold_window_bytes(void);
bool block_index_flat_cold_span_restore(
    struct main_state *ms, struct block_index *arena, size_t cold_count,
    int max_height, const uint32_t *exc_indices, size_t n_exceptions,
    bool cold_nbits_clean, bool cold_ntx_clean, bool has_scan_summary,
    const struct block_index_cold_scan_summary *summary);

/* Attempt verified arena resume. Returns true on full verified hit; false on
 * any miss (leaves ms->map_block_index untouched and sidecar removed). */
bool block_index_arena_try_resume(
    const char *datadir, struct main_state *ms,
    const struct block_index_arena_expectation *expected);

/* Counters shared with block_index_arena_resume.c. */
void bil_flat_note_absorb_call(void);
void bil_flat_note_forward_pass_call(void);
void bil_flat_note_cold_span_build_call(void);

/* A successful cold-prefix age just dropped the pages. Hold refault
 * reclaim off so the same tick does not advise twice. */
void bil_flat_reclaim_note_aged(int64_t now_ms);
void bil_flat_reclaim_clock_reset(void);
struct zcl_result block_index_flat_write_identity(
    const char *datadir, struct main_state *ms,
    struct block_index_flat_identity *out);

#endif /* ZCL_SERVICES_BLOCK_INDEX_FLAT_INTERNAL_H */
