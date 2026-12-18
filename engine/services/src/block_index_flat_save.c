/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Atomic embedded-SHA3 block-index flat save and verified identity cache. */
// one-result-type-ok:flat-identity-cache-lookup

#include "services/block_index_loader.h"
#include "block_index_flat_internal.h"
#include "services/block_index_flat_anchor.h"
#include "services/block_index_integrity.h"
#include "validation/main_state.h"
#include "chain/chain.h"
#include "crypto/sha3.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct block_index_flat_identity g_identity;
static char g_identity_datadir[1024];
static bool g_identity_valid;

void block_index_flat_identity_forget(void)
{
    memset(&g_identity, 0, sizeof(g_identity));
    g_identity_datadir[0] = '\0';
    g_identity_valid = false;
}

void block_index_flat_identity_remember(
    const char *datadir, const struct block_index_flat_identity *identity)
{
    if (!datadir || !identity || snprintf(g_identity_datadir,
            sizeof(g_identity_datadir), "%s", datadir) >=
            (int)sizeof(g_identity_datadir)) {
        block_index_flat_identity_forget();
        return;
    }
    g_identity = *identity;
    g_identity_valid = true;
}

bool block_index_flat_verified_identity(
    const char *datadir, struct block_index_flat_identity *out)
{
    if (!datadir || !out || !g_identity_valid ||
        strcmp(datadir, g_identity_datadir) != 0)
        return false;
    *out = g_identity;
    return true;
}

struct emit_ctx {
    struct main_state *ms; struct block_index **sorted; size_t count;
    struct block_index_flat_identity identity;
};

void block_index_flat_encode_row(const struct block_index *src,
                                  struct block_index_flat *out)
{
    memset(out, 0, sizeof(*out));
    if (src->phashBlock) memcpy(out->hash, src->phashBlock->data, 32);
    if (src->pprev && src->pprev->phashBlock)
        memcpy(out->prev_hash, src->pprev->phashBlock->data, 32);
    out->height = src->nHeight; out->n_bits = src->nBits;
    out->n_time = src->nTime; out->n_version = src->nVersion;
    out->n_status = src->nStatus; out->n_file = src->nFile;
    out->n_data_pos = src->nDataPos; out->n_undo_pos = src->nUndoPos;
    out->n_tx = src->nTx; out->n_chain_tx = src->nChainTx;
    memcpy(out->chain_work, src->nChainWork.pn, 32);
    out->n_cached_branch_id = (uint32_t)src->nCachedBranchId;
    memcpy(out->sapling_root, src->hashFinalSaplingRoot.data, 32);
}

#define BIF_EMIT_CHUNK_ROWS 8192u

static bool emit_payload_rows(FILE *file, struct sha3_256_ctx *sha3,
                              struct block_index *const *sorted, size_t count,
                              uint64_t *bytes_io)
{
    size_t cap = count < BIF_EMIT_CHUNK_ROWS ? count : BIF_EMIT_CHUNK_ROWS;
    struct block_index_flat stack_row;
    struct block_index_flat *buf = NULL;
    if (cap > 1)
        buf = zcl_malloc(cap * sizeof(*buf), "block_index emit chunk");
    if (!buf) {
        buf = &stack_row;
        cap = 1;
    }
    for (size_t i = 0; i < count; i += cap) {
        size_t cnt = count - i < cap ? count - i : cap;
        for (size_t j = 0; j < cnt; j++)
            block_index_flat_encode_row(sorted[i + j], &buf[j]);
        if (fwrite(buf, sizeof(*buf), cnt, file) != cnt) { // disk-io-lock: private-fd
            int saved_err = errno;
            if (buf != &stack_row) free(buf);
            LOG_FAIL("block_index_flat", "Could not save block index entry %zu: %s. Check free disk space and data folder write permissions.",
                     i, strerror(saved_err));
        }
        sha3_256_write(sha3, (const uint8_t *)buf, cnt * sizeof(*buf));
        *bytes_io += (uint64_t)cnt * sizeof(*buf);
    }
    if (buf != &stack_row) free(buf);
    return true;
}

static bool emit_payload(FILE *file, void *user, uint64_t *size_out,
                         uint8_t sha3_out[32])
{
    struct emit_ctx *ctx = user;
    struct sha3_256_ctx sha3;
    sha3_256_init(&sha3);
    uint32_t magic = 0x5A434C49, count = (uint32_t)ctx->count;
    if (fwrite(&magic, 4, 1, file) != 1 || // disk-io-lock: private-fd
        fwrite(&count, 4, 1, file) != 1)
        LOG_FAIL("block_index_flat", "Could not save the block index file header. Check free disk space and data folder write permissions.");
    sha3_256_write(&sha3, (const uint8_t *)&magic, 4);
    sha3_256_write(&sha3, (const uint8_t *)&count, 4);
    uint64_t bytes = 8;
    if (!emit_payload_rows(file, &sha3, ctx->sorted, ctx->count, &bytes))
        return false; // raw-return-ok:emit_payload_rows logged above
    uint8_t anchor[BIFA_TRAILER_MAX]; size_t anchor_len = 0;
    struct zcl_result ar = block_index_flat_anchor_encode(
        ctx->ms, ctx->sorted, ctx->count, anchor, sizeof(anchor), &anchor_len);
    if (!ar.ok) return false;
    if (anchor_len && fwrite(anchor, anchor_len, 1, file) != 1)
        LOG_FAIL("block_index_flat", "Could not save the block index verification record. Check free disk space and data folder write permissions.");
    if (anchor_len) sha3_256_write(&sha3, anchor, anchor_len);
    bytes += anchor_len;
    sha3_256_finalize(&sha3, sha3_out);
    *size_out = bytes;
    memcpy(ctx->identity.payload_sha3, sha3_out, 32);
    ctx->identity.payload_size = bytes; ctx->identity.row_count = ctx->count;
    return true;
}

static const char *g_last_path = "none";
static uint64_t g_last_bytes;

bool block_index_flat_last_save_stats(const char **path, uint64_t *bytes)
{
    if (!path || !bytes) return false;
    *path = g_last_path; *bytes = g_last_bytes;
    return true;
}

/* Incremental in-place save first (see block_index_flat_inplace.c); the full
 * atomic tmp+rename rewrite is the fallback and the reference encoding. */
static struct zcl_result flat_save_publish(
    const char *datadir, struct main_state *ms, struct emit_ctx *ctx)
{
    uint64_t rewritten = 0;
    enum bif_inplace v = block_index_flat_save_inplace(
        datadir, ms, ctx->sorted, ctx->count, &ctx->identity, &rewritten);
    if (v == BIF_INPLACE_DONE) {
        g_last_path = "incremental"; g_last_bytes = rewritten;
        return ZCL_OK;
    }
    if (v == BIF_INPLACE_CRASHED)
        return ZCL_ERR(-10, "block index flat write: simulated crash");
    struct zcl_result r = bii_write_embedded(datadir, emit_payload, ctx);
    g_last_path = "full";
    g_last_bytes = ctx->identity.payload_size + 48u;
    return r;
}

struct zcl_result block_index_flat_write_identity(
    const char *datadir, struct main_state *ms,
    struct block_index_flat_identity *out)
{
    if (!datadir || !datadir[0] || !ms)
        return ZCL_ERR(-1, "block index flat write: invalid datadir/state");
    struct block_index **sorted = NULL;
    size_t n = 0;
    if (!block_map_snapshot_indices(&ms->map_block_index, &sorted, &n))
        return ZCL_ERR(-2, "block index flat write: snapshot failed");
    if (n > 1)
        block_index_sort_forward_pass_input(sorted, n);
    int64_t started = (int64_t)platform_time_wall_time_t();
    struct emit_ctx ctx = { .ms = ms, .sorted = sorted, .count = n };
    struct zcl_result written = flat_save_publish(datadir, ms, &ctx);
    free(sorted);
    if (!written.ok)
        return written;
    block_index_flat_identity_remember(datadir, &ctx.identity);
    /* Only a caller that takes the identity can bind this save, so any other
     * caller drops the changed-hash list instead of holding it for the run. */
    if (out) *out = ctx.identity;
    else block_index_flat_delta_forget();
    LOG_INFO("block_index_flat", "Block index flat file: %zu entries, "
             "%zuMB (%llds) path=%s", n, n * sizeof(struct block_index_flat) /
             (1024 * 1024), (long long)((int64_t)platform_time_wall_time_t() - started), g_last_path);
    return ZCL_OK;
}
