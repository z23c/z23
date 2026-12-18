/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * In-place incremental save of the block-index flat file: only the rows that
 * changed since the previous save are rewritten, the payload is synced
 * BEFORE the 48-byte embedded header, and the result is byte-identical to the
 * full atomic rewrite of the same in-memory index. The diff also records the
 * row hashes at changed positions, which lets the shutdown bind prove only
 * those rows. */
// one-result-type-ok:flat-inplace-internal-bool-helpers
// supervisor-ok:bounded-save-hasher — one SHA3 thread per save, closed and joined before the save returns; no resident service

#include "block_index_flat_internal.h"
#include "services/block_index_flat_anchor.h"
#include "services/block_index_integrity.h"
#include "storage/sha3_sidecar_io.h"
#include "chain/chain.h"
#include "crypto/sha3.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/thread_registry.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* What the last in-place save changed, kept for the shutdown bind. */
static struct {
    bool valid;
    struct block_index_flat_identity base, saved;
    uint8_t (*hashes)[32];
    size_t nhashes;
} g_delta;

void block_index_flat_delta_forget(void)
{
    free(g_delta.hashes);
    memset(&g_delta, 0, sizeof(g_delta));
}

bool block_index_flat_delta_for(const struct block_index_flat_identity *saved,
                                struct block_index_flat_delta *out)
{
    if (!saved || !out || !g_delta.valid ||
        memcmp(g_delta.saved.payload_sha3, saved->payload_sha3, 32) != 0 ||
        g_delta.saved.payload_size != saved->payload_size ||
        g_delta.saved.row_count != saved->row_count)
        return false;
    out->base = g_delta.base;
    out->hashes = (const uint8_t (*)[32])g_delta.hashes;
    out->nhashes = g_delta.nhashes;
    return true;
}

#ifndef _WIN32
#include "platform/file_advice.h"
#include "platform/file_sync.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define BFI_ROW sizeof(struct block_index_flat)
#define BFI_HDR SSIO_EMBEDDED_HEADER_BYTES
#define BFI_PREFIX 8u
#define BFI_CHUNK_ROWS 8192u
#define BFI_INIT_RUNS_CAP 64u

#ifdef ZCL_TESTING
int g_block_index_flat_inplace_fault;
#endif

struct bfi_run { uint64_t first; uint64_t rows; };

struct bfi {
    int fd;
    struct block_index **sorted;
    size_t n;
    uint64_t old_size;
    struct bfi_run *runs;
    size_t nruns, cap_runs;
    uint64_t changed;
    uint8_t prefix[BFI_PREFIX];
    uint8_t old_prefix[BFI_PREFIX];
    uint32_t old_count;      /* rows in the file being replaced */
    uint8_t anchor[BIFA_TRAILER_MAX];
    size_t anchor_len;
    uint8_t *enc;
    uint8_t *enc2;           /* second pass-1 buffer for the hasher */
    uint8_t *old;
    uint64_t written;
    bool crashed;
    struct sha3_256_ctx sha3;
    struct sha3_256_ctx diff_sha3;
    struct ssio_sidecar_header old_hdr;
    uint8_t (*hashes)[32];   /* row hashes at changed positions, old and new */
    size_t nhashes, cap_hashes;
    bool hashes_lost;        /* an allocation failed: no delta */
};

static void bfi_note_hash(struct bfi *b, const uint8_t *hash)
{
    if (b->hashes_lost) return;
    if (b->nhashes == b->cap_hashes) {
        size_t cap = b->cap_hashes ? b->cap_hashes * 2 : 1024;
        uint8_t (*grown)[32] = zcl_realloc(b->hashes, cap * sizeof(*grown),
                                           "bfi delta hashes");
        if (!grown) { b->hashes_lost = true; return; }
        b->hashes = grown;
        b->cap_hashes = cap;
    }
    memcpy(b->hashes[b->nhashes++], hash, 32);
}

static bool bfi_pread_full(int fd, void *buf, size_t len, uint64_t off,
                           size_t *got)
{
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, (uint8_t *)buf + done, len - done,
                          (off_t)(off + done));
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return false;
        if (r == 0) break;
        done += (size_t)r;
    }
    *got = done;
    return true;
}

static bool bfi_pwrite_full(struct bfi *b, const void *buf, size_t len,
                            uint64_t off)
{
    size_t done = 0;
    while (done < len) {
        ssize_t w = pwrite(b->fd, (const uint8_t *)buf + done, len - done,
                           (off_t)(off + done));
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        done += (size_t)w;
    }
    b->written += len;
    return true;
}

/* The old header must be an intact embedded header of this magic/version
 * whose declared size matches the file; the payload prefix must carry the
 * flat magic and a row count whose rows (at the CURRENT row size) leave at
 * most one anchor trailer. Anything else is a full rewrite. */
static bool bfi_old_shape_ok(struct bfi *b)
{
    struct ssio_sidecar_header h;
    size_t got = 0;
    if (b->old_size < BFI_HDR + BFI_PREFIX ||
        !bfi_pread_full(b->fd, &h, sizeof(h), 0, &got) || got != sizeof(h))
        return false;
    if (memcmp(h.magic, BII_EMBEDDED_MAGIC, 4) != 0 ||
        h.version != BII_EMBEDDED_VERSION ||
        h.body_size != b->old_size - BFI_HDR)
        return false;
    b->old_hdr = h;
    uint32_t magic, count;
    if (!bfi_pread_full(b->fd, b->old_prefix, BFI_PREFIX, BFI_HDR, &got) ||
        got != BFI_PREFIX)
        return false;
    memcpy(&magic, b->old_prefix, 4);
    memcpy(&count, b->old_prefix + 4, 4);
    b->old_count = count;
    if (magic != 0x5A434C49 || h.body_size < BFI_PREFIX + (uint64_t)count * BFI_ROW)
        return false;
    return h.body_size - BFI_PREFIX - (uint64_t)count * BFI_ROW <=
           BIFA_TRAILER_MAX;
}

/* Encode rows [first, first+cnt) directly into enc. */
static void bfi_encode_rows(const struct bfi *b, uint8_t *enc, uint64_t first,
                            size_t cnt)
{
    struct block_index_flat *rows = (struct block_index_flat *)enc;
    for (size_t j = 0; j < cnt; j++)
        block_index_flat_encode_row(b->sorted[first + j], &rows[j]);
}

static bool bfi_grow_runs(struct bfi *b)
{
    size_t max_runs = b->n / 4 + 1;
    size_t cap = b->cap_runs ? b->cap_runs * 2 : BFI_INIT_RUNS_CAP;
    if (cap > max_runs)
        cap = max_runs;
    if (cap <= b->cap_runs)
        return false;
    struct bfi_run *grown = zcl_realloc(b->runs, cap * sizeof(*grown),
                                        "bfi runs");
    if (!grown)
        return false;
    b->runs = grown;
    b->cap_runs = cap;
    return true;
}

static bool bfi_note_row(struct bfi *b, uint64_t row)
{
    if (b->changed >= b->n / 4)
        return false;
    if (b->nruns && b->runs[b->nruns - 1].first +
                    b->runs[b->nruns - 1].rows == row) {
        b->runs[b->nruns - 1].rows++;
    } else {
        if (b->nruns == b->cap_runs && !bfi_grow_runs(b))
            return false;
        b->runs[b->nruns].first = row;
        b->runs[b->nruns].rows = 1;
        b->nruns++;
    }
    b->changed++;
    return true;
}

/* Pass 1 over one chunk: encode into `enc` and diff against the file. */
static bool bfi_scan_chunk(struct bfi *b, uint8_t *enc, uint64_t first,
                           size_t cnt)
{
    bfi_encode_rows(b, enc, first, cnt);
    uint64_t off = BFI_HDR + BFI_PREFIX + first * BFI_ROW;
    size_t chunk_bytes = cnt * BFI_ROW;
    size_t got = 0;
    if (off < b->old_size && !bfi_pread_full(b->fd, b->old, chunk_bytes,
                                             off, &got))
        return false;
    if (got == chunk_bytes && memcmp(enc, b->old, chunk_bytes) == 0)
        return true;
    for (size_t j = 0; j < cnt; j++) {
        bool same = (j + 1) * BFI_ROW <= got &&
            memcmp(enc + j * BFI_ROW, b->old + j * BFI_ROW, BFI_ROW) == 0;
        if (same) continue;
        sha3_256_write(&b->diff_sha3, enc + j * BFI_ROW, BFI_ROW);
        if (!bfi_note_row(b, first + j)) return false;
        /* A row's hash is its first 32 bytes. */
        bfi_note_hash(b, enc + j * BFI_ROW);
        if (first + j < b->old_count && (j + 1) * BFI_ROW <= got)
            bfi_note_hash(b, b->old + j * BFI_ROW);
    }
    return true;
}

/* The payload digest is one sequential SHA3 stream, the largest cost of the
 * save. A second thread absorbs chunk i while the caller encodes and diffs
 * chunk i+1 into the other buffer; the digest is the same bytes in the same
 * order, so it equals the single-threaded one. */
struct bfi_hasher {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    struct sha3_256_ctx *sha3;
    uint8_t *buf[2];
    size_t len[2];
    uint64_t produced, consumed;
    bool closed;
};

static void *bfi_hasher_main(void *arg)
{
    struct bfi_hasher *h = arg;
    pthread_mutex_lock(&h->mu);
    for (;;) {
        while (h->consumed == h->produced && !h->closed)
            pthread_cond_wait(&h->cv, &h->mu);
        if (h->consumed == h->produced)
            break; /* closed and drained */
        unsigned slot = (unsigned)(h->consumed % 2u);
        pthread_mutex_unlock(&h->mu);
        sha3_256_write(h->sha3, h->buf[slot], h->len[slot]);
        pthread_mutex_lock(&h->mu);
        h->consumed++;
        pthread_cond_broadcast(&h->cv);
    }
    pthread_mutex_unlock(&h->mu);
    return NULL;
}

/* The buffer chunk `i` may be encoded into, once the hasher has released
 * the chunk that last used it. */
static uint8_t *bfi_hasher_slot(struct bfi_hasher *h, uint64_t i)
{
    pthread_mutex_lock(&h->mu);
    while (i - h->consumed >= 2u)
        pthread_cond_wait(&h->cv, &h->mu);
    pthread_mutex_unlock(&h->mu);
    return h->buf[i % 2u];
}

static void bfi_hasher_push(struct bfi_hasher *h, uint64_t i, size_t len)
{
    pthread_mutex_lock(&h->mu);
    h->len[i % 2u] = len;
    h->produced = i + 1;
    pthread_cond_broadcast(&h->cv);
    pthread_mutex_unlock(&h->mu);
}

static void bfi_hasher_close(struct bfi_hasher *h)
{
    pthread_mutex_lock(&h->mu);
    h->closed = true;
    pthread_cond_broadcast(&h->cv);
    pthread_mutex_unlock(&h->mu);
}

static bool bfi_scan_rows_with(struct bfi *b, struct bfi_hasher *h)
{
    uint64_t chunk = 0;
    for (uint64_t i = 0; i < b->n; i += BFI_CHUNK_ROWS, chunk++) {
        size_t cnt = b->n - i < BFI_CHUNK_ROWS ? (size_t)(b->n - i)
                                               : BFI_CHUNK_ROWS;
        uint8_t *enc = bfi_hasher_slot(h, chunk);
        if (!bfi_scan_chunk(b, enc, i, cnt)) return false;
        bfi_hasher_push(h, chunk, cnt * BFI_ROW);
    }
    return true;
}

static bool bfi_scan_rows_inline(struct bfi *b)
{
    for (uint64_t i = 0; i < b->n; i += BFI_CHUNK_ROWS) {
        size_t cnt = b->n - i < BFI_CHUNK_ROWS ? (size_t)(b->n - i)
                                               : BFI_CHUNK_ROWS;
        if (!bfi_scan_chunk(b, b->enc, i, cnt)) return false;
        sha3_256_write(&b->sha3, b->enc, cnt * BFI_ROW);
    }
    return true;
}

static bool bfi_scan_rows(struct bfi *b)
{
    struct bfi_hasher h = { .sha3 = &b->sha3, .buf = { b->enc, b->enc2 } };
    pthread_t tid;
    pthread_mutex_init(&h.mu, NULL);
    pthread_cond_init(&h.cv, NULL);
    // thread-supervision-ok: one bounded hasher, closed and joined below
    bool threaded = thread_registry_spawn("bfi-sha3", bfi_hasher_main, &h,
                                          &tid) == 0;
    bool ok = threaded ? bfi_scan_rows_with(b, &h) : bfi_scan_rows_inline(b);
    if (threaded) {
        bfi_hasher_close(&h);
        pthread_join(tid, NULL);
    }
    pthread_cond_destroy(&h.cv);
    pthread_mutex_destroy(&h.mu);
    return ok;
}

static bool bfi_scan(struct bfi *b, struct main_state *ms,
                     uint8_t sha3_out[32], uint64_t *size_out)
{
    uint32_t magic = 0x5A434C49, count = (uint32_t)b->n;
    memcpy(b->prefix, &magic, 4);
    memcpy(b->prefix + 4, &count, 4);
    sha3_256_init(&b->sha3);
    sha3_256_init(&b->diff_sha3);
    sha3_256_write(&b->sha3, b->prefix, BFI_PREFIX);
    if (!bfi_scan_rows(b)) return false;
    if (!block_index_flat_anchor_encode(ms, b->sorted, b->n, b->anchor,
                                        sizeof(b->anchor), &b->anchor_len).ok)
        return false;
    sha3_256_write(&b->sha3, b->anchor, b->anchor_len);
    sha3_256_finalize(&b->sha3, sha3_out);
    *size_out = BFI_PREFIX + (uint64_t)b->n * BFI_ROW + b->anchor_len;
    return true;
}

/* Pass 2: write the changed runs, re-encoding them and re-checking that the
 * bytes are the ones pass 1 hashed (a concurrent mutation aborts to the
 * full rewrite instead of publishing a digest over different bytes). */
static bool bfi_write_runs(struct bfi *b)
{
    struct sha3_256_ctx again;
    sha3_256_init(&again);
    for (size_t r = 0; r < b->nruns; r++) {
        for (uint64_t k = 0; k < b->runs[r].rows; k += BFI_CHUNK_ROWS) {
            uint64_t left = b->runs[r].rows - k;
            size_t cnt = left < BFI_CHUNK_ROWS ? (size_t)left : BFI_CHUNK_ROWS;
            uint64_t first = b->runs[r].first + k;
            bfi_encode_rows(b, b->enc, first, cnt);
            sha3_256_write(&again, b->enc, cnt * BFI_ROW);
            if (!bfi_pwrite_full(b, b->enc, cnt * BFI_ROW,
                                 BFI_HDR + BFI_PREFIX + first * BFI_ROW))
                return false;
        }
    }
    uint8_t a[32], d[32];
    sha3_256_finalize(&again, a);
    sha3_256_finalize(&b->diff_sha3, d);
    return memcmp(a, d, 32) == 0;
}

static bool bfi_write_tail(struct bfi *b, uint64_t payload_size)
{
    uint64_t atail = BFI_HDR + BFI_PREFIX + (uint64_t)b->n * BFI_ROW;
    if (memcmp(b->prefix, b->old_prefix, BFI_PREFIX) != 0 &&
        !bfi_pwrite_full(b, b->prefix, BFI_PREFIX, BFI_HDR))
        return false;
    size_t got = 0;
    uint8_t oldtail[BIFA_TRAILER_MAX];
    if (atail < b->old_size &&
        !bfi_pread_full(b->fd, oldtail, b->anchor_len, atail, &got))
        return false;
    bool same_tail = atail + b->anchor_len <= b->old_size &&
                     got == b->anchor_len &&
                     memcmp(oldtail, b->anchor, b->anchor_len) == 0;
    if (b->anchor_len && !same_tail &&
        !bfi_pwrite_full(b, b->anchor, b->anchor_len, atail))
        return false;
    if (b->old_size > BFI_HDR + payload_size &&
        ftruncate(b->fd, (off_t)(BFI_HDR + payload_size)) != 0)
        return false;
    return true;
}

static bool bfi_write_header(struct bfi *b, uint64_t payload_size,
                             const uint8_t sha3[32])
{
    struct ssio_sidecar_header h;
    memset(&h, 0, sizeof(h));
    memcpy(h.magic, BII_EMBEDDED_MAGIC, 4);
    h.version = BII_EMBEDDED_VERSION;
    h.body_size = payload_size;
    memcpy(h.body_sha3, sha3, 32);
    return bfi_pwrite_full(b, &h, sizeof(h), 0) &&
           platform_file_sync(b->fd) == 0;
}

static bool bfi_sync_dir(const char *datadir)
{
    char side[1100];
    int len = snprintf(side, sizeof(side), "%s/block_index.bin.sha3", datadir);
    if (len < 0 || (size_t)len >= sizeof(side)) return false;
    (void)unlink(side); /* legacy sidecar is redundant, as in the full path */
    int dfd = open(datadir, O_RDONLY | O_DIRECTORY);
    if (dfd < 0) return false;
    bool synced = platform_file_sync(dfd) == 0;
    bool closed = close(dfd) == 0;
    return synced && closed;
}

/* Crash-order argument. The old header (offset 0..47) commits to the OLD
 * payload digest and size. Every payload byte is changed in place while that
 * old header is still on disk, and the payload is fsynced BEFORE the header
 * is rewritten. A crash during the payload writes therefore leaves a file
 * whose old header does not verify over the half-new payload (bii_verify_
 * embedded re-hashes it and returns STALE, so boot falls back to a slower
 * load rung); a crash after the payload sync but before the header write
 * leaves the same rejected file; a crash after the header write but before
 * its sync leaves either the old header (rejected) or the new header over a
 * fully durable payload (valid). The new header is written only after every
 * row, the anchor and the truncation are durable, so no state exists in
 * which a header verifies over rows that are not all written. */
static bool bfi_publish(struct bfi *b, const char *datadir,
                        uint64_t payload_size, const uint8_t sha3[32])
{
    if (!bfi_write_runs(b) || !bfi_write_tail(b, payload_size) ||
        platform_file_sync(b->fd) != 0)
        return false;
#ifdef ZCL_TESTING
    if (g_block_index_flat_inplace_fault) { b->crashed = true; return false; }
#endif
    if (!bfi_write_header(b, payload_size, sha3)) return false;
    return bfi_sync_dir(datadir);
}

static bool bfi_open(struct bfi *b, const char *datadir)
{
    char path[1100];
    struct stat st;
    int len = snprintf(path, sizeof(path), "%s/block_index.bin", datadir);
    if (len < 0 || (size_t)len >= sizeof(path)) return false;
    b->fd = open(path, O_RDWR | O_CLOEXEC);
    if (b->fd < 0) return false;
    if (fstat(b->fd, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    b->old_size = (uint64_t)st.st_size;
    platform_file_advise_sequential(b->fd, (int64_t)b->old_size);
    b->enc = zcl_malloc(BFI_CHUNK_ROWS * BFI_ROW, "bfi enc");
    b->enc2 = zcl_malloc(BFI_CHUNK_ROWS * BFI_ROW, "bfi enc2");
    b->old = zcl_malloc(BFI_CHUNK_ROWS * BFI_ROW, "bfi old");
    return b->enc && b->enc2 && b->old && bfi_old_shape_ok(b);
}

static bool bfi_close(struct bfi *b)
{
    bool ok = b->fd < 0 || close(b->fd) == 0;
    free(b->runs); free(b->enc); free(b->enc2); free(b->old);
    free(b->hashes);
    return ok;
}

/* The file about to be replaced, when this process's full hash proved it:
 * then its rows are the ones the diff read, and the changed hashes are a
 * complete account of what differs. Asked before anything is written. */
static bool bfi_base_identity(const struct bfi *b, const char *datadir,
                              struct block_index_flat_identity *base)
{
    struct ssio_sidecar_header proven;
    if (!bii_verified_body_current(datadir, &proven).ok ||
        proven.body_size != b->old_hdr.body_size ||
        memcmp(proven.body_sha3, b->old_hdr.body_sha3, 32) != 0 ||
        b->old_count > b->n)
        return false;
    memcpy(base->payload_sha3, proven.body_sha3, 32);
    base->payload_size = proven.body_size;
    base->row_count = b->old_count;
    return true;
}

/* Keep the changed hashes for the bind that follows this save. */
static void bfi_keep_delta(struct bfi *b,
                           const struct block_index_flat_identity *base,
                           const struct block_index_flat_identity *saved)
{
    g_delta.valid = true;
    g_delta.base = *base;
    g_delta.saved = *saved;
    g_delta.hashes = b->hashes;
    g_delta.nhashes = b->nhashes;
    b->hashes = NULL;
}

enum bif_inplace block_index_flat_save_inplace(
    const char *datadir, struct main_state *ms, struct block_index **sorted,
    size_t n, struct block_index_flat_identity *ident, uint64_t *rewritten)
{
    struct bfi b;
    memset(&b, 0, sizeof(b));
    b.fd = -1; b.sorted = sorted; b.n = n;
    uint8_t sha3[32]; uint64_t size = 0;
    struct block_index_flat_identity base;
    enum bif_inplace verdict = BIF_INPLACE_DECLINED;
    block_index_flat_delta_forget();
    if (n && bfi_open(&b, datadir) && bfi_scan(&b, ms, sha3, &size)) {
        bool base_proven = bfi_base_identity(&b, datadir, &base);
        /* From the first write on, the file is no longer the one the memo
         * proved, as bii_write_embedded also declares. */
        bii_verified_body_forget();
        verdict = bfi_publish(&b, datadir, size, sha3) ? BIF_INPLACE_DONE
                                                       : BIF_INPLACE_FAILED;
        if (b.crashed) verdict = BIF_INPLACE_CRASHED;
        if (verdict == BIF_INPLACE_DONE) {
            memcpy(ident->payload_sha3, sha3, 32);
            ident->payload_size = size; ident->row_count = n;
            *rewritten = b.written;
            if (base_proven && !b.hashes_lost)
                bfi_keep_delta(&b, &base, ident);
        }
    }
    if (!bfi_close(&b) && verdict == BIF_INPLACE_DONE) {
        block_index_flat_delta_forget();
        verdict = BIF_INPLACE_FAILED;
    }
    return verdict;
}

#else /* _WIN32 */

enum bif_inplace block_index_flat_save_inplace(
    const char *datadir, struct main_state *ms, struct block_index **sorted,
    size_t n, struct block_index_flat_identity *ident, uint64_t *rewritten)
{
    (void)datadir; (void)ms; (void)sorted; (void)n; (void)ident;
    (void)rewritten;
    return BIF_INPLACE_DECLINED;
}

#endif
