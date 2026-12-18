/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Clean-shutdown persistence and MAP_FIXED_NOREPLACE warm-restart resume for
 * the canonical file-backed block-index arena (.block_index.arena). Shutdown
 * msyncs the arena, commits a Merkle SHA3-256, and writes
 * .block_index.arena.meta. The next clean boot remaps that address after the
 * metadata, sidecar, and Merkle checks, rebuilds hash buckets, and restores
 * the cold span. Any miss fails closed and the caller runs a full flat reload.
 */
// one-result-type-ok:arena-resume-bool-helpers
// supervisor-ok:bounded-arena-hasher — ephemeral SHA3 workers joined before return; no resident service

#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif

#include "services/block_index_loader.h"
#include "block_index_flat_internal.h"
#include "services/block_index_flat_anchor.h"
#include "services/block_index_integrity.h"
#include "base/serialize_le.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/checkpoints.h"
#include "crypto/sha3.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "storage/sha3_sidecar_io.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* ── Process-monotonic counters ─────────────────────────────────────── */

static _Atomic uint64_t g_bil_flat_absorb_calls;
static _Atomic uint64_t g_bil_flat_forward_pass_calls;
static _Atomic uint64_t g_bil_flat_cold_span_build_calls;
static _Atomic uint64_t g_bil_arena_resume_hits;
static _Atomic uint64_t g_bil_arena_resume_misses;

void bil_flat_note_absorb_call(void) { atomic_fetch_add_explicit(&g_bil_flat_absorb_calls, 1, memory_order_relaxed); }
void bil_flat_note_forward_pass_call(void) { atomic_fetch_add_explicit(&g_bil_flat_forward_pass_calls, 1, memory_order_relaxed); }
void bil_flat_note_cold_span_build_call(void) { atomic_fetch_add_explicit(&g_bil_flat_cold_span_build_calls, 1, memory_order_relaxed); }
uint64_t block_index_flat_absorb_calls_for_testing(void) { return atomic_load_explicit(&g_bil_flat_absorb_calls, memory_order_relaxed); }
uint64_t block_index_flat_forward_pass_calls_for_testing(void) { return atomic_load_explicit(&g_bil_flat_forward_pass_calls, memory_order_relaxed); }
uint64_t block_index_flat_cold_span_build_calls_for_testing(void) { return atomic_load_explicit(&g_bil_flat_cold_span_build_calls, memory_order_relaxed); }
uint64_t block_index_arena_resume_hits_for_testing(void) { return atomic_load_explicit(&g_bil_arena_resume_hits, memory_order_relaxed); }
uint64_t block_index_arena_resume_misses_for_testing(void) { return atomic_load_explicit(&g_bil_arena_resume_misses, memory_order_relaxed); }

#define BIAR_SIDECAR_LEAF ".block_index.arena.meta"
#define BIAR_STAGING_LEAF ".block_index.arena.meta.tmp"
#define BIAR_ARENA_LEAF ".block_index.arena"
#define BIAR_FLAT_LEAF "block_index.bin"

void block_index_arena_sidecar_remove(const char *datadir)
{
    if (!datadir || !datadir[0])
        return;
#if !defined(_WIN32)
    char path[1088];
    int n = snprintf(path, sizeof(path), "%s/%s", datadir, BIAR_SIDECAR_LEAF);
    if (n > 0 && (size_t)n < sizeof(path))
        (void)unlink(path);
#else
    (void)datadir;
#endif
}

#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)

#ifdef ZCL_TESTING
static _Atomic bool g_biar_test_msync_fail;
#endif

#define BIAR_VERSION 1u
#define BIAR_HEADER_BYTES 384u
#define BIAR_DIGEST_CHUNK_BYTES (256u * 1024u)
#define BIAR_PARALLEL_THRESHOLD (4u * 1024u * 1024u)
#define BIAR_MAX_THREADS 8u
#define BIAR_MAX_EXCEPTIONS 65536u
#define BIAR_MAX_EXTRA_ROWS 16384u
#define BIAR_MAX_SIDECAR_BYTES (16u * 1024u * 1024u)
#define BIAR_IDX_NONE UINT32_MAX

static const uint8_t k_biar_magic[8] = {
    'Z', 'C', 'L', 'B', 'I', 'A', 'R', 'M'
};

enum {
    BIAR_FLAG_HAS_COLD_SPAN          = 1u << 0,
    BIAR_FLAG_COLD_NBITS_CLEAN       = 1u << 1,
    BIAR_FLAG_COLD_NTX_CLEAN         = 1u << 2,
    BIAR_FLAG_HAS_SCAN_SUMMARY       = 1u << 3,
    BIAR_FLAG_SUM_CLEARABLE_FAILED   = 1u << 4,
    BIAR_FLAG_SUM_ZERO_WORK          = 1u << 5,
    BIAR_FLAG_SUM_ALL_DATA_GENESIS   = 1u << 6,
    BIAR_FLAG_SUM_DATA_CLOSED_GENESIS = 1u << 7,
    BIAR_FLAGS_KNOWN                 = (1u << 8) - 1u
};

enum {
    BIAR_O_MAGIC             = 0,
    BIAR_O_VERSION           = 8,
    BIAR_O_HEADER_BYTES      = 12,
    BIAR_O_STRUCT_SIZE       = 16,
    BIAR_O_FLAGS             = 20,
    BIAR_O_MMAP_BASE         = 24,
    BIAR_O_ARENA_ROWS        = 32,
    BIAR_O_ARENA_LIVE        = 36,
    BIAR_O_ARENA_BYTES       = 40,
    BIAR_O_EXTRA_ROWS        = 48,
    BIAR_O_TOTAL_ROWS        = 52,
    BIAR_O_TIP_HEIGHT        = 56,
    BIAR_O_COLD_COUNT        = 60,
    BIAR_O_TIP_HASH          = 64,
    BIAR_O_FLAT_SHA3         = 96,
    BIAR_O_FLAT_PAYLOAD_SIZE = 128,
    BIAR_O_FLAT_DEV          = 136,
    BIAR_O_FLAT_INO          = 144,
    BIAR_O_FLAT_SIZE         = 152,
    BIAR_O_FLAT_MTIME_SEC    = 160,
    BIAR_O_FLAT_MTIME_NSEC   = 168,
    BIAR_O_ARENA_DEV         = 176,
    BIAR_O_ARENA_INO         = 184,
    BIAR_O_ARENA_SIZE        = 192,
    BIAR_O_ARENA_MTIME_SEC   = 200,
    BIAR_O_ARENA_MTIME_NSEC  = 208,
    BIAR_O_COLD_MAX_HEIGHT   = 216,
    BIAR_O_COLD_N_EXC        = 220,
    BIAR_O_SUM_BEST_IDX      = 224,
    BIAR_O_SUM_BEST_H        = 228,
    BIAR_O_SUM_BEST_WORK     = 232,
    BIAR_O_SUM_FB_IDX        = 264,
    BIAR_O_SUM_FB_WORK       = 268,
    BIAR_O_SUM_REIDX_IDX     = 300,
    BIAR_O_SUM_REIDX_H       = 304,
    BIAR_O_SUM_MAX_DATA_H    = 308,
    BIAR_O_SUM_DATA_CNT      = 312,
    BIAR_O_SUM_MISS_HDR      = 316,
    BIAR_O_ARENA_MERKLE_SHA3 = 320,
    BIAR_O_META_SHA3         = 352
};

struct biar_file_stat {
    uint64_t dev;
    uint64_t ino;
    uint64_t size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
};

struct biar_meta {
    uint32_t flags;
    uint64_t mmap_base;
    uint32_t arena_rows;
    uint32_t arena_live;
    uint64_t arena_bytes;
    uint32_t extra_rows;
    uint32_t total_rows;
    int32_t tip_height;
    uint32_t cold_count;
    uint8_t tip_hash[32];
    uint8_t flat_payload_sha3[32];
    uint64_t flat_payload_size;
    struct biar_file_stat flat_st;
    struct biar_file_stat arena_st;
    int32_t cold_max_height;
    uint32_t cold_n_exceptions;
    uint32_t sum_best_idx;
    int32_t sum_best_height;
    uint32_t sum_best_work[8];
    uint32_t sum_fb_idx;
    uint32_t sum_fb_work[8];
    uint32_t sum_reidx_idx;
    int32_t sum_reidx_height;
    int32_t sum_max_have_data_h;
    int32_t sum_have_data_count;
    int32_t sum_missing_header_data;
    uint8_t arena_merkle_sha3[32];
    uint8_t meta_sha3[32];
};

/* ── Path, stat, and exact I/O helpers ──────────────────────────────── */

static bool biar_join_path(char *out, size_t cap, const char *dir,
                           const char *leaf)
{
    if (!dir || !dir[0] || !leaf || !leaf[0])
        return false; // raw-return-ok:path validation predicate
    int n = snprintf(out, cap, "%s/%s", dir, leaf);
    return n > 0 && (size_t)n < cap;
}

static bool biar_stat_from_fd(int fd, struct biar_file_stat *out)
{
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0)
        return false; // raw-return-ok:fd stat validation predicate
    out->dev = (uint64_t)st.st_dev;
    out->ino = (uint64_t)st.st_ino;
    out->size = (uint64_t)st.st_size;
    out->mtime_sec = (int64_t)st.st_mtim.tv_sec;
    out->mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
    return true;
}

static bool biar_stat_eq(const struct biar_file_stat *a,
                         const struct biar_file_stat *b)
{
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size &&
           a->mtime_sec == b->mtime_sec && a->mtime_nsec == b->mtime_nsec;
}

static bool biar_pread_exact(int fd, void *buf, size_t len, uint64_t off)
{
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, (uint8_t *)buf + done, len - done,
                          (off_t)(off + done));
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return false; // raw-return-ok:caller logs read failure
        done += (size_t)r;
    }
    return true;
}

static bool biar_ptr_to_index(const struct block_index *ptr,
                              const struct block_index *arena,
                              uint32_t count, uint32_t *idx_out)
{
    if (!ptr) {
        *idx_out = BIAR_IDX_NONE;
        return true;
    }
    uintptr_t p = (uintptr_t)ptr;
    uintptr_t lo = (uintptr_t)arena;
    size_t bytes = (size_t)count * sizeof(*arena);
    if (p < lo || p - lo >= bytes || (p - lo) % sizeof(*arena) != 0)
        return false; // raw-return-ok:pointer-in-arena range predicate
    *idx_out = (uint32_t)((p - lo) / sizeof(*arena));
    return true;
}

/* ── Parallel chunked Merkle SHA3-256 over the full arena ───────────── */

struct biar_hash_job {
    const uint8_t *base;
    size_t total_len;
    size_t start_chunk;
    size_t end_chunk;
    uint8_t (*leaves)[32];
};

static void biar_hash_chunk_range(const struct biar_hash_job *job)
{
    size_t c = job->start_chunk;
    while (c < job->end_chunk) {
        if (c + 4 <= job->end_chunk) {
            const uint8_t *msgs[4];
            size_t lens[4];
            for (size_t k = 0; k < 4; k++) {
                size_t off = (c + k) * BIAR_DIGEST_CHUNK_BYTES;
                size_t rem = job->total_len - off;
                msgs[k] = job->base + off;
                lens[k] = rem < BIAR_DIGEST_CHUNK_BYTES
                              ? rem : BIAR_DIGEST_CHUNK_BYTES;
            }
            sha3_256_x4(msgs, lens, &job->leaves[c]);
            c += 4;
        } else {
            size_t off = c * BIAR_DIGEST_CHUNK_BYTES;
            size_t rem = job->total_len - off;
            size_t len = rem < BIAR_DIGEST_CHUNK_BYTES
                             ? rem : BIAR_DIGEST_CHUNK_BYTES;
            sha3_256(job->base + off, len, job->leaves[c]);
            c++;
        }
    }
}

static void *biar_hash_worker(void *arg)
{
    biar_hash_chunk_range((const struct biar_hash_job *)arg);
    return NULL;
}

static size_t biar_hash_thread_count(size_t total_len, size_t n_chunks)
{
    if (total_len < BIAR_PARALLEL_THRESHOLD || n_chunks < 8)
        return 1;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu <= 1)
        return 1;
    size_t threads = (size_t)ncpu;
    if (threads > BIAR_MAX_THREADS)
        threads = BIAR_MAX_THREADS;
    if (threads > n_chunks / 4)
        threads = n_chunks / 4;
    return threads > 0 ? threads : 1;
}

static void biar_finalize_merkle_root(const uint8_t (*leaves)[32],
                                      size_t n_chunks, size_t total_len,
                                      uint8_t out[32])
{
    static const uint8_t k_tag[8] = {
        'Z', '2', '3', 'B', 'I', 'A', 'R', '1'
    };
    uint8_t meta_hdr[12];
    zcl_write_u64_le(meta_hdr, (uint64_t)total_len);
    zcl_write_u32_le(meta_hdr + 8, BIAR_DIGEST_CHUNK_BYTES);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, k_tag, sizeof(k_tag));
    sha3_256_write(&ctx, meta_hdr, sizeof(meta_hdr));
    sha3_256_write(&ctx, (const uint8_t *)leaves, n_chunks * 32u);
    sha3_256_finalize(&ctx, out);
}

static bool biar_compute_arena_merkle_sha3(const void *base, size_t total_len,
                                           uint8_t out[32])
{
    if (!base || !total_len)
        return false; // raw-return-ok:caller validates arena mapping
    size_t n_chunks = (total_len + BIAR_DIGEST_CHUNK_BYTES - 1u) /
                      BIAR_DIGEST_CHUNK_BYTES;
    uint8_t (*leaves)[32] = zcl_malloc(n_chunks * sizeof(*leaves),
                                       "biar merkle leaves");
    if (!leaves)
        return false; // raw-return-ok:zcl_malloc logged failure
    size_t n_threads = biar_hash_thread_count(total_len, n_chunks);
    struct biar_hash_job jobs[BIAR_MAX_THREADS];
    pthread_t tids[BIAR_MAX_THREADS];
    bool spawned[BIAR_MAX_THREADS];
    memset(spawned, 0, sizeof(spawned));
    size_t per = (n_chunks + n_threads - 1u) / n_threads;
    for (size_t t = 0; t < n_threads; t++) {
        size_t s = t * per;
        size_t e = s + per < n_chunks ? s + per : n_chunks;
        if (s >= n_chunks)
            s = e = n_chunks;
        jobs[t] = (struct biar_hash_job){
            .base = (const uint8_t *)base,
            .total_len = total_len,
            .start_chunk = s,
            .end_chunk = e,
            .leaves = leaves,
        };
    }
    for (size_t t = 1; t < n_threads; t++) {
        if (jobs[t].start_chunk < jobs[t].end_chunk &&
            pthread_create(&tids[t], NULL, biar_hash_worker, &jobs[t]) == 0) /* raw-pthread-ok: short-burst-joined-immediately */
            spawned[t] = true;
    }
    biar_hash_chunk_range(&jobs[0]);
    bool join_ok = true;
    for (size_t t = 1; t < n_threads; t++) {
        if (spawned[t]) {
            if (pthread_join(tids[t], NULL) != 0)
                join_ok = false;
        } else if (jobs[t].start_chunk < jobs[t].end_chunk) {
            biar_hash_chunk_range(&jobs[t]);
        }
    }
    if (join_ok)
        biar_finalize_merkle_root((const uint8_t (*)[32])leaves, n_chunks,
                                  total_len, out);
    free(leaves);
    return join_ok;
}

/* ── Sidecar encoding / decoding ────────────────────────────────────── */

static void biar_compute_meta_sha3(const uint8_t *buf, size_t total_len,
                                   uint8_t out[32])
{
    static const char k_tag[] = "Z23BIAR_META_V1";
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)k_tag, sizeof(k_tag) - 1u);
    sha3_256_write(&ctx, buf, BIAR_O_META_SHA3);
    if (total_len > BIAR_HEADER_BYTES)
        sha3_256_write(&ctx, buf + BIAR_HEADER_BYTES,
                       total_len - BIAR_HEADER_BYTES);
    sha3_256_finalize(&ctx, out);
}

static void biar_write_work_le(uint8_t *dst, const uint32_t pn[8])
{
    for (size_t i = 0; i < 8; i++)
        zcl_write_u32_le(dst + i * 4u, pn[i]);
}

static void biar_read_work_le(const uint8_t *src, uint32_t pn[8])
{
    for (size_t i = 0; i < 8; i++)
        pn[i] = zcl_read_u32_le(src + i * 4u);
}

static void biar_write_stat_le(uint8_t *dst, const struct biar_file_stat *st)
{
    zcl_write_u64_le(dst + 0, st->dev);
    zcl_write_u64_le(dst + 8, st->ino);
    zcl_write_u64_le(dst + 16, st->size);
    zcl_write_i64_le(dst + 24, st->mtime_sec);
    zcl_write_i64_le(dst + 32, st->mtime_nsec);
}

static void biar_read_stat_le(const uint8_t *src, struct biar_file_stat *st)
{
    st->dev = zcl_read_u64_le(src + 0);
    st->ino = zcl_read_u64_le(src + 8);
    st->size = zcl_read_u64_le(src + 16);
    st->mtime_sec = zcl_read_i64_le(src + 24);
    st->mtime_nsec = zcl_read_i64_le(src + 32);
}

static void biar_encode_header(uint8_t *hdr, const struct biar_meta *m)
{
    memset(hdr, 0, BIAR_HEADER_BYTES);
    memcpy(hdr + BIAR_O_MAGIC, k_biar_magic, 8);
    zcl_write_u32_le(hdr + BIAR_O_VERSION, BIAR_VERSION);
    zcl_write_u32_le(hdr + BIAR_O_HEADER_BYTES, BIAR_HEADER_BYTES);
    zcl_write_u32_le(hdr + BIAR_O_STRUCT_SIZE,
                     (uint32_t)sizeof(struct block_index));
    zcl_write_u32_le(hdr + BIAR_O_FLAGS, m->flags);
    zcl_write_u64_le(hdr + BIAR_O_MMAP_BASE, m->mmap_base);
    zcl_write_u32_le(hdr + BIAR_O_ARENA_ROWS, m->arena_rows);
    zcl_write_u32_le(hdr + BIAR_O_ARENA_LIVE, m->arena_live);
    zcl_write_u64_le(hdr + BIAR_O_ARENA_BYTES, m->arena_bytes);
    zcl_write_u32_le(hdr + BIAR_O_EXTRA_ROWS, m->extra_rows);
    zcl_write_u32_le(hdr + BIAR_O_TOTAL_ROWS, m->total_rows);
    zcl_write_i32_le(hdr + BIAR_O_TIP_HEIGHT, m->tip_height);
    zcl_write_u32_le(hdr + BIAR_O_COLD_COUNT, m->cold_count);
    memcpy(hdr + BIAR_O_TIP_HASH, m->tip_hash, 32);
    memcpy(hdr + BIAR_O_FLAT_SHA3, m->flat_payload_sha3, 32);
    zcl_write_u64_le(hdr + BIAR_O_FLAT_PAYLOAD_SIZE, m->flat_payload_size);
    biar_write_stat_le(hdr + BIAR_O_FLAT_DEV, &m->flat_st);
    biar_write_stat_le(hdr + BIAR_O_ARENA_DEV, &m->arena_st);
    zcl_write_i32_le(hdr + BIAR_O_COLD_MAX_HEIGHT, m->cold_max_height);
    zcl_write_u32_le(hdr + BIAR_O_COLD_N_EXC, m->cold_n_exceptions);
    zcl_write_u32_le(hdr + BIAR_O_SUM_BEST_IDX, m->sum_best_idx);
    zcl_write_i32_le(hdr + BIAR_O_SUM_BEST_H, m->sum_best_height);
    biar_write_work_le(hdr + BIAR_O_SUM_BEST_WORK, m->sum_best_work);
    zcl_write_u32_le(hdr + BIAR_O_SUM_FB_IDX, m->sum_fb_idx);
    biar_write_work_le(hdr + BIAR_O_SUM_FB_WORK, m->sum_fb_work);
    zcl_write_u32_le(hdr + BIAR_O_SUM_REIDX_IDX, m->sum_reidx_idx);
    zcl_write_i32_le(hdr + BIAR_O_SUM_REIDX_H, m->sum_reidx_height);
    zcl_write_i32_le(hdr + BIAR_O_SUM_MAX_DATA_H, m->sum_max_have_data_h);
    zcl_write_i32_le(hdr + BIAR_O_SUM_DATA_CNT, m->sum_have_data_count);
    zcl_write_i32_le(hdr + BIAR_O_SUM_MISS_HDR, m->sum_missing_header_data);
    memcpy(hdr + BIAR_O_ARENA_MERKLE_SHA3, m->arena_merkle_sha3, 32);
}

static bool biar_decode_header(const uint8_t *buf, size_t len,
                               struct biar_meta *m)
{
    if (len < BIAR_HEADER_BYTES)
        return false; // raw-return-ok:sidecar shorter than header
    if (memcmp(buf + BIAR_O_MAGIC, k_biar_magic, 8) != 0 ||
        zcl_read_u32_le(buf + BIAR_O_VERSION) != BIAR_VERSION ||
        zcl_read_u32_le(buf + BIAR_O_HEADER_BYTES) != BIAR_HEADER_BYTES ||
        zcl_read_u32_le(buf + BIAR_O_STRUCT_SIZE) !=
            (uint32_t)sizeof(struct block_index))
        return false; // raw-return-ok:magic/version/struct-size mismatch
    memset(m, 0, sizeof(*m));
    m->flags = zcl_read_u32_le(buf + BIAR_O_FLAGS);
    if ((m->flags & ~BIAR_FLAGS_KNOWN) != 0)
        return false; // raw-return-ok:unknown flag bits rejected fail-closed
    m->mmap_base = zcl_read_u64_le(buf + BIAR_O_MMAP_BASE);
    m->arena_rows = zcl_read_u32_le(buf + BIAR_O_ARENA_ROWS);
    m->arena_live = zcl_read_u32_le(buf + BIAR_O_ARENA_LIVE);
    m->arena_bytes = zcl_read_u64_le(buf + BIAR_O_ARENA_BYTES);
    m->extra_rows = zcl_read_u32_le(buf + BIAR_O_EXTRA_ROWS);
    m->total_rows = zcl_read_u32_le(buf + BIAR_O_TOTAL_ROWS);
    m->tip_height = zcl_read_i32_le(buf + BIAR_O_TIP_HEIGHT);
    m->cold_count = zcl_read_u32_le(buf + BIAR_O_COLD_COUNT);
    memcpy(m->tip_hash, buf + BIAR_O_TIP_HASH, 32);
    memcpy(m->flat_payload_sha3, buf + BIAR_O_FLAT_SHA3, 32);
    m->flat_payload_size = zcl_read_u64_le(buf + BIAR_O_FLAT_PAYLOAD_SIZE);
    biar_read_stat_le(buf + BIAR_O_FLAT_DEV, &m->flat_st);
    biar_read_stat_le(buf + BIAR_O_ARENA_DEV, &m->arena_st);
    m->cold_max_height = zcl_read_i32_le(buf + BIAR_O_COLD_MAX_HEIGHT);
    m->cold_n_exceptions = zcl_read_u32_le(buf + BIAR_O_COLD_N_EXC);
    m->sum_best_idx = zcl_read_u32_le(buf + BIAR_O_SUM_BEST_IDX);
    m->sum_best_height = zcl_read_i32_le(buf + BIAR_O_SUM_BEST_H);
    biar_read_work_le(buf + BIAR_O_SUM_BEST_WORK, m->sum_best_work);
    m->sum_fb_idx = zcl_read_u32_le(buf + BIAR_O_SUM_FB_IDX);
    biar_read_work_le(buf + BIAR_O_SUM_FB_WORK, m->sum_fb_work);
    m->sum_reidx_idx = zcl_read_u32_le(buf + BIAR_O_SUM_REIDX_IDX);
    m->sum_reidx_height = zcl_read_i32_le(buf + BIAR_O_SUM_REIDX_H);
    m->sum_max_have_data_h = zcl_read_i32_le(buf + BIAR_O_SUM_MAX_DATA_H);
    m->sum_have_data_count = zcl_read_i32_le(buf + BIAR_O_SUM_DATA_CNT);
    m->sum_missing_header_data = zcl_read_i32_le(buf + BIAR_O_SUM_MISS_HDR);
    memcpy(m->arena_merkle_sha3, buf + BIAR_O_ARENA_MERKLE_SHA3, 32);
    memcpy(m->meta_sha3, buf + BIAR_O_META_SHA3, 32);
    return true;
}

static bool biar_meta_counts_valid(const struct biar_meta *m)
{
    return m->mmap_base != 0 && m->arena_rows > 0 && m->arena_live > 0 &&
           m->arena_live <= m->arena_rows &&
           m->extra_rows <= BIAR_MAX_EXTRA_ROWS &&
           m->cold_n_exceptions <= BIAR_MAX_EXCEPTIONS &&
           m->tip_height >= 0 && m->total_rows > 0;
}

static bool biar_meta_sizes_valid(const struct biar_meta *m, size_t file_len)
{
    if (!biar_meta_counts_valid(m))
        return false; // raw-return-ok:invalid header count/range
    if ((uint64_t)m->arena_live + (uint64_t)m->extra_rows != m->total_rows)
        return false; // raw-return-ok:row count sum mismatch
    if ((uint64_t)m->arena_rows * sizeof(struct block_index) != m->arena_bytes)
        return false; // raw-return-ok:arena byte length mismatch
    size_t expected_len = BIAR_HEADER_BYTES +
                          (size_t)m->cold_n_exceptions * 4u +
                          (size_t)m->extra_rows * sizeof(struct block_index_flat);
    return file_len == expected_len;
}

/* ── Shutdown arena audit & persistence ─────────────────────────────── */

static bool biar_link_target_live(const struct block_index *ptr,
                                  const struct block_index *arena,
                                  uint32_t rows)
{
    uint32_t idx = BIAR_IDX_NONE;
    if (!biar_ptr_to_index(ptr, arena, rows, &idx))
        return false; // raw-return-ok:arena link outside bounds or unaligned
    return idx == BIAR_IDX_NONE ||
           arena[idx].phashBlock == &arena[idx].hashBlock;
}

/* Boot keeps p->ext and refuses; shutdown frees it. Resume restores the
 * anchor from the flat trailer only when the mapped extension is NULL. */
static bool biar_take_ext(struct block_index *p, bool release_ext)
{
    if (!p->ext)
        return true;
    if (release_ext) {
        block_index_hdrext_free(p);
        return true;
    }
    LOG_WARN("block_index_arena",
             "boot persist refused: live header extension kept");
    return false;
}

static bool biar_audit_arena_rows(struct block_index *arena, uint32_t rows,
                                  uint32_t *live_out, bool release_ext)
{
    uint32_t live = 0;
    const unsigned bad_status = (unsigned)(BLOCK_FAILED_MASK |
                                           BLOCK_REVALIDATE_PENDING |
                                           BLOCK_OPERATOR_INVALID);
    for (uint32_t i = 0; i < rows; i++) {
        struct block_index *p = &arena[i];
        if (!p->phashBlock) {
            if (!biar_take_ext(p, release_ext))
                return false; // raw-return-ok:live boot keeps header extensions
            continue;
        }
        if (p->phashBlock != &p->hashBlock || (p->nStatus & bad_status) != 0 ||
            !biar_link_target_live(p->pprev, arena, rows) ||
            !biar_link_target_live(p->pskip, arena, rows))
            return false; // raw-return-ok:self-pointer, status, or link guard
        if (!biar_take_ext(p, release_ext))
            return false; // raw-return-ok:live boot keeps header extensions
        live++;
    }
    *live_out = live;
    return live > 0;
}

static bool biar_collect_extra_rows(struct main_state *ms,
                                    const struct block_index *arena,
                                    uint32_t arena_rows, uint32_t arena_live,
                                    struct block_index ***extra_out,
                                    uint32_t *extra_count_out)
{
    *extra_out = NULL;
    *extra_count_out = 0;
    size_t map_size = ms->map_block_index.size;
    if (map_size < arena_live || map_size - arena_live > BIAR_MAX_EXTRA_ROWS)
        return false; // raw-return-ok:extra row count out of bounds
    uint32_t expected_extra = (uint32_t)(map_size - arena_live);
    struct block_index **extras = NULL;
    if (expected_extra > 0) {
        extras = zcl_malloc((size_t)expected_extra * sizeof(*extras),
                            "biar extra rows");
        if (!extras)
            return false; // raw-return-ok:zcl_malloc logged failure
    }
    size_t iter = 0, in_arena = 0, n_extra = 0;
    struct block_index *p = NULL;
    while (block_map_next(&ms->map_block_index, &iter, NULL, &p)) {
        if (!p || p->phashBlock != &p->hashBlock) {
            free(extras);
            return false; // raw-return-ok:corrupt map entry
        }
        uint32_t idx = BIAR_IDX_NONE;
        if (biar_ptr_to_index(p, arena, arena_rows, &idx)) {
            in_arena++;
        } else if (n_extra < expected_extra) {
            extras[n_extra++] = p;
        } else {
            free(extras);
            return false; // raw-return-ok:extra count exceeded expected
        }
    }
    if (in_arena != arena_live || n_extra != expected_extra) {
        free(extras);
        return false; // raw-return-ok:arena/map cardinality mismatch
    }
    if (n_extra > 1)
        block_index_sort_forward_pass_input(extras, n_extra);
    *extra_out = extras;
    *extra_count_out = expected_extra;
    return true;
}

static bool biar_encode_cold_summary(const struct block_index_flat_cold_span *span,
                                     const struct block_index *arena,
                                     uint32_t cold_count, struct biar_meta *meta)
{
    if (!span->has_scan_summary)
        return true;
    const struct block_index_cold_scan_summary *s = &span->scan_summary;
    meta->flags |= BIAR_FLAG_HAS_SCAN_SUMMARY;
    if (s->has_clearable_failed) meta->flags |= BIAR_FLAG_SUM_CLEARABLE_FAILED;
    if (s->has_zero_work) meta->flags |= BIAR_FLAG_SUM_ZERO_WORK;
    if (s->all_have_data_to_genesis) meta->flags |= BIAR_FLAG_SUM_ALL_DATA_GENESIS;
    if (s->have_data_closed_to_genesis) meta->flags |= BIAR_FLAG_SUM_DATA_CLOSED_GENESIS;
    if (!biar_ptr_to_index(s->best_header, arena, cold_count, &meta->sum_best_idx) ||
        !biar_ptr_to_index(s->fallback, arena, cold_count, &meta->sum_fb_idx) ||
        !biar_ptr_to_index(s->reindex_best, arena, cold_count, &meta->sum_reidx_idx))
        return false; // raw-return-ok:summary pointer outside cold span
    meta->sum_best_height = (int32_t)s->best_header_height;
    memcpy(meta->sum_best_work, s->best_header_work, sizeof(meta->sum_best_work));
    memcpy(meta->sum_fb_work, s->fallback_work, sizeof(meta->sum_fb_work));
    meta->sum_reidx_height = (int32_t)s->reindex_best_height;
    meta->sum_max_have_data_h = (int32_t)s->max_have_data_h;
    meta->sum_have_data_count = (int32_t)s->have_data_count;
    meta->sum_missing_header_data = (int32_t)s->missing_header_data;
    return true;
}

static bool biar_encode_cold_exceptions(const struct block_index_flat_cold_span *span,
                                        const struct block_index *arena,
                                        uint32_t cold_count,
                                        uint32_t **exc_idx_out)
{
    if (span->n_exceptions == 0)
        return true;
    uint32_t *idxs = zcl_malloc(span->n_exceptions * sizeof(*idxs),
                                "biar cold exceptions");
    if (!idxs)
        return false; // raw-return-ok:zcl_malloc logged failure
    for (size_t i = 0; i < span->n_exceptions; i++) {
        if (!biar_ptr_to_index(span->exceptions[i], arena, cold_count, &idxs[i]) ||
            idxs[i] == BIAR_IDX_NONE || (i > 0 && idxs[i] <= idxs[i - 1])) {
            free(idxs);
            return false; // raw-return-ok:exception pointer out of range/order
        }
    }
    *exc_idx_out = idxs;
    return true;
}

static bool biar_encode_cold_span(const struct main_state *ms,
                                  const struct block_index *arena,
                                  uint32_t arena_rows, struct biar_meta *meta,
                                  uint32_t **exc_idx_out)
{
    *exc_idx_out = NULL;
    meta->sum_best_idx = BIAR_IDX_NONE;
    meta->sum_fb_idx = BIAR_IDX_NONE;
    meta->sum_reidx_idx = BIAR_IDX_NONE;
    struct block_index_flat_cold_span span = {0};
    if (!block_index_flat_cold_span_view(ms, &span))
        return true;
    bool span_ok = !span.scan_dirtied && span.lo == (uintptr_t)arena &&
                   span.hi > span.lo &&
                   (span.hi - span.lo) % sizeof(*arena) == 0 &&
                   span.n_exceptions <= BIAR_MAX_EXCEPTIONS;
    size_t cold_count = span_ok ? (span.hi - span.lo) / sizeof(*arena) : 0;
    if (!span_ok || cold_count == 0 || cold_count > arena_rows) {
        block_index_flat_cold_span_release(&span);
        return false; // raw-return-ok:dirty or malformed cold span refuses persist
    }
    meta->flags |= BIAR_FLAG_HAS_COLD_SPAN;
    if (span.cold_nbits_clean) meta->flags |= BIAR_FLAG_COLD_NBITS_CLEAN;
    if (span.cold_ntx_clean) meta->flags |= BIAR_FLAG_COLD_NTX_CLEAN;
    meta->cold_count = (uint32_t)cold_count;
    meta->cold_max_height = (int32_t)span.max_height;
    meta->cold_n_exceptions = (uint32_t)span.n_exceptions;
    bool ok = biar_encode_cold_summary(&span, arena, (uint32_t)cold_count, meta) &&
              biar_encode_cold_exceptions(&span, arena, (uint32_t)cold_count,
                                          exc_idx_out);
    block_index_flat_cold_span_release(&span);
    return ok;
}

static bool biar_stat_flat_and_verify_header(
    const char *datadir, const struct block_index_flat_identity *identity,
    struct biar_file_stat *st_out)
{
    char flat_path[1088];
    if (!biar_join_path(flat_path, sizeof(flat_path), datadir, BIAR_FLAT_LEAF))
        return false; // raw-return-ok:path overflow
    int ffd = open(flat_path, O_RDONLY | O_NOFOLLOW);
    if (ffd < 0)
        return false; // raw-return-ok:flat file unavailable
    struct ssio_sidecar_header hdr;
    bool ok = biar_stat_from_fd(ffd, st_out) &&
              st_out->size >= SSIO_EMBEDDED_HEADER_BYTES + 8u &&
              biar_pread_exact(ffd, &hdr, sizeof(hdr), 0) &&
              memcmp(hdr.magic, BII_EMBEDDED_MAGIC, 4) == 0 &&
              hdr.version == BII_EMBEDDED_VERSION &&
              hdr.body_size == identity->payload_size &&
              memcmp(hdr.body_sha3, identity->payload_sha3, 32) == 0;
    close(ffd);
    return ok;
}

static bool biar_msync_and_stat_arena(const char *datadir, void *arena,
                                      size_t arena_bytes,
                                      struct biar_file_stat *st_out)
{
#ifdef ZCL_TESTING
    if (atomic_load_explicit(&g_biar_test_msync_fail, memory_order_relaxed)) {
        LOG_WARN("block_index_arena", "arena persist: simulated msync failure");
        return false;
    }
#endif
    if (msync(arena, arena_bytes, MS_SYNC) != 0) {
        LOG_WARN("block_index_arena", "arena persist: msync failed: %s",
                 strerror(errno));
        return false;
    }
    char arena_path[1088];
    if (!biar_join_path(arena_path, sizeof(arena_path), datadir,
                        BIAR_ARENA_LEAF))
        return false; // raw-return-ok:path overflow
    int afd = open(arena_path, O_RDONLY | O_NOFOLLOW);
    if (afd < 0)
        return false; // raw-return-ok:arena file missing after msync
    bool ok = biar_stat_from_fd(afd, st_out) && st_out->size == arena_bytes;
    close(afd);
    return ok;
}

static bool biar_write_sidecar_atomic(const char *datadir,
                                      const struct biar_meta *meta,
                                      const uint32_t *exc_idxs,
                                      struct block_index *const *extras)
{
    size_t exc_bytes = (size_t)meta->cold_n_exceptions * 4u;
    size_t extra_bytes = (size_t)meta->extra_rows *
                         sizeof(struct block_index_flat);
    size_t total = BIAR_HEADER_BYTES + exc_bytes + extra_bytes;
    if (total > BIAR_MAX_SIDECAR_BYTES)
        return false; // raw-return-ok:sidecar exceeds cap
    uint8_t *buf = zcl_malloc(total, "biar sidecar buffer");
    if (!buf)
        return false; // raw-return-ok:zcl_malloc logged failure
    biar_encode_header(buf, meta);
    uint8_t *tail = buf + BIAR_HEADER_BYTES;
    for (uint32_t i = 0; i < meta->cold_n_exceptions; i++)
        zcl_write_u32_le(tail + (size_t)i * 4u, exc_idxs[i]);
    uint8_t *extra_dst = tail + exc_bytes;
    for (uint32_t i = 0; i < meta->extra_rows; i++) {
        struct block_index_flat row;
        block_index_flat_encode_row(extras[i], &row);
        memcpy(extra_dst + (size_t)i * sizeof(row), &row, sizeof(row));
    }
    uint8_t meta_sha3[32];
    biar_compute_meta_sha3(buf, total, meta_sha3);
    memcpy(buf + BIAR_O_META_SHA3, meta_sha3, 32);

    struct platform_private_staging staging;
    platform_private_staging_init(&staging);
    bool ok = platform_private_staging_create(&staging, datadir,
                                              BIAR_STAGING_LEAF) &&
              platform_private_file_write_at(&staging.file, buf, total, 0) &&
              platform_private_file_flush(&staging.file) &&
              platform_private_staging_replace(&staging, BIAR_SIDECAR_LEAF);
    if (!ok)
        (void)platform_private_staging_retire(&staging);
    platform_private_staging_close(&staging);
    free(buf);
    return ok;
}

static bool biar_tip_matches_map(struct main_state *ms, int32_t tip_height,
                                 const uint8_t tip_hash[32])
{
    if (!tip_hash || tip_height < 0)
        return false; // raw-return-ok:invalid tip arguments
    struct uint256 h;
    memcpy(h.data, tip_hash, 32);
    struct block_index *tip = block_map_find(&ms->map_block_index, &h);
    return tip && tip->nHeight == tip_height;
}

static bool biar_persist_inputs_valid(
    const char *datadir, struct main_state *ms,
    const struct block_index_flat_identity *identity,
    int32_t tip_height, const uint8_t tip_hash[32],
    struct block_index **arena_out, size_t *bytes_out)
{
    if (!datadir || !datadir[0] || !ms || !identity || !tip_hash ||
        tip_height < 0 || chain_research_profile_current())
        return false; // raw-return-ok:persist ineligible (research/invalid args)
    void *arena_void = NULL;
    size_t arena_bytes = 0;
    if (!bil_flat_arena_for_reclaim(ms, &arena_void, &arena_bytes) ||
        !arena_void || !arena_bytes ||
        arena_bytes % sizeof(struct block_index) != 0 ||
        arena_bytes / sizeof(struct block_index) > UINT32_MAX)
        return false; // raw-return-ok:no eligible canonical file-backed arena
    if (ms->map_block_index.size != identity->row_count ||
        !biar_tip_matches_map(ms, tip_height, tip_hash))
        return false; // raw-return-ok:map size or tip mismatch
    *arena_out = (struct block_index *)arena_void;
    *bytes_out = arena_bytes;
    return true;
}

static bool biar_persist_build_meta(
    const char *datadir, struct main_state *ms, struct block_index *arena,
    size_t arena_bytes, const struct block_index_flat_identity *identity,
    int32_t tip_height, const uint8_t tip_hash[32], struct biar_meta *meta,
    struct block_index ***extras_out, uint32_t **exc_idxs_out, bool live_boot)
{
    uint32_t arena_rows = (uint32_t)(arena_bytes / sizeof(*arena));
    uint32_t arena_live = 0, extra_count = 0;
    if (!biar_audit_arena_rows(arena, arena_rows, &arena_live, !live_boot) ||
        !biar_collect_extra_rows(ms, arena, arena_rows, arena_live,
                                 extras_out, &extra_count) ||
        (live_boot && extra_count > 0) ||
        !biar_encode_cold_span(ms, arena, arena_rows, meta, exc_idxs_out) ||
        !biar_stat_flat_and_verify_header(datadir, identity, &meta->flat_st) ||
        !biar_msync_and_stat_arena(datadir, arena, arena_bytes, &meta->arena_st) ||
        !biar_compute_arena_merkle_sha3(arena, arena_bytes,
                                        meta->arena_merkle_sha3))
        return false; // raw-return-ok:caller logs and cleans up
    meta->mmap_base = (uint64_t)(uintptr_t)arena;
    meta->arena_rows = arena_rows;
    meta->arena_live = arena_live;
    meta->arena_bytes = (uint64_t)arena_bytes;
    meta->extra_rows = extra_count;
    meta->total_rows = arena_live + extra_count;
    meta->tip_height = tip_height;
    memcpy(meta->tip_hash, tip_hash, 32);
    memcpy(meta->flat_payload_sha3, identity->payload_sha3, 32);
    meta->flat_payload_size = identity->payload_size;
    return true;
}

static bool biar_persist_linux(
    const char *datadir, struct main_state *ms,
    const struct block_index_flat_identity *identity,
    int32_t tip_height, const uint8_t tip_hash[32], bool live_boot)
{
    struct block_index *arena = NULL;
    size_t arena_bytes = 0;
    if (!biar_persist_inputs_valid(datadir, ms, identity, tip_height, tip_hash,
                                   &arena, &arena_bytes)) {
        block_index_arena_sidecar_remove(datadir);
        return false; // raw-return-ok:persist preconditions not met
    }
    struct block_index **extras = NULL;
    uint32_t *exc_idxs = NULL;
    struct biar_meta meta;
    memset(&meta, 0, sizeof(meta));
    int64_t t0 = platform_time_monotonic_ms();
    bool ok = biar_persist_build_meta(datadir, ms, arena, arena_bytes,
                                      identity, tip_height, tip_hash, &meta,
                                      &extras, &exc_idxs, live_boot) &&
              biar_write_sidecar_atomic(datadir, &meta, exc_idxs, extras);
    free(extras);
    free(exc_idxs);
    if (!ok) {
        block_index_arena_sidecar_remove(datadir);
        LOG_WARN("block_index_arena",
                 "Clean-shutdown arena persist skipped/failed; next boot will "
                 "run full flat load");
        return false;
    }
    LOG_INFO("block_index_arena",
             "Persisted clean-shutdown arena sidecar (%u arena rows, %u extra, "
             "%zu bytes, cold=%u) in %lldms",
             meta.arena_live, meta.extra_rows, arena_bytes, meta.cold_count,
             (long long)(platform_time_monotonic_ms() - t0));
    return true;
}

/* ── Boot-time verified arena resume ────────────────────────────────── */

static bool biar_read_sidecar(const char *datadir, uint8_t **buf_out,
                              size_t *len_out, struct biar_meta *meta_out)
{
    *buf_out = NULL;
    *len_out = 0;
    char path[1088];
    if (!biar_join_path(path, sizeof(path), datadir, BIAR_SIDECAR_LEAF))
        return false; // raw-return-ok:path overflow
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return false; // raw-return-ok:absent sidecar is normal on first boot
    struct biar_file_stat st;
    if (!biar_stat_from_fd(fd, &st) || st.size < BIAR_HEADER_BYTES ||
        st.size > BIAR_MAX_SIDECAR_BYTES) {
        close(fd);
        return false; // raw-return-ok:sidecar size out of range
    }
    uint8_t *buf = zcl_malloc((size_t)st.size, "biar sidecar read");
    if (!buf) {
        close(fd);
        return false; // raw-return-ok:zcl_malloc logged failure
    }
    bool read_ok = biar_pread_exact(fd, buf, (size_t)st.size, 0);
    close(fd);
    if (!read_ok || !biar_decode_header(buf, (size_t)st.size, meta_out) ||
        !biar_meta_sizes_valid(meta_out, (size_t)st.size)) {
        free(buf);
        return false; // raw-return-ok:sidecar decode/size check failed
    }
    uint8_t computed[32];
    biar_compute_meta_sha3(buf, (size_t)st.size, computed);
    if (memcmp(computed, meta_out->meta_sha3, 32) != 0) {
        free(buf);
        return false; // raw-return-ok:sidecar SHA3 mismatch
    }
    *buf_out = buf;
    *len_out = (size_t)st.size;
    return true;
}

static bool biar_verify_flat_file(const char *datadir,
                                  const struct biar_meta *meta,
                                  uint8_t anchor_buf[BIFA_TRAILER_MAX],
                                  size_t *anchor_len_out)
{
    *anchor_len_out = 0;
    char flat_path[1088];
    if (!biar_join_path(flat_path, sizeof(flat_path), datadir, BIAR_FLAT_LEAF))
        return false; // raw-return-ok:path overflow
    int ffd = open(flat_path, O_RDONLY | O_NOFOLLOW);
    if (ffd < 0)
        return false; // raw-return-ok:flat file unavailable
    struct biar_file_stat st;
    struct ssio_sidecar_header hdr;
    bool ok = biar_stat_from_fd(ffd, &st) &&
              biar_stat_eq(&st, &meta->flat_st) &&
              st.size >= SSIO_EMBEDDED_HEADER_BYTES + 8u &&
              biar_pread_exact(ffd, &hdr, sizeof(hdr), 0) &&
              memcmp(hdr.magic, BII_EMBEDDED_MAGIC, 4) == 0 &&
              hdr.version == BII_EMBEDDED_VERSION &&
              hdr.body_size == meta->flat_payload_size &&
              memcmp(hdr.body_sha3, meta->flat_payload_sha3, 32) == 0;
    if (ok) {
        uint64_t expected = (uint64_t)SSIO_EMBEDDED_HEADER_BYTES + 8u +
                            (uint64_t)meta->total_rows *
                                sizeof(struct block_index_flat);
        if (st.size < expected) {
            ok = false;
        } else if (st.size > expected) {
            uint64_t tlen = st.size - expected;
            if (tlen > BIFA_TRAILER_MAX ||
                !biar_pread_exact(ffd, anchor_buf, (size_t)tlen, expected))
                ok = false;
            else
                *anchor_len_out = (size_t)tlen;
        }
    }
    close(ffd);
    return ok;
}

static bool biar_cold_window_matches(const struct biar_meta *meta)
{
    size_t window = block_index_flat_cold_window_bytes();
    size_t expected_cold = meta->arena_bytes > window
        ? ((size_t)meta->arena_bytes - window) / sizeof(struct block_index)
        : 0;
    if (meta->flags & BIAR_FLAG_HAS_COLD_SPAN)
        return expected_cold > 0 && meta->cold_count == expected_cold;
    return expected_cold == 0 && meta->cold_count == 0 &&
           meta->cold_n_exceptions == 0;
}

static struct block_index *biar_map_arena_fixed(const char *datadir,
                                                const struct biar_meta *meta)
{
    char arena_path[1088];
    if (!biar_join_path(arena_path, sizeof(arena_path), datadir,
                        BIAR_ARENA_LEAF))
        return NULL;
    int afd = open(arena_path, O_RDWR | O_NOFOLLOW);
    if (afd < 0)
        return NULL;
    struct biar_file_stat st;
    if (!biar_stat_from_fd(afd, &st) || !biar_stat_eq(&st, &meta->arena_st) ||
        st.size != meta->arena_bytes) {
        close(afd);
        return NULL;
    }
    void *want = (void *)(uintptr_t)meta->mmap_base;
    void *view = mmap(want, (size_t)meta->arena_bytes, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_FIXED_NOREPLACE, afd, 0);
    int saved_err = errno;
    close(afd);
    if (view == MAP_FAILED) {
        LOG_INFO("block_index_arena",
                 "Arena resume MAP_FIXED_NOREPLACE at %p declined: %s",
                 want, strerror(saved_err));
        return NULL;
    }
    if ((uintptr_t)view != (uintptr_t)meta->mmap_base) {
        (void)munmap(view, (size_t)meta->arena_bytes);
        return NULL;
    }
    return (struct block_index *)view;
}

static inline void biar_prefetch_bucket(const struct block_map *bm,
                                        const struct block_index *arena,
                                        uint32_t i, uint32_t count)
{
#if defined(__GNUC__) || defined(__clang__)
    if (i + 8 >= count || !arena[i + 8].phashBlock)
        return;
    uint64_t h;
    memcpy(&h, arena[i + 8].hashBlock.data, 8);
    __builtin_prefetch(&bm->buckets[h & (bm->capacity - 1)], 1, 1);
#else
    (void)bm; (void)arena; (void)i; (void)count;
#endif
}

/* Insert an already-populated slot without touching its bytes (zero dirtying). */
static bool biar_bucket_insert_readonly(struct block_map *bm,
                                        struct block_index *slot)
{
    uint64_t h;
    memcpy(&h, slot->hashBlock.data, 8);
    size_t b = (size_t)h & (bm->capacity - 1u);
    for (size_t probe = 0; probe < bm->capacity; probe++) {
        if (!bm->buckets[b].index) {
            bm->buckets[b].index = slot;
            bm->size++;
            return true;
        }
        if (uint256_eq(&bm->buckets[b].index->hashBlock, &slot->hashBlock))
            return false; // raw-return-ok:duplicate hash in resumed arena
        b = (b + 1u) & (bm->capacity - 1u);
    }
    return false; // raw-return-ok:hash table full
}

static bool biar_rebuild_arena_buckets(struct block_map *bm,
                                       struct block_index *arena,
                                       uint32_t rows, uint32_t expected_live)
{
    uint32_t live = 0;
    const unsigned bad_status = (unsigned)(BLOCK_FAILED_MASK |
                                           BLOCK_REVALIDATE_PENDING |
                                           BLOCK_OPERATOR_INVALID);
    for (uint32_t i = 0; i < rows; i++) {
        biar_prefetch_bucket(bm, arena, i, rows);
        struct block_index *slot = &arena[i];
        if (!slot->phashBlock)
            continue;
        if (slot->phashBlock != &slot->hashBlock || slot->ext != NULL ||
            (slot->nStatus & bad_status) != 0 ||
            !biar_link_target_live(slot->pprev, arena, rows) ||
            !biar_link_target_live(slot->pskip, arena, rows))
            return false; // raw-return-ok:slot pointer, status, or link guard
        if (!biar_bucket_insert_readonly(bm, slot))
            return false; // raw-return-ok:bucket insert failed
        live++;
    }
    return live == expected_live;
}

static void biar_fill_extra_row(struct block_index *dst,
                                const struct block_index_flat *src,
                                uint32_t effective_bits)
{
    memcpy(dst->hashBlock.data, src->hash, 32);
    dst->phashBlock = &dst->hashBlock;
    dst->nHeight = src->height;
    dst->nBits = effective_bits;
    dst->nTime = src->n_time;
    dst->nVersion = src->n_version;
    dst->nStatus = src->n_status;
    dst->nFile = src->n_file;
    dst->nDataPos = src->n_data_pos;
    dst->nUndoPos = src->n_undo_pos;
    dst->nTx = src->n_tx;
    dst->nChainTx = src->n_chain_tx;
    memcpy(dst->nChainWork.pn, src->chain_work, 32);
    dst->nCachedBranchId = src->n_cached_branch_id;
    memcpy(dst->hashFinalSaplingRoot.data, src->sapling_root, 32);
}

static bool biar_install_extra_rows(struct main_state *ms,
                                    const uint8_t *extra_bytes, uint32_t count,
                                    struct block_index **extra_arena_out)
{
    *extra_arena_out = NULL;
    if (count == 0)
        return true;
    struct block_index *rows = zcl_calloc(count, sizeof(*rows),
                                          "biar resumed extra rows");
    if (!rows)
        return false; // raw-return-ok:zcl_calloc logged failure
    const struct chain_params *cp = chain_params_get();
    int32_t ckpt_h = get_rom_state_checkpoint()->height;
    for (uint32_t i = 0; i < count; i++) {
        struct block_index_flat flat;
        memcpy(&flat, extra_bytes + (size_t)i * sizeof(flat), sizeof(flat));
        uint32_t effective_bits = flat.n_bits;
        if (uint256_is_null((const struct uint256 *)flat.hash) ||
            !block_index_row_admissible(flat.height, flat.hash, flat.prev_hash,
                                        flat.n_bits, cp, &effective_bits)) {
            free(rows);
            return false; // raw-return-ok:extra row failed admission
        }
        biar_fill_extra_row(&rows[i], &flat, effective_bits);
        (void)block_index_apply_persisted_failure_trust(&rows[i], ckpt_h);
        if (!biar_bucket_insert_readonly(&ms->map_block_index, &rows[i])) {
            free(rows);
            return false; // raw-return-ok:extra row bucket insert failed
        }
    }
    for (uint32_t i = 0; i < count; i++) {
        struct block_index_flat flat;
        memcpy(&flat, extra_bytes + (size_t)i * sizeof(flat), sizeof(flat));
        if (!uint256_is_null((const struct uint256 *)flat.prev_hash)) {
            struct uint256 prev_h;
            memcpy(prev_h.data, flat.prev_hash, 32);
            rows[i].pprev = block_map_find(&ms->map_block_index, &prev_h);
        }
    }
    struct block_index **sorted = zcl_malloc((size_t)count * sizeof(*sorted),
                                             "biar extra forward pass");
    if (!sorted) {
        free(rows);
        return false; // raw-return-ok:zcl_malloc logged failure
    }
    for (uint32_t i = 0; i < count; i++)
        sorted[i] = &rows[i];
    block_index_sort_forward_pass_input(sorted, count);
    block_index_forward_pass(sorted, count);
    free(sorted);
    *extra_arena_out = rows;
    return true;
}

static bool biar_idx_to_ptr(uint32_t idx, struct block_index *arena,
                            uint32_t limit, struct block_index **out)
{
    if (idx == BIAR_IDX_NONE) {
        *out = NULL;
        return true;
    }
    if (idx >= limit || arena[idx].phashBlock != &arena[idx].hashBlock)
        return false; // raw-return-ok:index out of range or non-live slot
    *out = &arena[idx];
    return true;
}

static bool biar_restore_cold_span(struct main_state *ms,
                                   struct block_index *arena,
                                   const struct biar_meta *meta,
                                   const uint8_t *exc_raw)
{
    if (!(meta->flags & BIAR_FLAG_HAS_COLD_SPAN)) {
        block_index_flat_cold_span_clear();
        return true;
    }
    struct block_index_cold_scan_summary sum;
    memset(&sum, 0, sizeof(sum));
    bool has_sum = (meta->flags & BIAR_FLAG_HAS_SCAN_SUMMARY) != 0;
    if (has_sum) {
        if (!biar_idx_to_ptr(meta->sum_best_idx, arena, meta->cold_count,
                             &sum.best_header) ||
            !biar_idx_to_ptr(meta->sum_fb_idx, arena, meta->cold_count,
                             &sum.fallback) ||
            !biar_idx_to_ptr(meta->sum_reidx_idx, arena, meta->cold_count,
                             &sum.reindex_best))
            return false; // raw-return-ok:cold summary index invalid
        memcpy(sum.best_header_work, meta->sum_best_work,
               sizeof(sum.best_header_work));
        sum.best_header_height = meta->sum_best_height;
        memcpy(sum.fallback_work, meta->sum_fb_work,
               sizeof(sum.fallback_work));
        sum.reindex_best_height = meta->sum_reidx_height;
        sum.max_have_data_h = meta->sum_max_have_data_h;
        sum.have_data_count = meta->sum_have_data_count;
        sum.missing_header_data = meta->sum_missing_header_data;
        sum.has_clearable_failed =
            (meta->flags & BIAR_FLAG_SUM_CLEARABLE_FAILED) != 0;
        sum.has_zero_work = (meta->flags & BIAR_FLAG_SUM_ZERO_WORK) != 0;
        sum.all_have_data_to_genesis =
            (meta->flags & BIAR_FLAG_SUM_ALL_DATA_GENESIS) != 0;
        sum.have_data_closed_to_genesis =
            (meta->flags & BIAR_FLAG_SUM_DATA_CLOSED_GENESIS) != 0;
    }
    uint32_t *exc_idxs = NULL;
    if (meta->cold_n_exceptions > 0) {
        exc_idxs = zcl_malloc((size_t)meta->cold_n_exceptions * sizeof(*exc_idxs),
                              "biar restore exc");
        if (!exc_idxs)
            return false; // raw-return-ok:zcl_malloc logged failure
        for (uint32_t i = 0; i < meta->cold_n_exceptions; i++)
            exc_idxs[i] = zcl_read_u32_le(exc_raw + (size_t)i * 4u);
    }
    bool ok = block_index_flat_cold_span_restore(
        ms, arena, meta->cold_count, meta->cold_max_height, exc_idxs,
        meta->cold_n_exceptions,
        (meta->flags & BIAR_FLAG_COLD_NBITS_CLEAN) != 0,
        (meta->flags & BIAR_FLAG_COLD_NTX_CLEAN) != 0, has_sum,
        has_sum ? &sum : NULL);
    free(exc_idxs);
    return ok;
}

static void biar_rollback_map(struct main_state *ms, struct block_index *extras,
                              uint32_t extra_count)
{
    struct block_map *bm = &ms->map_block_index;
    if (bm->buckets && bm->capacity > 0)
        memset(bm->buckets, 0, bm->capacity * sizeof(*bm->buckets));
    bm->size = 0;
    if (extras) {
        for (uint32_t i = 0; i < extra_count; i++)
            block_index_hdrext_free(&extras[i]);
        free(extras);
    }
}

static bool biar_expectation_matches(
    const struct biar_meta *meta,
    const struct block_index_arena_expectation *expected)
{
    return expected && expected->entry_count > 0 && expected->tip_height >= 0 &&
           meta->total_rows == expected->entry_count &&
           meta->tip_height == expected->tip_height &&
           memcmp(meta->tip_hash, expected->tip_hash, 32) == 0;
}

static bool biar_fail_resume(const char *datadir, const char *reason,
                             uint8_t *sidecar_buf, struct block_index *arena,
                             size_t arena_bytes, struct main_state *ms,
                             struct block_index *extras, uint32_t extra_count)
{
    block_index_flat_identity_forget();
    if (ms && (arena || extras))
        biar_rollback_map(ms, extras, extra_count);
    if (arena)
        (void)munmap(arena, arena_bytes);
    free(sidecar_buf);
    block_index_arena_sidecar_remove(datadir);
    atomic_fetch_add_explicit(&g_bil_arena_resume_misses, 1,
                              memory_order_relaxed);
    LOG_INFO("block_index_arena",
             "Arena resume declined (%s); falling back to full flat load",
             reason);
    return false;
}

static bool biar_resume_install_map(struct main_state *ms,
                                    struct block_index *arena,
                                    const struct biar_meta *meta,
                                    const uint8_t *sidecar_buf,
                                    struct block_index **extras_out)
{
    *extras_out = NULL;
    if (!block_map_reserve(&ms->map_block_index, meta->total_rows) ||
        !biar_rebuild_arena_buckets(&ms->map_block_index, arena,
                                    meta->arena_rows, meta->arena_live))
        return false; // raw-return-ok:bucket rebuild failed
    const uint8_t *exc_raw = sidecar_buf + BIAR_HEADER_BYTES;
    const uint8_t *extra_raw = exc_raw + (size_t)meta->cold_n_exceptions * 4u;
    if (!biar_install_extra_rows(ms, extra_raw, meta->extra_rows, extras_out))
        return false; // raw-return-ok:extra row install failed
    if (ms->map_block_index.size != meta->total_rows ||
        !biar_tip_matches_map(ms, meta->tip_height, meta->tip_hash))
        return false; // raw-return-ok:resumed tip or map size mismatch
    return biar_restore_cold_span(ms, arena, meta, exc_raw);
}

static void biar_resume_publish(const char *datadir, struct main_state *ms,
                                struct block_index *arena,
                                const struct biar_meta *meta,
                                const uint8_t *anchor_buf, size_t anchor_len,
                                int64_t t0_ms)
{
    if (anchor_len > 0) {
        struct zcl_result ar = block_index_flat_anchor_apply(
            ms, anchor_buf, anchor_len);
        if (!ar.ok)
            LOG_WARN("block_index_arena", "anchor apply: %s", ar.message);
    }
    bil_flat_arena_register_resumed(ms, arena, (size_t)meta->arena_bytes);
    struct block_index_flat_identity ident = {
        .payload_size = meta->flat_payload_size,
        .row_count = meta->total_rows,
    };
    memcpy(ident.payload_sha3, meta->flat_payload_sha3, 32);
    block_index_flat_identity_remember(datadir, &ident);
    atomic_fetch_add_explicit(&g_bil_arena_resume_hits, 1,
                              memory_order_relaxed);
    int64_t elapsed_ms = platform_time_monotonic_ms() - t0_ms;
    printf("[boot]   %-28s %lldms (rows=%u extra=%u)\n",
           "blkidx.arena_resume", (long long)elapsed_ms,
           meta->arena_live, meta->extra_rows);
    LOG_INFO("block_index_arena",
             "Resumed verified block-index arena at %p (%u arena + %u extra "
             "rows, cold=%u) in %lldms",
             (void *)arena, meta->arena_live, meta->extra_rows,
             meta->cold_count, (long long)elapsed_ms);
}

static bool biar_try_resume_linux(
    const char *datadir, struct main_state *ms,
    const struct block_index_arena_expectation *expected)
{
    if (!datadir || !datadir[0] || !ms || !expected ||
        ms->map_block_index.size != 0 || chain_research_profile_current())
        return false; // raw-return-ok:resume preconditions not met
    int64_t t0_ms = platform_time_monotonic_ms();
    uint8_t *sidecar_buf = NULL;
    size_t sidecar_len = 0;
    struct biar_meta meta;
    if (!biar_read_sidecar(datadir, &sidecar_buf, &sidecar_len, &meta))
        return biar_fail_resume(datadir, "sidecar_missing_or_invalid",
                                NULL, NULL, 0, NULL, NULL, 0);
    if (!biar_expectation_matches(&meta, expected) ||
        !biar_cold_window_matches(&meta))
        return biar_fail_resume(datadir, "expectation_or_window_mismatch",
                                sidecar_buf, NULL, 0, NULL, NULL, 0);
    uint8_t anchor_buf[BIFA_TRAILER_MAX];
    size_t anchor_len = 0;
    if (!biar_verify_flat_file(datadir, &meta, anchor_buf, &anchor_len))
        return biar_fail_resume(datadir, "flat_file_stat_or_header_mismatch",
                                sidecar_buf, NULL, 0, NULL, NULL, 0);
    struct block_index *arena = biar_map_arena_fixed(datadir, &meta);
    if (!arena)
        return biar_fail_resume(datadir, "mmap_fixed_noreplace_unavailable",
                                sidecar_buf, NULL, 0, NULL, NULL, 0);
    uint8_t computed_merkle[32];
    if (!biar_compute_arena_merkle_sha3(arena, (size_t)meta.arena_bytes,
                                        computed_merkle) ||
        memcmp(computed_merkle, meta.arena_merkle_sha3, 32) != 0)
        return biar_fail_resume(datadir, "arena_merkle_sha3_mismatch",
                                sidecar_buf, arena, (size_t)meta.arena_bytes,
                                NULL, NULL, 0);
    struct block_index *extras = NULL;
    if (!biar_resume_install_map(ms, arena, &meta, sidecar_buf, &extras))
        return biar_fail_resume(datadir, "map_or_cold_span_restore_failed",
                                sidecar_buf, arena, (size_t)meta.arena_bytes,
                                ms, extras, meta.extra_rows);
    biar_resume_publish(datadir, ms, arena, &meta, anchor_buf, anchor_len,
                        t0_ms);
    free(sidecar_buf);
    return true;
}

#ifdef ZCL_TESTING
static bool biar_test_unmap_linux(struct main_state *ms)
{
    void *base = NULL;
    size_t bytes = 0;
    if (!bil_flat_arena_detach_for_test(ms, &base, &bytes) || !base || !bytes)
        return false; // raw-return-ok:test helper when no arena attached
    return munmap(base, bytes) == 0;
}

static bool biar_test_read_saved_base_linux(const char *datadir,
                                            uintptr_t *base_out)
{
    if (!base_out)
        return false; // raw-return-ok:test helper null out-pointer
    uint8_t *buf = NULL;
    size_t len = 0;
    struct biar_meta meta;
    if (!biar_read_sidecar(datadir, &buf, &len, &meta))
        return false; // raw-return-ok:test helper when sidecar absent
    *base_out = (uintptr_t)meta.mmap_base;
    free(buf);
    return true;
}
#endif

#endif /* defined(__linux__) && defined(MAP_FIXED_NOREPLACE) */

bool block_index_arena_persist(
    const char *datadir, struct main_state *ms,
    const struct block_index_flat_identity *identity,
    int32_t tip_height, const uint8_t tip_hash[32], bool live_boot)
{
#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)
    return biar_persist_linux(datadir, ms, identity, tip_height, tip_hash,
                              live_boot);
#else
    (void)datadir; (void)ms; (void)identity; (void)tip_height;
    (void)tip_hash; (void)live_boot;
    return false; // raw-return-ok:MAP_FIXED_NOREPLACE unsupported on platform
#endif
}

bool block_index_arena_try_resume(
    const char *datadir, struct main_state *ms,
    const struct block_index_arena_expectation *expected)
{
#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)
    return biar_try_resume_linux(datadir, ms, expected);
#else
    (void)datadir; (void)ms; (void)expected;
    return false; // raw-return-ok:MAP_FIXED_NOREPLACE unsupported on platform
#endif
}

#ifdef ZCL_TESTING
void block_index_arena_test_set_msync_fail(bool fail)
{
#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)
    atomic_store_explicit(&g_biar_test_msync_fail, fail, memory_order_relaxed);
#else
    (void)fail;
#endif
}

bool block_index_arena_test_unmap(struct main_state *ms)
{
#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)
    return biar_test_unmap_linux(ms);
#else
    (void)ms;
    return false; // raw-return-ok:unsupported platform stub
#endif
}

bool block_index_arena_test_read_saved_base(const char *datadir,
                                            uintptr_t *base_out)
{
#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)
    return biar_test_read_saved_base_linux(datadir, base_out);
#else
    (void)datadir; (void)base_out;
    return false; // raw-return-ok:unsupported platform stub
#endif
}

bool block_index_arena_test_reseal_flipped_merkle(uint8_t *buf, size_t len)
{
#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)
    if (!buf || len < BIAR_HEADER_BYTES || len > BIAR_MAX_SIDECAR_BYTES)
        return false; // raw-return-ok:test helper rejects a short sidecar
    buf[BIAR_O_ARENA_MERKLE_SHA3] ^= 0x01u;
    uint8_t dig[32];
    biar_compute_meta_sha3(buf, len, dig);
    memcpy(buf + BIAR_O_META_SHA3, dig, 32);
    return true;
#else
    (void)buf;
    (void)len;
    return false; // raw-return-ok:unsupported platform stub
#endif
}
#endif
