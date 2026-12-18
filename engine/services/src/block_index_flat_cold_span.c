/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Boot-time cold span of the canonical file-backed block index arena.
 * Recorded while the pages are still resident, then used by the height
 * census to skip historical entries without faulting them back in.
 * Also reclaims that prefix when a later walk faults it back in.
 */
// one-result-type-ok:cold-span-predicate
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include "services/block_index_loader.h"

#include "block_index_flat_internal.h"
#include "chain/chain.h"
#include "core/arith_uint256.h"
#include "platform/os_proc.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#if defined(__linux__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>
#endif

struct cold_span_record {
    _Atomic uint32_t refs;
    const struct main_state *owner;
    uintptr_t lo;
    uintptr_t hi;
    int max_height;
    struct block_index **exceptions;
    size_t n_exceptions;
    bool cold_nbits_clean;
    bool cold_ntx_clean;
    bool has_scan_summary;
    _Atomic bool scan_dirtied;
    struct block_index_cold_scan_summary scan_summary;
};

_Static_assert(sizeof(((struct arith_uint256 *)0)->pn) ==
                   sizeof(((struct block_index_cold_scan_summary *)0)->best_header_work),
               "cold_scan_summary work width must match arith_uint256");

struct cold_scan_buf {
    struct block_index **items;
    size_t count;
    size_t cap;
};

static pthread_mutex_t g_span_mu = PTHREAD_MUTEX_INITIALIZER;
static struct cold_span_record *g_span;
static _Atomic int64_t g_bil_flat_reclaim_last_ms = -1;
static _Atomic int64_t g_bil_flat_reclaim_log_ms = -1;
static int64_t g_bil_flat_reage_last_ms;
static int64_t g_bil_flat_reage_last_height = -1;

void bil_flat_reclaim_note_aged(int64_t now_ms)
{
    atomic_store(&g_bil_flat_reclaim_last_ms, now_ms);
}

void bil_flat_reclaim_clock_reset(void)
{
    g_bil_flat_reage_last_ms = 0;
    g_bil_flat_reage_last_height = -1;
    atomic_store(&g_bil_flat_reclaim_last_ms, -1);
    atomic_store(&g_bil_flat_reclaim_log_ms, -1);
}
#ifdef ZCL_TESTING
static _Atomic size_t g_test_window;
#endif

static size_t cold_window_bytes(void)
{
#ifdef ZCL_TESTING
    size_t override_bytes = atomic_load(&g_test_window);
    if (override_bytes)
        return override_bytes;
#endif
    return BLOCK_INDEX_ARENA_HOT_WINDOW_BYTES;
}

size_t block_index_flat_cold_window_bytes(void)
{
    return cold_window_bytes();
}

static void cold_record_release(struct cold_span_record *rec)
{
    if (!rec)
        return;
    if (atomic_fetch_sub_explicit(&rec->refs, 1, memory_order_acq_rel) == 1) {
        free(rec->exceptions);
        free(rec);
    }
}

static void cold_span_swap(struct cold_span_record *next)
{
    pthread_mutex_lock(&g_span_mu);
    struct cold_span_record *prev = g_span;
    g_span = next;
    pthread_mutex_unlock(&g_span_mu);
    cold_record_release(prev);
}

void block_index_flat_cold_span_clear(void)
{
    cold_span_swap(NULL);
}

static bool cold_grow(struct cold_scan_buf *buf)
{
    if (buf->count != buf->cap)
        return true;
    const size_t max_items = SIZE_MAX / sizeof(*buf->items);
    if (buf->cap > max_items / 2) {
        LOG_WARN("block_index_flat",
                 "Block index cold span: exception list capacity overflow (%zu)",
                 buf->cap);
        return false;
    }
    size_t cap = buf->cap ? buf->cap * 2 : 64;
    if (cap > max_items) {
        LOG_WARN("block_index_flat",
                 "Block index cold span: exception list capacity overflow (%zu)",
                 cap);
        return false;
    }
    struct block_index **grown = zcl_realloc(buf->items, cap * sizeof(*grown),
                                             "block index cold exceptions");
    if (!grown) {
        LOG_WARN("block_index_flat",
                 "Block index cold span: exception list growth failed (cap=%zu)",
                 cap);
        return false;
    }
    buf->items = grown;
    buf->cap = cap;
    return true;
}

static bool cold_linked(const struct block_index *p)
{
    return p->nHeight >= 1 && p->pprev &&
           (int64_t)p->nHeight == (int64_t)p->pprev->nHeight + 1;
}

static bool cold_nbits_zero(const struct block_index *p)
{
    return p->phashBlock && p->nHeight > 0 &&
           (p->nStatus & BLOCK_HAVE_DATA) != 0 && p->nBits == 0;
}

static bool cold_ntx_needs_recovery(const struct block_index *p)
{
    return p->phashBlock && p->nHeight > 0 && p->nTx == 0 &&
           (p->nStatus & BLOCK_HAVE_DATA) != 0 &&
           p->nFile >= 0 && p->nDataPos != 0;
}

struct cold_scan_state {
    uintptr_t lo;
    int max_height;
    bool nbits_clean;
    bool ntx_clean;
    struct block_index_cold_scan_summary summary;
};

static bool cold_links_in_cold_to_genesis(const struct block_index *p,
                                          uintptr_t lo)
{
    if (p->nHeight == 0 && p->pprev == NULL)
        return true;
    if (p->nHeight < 1 || !p->pprev || !p->pprev->phashBlock)
        return false;
    uintptr_t prev_addr = (uintptr_t)p->pprev;
    return prev_addr >= lo && prev_addr < (uintptr_t)p &&
           (int64_t)p->nHeight == (int64_t)p->pprev->nHeight + 1;
}

static void cold_scan_track_best_header(
    struct block_index_cold_scan_summary *sum, struct block_index *p)
{
    if (!sum->best_header) {
        sum->best_header = p;
        memcpy(sum->best_header_work, p->nChainWork.pn,
               sizeof(sum->best_header_work));
        sum->best_header_height = p->nHeight;
        return;
    }
    struct arith_uint256 best_w;
    memcpy(best_w.pn, sum->best_header_work, sizeof(best_w.pn));
    bool beats = (arith_uint256_is_zero(&p->nChainWork) ||
                  arith_uint256_is_zero(&best_w))
                     ? p->nHeight > sum->best_header_height
                     : arith_uint256_compare(&p->nChainWork, &best_w) > 0;
    if (beats) {
        sum->best_header = p;
        memcpy(sum->best_header_work, p->nChainWork.pn,
               sizeof(sum->best_header_work));
        sum->best_header_height = p->nHeight;
    }
}

static void cold_scan_track_restore_targets(
    struct block_index_cold_scan_summary *sum, struct block_index *p)
{
    if ((p->nStatus & BLOCK_HAVE_DATA) && p->nChainTx > 0) {
        struct arith_uint256 fb_w;
        memcpy(fb_w.pn, sum->fallback_work, sizeof(fb_w.pn));
        if (!sum->fallback ||
            arith_uint256_compare(&p->nChainWork, &fb_w) > 0) {
            sum->fallback = p;
            memcpy(sum->fallback_work, p->nChainWork.pn,
                   sizeof(sum->fallback_work));
        }
    }
    if (p->pprev && p->nHeight > 0 && p->nChainTx > 0) {
        if (!sum->reindex_best || p->nHeight > sum->reindex_best_height) {
            sum->reindex_best = p;
            sum->reindex_best_height = p->nHeight;
        }
    }
}

static void cold_scan_track_body_coverage(
    struct block_index_cold_scan_summary *sum, const struct block_index *p,
    uintptr_t lo)
{
    bool have_data = (p->nStatus & BLOCK_HAVE_DATA) != 0;
    if (!have_data) {
        sum->all_have_data_to_genesis = false;
        return;
    }
    sum->have_data_count++;
    if (p->nHeight > sum->max_have_data_h)
        sum->max_have_data_h = p->nHeight;
    if (p->nDataPos > 0 && p->nHeight > 0 &&
        (p->nVersion == 0 || p->nTime == 0 || p->nBits == 0))
        sum->missing_header_data++;
    if (!cold_links_in_cold_to_genesis(p, lo) ||
        (p->pprev && !(p->pprev->nStatus & BLOCK_HAVE_DATA))) {
        sum->all_have_data_to_genesis = false;
        sum->have_data_closed_to_genesis = false;
    }
}

static void cold_scan_accumulate_summary(struct cold_scan_state *st,
                                         struct block_index *p)
{
    if ((p->nStatus & BLOCK_FAILED_MASK) &&
        !(p->nStatus & BLOCK_OPERATOR_INVALID))
        st->summary.has_clearable_failed = true;
    if (arith_uint256_is_zero(&p->nChainWork))
        st->summary.has_zero_work = true;
    cold_scan_track_best_header(&st->summary, p);
    cold_scan_track_restore_targets(&st->summary, p);
    cold_scan_track_body_coverage(&st->summary, p, st->lo);
}

static bool cold_consider(struct cold_scan_buf *buf, struct block_index *p,
                          struct cold_scan_state *st)
{
    if (!p->phashBlock)
        return true;
    if (cold_nbits_zero(p))
        st->nbits_clean = false;
    if (cold_ntx_needs_recovery(p))
        st->ntx_clean = false;
    cold_scan_accumulate_summary(st, p);
    if (!cold_linked(p)) {
        if (!cold_grow(buf))
            return false; // raw-return-ok:cold_grow already logged
        buf->items[buf->count++] = p;
        return true;
    }
    if (p->nHeight > st->max_height)
        st->max_height = p->nHeight;
    return true;
}

static bool cold_scan(struct cold_scan_buf *buf, struct block_index *arena,
                      size_t cold_count, struct cold_scan_state *st)
{
    memset(st, 0, sizeof(*st));
    st->lo = (uintptr_t)arena;
    st->nbits_clean = true;
    st->ntx_clean = true;
    st->summary.all_have_data_to_genesis = true;
    st->summary.have_data_closed_to_genesis = true;
    for (size_t i = 0; i < cold_count; i++) {
        if (!cold_consider(buf, &arena[i], st))
            return false; // raw-return-ok:cold_grow already logged
    }
    return true;
}

static struct cold_span_record *cold_record_alloc(
    const struct main_state *ms, uintptr_t lo, uintptr_t hi, int max_height,
    struct block_index **exceptions, size_t n_exceptions)
{
    struct cold_span_record *rec = zcl_calloc(1, sizeof(*rec),
                                              "block index cold span record");
    if (!rec)
        return NULL;
    atomic_init(&rec->refs, 1);
    atomic_init(&rec->scan_dirtied, false);
    rec->owner = ms;
    rec->lo = lo;
    rec->hi = hi;
    rec->max_height = max_height;
    rec->exceptions = exceptions;
    rec->n_exceptions = n_exceptions;
    return rec;
}

void block_index_flat_cold_span_build(struct main_state *ms,
                                     struct block_index *arena,
                                     size_t arena_bytes)
{
    bil_flat_note_cold_span_build_call();
    size_t window = cold_window_bytes();
    cold_span_swap(NULL);
    if (!ms || !arena || !arena_bytes || arena_bytes <= window)
        return; // raw-return-ok:no cold prefix below the hot tip window
    size_t cold_bytes = arena_bytes - window;
    size_t cold_count = cold_bytes / sizeof(struct block_index);
    if (!cold_count)
        return; // raw-return-ok:prefix shorter than one entry
    struct cold_scan_buf buf = {0};
    struct cold_scan_state st = {0};
    if (!cold_scan(&buf, arena, cold_count, &st)) {
        free(buf.items);
        LOG_WARN("block_index_flat",
                 "Block index cold span: exception list allocation failed; "
                 "census will scan the arena");
        return;
    }
    struct cold_span_record *rec = cold_record_alloc(
        ms, (uintptr_t)arena, (uintptr_t)&arena[cold_count], st.max_height,
        buf.items, buf.count);
    if (!rec) {
        free(buf.items);
        LOG_WARN("block_index_flat",
                 "Block index cold span: record allocation failed; "
                 "census will scan the arena");
        return;
    }
    rec->cold_nbits_clean = st.nbits_clean;
    rec->cold_ntx_clean = st.ntx_clean;
    rec->has_scan_summary = true;
    rec->scan_summary = st.summary;
    cold_span_swap(rec);
    LOG_INFO("block_index_flat",
             "Block index cold span: %zu cold entries, max_height=%d, "
             "exceptions=%zu, nbits_clean=%d, ntx_clean=%d, "
             "scan_failed=%d, all_data=%d",
             cold_count, st.max_height, buf.count,
             st.nbits_clean ? 1 : 0, st.ntx_clean ? 1 : 0,
             st.summary.has_clearable_failed ? 1 : 0,
             st.summary.all_have_data_to_genesis ? 1 : 0);
}

static bool cold_restore_exceptions(struct block_index *arena,
                                    size_t cold_count,
                                    const uint32_t *exc_indices,
                                    size_t n_exceptions,
                                    struct block_index ***out)
{
    *out = NULL;
    if (!n_exceptions)
        return true;
    if (!exc_indices || n_exceptions > SIZE_MAX / sizeof(struct block_index *))
        return false; // raw-return-ok:exception array arguments unusable
    struct block_index **exceptions = zcl_malloc(
        n_exceptions * sizeof(*exceptions),
        "block index cold span restored exceptions");
    if (!exceptions)
        return false; // raw-return-ok:allocation failure already logged
    for (size_t i = 0; i < n_exceptions; i++) {
        uint32_t idx = exc_indices[i];
        if ((size_t)idx >= cold_count || (i > 0 && idx <= exc_indices[i - 1]) ||
            arena[idx].phashBlock != &arena[idx].hashBlock) {
            free(exceptions);
            return false; // raw-return-ok:out-of-range, unsorted, or non-live exception index
        }
        exceptions[i] = &arena[idx];
    }
    *out = exceptions;
    return true;
}

bool block_index_flat_cold_span_restore(
    struct main_state *ms, struct block_index *arena, size_t cold_count,
    int max_height, const uint32_t *exc_indices, size_t n_exceptions,
    bool cold_nbits_clean, bool cold_ntx_clean, bool has_scan_summary,
    const struct block_index_cold_scan_summary *summary)
{
    if (!ms || !arena || !cold_count || (has_scan_summary && !summary))
        return false; // raw-return-ok:caller validates restored cold span arguments
    struct block_index **exceptions = NULL;
    if (!cold_restore_exceptions(arena, cold_count, exc_indices, n_exceptions,
                                 &exceptions))
        return false; // raw-return-ok:exception validation/alloc already handled
    struct cold_span_record *rec = cold_record_alloc(
        ms, (uintptr_t)arena, (uintptr_t)&arena[cold_count], max_height,
        exceptions, n_exceptions);
    if (!rec) {
        free(exceptions);
        return false; // raw-return-ok:allocation failure already logged
    }
    rec->cold_nbits_clean = cold_nbits_clean;
    rec->cold_ntx_clean = cold_ntx_clean;
    rec->has_scan_summary = has_scan_summary;
    if (has_scan_summary)
        rec->scan_summary = *summary;
    cold_span_swap(rec);
    return true;
}

bool block_index_flat_cold_span_view(const struct main_state *ms,
                                     struct block_index_flat_cold_span *out)
{
    if (!out)
        return false; // raw-return-ok:no destination for the span
    memset(out, 0, sizeof(*out));
    if (!ms)
        return false; // raw-return-ok:no main state supplied
    pthread_mutex_lock(&g_span_mu);
    struct cold_span_record *rec = g_span;
    if (!rec || rec->owner != ms || rec->hi <= rec->lo) {
        pthread_mutex_unlock(&g_span_mu);
        return false; // raw-return-ok:this state has no boot cold span
    }
    atomic_fetch_add_explicit(&rec->refs, 1, memory_order_relaxed);
    pthread_mutex_unlock(&g_span_mu);
    out->lo = rec->lo;
    out->hi = rec->hi;
    out->max_height = rec->max_height;
    out->exceptions = rec->exceptions;
    out->n_exceptions = rec->n_exceptions;
    out->ref_token = rec;
    out->valid = true;
    out->cold_nbits_clean = rec->cold_nbits_clean;
    out->cold_ntx_clean = rec->cold_ntx_clean;
    out->has_scan_summary = rec->has_scan_summary;
    out->scan_dirtied = atomic_load_explicit(&rec->scan_dirtied,
                                             memory_order_acquire);
    out->scan_summary = rec->scan_summary;
    return true;
}

void block_index_flat_cold_span_mark_scan_dirty(const struct main_state *ms,
                                                const struct block_index *bi)
{
    if (!ms)
        return;
    pthread_mutex_lock(&g_span_mu);
    struct cold_span_record *rec = g_span;
    if (rec && rec->owner == ms && rec->hi > rec->lo) {
        uintptr_t addr = (uintptr_t)bi;
        if (!bi || (addr >= rec->lo && addr < rec->hi))
            atomic_store_explicit(&rec->scan_dirtied, true,
                                  memory_order_release);
    }
    pthread_mutex_unlock(&g_span_mu);
}

void block_index_flat_cold_span_release(struct block_index_flat_cold_span *span)
{
    if (!span)
        return;
    struct cold_span_record *rec = (struct cold_span_record *)span->ref_token;
    memset(span, 0, sizeof(*span));
    cold_record_release(rec);
}

#ifdef ZCL_TESTING
bool block_index_flat_cold_span_test_set(struct main_state *ms,
    uintptr_t lo, uintptr_t hi, int max_height,
    struct block_index **exceptions, size_t n_exceptions)
{
    if (!ms || hi <= lo || (n_exceptions && !exceptions))
        return false; // raw-return-ok:test span arguments are unusable
    if (n_exceptions > SIZE_MAX / sizeof(struct block_index *))
        return false; // raw-return-ok:exception array size overflows
    struct block_index **copy = NULL;
    if (n_exceptions) {
        copy = zcl_malloc(n_exceptions * sizeof(*copy),
                          "cold span test exceptions");
        if (!copy)
            return false; // raw-return-ok:allocation failure already logged
        memcpy(copy, exceptions, n_exceptions * sizeof(*copy));
    }
    struct cold_span_record *rec = cold_record_alloc(
        ms, lo, hi, max_height, copy, n_exceptions);
    if (!rec) {
        free(copy);
        return false; // raw-return-ok:allocation failure already logged
    }
    rec->cold_nbits_clean = true;
    rec->cold_ntx_clean = true;
    cold_span_swap(rec);
    return true;
}

void block_index_flat_cold_span_test_reset(void)
{
    cold_span_swap(NULL);
    atomic_store(&g_test_window, 0);
}

void block_index_flat_cold_span_test_set_window(size_t bytes)
{
    atomic_store(&g_test_window, bytes);
}
#endif

#if defined(__linux__)
static size_t bil_reclaim_cold_bytes(size_t arena_bytes, size_t window_bytes,
                                    size_t *page_size_out)
{
    if (!arena_bytes || window_bytes >= arena_bytes)
        return 0;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return 0;
    size_t page_size = (size_t)page;
    size_t cold = arena_bytes - window_bytes;
    cold -= cold % page_size;
    if (!cold)
        return 0;
    *page_size_out = page_size;
    return cold;
}

/* mincore stays set for a MAP_SHARED page that is only in the page cache.
 * The page-table present bit is what MADV_DONTNEED clears and what RSS counts. */
static int bil_cold_page_hot(const void *page, size_t page_size)
{
    unsigned char vec = 0;
    if (mincore((void *)page, page_size, &vec) != 0 || (vec & 1u) == 0)
        return 0;
    return os_proc_page_mapped(page, page_size);
}

static size_t bil_refault_need(size_t samples)
{
    return samples >= 4 ? (size_t)2 : (size_t)1;
}

static size_t bil_cold_resident_samples(const void *base, size_t cold_bytes,
                                       size_t page_size, size_t *samples_out)
{
    size_t pages = cold_bytes / page_size;
    size_t samples = pages < 8 ? pages : 8;
    *samples_out = samples;
    size_t resident = 0;
    for (size_t i = 0; i < samples; i++) {
        size_t index = 0;
        if (samples > 1)
            index = (i * (pages - 1)) / (samples - 1);
        const char *page = (const char *)base + index * page_size;
        if (bil_cold_page_hot(page, page_size))
            resident++;
    }
    return resident;
}

static void bil_reclaim_log(int64_t now_ms, size_t cold_bytes, size_t window_bytes)
{
    int64_t window_ms = (int64_t)BLOCK_INDEX_ARENA_REAGE_SECONDS * 1000;
    int64_t last_log = atomic_load(&g_bil_flat_reclaim_log_ms);
    if (last_log >= 0 && now_ms - last_log < window_ms)
        return;
    atomic_store(&g_bil_flat_reclaim_log_ms, now_ms);
    LOG_INFO("block_index_flat",
             "Block index arena: reclaimed %zu refaulted cold bytes "
             "below the %zu-byte tip window",
             cold_bytes, window_bytes);
}

static size_t bil_reclaim_linux(void *base, size_t arena_bytes, int64_t now_ms,
                               size_t window_bytes)
{
    size_t page_size = 0;
    size_t cold = bil_reclaim_cold_bytes(arena_bytes, window_bytes, &page_size);
    if (!cold)
        return 0;
    int64_t last_ms = atomic_load(&g_bil_flat_reclaim_last_ms);
    if (last_ms >= 0 &&
        now_ms - last_ms < (int64_t)BLOCK_INDEX_ARENA_REFAULT_COOLDOWN_MS)
        return 0;
    size_t samples = 0;
    size_t resident = bil_cold_resident_samples(base, cold, page_size, &samples);
    if (resident < bil_refault_need(samples))
        return 0;
    if (madvise(base, cold, MADV_DONTNEED) != 0) {
        LOG_WARN("block_index_flat",
                 "Block index arena refault reclaim failed: %s",
                 strerror(errno));
        return 0;
    }
    atomic_store(&g_bil_flat_reclaim_last_ms, now_ms);
    bil_reclaim_log(now_ms, cold, window_bytes);
    return cold;
}
#endif

size_t block_index_flat_age_arena_pages(struct main_state *ms,
                                        size_t window_bytes)
{
    void *base = NULL;
    size_t arena_bytes = 0;
    if (!bil_flat_arena_for_reclaim(ms, &base, &arena_bytes) ||
        window_bytes >= arena_bytes)
        return 0;
#if (defined(__linux__) || defined(__APPLE__)) && defined(MADV_DONTNEED)
    size_t cold_bytes = arena_bytes - window_bytes;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return 0;
    size_t page_size = (size_t)page;
    cold_bytes -= cold_bytes % page_size;
    if (!cold_bytes)
        return 0;
    if (madvise(base, cold_bytes, MADV_DONTNEED) != 0) {
        LOG_WARN("block_index_flat",
                 "Block index arena cold-prefix aging failed: %s",
                 strerror(errno));
        return 0;
    }
    LOG_INFO("block_index_flat",
             "Block index arena: aged %zu cold bytes below the %zu-byte "
             "tip window",
             cold_bytes, window_bytes);
    bil_flat_reclaim_note_aged(platform_time_monotonic_ms());
    return cold_bytes;
#else
    return 0;
#endif
}

size_t block_index_flat_periodic_reage(struct main_state *ms, int tip_height,
                                      int64_t now_ms, size_t window_bytes)
{
    void *base = NULL;
    size_t bytes = 0;
    if (!bil_flat_arena_for_reclaim(ms, &base, &bytes) &&
        bil_flat_arena_has_owner())
        return 0;
    if (tip_height < 0 || now_ms < g_bil_flat_reage_last_ms)
        return 0;
    if (g_bil_flat_reage_last_height >= 0 &&
        now_ms - g_bil_flat_reage_last_ms <
        (int64_t)BLOCK_INDEX_ARENA_REAGE_SECONDS * 1000)
        return 0;
    size_t aged = block_index_flat_age_arena_pages(ms, window_bytes);
    g_bil_flat_reage_last_ms = now_ms;
    g_bil_flat_reage_last_height = tip_height;
    return aged;
}

size_t block_index_flat_paced_reage(struct main_state *ms, int tip_height,
                                    int64_t now_ms, size_t window_bytes)
{
    if (tip_height == g_bil_flat_reage_last_height)
        return 0;
    return block_index_flat_periodic_reage(ms, tip_height, now_ms, window_bytes);
}

#ifdef ZCL_TESTING
void block_index_flat_arena_test_reset(void)
{
    bil_flat_reclaim_clock_reset();
}
#endif

size_t block_index_flat_reclaim_if_refaulted(struct main_state *ms,
                                             int64_t now_ms,
                                             size_t window_bytes)
{
    void *base = NULL;
    size_t arena_bytes = 0;
    if (!bil_flat_arena_for_reclaim(ms, &base, &arena_bytes))
        return 0;
#if defined(__linux__)
    return bil_reclaim_linux(base, arena_bytes, now_ms, window_bytes);
#else
    (void)base;
    (void)arena_bytes;
    (void)now_ms;
    (void)window_bytes;
    return 0;
#endif
}
