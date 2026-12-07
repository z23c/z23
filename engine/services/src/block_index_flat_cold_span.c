/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Boot-time cold span of the canonical file-backed block index arena.
 * Recorded while the pages are still resident, then used by the height
 * census to skip historical entries without faulting them back in.
 */
// one-result-type-ok:cold-span-predicate

#include "services/block_index_loader.h"

#include "chain/chain.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct cold_span_record {
    _Atomic uint32_t refs;
    const struct main_state *owner;
    uintptr_t lo;
    uintptr_t hi;
    int max_height;
    struct block_index **exceptions;
    size_t n_exceptions;
    bool cold_nbits_clean;
};

struct cold_scan_buf {
    struct block_index **items;
    size_t count;
    size_t cap;
};

static pthread_mutex_t g_span_mu = PTHREAD_MUTEX_INITIALIZER;
static struct cold_span_record *g_span;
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

static bool cold_consider(struct cold_scan_buf *buf, struct block_index *p,
                          int *max_height, bool *nbits_clean)
{
    if (!p->phashBlock)
        return true;
    if (cold_nbits_zero(p))
        *nbits_clean = false;
    if (!cold_linked(p)) {
        if (!cold_grow(buf))
            return false; // raw-return-ok:cold_grow already logged
        buf->items[buf->count++] = p;
        return true;
    }
    if (p->nHeight > *max_height)
        *max_height = p->nHeight;
    return true;
}

static bool cold_scan(struct cold_scan_buf *buf, struct block_index *arena,
                      size_t cold_count, int *max_height, bool *nbits_clean)
{
    *max_height = 0;
    *nbits_clean = true;
    for (size_t i = 0; i < cold_count; i++) {
        if (!cold_consider(buf, &arena[i], max_height, nbits_clean))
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
    size_t window = cold_window_bytes();
    cold_span_swap(NULL);
    if (!ms || !arena || !arena_bytes || arena_bytes <= window)
        return; // raw-return-ok:no cold prefix below the hot tip window
    size_t cold_bytes = arena_bytes - window;
    size_t cold_count = cold_bytes / sizeof(struct block_index);
    if (!cold_count)
        return; // raw-return-ok:prefix shorter than one entry
    struct cold_scan_buf buf = {0};
    int max_height = 0;
    bool nbits_clean = true;
    if (!cold_scan(&buf, arena, cold_count, &max_height, &nbits_clean)) {
        free(buf.items);
        LOG_WARN("block_index_flat",
                 "Block index cold span: exception list allocation failed; "
                 "census will scan the arena");
        return;
    }
    struct cold_span_record *rec = cold_record_alloc(
        ms, (uintptr_t)arena, (uintptr_t)&arena[cold_count], max_height,
        buf.items, buf.count);
    if (!rec) {
        free(buf.items);
        LOG_WARN("block_index_flat",
                 "Block index cold span: record allocation failed; "
                 "census will scan the arena");
        return;
    }
    rec->cold_nbits_clean = nbits_clean;
    cold_span_swap(rec);
    LOG_INFO("block_index_flat",
             "Block index cold span: %zu cold entries, max_height=%d, "
             "exceptions=%zu, nbits_clean=%d",
             cold_count, max_height, buf.count, nbits_clean ? 1 : 0);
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
    return true;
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
