/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: per-height block census that lets self-heal conditions find blocks
 * at tip+1 without scanning the whole block map on every poll. */

#include "conditions/block_height_census.h"

#include "base/safe_alloc.h"
#include "chain/chain.h"
#include "platform/time_compat.h"
#include "services/block_index_loader.h"
#include "util/log_macros.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <pthread.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CENSUS_CAP 32
#define CENSUS_BUCKET_BATCH 128
#define CENSUS_COLD_EXCEPTION_MAX 65536
#define CENSUS_HOT_TAIL 16384
/* A census older than this is rebuilt even when nothing visible changed.
 * `nHeight` is written after map insertion and rewritten by header relinks
 * and height repair (in sealed core/ and in many engine files), so there is
 * no single write site to count. A block that gains height H after the census
 * was taken therefore stays unseen for at most this long; a block that loses
 * height H is dropped at once by the live `nHeight` re-check in
 * block_height_find(). */
#define CENSUS_MAX_AGE_SECS 30

struct census {
    const struct block_map *map;
    const struct block_map_entry *buckets;
    size_t capacity;
    size_t size;
    const struct block_index *tip;
    const struct block_index *best_header;
    int height;
    int64_t born;
    size_t n;
    bool valid;
    bool overflow;
    struct block_index *items[CENSUS_CAP];
};

struct census_cold_span {
    const struct block_map *map;
    const struct block_map_entry *build_buckets;
    size_t build_capacity;
    const struct block_index *p_lo;
    const struct block_index *p_hi;
    uintptr_t lo;
    uintptr_t hi;
    int max_height;
    size_t built_size;
    struct block_index **exceptions;
    size_t n_exceptions;
    size_t exceptions_cap;
    bool valid;
};

enum census_cold_mode {
    CENSUS_COLD_INACTIVE = 0,
    CENSUS_COLD_ACTIVE,
    CENSUS_COLD_BUILD,
    CENSUS_COLD_FLAT,
};

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
#define CENSUS_SLOTS 4
static struct census g_census[CENSUS_SLOTS];
static struct census_cold_span g_cold;
static struct block_index_flat_cold_span g_flat;
static unsigned g_next_slot;
#ifdef ZCL_TESTING
static unsigned long g_scans;
static unsigned long g_cold_skips;
static int64_t (*g_test_clock)(void);
static int g_test_hot_tail = CENSUS_HOT_TAIL;
static _Thread_local int g_test_fail_batch_after = -1;
#endif

static int64_t mono_secs(void)
{
#ifdef ZCL_TESTING
    if (g_test_clock)
        return g_test_clock();
#endif
    return platform_time_monotonic_ms() / 1000;
}

static int census_hot_tail(void)
{
#ifdef ZCL_TESTING
    return g_test_hot_tail;
#else
    return CENSUS_HOT_TAIL;
#endif
}

struct census_map_view {
    const struct block_map_entry *buckets;
    size_t capacity;
    size_t size;
};

/* Read the map fingerprint under its lock, then drop the lock before walking. */
static bool census_map_view_read(const struct block_map *m,
                                 struct census_map_view *v)
{
    int rc = pthread_rwlock_rdlock((pthread_rwlock_t *)&m->rwlock);
    if (rc != 0)
        LOG_RETURN(false, "condition",
                   "height census: block map read lock failed: rc=%d; "
                   "could not check blocks at this height. If this keeps "
                   "happening, share this error code with support.", rc);
    v->buckets = m->buckets;
    v->capacity = m->capacity;
    v->size = m->size;
    pthread_rwlock_unlock((pthread_rwlock_t *)&m->rwlock);
    return true;
}

/* A contended owner lock means no safe fingerprint: use the exact scan. */
static bool census_best_header_read(struct main_state *ms,
                                    const struct block_index **out)
{
    *out = NULL;
    if (!zcl_mutex_trylock(&ms->cs_main))
        return false;  // raw-return-ok:contention forces the exact scan
    *out = ms->pindex_best_header;
    zcl_mutex_unlock(&ms->cs_main);
    return true;
}

static bool census_fingerprint_matches(const struct census *c,
                                       const struct census_map_view *v,
                                       int height, const struct block_index *tip,
                                       const struct block_index *best)
{
    return c->buckets == v->buckets && c->capacity == v->capacity &&
           c->size == v->size && c->tip == tip && c->best_header == best &&
           c->height == height && mono_secs() - c->born < CENSUS_MAX_AGE_SECS;
}

static bool census_current(const struct census *c, struct main_state *ms,
                           int height, const struct block_index *tip)
{
    const struct block_map *m = &ms->map_block_index;
    if (!c->valid || c->map != m)
        return false;
    struct census_map_view v;
    if (!census_map_view_read(m, &v))
        return false;  // raw-return-ok:fall back to an exact scan
    const struct block_index *best;
    if (!census_best_header_read(ms, &best))
        return false;  // raw-return-ok:fall back to an exact scan
    return census_fingerprint_matches(c, &v, height, tip, best);
}

struct census_walk {
    size_t next, count;
    bool done;
    struct block_index *items[CENSUS_BUCKET_BATCH];
};

/* Bound each lock lease by physical slots, including holes. Row fields and
 * predicates are read only after unlocking; the bucket array itself is never
 * retained across leases. Returns -1 on lock refusal, 0 at end, 1 for a batch. */
static int census_walk_batch(struct census_walk *walk, const struct block_map *map)
{
    for (;;) {
        if (walk->done) return 0;
        int rc;
#ifdef ZCL_TESTING
        if (g_test_fail_batch_after == -2) rc = EAGAIN;
        else if (g_test_fail_batch_after == 0) { g_test_fail_batch_after = -1; rc = EAGAIN; }
        else {
            if (g_test_fail_batch_after > 0) g_test_fail_batch_after--;
            rc = pthread_rwlock_rdlock((pthread_rwlock_t *)&map->rwlock);
        }
#else
        rc = pthread_rwlock_rdlock((pthread_rwlock_t *)&map->rwlock);
#endif
        if (rc != 0) {
            LOG_RETURN(-1, "condition", "height census: block map batch lock failed: rc=%d", rc);
        }
        size_t remaining = walk->next < map->capacity ? map->capacity - walk->next : 0;
        size_t slots = remaining < CENSUS_BUCKET_BATCH ? remaining : CENSUS_BUCKET_BATCH;
        size_t count = 0;
        for (size_t i = 0; i < slots; i++) {
            struct block_index *p = map->buckets[walk->next + i].index;
            walk->items[count] = p;
            count += p != NULL;
        }
        walk->next += slots;
        walk->done = walk->next >= map->capacity;
        rc = pthread_rwlock_unlock((pthread_rwlock_t *)&map->rwlock);
        if (rc != 0) {
            LOG_RETURN(-1, "condition", "height census: block map batch unlock failed: rc=%d", rc);
        }
        walk->count = count;
        if (count) return 1;
    }
}

static void cold_exceptions_release(void);

static bool cold_in_span(uintptr_t addr)
{
    return addr >= g_cold.lo && addr < g_cold.hi;
}

static bool cold_query_active(struct main_state *ms, int height, size_t size)
{
    if (!g_cold.valid || g_cold.map != &ms->map_block_index)
        return false;
    bool endpoints = active_chain_at(&ms->chain_active, 1) == g_cold.p_lo &&
        active_chain_at(&ms->chain_active, g_cold.max_height) == g_cold.p_hi;
    if (size < g_cold.built_size || !endpoints) {
        g_cold.valid = false;
        return false;
    }
    return height > g_cold.max_height;
}

static enum census_cold_mode cold_start(struct main_state *ms, int height,
                                        const struct census_map_view *v)
{
    int tip_h = active_chain_cached_height(&ms->chain_active);
    int max_height = tip_h - census_hot_tail();
    if (max_height < 1 || height <= max_height)
        return CENSUS_COLD_INACTIVE;
    const struct block_index *p_lo = active_chain_at(&ms->chain_active, 1);
    const struct block_index *p_hi = active_chain_at(&ms->chain_active, max_height);
    uintptr_t lo = (uintptr_t)p_lo;
    uintptr_t hi = (uintptr_t)p_hi;
    if (!p_lo || !p_hi || hi <= lo || p_lo->nHeight != 1 ||
        p_hi->nHeight != max_height)
        return CENSUS_COLD_INACTIVE;
    size_t span = (size_t)(hi - lo);
    size_t bound = ((size_t)max_height + 4096) * sizeof(struct block_index) * 2;
    if (span > bound || (span % sizeof(struct block_index)) != 0)
        return CENSUS_COLD_INACTIVE;
    cold_exceptions_release();
    memset(&g_cold, 0, sizeof(g_cold));
    g_cold.map = &ms->map_block_index;
    g_cold.build_buckets = v->buckets;
    g_cold.build_capacity = v->capacity;
    g_cold.p_lo = p_lo;
    g_cold.p_hi = p_hi;
    g_cold.lo = lo;
    g_cold.hi = hi;
    g_cold.max_height = max_height;
    g_cold.built_size = v->size;
    return CENSUS_COLD_BUILD;
}

static bool flat_cold_begin(struct main_state *ms, int height)
{
    struct block_index_flat_cold_span span;
    if (!block_index_flat_cold_span_view(ms, &span))
        return false; // raw-return-ok:no boot cold span, fall back to dynamic census span
    if (!span.valid || height <= span.max_height) {
        block_index_flat_cold_span_release(&span);
        return false;
    }
    g_flat = span;
    return true;
}

static enum census_cold_mode cold_begin(struct main_state *ms, int height,
                                        const struct census_map_view *v)
{
    if (flat_cold_begin(ms, height))
        return CENSUS_COLD_FLAT;
    if (cold_query_active(ms, height, v->size))
        return CENSUS_COLD_ACTIVE;
    return cold_start(ms, height, v);
}

static void cold_exceptions_release(void)
{
    free(g_cold.exceptions);
    g_cold.exceptions = NULL;
    g_cold.n_exceptions = 0;
    g_cold.exceptions_cap = 0;
}

static bool cold_exception_room(void)
{
    if (g_cold.n_exceptions < g_cold.exceptions_cap)
        return true;
    if (g_cold.exceptions_cap >= CENSUS_COLD_EXCEPTION_MAX)
        return false;
    size_t cap = g_cold.exceptions_cap ? g_cold.exceptions_cap * 2 : 64;
    if (cap > CENSUS_COLD_EXCEPTION_MAX)
        cap = CENSUS_COLD_EXCEPTION_MAX;
    struct block_index **grown = zcl_realloc(
        g_cold.exceptions, cap * sizeof(*grown), "census cold exceptions");
    if (!grown)
        return false;
    g_cold.exceptions = grown;
    g_cold.exceptions_cap = cap;
    return true;
}

static bool cold_is_consistent(const struct block_index *p)
{
    return p->nHeight >= 1 && p->nHeight <= g_cold.max_height && p->pprev &&
           (int64_t)p->nHeight == (int64_t)p->pprev->nHeight + 1;
}

static void cold_note_exception(enum census_cold_mode mode,
                                struct block_index *p)
{
    if (mode != CENSUS_COLD_BUILD || !cold_in_span((uintptr_t)p))
        return;
    if (cold_is_consistent(p) ||
        g_cold.n_exceptions > CENSUS_COLD_EXCEPTION_MAX)
        return;
    if (!cold_exception_room()) {
        g_cold.n_exceptions = CENSUS_COLD_EXCEPTION_MAX + 1;
        return;
    }
    g_cold.exceptions[g_cold.n_exceptions++] = p;
}

static bool flat_is_exception(const struct block_index *p)
{
    size_t lo = 0;
    size_t hi = g_flat.n_exceptions;
    struct block_index *const *ex = g_flat.exceptions;
    uintptr_t want = (uintptr_t)p;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uintptr_t got = (uintptr_t)ex[mid];
        if (got == want)
            return true;
        if (got < want)
            lo = mid + 1;
        else
            hi = mid;
    }
    return false;
}

static bool flat_skip(const struct block_index *p)
{
    uintptr_t addr = (uintptr_t)p;
    if (!g_flat.valid || addr < g_flat.lo || addr >= g_flat.hi ||
        flat_is_exception(p))
        return false;
#ifdef ZCL_TESTING
    g_cold_skips++;
#endif
    return true;
}

static bool cold_skip(enum census_cold_mode mode, const struct block_index *p)
{
    if (mode == CENSUS_COLD_FLAT)
        return flat_skip(p);
    if (mode != CENSUS_COLD_ACTIVE || !cold_in_span((uintptr_t)p))
        return false;
    for (size_t i = 0; i < g_cold.n_exceptions; i++)
        if (g_cold.exceptions[i] == p)
            return false;
#ifdef ZCL_TESTING
    g_cold_skips++;
#endif
    return true;
}

static void cold_finish(const struct block_map *map, enum census_cold_mode mode,
                        bool complete)
{
    if (mode == CENSUS_COLD_FLAT) {
        block_index_flat_cold_span_release(&g_flat);
        return;
    }
    if (mode != CENSUS_COLD_BUILD)
        return;
    struct census_map_view v_after;
    /* Rejected and duplicate flat rows can leave unmapped arena holes. The
     * complete map walk, not physical slot occupancy, proves map coverage. */
    bool stable = complete &&
        census_map_view_read(map, &v_after) &&
        v_after.buckets == g_cold.build_buckets &&
        v_after.capacity == g_cold.build_capacity &&
        g_cold.n_exceptions <= CENSUS_COLD_EXCEPTION_MAX;
    g_cold.valid = stable;
}

enum census_walk_result {
    CENSUS_WALK_ERROR = -1,
    CENSUS_WALK_COMPLETE = 0,
    CENSUS_WALK_STOPPED = 1,
};

static enum census_walk_result census_walk_matching(
    const struct block_map *map, enum census_cold_mode mode,
    bool (*visit)(struct block_index *p, void *ctx), void *ctx)
{
    struct census_walk walk = {0};
    bool stopped = false;
    int step;
    while ((step = census_walk_batch(&walk, map)) > 0) {
        for (size_t i = 0; i < walk.count; i++) {
            struct block_index *p = walk.items[i];
            cold_note_exception(mode, p);
            if (cold_skip(mode, p))
                continue;
            if (!visit(p, ctx)) {
                stopped = true;
                break;
            }
        }
        if (stopped)
            break;
    }
    cold_finish(map, mode, step == 0 && !stopped);
    if (step < 0)
        return CENSUS_WALK_ERROR;
    return stopped ? CENSUS_WALK_STOPPED : CENSUS_WALK_COMPLETE;
}

static bool census_fill_visit(struct block_index *p, void *ctx)
{
    struct census *c = ctx;
    if (p->nHeight != c->height)
        return true;
    if (c->n == CENSUS_CAP) {
        c->overflow = true;
        return false;
    }
    c->items[c->n++] = p;
    return true;
}

/* Gather every block at `height`. A height holding more blocks than the census
 * stores is recorded as an overflow marker, valid until the map size changes. */
static void census_fill(struct census *c, struct main_state *ms, int height,
                        const struct block_index *tip)
{
    struct census_map_view v;
    const struct block_index *best;
    c->valid = false;
    c->map = &ms->map_block_index;
    c->n = 0;
    if (!census_map_view_read(c->map, &v) ||
        !census_best_header_read(ms, &best)) {
        c->overflow = true;
        return;
    }
    c->buckets = v.buckets;
    c->capacity = v.capacity;
    c->size = v.size;
    c->tip = tip;
    c->best_header = best;
    c->height = height;
    c->born = mono_secs();
    c->overflow = false;
#ifdef ZCL_TESTING
    g_scans++;
#endif
    enum census_cold_mode mode = cold_begin(ms, height, &v);
    enum census_walk_result wr = census_walk_matching(
        c->map, mode, census_fill_visit, c);
    if (wr == CENSUS_WALK_ERROR) {
        c->n = 0;
        c->overflow = true;
        return;
    }
    c->valid = true;
}

struct census_find_ctx {
    int height;
    block_height_pred_fn pred;
    void *ctx;
    struct block_index *found;
};

static bool census_find_visit(struct block_index *p, void *ctx)
{
    struct census_find_ctx *f = ctx;
    if (p->nHeight != f->height || !f->pred(p, f->ctx))
        return true;
    f->found = p;
    return false;
}

/* Called with g_mu held so the cold-span view remains stable. */
static struct block_index *scan_find(struct main_state *ms, int height,
                                     block_height_pred_fn pred, void *ctx)
{
    struct census_map_view v;
    if (!census_map_view_read(&ms->map_block_index, &v))
        return NULL;  // raw-return-ok:batch locking also fails closed below
    enum census_cold_mode mode = cold_begin(ms, height, &v);
    struct census_find_ctx f = { .height = height, .pred = pred, .ctx = ctx };
    (void)census_walk_matching(&ms->map_block_index, mode, census_find_visit, &f);
    return f.found;
}

struct block_index *block_height_find(struct main_state *ms, int height,
                                      block_height_pred_fn pred, void *ctx)
{
    if (!ms || !pred)
        return NULL;
    const struct block_index *tip = active_chain_tip(&ms->chain_active);

    struct block_index *found = NULL;
    pthread_mutex_lock(&g_mu);
    struct census *c = NULL;
    for (int i = 0; i < CENSUS_SLOTS && !c; i++)
        if (census_current(&g_census[i], ms, height, tip))
            c = &g_census[i];
    if (!c) {
        c = &g_census[g_next_slot++ % CENSUS_SLOTS];
        census_fill(c, ms, height, tip);
    }
    if (c->overflow) {
        found = scan_find(ms, height, pred, ctx);
    } else {
        for (size_t i = 0; i < c->n && !found; i++) {
            if (c->items[i]->nHeight == height && pred(c->items[i], ctx))
                found = c->items[i];
        }
    }
    pthread_mutex_unlock(&g_mu);
    return found;
}

struct census_collect_ctx {
    int height;
    size_t n;
    bool overflow;
    struct block_index *items[CENSUS_CAP];
};

static bool census_collect_visit(struct block_index *p, void *ctx)
{
    struct census_collect_ctx *c = ctx;
    if (p->nHeight != c->height)
        return true;
    if (c->n == CENSUS_CAP) {
        c->overflow = true;
        return false;
    }
    c->items[c->n++] = p;
    return true;
}

struct census_foreach_ctx {
    int height;
    block_height_pred_fn visit;
    void *ctx;
    size_t matches;
};

static bool census_foreach_visit(struct block_index *p, void *ctx)
{
    struct census_foreach_ctx *f = ctx;
    if (p->nHeight != f->height)
        return true;
    f->matches++;
    return f->visit(p, f->ctx);
}

/* Snapshot-and-release avoids holding g_mu across callbacks in the common
 * <= CENSUS_CAP case; overflow heights (>32 competing blocks) fall back to
 * streaming under g_mu, so callers must not re-enter block_height_census or
 * acquire cs_main inside visit(). */
size_t block_height_foreach(struct main_state *ms, int height,
                            block_height_pred_fn visit, void *ctx)
{
    if (!ms || !visit)
        return 0;
    pthread_mutex_lock(&g_mu);
    struct census_map_view v;
    if (!census_map_view_read(&ms->map_block_index, &v)) {
        pthread_mutex_unlock(&g_mu);
        return 0;  // raw-return-ok:no visit is possible without a map view
    }
    enum census_cold_mode mode = cold_begin(ms, height, &v);
    struct census_collect_ctx c = { .height = height };
    enum census_walk_result wr = census_walk_matching(
        &ms->map_block_index, mode, census_collect_visit, &c);
    if (wr == CENSUS_WALK_ERROR) {
        pthread_mutex_unlock(&g_mu);
        return 0;  // raw-return-ok:census_walk_batch logged the lock error
    }
    if (c.overflow) {
        enum census_cold_mode ov_mode = cold_begin(ms, height, &v);
        struct census_foreach_ctx f = {
            .height = height, .visit = visit, .ctx = ctx
        };
        (void)census_walk_matching(&ms->map_block_index, ov_mode,
                                   census_foreach_visit, &f);
        pthread_mutex_unlock(&g_mu);
        return f.matches;
    }
    pthread_mutex_unlock(&g_mu);
    size_t matches = 0;
    for (size_t i = 0; i < c.n; i++) {
        if (c.items[i]->nHeight != height)
            continue;
        matches++;
        if (!visit(c.items[i], ctx))
            break;
    }
    return matches;
}

struct census_range_ctx {
    int min_height;
    int max_height;
    block_height_pred_fn visit;
    void *ctx;
    size_t matches;
};

static bool census_range_visit(struct block_index *p, void *ctx)
{
    struct census_range_ctx *r = ctx;
    if (p->nHeight < r->min_height || p->nHeight > r->max_height)
        return true;
    r->matches++;
    return r->visit(p, r->ctx);
}

size_t block_height_foreach_range(struct main_state *ms,
                                  int min_height, int max_height,
                                  block_height_pred_fn visit, void *ctx)
{
    if (!ms || !visit || min_height > max_height)
        return 0;
    pthread_mutex_lock(&g_mu);
    struct census_map_view v;
    if (!census_map_view_read(&ms->map_block_index, &v)) {
        pthread_mutex_unlock(&g_mu);
        return 0;  // raw-return-ok:no visit is possible without a map view
    }
    enum census_cold_mode mode = cold_begin(ms, min_height, &v);
    struct census_range_ctx r = {
        .min_height = min_height, .max_height = max_height,
        .visit = visit, .ctx = ctx
    };
    enum census_walk_result wr = census_walk_matching(
        &ms->map_block_index, mode, census_range_visit, &r);
    pthread_mutex_unlock(&g_mu);
    return wr == CENSUS_WALK_ERROR ? 0 : r.matches;
}

#ifdef ZCL_TESTING
void block_height_census_test_fail_batch_after(int count)
{
    g_test_fail_batch_after = count;
}

unsigned long block_height_census_test_scans(void)
{
    pthread_mutex_lock(&g_mu);
    unsigned long n = g_scans;
    pthread_mutex_unlock(&g_mu);
    return n;
}

unsigned long block_height_census_test_cold_skips(void)
{
    pthread_mutex_lock(&g_mu);
    unsigned long n = g_cold_skips;
    pthread_mutex_unlock(&g_mu);
    return n;
}

void block_height_census_test_set_clock(int64_t (*fn)(void))
{
    pthread_mutex_lock(&g_mu);
    g_test_clock = fn;
    pthread_mutex_unlock(&g_mu);
}

void block_height_census_test_set_hot_tail(int height)
{
    pthread_mutex_lock(&g_mu);
    g_test_hot_tail = height > 0 ? height : CENSUS_HOT_TAIL;
    pthread_mutex_unlock(&g_mu);
}

void block_height_census_test_reset(void)
{
    pthread_mutex_lock(&g_mu);
    g_test_clock = NULL;
    g_test_fail_batch_after = -1;
    g_test_hot_tail = CENSUS_HOT_TAIL;
    for (int i = 0; i < CENSUS_SLOTS; i++)
        g_census[i].valid = false;
    cold_exceptions_release();
    memset(&g_cold, 0, sizeof(g_cold));
    g_scans = 0;
    g_cold_skips = 0;
    pthread_mutex_unlock(&g_mu);
}
#endif
