/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/*
 * Spatial partition HLOD proxy clustering.
 *
 * Tier-0 actors are grouped by spatial cell into tier-1 block proxies and
 * again into tier-2 district impostors.  Clusters carry the exact merged
 * AABB, a conservative bounding sphere, and enforced triangle, draw-call
 * and child budgets.  Selection walks the tiers top-down comparing squared
 * camera distance against screen-size bands with a hysteresis margin, so a
 * hovering camera cannot pop and every visible cell renders exactly one of
 * {source actors, block proxy, district impostor}.  All routines are
 * libm-free (IEEE basic operations only), allocate no heap, and strictly
 * return zero on success with caller outputs untouched on failure.
 */
#include "hlod_math.h"

/* Merged render bounds shared by the two build passes. */
typedef struct {
    float min[3], max[3];
    uint32_t tris, draws;
} zhlod_bounds;

/* Apparent size s = r/(d-r); the test s < k is d^2 > r^2 * band(k). */
static double band_factor(double k)
{
    const double q = 1.0 + 1.0 / k;
    return q * q;
}

/* Hysteresis band decision: a detailed cell proxies only below the low
 * band, an active proxy returns to detail only above the high band, and a
 * camera inside the bounds always keeps full detail. */
static int proxy_decide(uint8_t *active, double d2, double r2,
                        double flo, double fhi)
{
    if (d2 <= r2) { *active = 0u; return 0; }
    if (!*active && d2 > r2 * flo) *active = 1u;
    else if (*active && d2 < r2 * fhi) *active = 0u;
    return *active != 0u;
}

static void bounds_of_actor(const zhlod_actor *a, zhlod_bounds *b)
{
    b->min[0] = a->x - a->hx; b->max[0] = a->x + a->hx;
    b->min[1] = a->y - a->hy; b->max[1] = a->y + a->hy;
    b->min[2] = a->z - a->hz; b->max[2] = a->z + a->hz;
    b->tris = a->triangles;
    b->draws = a->draw_calls;
}

static void bounds_of_cluster(const zhlod_cluster *c, zhlod_bounds *b)
{
    for (int k = 0; k < 3; ++k) { b->min[k] = c->min[k]; b->max[k] = c->max[k]; }
    b->tris = c->triangles;
    b->draws = c->draw_calls;
}

/* Account for rounding of the stored midpoint on each axis. */
static void cluster_sphere(zhlod_cluster *c)
{
    double r2 = 0.0;
    for (int k = 0; k < 3; ++k) {
        const double lo = c->min[k], hi = c->max[k];
        c->center[k] = (float)(0.5 * (lo + hi));
        const double left = c->center[k] - lo, right = hi - c->center[k];
        const double r = left > right ? left : right;
        r2 += r * r;
    }
    c->radius = zhlod_sqrt_pos(r2);
}

/* Start a cluster from its first merged item. */
static void cluster_init(zhlod_cluster *c, const zhlod_bounds *b,
                         int32_t cx, int32_t cy, uint8_t tier)
{
    for (int k = 0; k < 3; ++k) { c->min[k] = b->min[k]; c->max[k] = b->max[k]; }
    c->triangles = b->tris;
    c->draw_calls = b->draws;
    c->children = 1u;
    c->cx = cx;
    c->cy = cy;
    c->tier = tier;
    cluster_sphere(c);
}

/* Fold one more item into an existing cluster. */
static void cluster_add(zhlod_cluster *c, const zhlod_bounds *b)
{
    for (int k = 0; k < 3; ++k) {
        if (b->min[k] < c->min[k]) c->min[k] = b->min[k];
        if (b->max[k] > c->max[k]) c->max[k] = b->max[k];
    }
    c->triangles += b->tris;
    c->draw_calls += b->draws;
    c->children += 1u;
    cluster_sphere(c);
}

/* Budgets are hard caps: exceeding any one fails the build. */
static int cluster_fits(const zhlod_cluster *c, const zhlod_config *cfg)
{
    return c->triangles <= cfg->max_tris && c->draw_calls <= cfg->max_draws &&
           c->children <= cfg->max_children;
}

/* Find the cluster in [base, end) owning cell (cx, cy). */
static uint32_t tier_scan(const zhlod_world *w, uint32_t base, uint32_t end,
                          int32_t cx, int32_t cy)
{
    for (uint32_t i = base; i < end; ++i) {
        if (w->clusters[i].cx == cx && w->clusters[i].cy == cy) return i;
    }
    return ZHLOD_NO_PARENT;
}

static void emit_draw(zhlod_draw *out, uint32_t *n, uint8_t kind, uint32_t idx)
{
    out[*n].kind = kind;
    out[*n].index = idx;
    *n += 1u;
}

static int config_ok(const zhlod_config *c)
{
    if (!zhlod_finite(c->tier2_cell) || !zhlod_finite(c->tier1_screen) ||
        !zhlod_finite(c->tier2_screen)) return 0;
    if (!(c->tier1_cell >= 1.0e-3f)) return 0;      /* NaN-safe rejections */
    if (!(c->tier2_cell >= c->tier1_cell)) return 0;
    if (!(c->tier1_screen > 0.0f) || !(c->tier2_screen > 0.0f)) return 0;
    if (!(c->hysteresis >= 0.0f) || !(c->hysteresis < 1.0f)) return 0;
    if (c->max_tris == 0u || c->max_draws == 0u || c->max_children == 0u) return 0;
    return 1;
}

static int actors_ok(const zhlod_actor *a, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) {
        if (!zhlod_actor_ok(&a[i])) return 0;
    }
    return 1;
}

/* One tier pass: merge items sharing a cell into clusters, enforcing
 * capacity and budgets, recording each item's cluster in child_of. */
static int build_tier(zhlod_world *w, const zhlod_config *cfg,
                      const zhlod_bounds *items, uint32_t n, uint8_t tier,
                      float cell, uint32_t *child_of)
{
    const uint32_t base = w->cluster_count;
    for (uint32_t i = 0; i < n; ++i) {
        const double px = tier == 1u ? w->actors[i].x : w->clusters[i].center[0];
        const double py = tier == 1u ? w->actors[i].y : w->clusters[i].center[1];
        int32_t cx, cy;
        if (!zhlod_cell_floor(px, cell, &cx) || !zhlod_cell_floor(py, cell, &cy)) return ZHLOD_E_ARGS;
        uint32_t c = tier_scan(w, base, w->cluster_count, cx, cy);
        if (c == ZHLOD_NO_PARENT) {
            if (w->cluster_count >= ZHLOD_MAX_CLUSTERS) return ZHLOD_E_CAPACITY;
            c = w->cluster_count++;
            cluster_init(&w->clusters[c], &items[i], cx, cy, tier);
        } else {
            cluster_add(&w->clusters[c], &items[i]);
        }
        if (w->clusters[c].radius == 0.0f) return ZHLOD_E_ARGS;
        child_of[i] = c;
        if (!cluster_fits(&w->clusters[c], cfg)) return ZHLOD_E_BUDGET;
    }
    return ZHLOD_OK;
}

int zhlod_build(zhlod_world *w, const zhlod_config *cfg,
                const zhlod_actor *actors, uint32_t count)
{
    zhlod_bounds b1[ZHLOD_MAX_ACTORS], b2[ZHLOD_MAX_ACTORS];
    zhlod_world lw;
    int rc;

    if (!w || !cfg || !config_ok(cfg) || (!actors && count > 0u)) return ZHLOD_E_ARGS;
    if (count > ZHLOD_MAX_ACTORS) return ZHLOD_E_CAPACITY;
    if (!actors_ok(actors, count)) return ZHLOD_E_ARGS;

    /* Build into a local world; commit only on full success, so a failed
     * build leaves *w bit-for-bit untouched. */
    memset(&lw, 0, sizeof lw);
    lw.cfg = *cfg;
    lw.actor_count = count;
    for (uint32_t i = 0; i < count; ++i) {
        lw.actors[i] = actors[i];
        bounds_of_actor(&actors[i], &b1[i]);
        /* Each cluster sums a subset of these nonnegative totals. */
        if (actors[i].triangles > UINT32_MAX - lw.total_triangles ||
            actors[i].draw_calls > UINT32_MAX - lw.total_draws) return ZHLOD_E_BUDGET;
        lw.total_triangles += actors[i].triangles;
        lw.total_draws += actors[i].draw_calls;
    }
    rc = build_tier(&lw, cfg, b1, count, 1u, cfg->tier1_cell, lw.actor_cluster);
    if (rc != ZHLOD_OK) return rc;
    lw.tier1_count = lw.cluster_count;
    for (uint32_t i = 0; i < lw.tier1_count; ++i) bounds_of_cluster(&lw.clusters[i], &b2[i]);
    rc = build_tier(&lw, cfg, b2, lw.tier1_count, 2u, cfg->tier2_cell, lw.cluster_parent);
    if (rc != ZHLOD_OK) return rc;
    for (uint32_t g = lw.tier1_count; g < lw.cluster_count; ++g)
        lw.cluster_parent[g] = ZHLOD_NO_PARENT;
    lw.built = 1u;
    *w = lw;
    return ZHLOD_OK;
}

/* Tier-2 pass: maybe activate each district impostor; when one is active
 * its whole subtree is covered by the single impostor draw. */
static void select_tier2(const zhlod_world *w, const float cam[3],
                         uint8_t *state, double flo, double fhi,
                         zhlod_draw *out, uint32_t *n, zhlod_stats *st)
{
    for (uint32_t g = w->tier1_count; g < w->cluster_count; ++g) {
        const zhlod_cluster *c = &w->clusters[g];
        const double d2 = zhlod_dist2(cam, c->center);
        if (proxy_decide(&state[g], d2, (double)c->radius * c->radius, flo, fhi)) {
            emit_draw(out, n, ZHLOD_DRAW_IMPOSTOR, g);
            st->impostor_draws += 1u;
            for (uint32_t j = 0; j < w->tier1_count; ++j) {
                if (w->cluster_parent[j] == g)
                    st->covered_actors += w->clusters[j].children;
            }
        }
    }
}

/* Tier-1 pass: clusters covered by an active impostor emit nothing; the
 * rest render either the block proxy or its detailed source actors. */
static void select_tier1(const zhlod_world *w, const float cam[3],
                         uint8_t *state, double flo, double fhi,
                         zhlod_draw *out, uint32_t *n, zhlod_stats *st)
{
    for (uint32_t c = 0; c < w->tier1_count; ++c) {
        const uint32_t parent = w->cluster_parent[c];
        if (parent != ZHLOD_NO_PARENT && state[parent]) continue;
        const zhlod_cluster *cl = &w->clusters[c];
        const double d2 = zhlod_dist2(cam, cl->center);
        if (proxy_decide(&state[c], d2, (double)cl->radius * cl->radius, flo, fhi)) {
            emit_draw(out, n, ZHLOD_DRAW_PROXY, c);
            st->proxy_draws += 1u;
            st->covered_actors += cl->children;
        } else {
            for (uint32_t i = 0; i < w->actor_count; ++i) {
                if (w->actor_cluster[i] != c) continue;
                emit_draw(out, n, ZHLOD_DRAW_ACTOR, i);
                st->covered_actors += 1u;
                st->actor_draws += w->actors[i].draw_calls;
            }
        }
    }
}

int zhlod_select(zhlod_world *w, const float cam[3], zhlod_draw *out,
                 uint32_t cap, zhlod_stats *st)
{
    zhlod_draw emit[ZHLOD_MAX_ACTORS + ZHLOD_MAX_CLUSTERS];
    uint8_t state[ZHLOD_MAX_CLUSTERS];
    zhlod_stats s;
    uint32_t n = 0;

    if (!w || !cam || !out || !st) return ZHLOD_E_ARGS;
    if (w->built != 1u) return ZHLOD_E_STATE;
    if (!zhlod_finite(cam[0]) || !zhlod_finite(cam[1]) || !zhlod_finite(cam[2]))
        return ZHLOD_E_ARGS;
    const double m = w->cfg.hysteresis;

    /* Work on local copies; commit only after capacity is proven. */
    memset(&s, 0, sizeof s);
    memcpy(state, w->proxy_active, sizeof state);
    select_tier2(w, cam, state,
                 band_factor(w->cfg.tier2_screen * (1.0f - m)),
                 band_factor(w->cfg.tier2_screen * (1.0f + m)), emit, &n, &s);
    select_tier1(w, cam, state,
                 band_factor(w->cfg.tier1_screen * (1.0f - m)),
                 band_factor(w->cfg.tier1_screen * (1.0f + m)), emit, &n, &s);
    s.draw_entries = n;
    s.total_draws = s.actor_draws + s.proxy_draws + s.impostor_draws;
    s.source_draws = w->total_draws;
    s.reduction_num = s.source_draws;
    s.reduction_den = s.total_draws;
    if (n > cap) return ZHLOD_E_CAPACITY;
    memcpy(out, emit, n * sizeof out[0]);
    memcpy(w->proxy_active, state, sizeof state);
    *st = s;
    return ZHLOD_OK;
}

uint64_t zhlod_fnv1a(uint64_t h, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    while (len-- > 0) {
        h ^= *p++;
        h *= UINT64_C(1099511628211);
    }
    return h;
}

uint64_t zhlod_digest_draws(uint64_t h, const zhlod_stats *st,
                            const zhlod_draw *draws, uint32_t n)
{
    uint32_t f[8];
    if (!st || (n > 0u && !draws)) return h;
    f[0] = st->draw_entries;  f[1] = st->actor_draws;
    f[2] = st->proxy_draws;   f[3] = st->impostor_draws;
    f[4] = st->total_draws;   f[5] = st->source_draws;
    f[6] = st->reduction_num; f[7] = st->reduction_den;
    h = zhlod_fnv1a(h, f, sizeof f);
    for (uint32_t i = 0; i < n; ++i) {
        h = zhlod_fnv1a(h, &draws[i].kind, 1u);
        h = zhlod_fnv1a(h, &draws[i].index, sizeof(uint32_t));
    }
    return h;
}

const char *zhlod_strerror(int code)
{
    switch (code) {
    case ZHLOD_OK: return "ok";
    case ZHLOD_E_ARGS: return "invalid argument or configuration";
    case ZHLOD_E_CAPACITY: return "capacity exceeded";
    case ZHLOD_E_BUDGET: return "cluster budget exceeded";
    case ZHLOD_E_STATE: return "world not built";
    default: return "unknown error";
    }
}
