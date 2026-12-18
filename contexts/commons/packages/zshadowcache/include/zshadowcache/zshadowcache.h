/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHADOWCACHE_H
#define ZSHADOWCACHE_H

#include <zlightgrid/zlightgrid.h>
#include <zrender/zrender.h>
#include <zshadowvsm/zshadowvsm.h>

enum {
    ZSC_MAX_SIDE = ZRENDER_VSM_SIDE,
    ZSC_MAX_LEVELS = ZRENDER_VSM_LEVELS,
    ZSC_MAX_CASTERS = 128
};

typedef enum {
    ZSC_CLEAN = 0,
    ZSC_DIRTY_STATIC = ZVSM_DIRTY_STATIC,
    ZSC_DIRTY_DYNAMIC = ZVSM_DIRTY_DYNAMIC,
    ZSC_PROXY_ONLY = 16
} zsc_state;

typedef struct {
    double min[3], max[3];
} zsc_aabb;

typedef struct {
    uint32_t levels, side, page_texels, max_pages_per_frame;
    double base_texel, half_depth;
    zvsm_vec light;
} zsc_config;

typedef struct {
    uint32_t pages_reused, pages_rendered, pages_deferred, proxy_count;
    double cache_hit_ratio;
} zsc_stats;

typedef struct {
    zsc_aabb current;
    uint32_t layer;
    bool active, proxy_only;
} zsc_caster;

typedef struct {
    uint32_t level;
    int32_t x, y;
    uint32_t physical, dirty;
} zsc_job;

/* Complete all requested layers before returning true. A false result leaves
 * the page dirty for retry. The callback may read the cache and its proxies. */
typedef bool (*zsc_render_page)(void *user, const zsc_job *job);

/* Own this storage for the lifetime of the cache. Its table refers to its
 * own arrays, so keep it at a fixed address after initialization. */
typedef struct {
    zsc_config config;
    zvsm_table table;
    zvsm_cascade cascades[ZSC_MAX_LEVELS];
    zvsm_origin origins[ZSC_MAX_LEVELS];
    zvsm_page pages[ZRENDER_VSM_PAGES];
    uint32_t dirty_static[ZSC_MAX_LEVELS][ZSC_MAX_SIDE];
    uint32_t dirty_dynamic[ZSC_MAX_LEVELS][ZSC_MAX_SIDE];
    zsc_caster casters[ZSC_MAX_CASTERS];
    zsc_stats stats;
    bool ready;
} zsc_cache;

/* side must be a power of two in [2, ZSC_MAX_SIDE]. One atlas slot per
 * window page is reserved; physical tiles are assigned on first draw. */
bool zsc_init(zsc_cache *cache, const zsc_config *config);

/* Page-aligned windows are also aligned to the texel grid. Intersecting
 * windows retain their mappings and dirty state, including on diagonal pans. */
bool zsc_update_camera(zsc_cache *cache, zvsm_vec camera);

/* Register, replace or remove (current == NULL) the caster in a stable slot.
 * Each call invalidates both footprints, so it also supports deformation in
 * place. invalidated optionally receives the number of newly dirty pages. */
bool zsc_invalidate_caster(zsc_cache *cache, uint32_t slot, const zsc_aabb *current,
                           zsc_state layer, uint32_t *invalidated);

/* Returns the current dirty layer bits and a physical mapping when present.
 * The mapping is usable for clean layers only. */
bool zsc_lookup(const zsc_cache *cache, uint32_t level, int32_t x, int32_t y,
                uint32_t *dirty, const zvsm_page **mapping);

/* After scheduling, a proxy-only slot supplies a conservative box to draw
 * in the distant tier. Slots remain stable while the caster stays distant. */
zsc_state zsc_proxy(const zsc_cache *cache, uint32_t slot, zsc_aabb *bounds);

/* Optional light-space view frustum (same axes as cascades, in world units).
 * Visible pages first, then finer cascades, then row-major order. A null
 * frustum makes all pages visible. A failed draw stops this frame. */
bool zsc_schedule_frame(zsc_cache *cache, const zrender_frustum *light_view,
                        zsc_render_page render, void *user);

/* Conservative range test for a local light; spot cones can be culled by
 * the consumer. Tube emitters use their whole segment's enclosing bounds. */
bool zsc_local_caster(const zlg_light *light, const zsc_aabb *bounds);

#endif
