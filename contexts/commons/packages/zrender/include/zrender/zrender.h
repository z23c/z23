/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zrender — caller-owned camera, frustum culling, draw queue, software
 * raster reference, and a deterministic box/flex HUD layout.
 * No allocation. Matrices are column-major float[16].
 */
#ifndef ZRENDER_H
#define ZRENDER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZRENDER_CULL_OUT = 0,
    ZRENDER_CULL_IN = 1,
    ZRENDER_CULL_CROSS = 2
};

enum {
    ZUI_DIR_ROW = 0,
    ZUI_DIR_COLUMN = 1
};

typedef struct zrender_camera {
    float view[16];
    float proj[16];
    float view_proj[16];
} zrender_camera;

typedef struct zrender_plane {
    float n[3];
    float d;
} zrender_plane;

typedef struct zrender_frustum {
    zrender_plane planes[6];
} zrender_frustum;

typedef struct zrender_draw_cmd {
    uint64_t sort_key;
    uint32_t mesh_id;
    uint32_t material_id;
    uint32_t instance_offset;
    uint32_t instance_count;
    uint32_t first_index;
    uint32_t index_count;
    uint32_t flags;
} zrender_draw_cmd;

typedef struct zrender_queue {
    zrender_draw_cmd *cmds;
    uint32_t count;
    uint32_t cap;
} zrender_queue;

typedef struct zrender_batch_ratio {
    uint32_t before;
    uint32_t after;
} zrender_batch_ratio;

typedef struct zrender_fb {
    uint8_t *rgba;
    uint32_t width;
    uint32_t height;
} zrender_fb;

typedef struct zui_node {
    int32_t parent_idx;
    uint8_t dir;
    float width;
    float height;
    float min_w;
    float max_w;
    float padding[4];
    float gap;
    float flex_grow;
    uint32_t id;
    uint8_t focusable;
    uint8_t visible;
} zui_node;

typedef struct zui_rect {
    float x;
    float y;
    float w;
    float h;
} zui_rect;

/* Perspective (fov_y radians in (0, pi)) or ortho, times a look-at view.
 * Rejects non-finite or degenerate arguments and leaves *cam unchanged. */
bool zrender_camera_perspective(zrender_camera *cam, float fov_y, float aspect,
                                float znear, float zfar, const float eye[3],
                                const float center[3], const float up[3]);

bool zrender_camera_ortho(zrender_camera *cam, float left, float right,
                          float bottom, float top, float znear, float zfar,
                          const float eye[3], const float center[3],
                          const float up[3]);

/* Gribb-Hartmann planes from a column-major view-projection matrix. */
bool zrender_frustum_from_vp(zrender_frustum *out, const float view_proj[16]);

int zrender_frustum_test_aabb(const zrender_frustum *frustum,
                              const float bmin[3], const float bmax[3]);

int zrender_frustum_test_sphere(const zrender_frustum *frustum,
                                const float center[3], float radius);

/* depth is a positive view distance. Opaque keys sort front-to-back.
 * Transparent keys sort back-to-front. Both are 24-bit. */
uint32_t zrender_depth_key(float dist, float znear, float zfar, int transparent);

uint64_t zrender_make_sort_key(uint32_t layer, uint32_t pipeline,
                               uint32_t material, uint32_t depth_u24);

bool zrender_queue_init(zrender_queue *queue, zrender_draw_cmd *storage,
                        uint32_t cap);

bool zrender_queue_push(zrender_queue *queue, const zrender_draw_cmd *cmd);

/* Stable LSD radix on sort_key. scratch must hold queue->count commands
 * and its range must not overlap queue->cmds. Equal keys keep input order. */
bool zrender_queue_sort(zrender_queue *queue, zrender_draw_cmd *scratch);

/* Coalesce consecutive draws that share layer (key bits 56..63), pipeline
 * (key bits 40..55), material, mesh, flags, and index range, with contiguous
 * instances. ratio->before / ratio->after is the draw-call reduction. */
bool zrender_queue_batch(zrender_queue *queue, zrender_batch_ratio *ratio);

bool zrender_raster_clear(zrender_fb *fb, uint8_t r, uint8_t g, uint8_t b,
                          uint8_t a);

bool zrender_raster_rect(zrender_fb *fb, int32_t x, int32_t y, int32_t w,
                         int32_t h, uint8_t r, uint8_t g, uint8_t b, uint8_t a);

/* Rejects vertices outside [-1<<28, 1<<28] so edge products stay in int64.
 * On rejection the framebuffer is left unchanged. */
bool zrender_raster_triangle_2d(zrender_fb *fb, int32_t x0, int32_t y0,
                                int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                                uint8_t r, uint8_t g, uint8_t b, uint8_t a);

uint32_t zrender_fb_checksum(const zrender_fb *fb);

/* Two-pass flex. On failure out_rects is not written. count must fit in
 * int32_t. parent_idx is -1 for a root and must be a strictly earlier index
 * otherwise. Width is clamped to [min_w, max_w] before and after flex. */
bool zui_layout_compute(const zui_node *nodes, uint32_t count, float viewport_w,
                        float viewport_h, zui_rect *out_rects);

/* Topmost visible node under the pointer, scanning reverse index order. */
int32_t zui_hit_test(const zui_node *nodes, const zui_rect *rects, uint32_t count,
                     float px, float py);

/* Next visible focusable node after cur_focus, wrapping. -1 if none. */
int32_t zui_focus_next(const zui_node *nodes, uint32_t count, int32_t cur_focus);

/* Clustered light culling. */

enum { ZRENDER_MAX_CLUSTERS = 16 * 9 * 24, ZRENDER_MAX_LIGHTS = 1024 };

typedef struct {
    float min[3], max[3];
    uint32_t offset, count, dropped;
} zrender_cluster;

typedef struct {
    uint32_t x, y, z;
    float near_depth, far_depth, tan_half_x, tan_half_y;
} zrender_grid;

typedef struct {
    zrender_grid grid;
    zrender_cluster cells[ZRENDER_MAX_CLUSTERS];
    uint32_t written, overflow;
} zrender_clusters;

/* View space looks down -Z. Point and spot lights use the same conservative
 * range sphere. The caller applies the spot cone during shading. */
typedef struct {
    float center[3], radius;
    bool spot;
} zrender_light;

/* Cell order is x fastest, then y (bottom up), then increasing depth. */
bool zrender_clusters_build(zrender_clusters *out, zrender_grid grid);
/* After build, assign in input order. Truncation keeps the cell-major prefix.
 * With zero capacity this measures the required index count in overflow. */
bool zrender_clusters_assign_lights(zrender_clusters *out, const zrender_light *lights,
                                    uint32_t n, uint16_t *indices, uint32_t capacity);

/* Hierarchical-Z occlusion and indirect draw culling. */

typedef struct {
    const float *data[32];
    uint32_t width[32], height[32], levels;
    bool reverse;
} zrender_hiz;

/* Float count for reduced levels only. Zero also for a 1x1 base.
 * Depth is row-major, bottom row first, in [0,1]. Keep it and the
 * disjoint scratch buffer alive and unchanged until the last query. */
size_t zrender_hiz_storage(uint32_t width, uint32_t height);
bool zrender_hiz_build(zrender_hiz *out, const float *depth, uint32_t width,
                       uint32_t height, bool reverse, float *scratch, size_t capacity);
/* Standard zrender VP, NDC depth [-1,1]. Reverse storage maps near to 1.
 * Uncertain projections and near-plane crossings are visible. */
bool zrender_hiz_visible_aabb(const zrender_hiz *h, const float vp[16],
                              const float min[3], const float max[3]);

typedef struct zrender_indirect_cmd {
    uint32_t index_count, instance_count, first_index;
    int32_t vertex_offset;
    uint32_t first_instance;
} zrender_indirect_cmd;

typedef struct {
    float min[3], max[3];
    zrender_indirect_cmd cmd;
} zrender_candidate;

typedef struct {
    uint32_t written, overflow, outside, occluded;
    uint64_t digest;
} zrender_cull_result;

/* Stable visible prefix in disjoint output. Digest covers emitted words
 * in field order, independent of host byte order. Zero capacity measures. */
bool zrender_cull_indirect(zrender_cull_result *result, const zrender_hiz *h,
                           const float vp[16], const zrender_candidate *input,
                           uint32_t n, zrender_indirect_cmd *output, uint32_t capacity);

/* Virtual shadow map paging. */

enum { ZRENDER_VSM_SIDE = 32, ZRENDER_VSM_LEVELS = 4,
       ZRENDER_VSM_PAGES = 4 * 32 * 32 };

typedef struct {
    uint16_t physical; /* UINT16_MAX if absent */
    uint16_t priority;
    bool dirty;
} zrender_vsm_page;

typedef struct {
    zrender_vsm_page pages[ZRENDER_VSM_PAGES];
    uint16_t owner[ZRENDER_VSM_PAGES], capacity, resident;
    int32_t origin[4][2];
    float page_size;
    uint32_t requests, hits;
} zrender_vsm;

/* Light-space XY, level k spans 32 pages of size page_size * 2^k.
 * begin_frame snaps each window to whole pages and resets priorities.
 * Local (0,0) is the lower left. Retained physical tiles survive scrolling. */
bool zrender_vsm_init(zrender_vsm *v, uint16_t capacity, float page_size);
bool zrender_vsm_begin_frame(zrender_vsm *v, float x, float y);
/* Higher priorities win. Request in descending order before rendering.
 * A returned mapping lasts until eviction or scroll. Clear dirty only
 * after rendering the tile. NULL means invalid or no eligible victim. */
zrender_vsm_page *zrender_vsm_request(zrender_vsm *v, unsigned level, unsigned x,
                                      unsigned y, uint16_t priority);
/* Half-open light-space XY bounds, extruded along the light direction.
 * Call for both old and new caster bounds. Returns newly dirty page count. */
unsigned zrender_vsm_invalidate_aabb(zrender_vsm *v, const float min[2], const float max[2]);

#ifdef __cplusplus
}
#endif

#endif /* ZRENDER_H */
