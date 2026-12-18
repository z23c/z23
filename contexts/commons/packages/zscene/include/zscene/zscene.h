/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zscene — fixed-capacity scene hierarchy, typed properties, JSON
 * inspection, and transactional editing over caller-owned storage.
 *
 * Handles contain a 32-bit slot index and a 32-bit generation. Generation
 * zero is never live, and a slot that would wrap is retired. The zscene
 * object must remain outside, and must not overlap, its backing storage.
 */
#ifndef ZSCENE_H
#define ZSCENE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t zscene_node_t;
typedef struct zscene zscene;

#define ZSCENE_NODE_NULL ((zscene_node_t)0)

enum {
    ZSCENE_NAME_MAX = 63,
    ZSCENE_PROP_NAME_MAX = 63,
    ZSCENE_PROP_STR_MAX = 255
};

enum zscene_prop_type {
    ZSCENE_PROP_BOOL,
    ZSCENE_PROP_I64,
    ZSCENE_PROP_F32,
    ZSCENE_PROP_VEC3,
    ZSCENE_PROP_STR
};

union zscene_prop_value {
    bool boolean;
    int64_t i64;
    float f32;
    float vec3[3];
    char str[ZSCENE_PROP_STR_MAX + 1];
};

struct zscene {
    void *storage;
    size_t storage_bytes;
    void *nodes;
    void *props;
    void *edits;
    uint32_t max_nodes;
    uint32_t max_props;
    uint32_t max_undo;
    uint32_t live_nodes;
    uint32_t live_props;
    uint32_t undo_len;
    uint32_t undo_pos;
    uint32_t tx_mark;
    uint32_t root_first;
    uint32_t root_last;
    uint32_t free_node;
    uint32_t free_prop;
    uint32_t magic;
    bool tx_active;
};

/* Returns the required bytes, including worst-case alignment padding, or
 * zero when max_nodes is zero or the layout overflows size_t. Property and
 * undo capacities may be zero. */
size_t zscene_bytes_needed(uint32_t max_nodes, uint32_t max_props,
                           uint32_t max_undo);

/* False on invalid arguments, insufficient storage, or layout overflow. */
bool zscene_init(struct zscene *s, void *mem, size_t mem_bytes,
                 uint32_t max_nodes, uint32_t max_props, uint32_t max_undo);

uint32_t zscene_node_count(const struct zscene *s);
bool zscene_node_exists(const struct zscene *s, zscene_node_t node);
const char *zscene_node_name(const struct zscene *s, zscene_node_t node);
zscene_node_t zscene_node_parent(const struct zscene *s, zscene_node_t node);
zscene_node_t zscene_node_first_child(const struct zscene *s,
                                      zscene_node_t node);
zscene_node_t zscene_node_next_sibling(const struct zscene *s,
                                       zscene_node_t node);

/* A null parent creates a root. Structural edits clear edit history and are
 * rejected while a transaction is active. Destroy removes the whole subtree
 * and its properties, and invalidates every handle in that subtree. */
zscene_node_t zscene_node_create(struct zscene *s, const char *name,
                                 zscene_node_t parent);
bool zscene_node_destroy(struct zscene *s, zscene_node_t node);

/* Reparenting rejects stale handles, self-parenting, and ancestry cycles.
 * Children and roots are kept in canonical handle order. */
bool zscene_node_reparent(struct zscene *s, zscene_node_t node,
                          zscene_node_t new_parent);

/* Rotation is xyzw. Input quaternions are normalized; a zero quaternion or
 * any NaN/infinite component is rejected without changing the node. */
bool zscene_node_set_local_trs(struct zscene *s, zscene_node_t node,
                               const float pos[3], const float rot_quat[4],
                               const float scale[3]);
bool zscene_node_get_local_trs(const struct zscene *s, zscene_node_t node,
                               float pos[3], float rot_quat[4],
                               float scale[3]);
bool zscene_node_get_world_trs(const struct zscene *s, zscene_node_t node,
                               float pos[3], float rot_quat[4],
                               float scale[3]);

/* Topologically propagates dirty local transforms without recursion. World
 * scale is component-wise; non-uniform scale combined with rotation does not
 * represent shear. False means invalid hierarchy or non-finite arithmetic. */
bool zscene_update_world_transforms(struct zscene *s);

/* Property types are fixed once set. Remove and recreate a property to change
 * its type. Names are nonempty UTF-8 without ASCII control characters;
 * strings are bounded UTF-8 and may contain controls for JSON escaping. */
bool zscene_prop_set(struct zscene *s, zscene_node_t node, const char *name,
                     enum zscene_prop_type type,
                     const union zscene_prop_value *value);
bool zscene_prop_get(const struct zscene *s, zscene_node_t node,
                     const char *name, enum zscene_prop_type expected,
                     union zscene_prop_value *out);
bool zscene_prop_remove(struct zscene *s, zscene_node_t node,
                        const char *name);

/* Exports one subtree, or every root when root_or_null is ZSCENE_NODE_NULL.
 * On success out_len excludes the terminating null. On any failure out_len is
 * zero and, when cap is nonzero, buf is reset to an empty string. */
bool zscene_inspect_json(const struct zscene *s, zscene_node_t root_or_null,
                         char *buf, size_t cap, size_t *out_len);

/* A transaction groups all its edits into one undo/redo step. Ordinary edits
 * form single-edit groups. History is bounded by max_undo; a full log rejects
 * the new edit before mutation. max_undo=0 disables ordinary history and
 * transactions. Rollback restores the transaction's exact prior values. */
bool zscene_tx_begin(struct zscene *s);
bool zscene_tx_commit(struct zscene *s);
bool zscene_tx_rollback(struct zscene *s);
bool zscene_undo(struct zscene *s);
bool zscene_redo(struct zscene *s);

/* Dense structure-of-arrays entity storage, spatial cells and command batches. */
typedef uint64_t zsc_entity;

struct zsc_vec3 { double x, y, z; };
struct zsc_coord { int32_t cx, cy, cz; };
enum zsc_residency {
    ZSC_UNLOADED, ZSC_LOADING, ZSC_ACTIVE_FULL, ZSC_ACTIVE_LOD, ZSC_UNLOADING
};
struct zsc_cell {
    struct zsc_coord coord;
    enum zsc_residency state;
    uint32_t count, budget;
    bool prefetch;
};
struct zsc_cell_grid {
    struct zsc_cell *cells;
    uint32_t count;
    double cell_size_m;
    uint32_t full_budget, lod_budget;
};

bool zsc_cells_locate(const struct zsc_cell_grid *, struct zsc_vec3, struct zsc_coord *);
bool zsc_cells_update_interest(struct zsc_cell_grid *, struct zsc_vec3 position,
                               struct zsc_vec3 velocity, double seconds,
                               uint32_t full_radius, uint32_t lod_radius);

struct zsc_slot {
    uint32_t generation, row, next;
    bool pending_destroy;
};

struct zsc_columns {
    double *pos_x, *pos_y, *pos_z, *vel_x, *vel_y, *vel_z;
    double *rot_w, *rot_x, *rot_y, *rot_z, *scale;
    uint64_t *component_mask;
    uint32_t *cell_id;
    zsc_entity *entity;
    struct zsc_slot *slots;
};

/* The dense store lives in caller-owned memory: size it with
 * zsc_ecs_storage_bytes(), or statically for n rows as
 * n * ZSC_ECS_ROW_BYTES + ZSC_ECS_PAD_BYTES, then carve the columns. Each
 * column starts a new 64-byte line. */
enum {
    ZSC_ECS_ROW_BYTES = 13 * 8 + 4 + (int)sizeof(struct zsc_slot),
    ZSC_ECS_PAD_BYTES = 16 * 64
};
/* Zero when capacity is zero or the size overflows size_t. */
size_t zsc_ecs_storage_bytes(uint32_t capacity);
/* False, leaving out unchanged, on null arguments or insufficient memory.
 * mem needs no particular alignment. */
bool zsc_ecs_columns_carve(void *mem, size_t mem_bytes, uint32_t capacity,
                           struct zsc_columns *out);

struct zsc_column {
    void *data;
    size_t stride;
    uint64_t type_id;
};
struct zsc_ecs_world {
    struct zsc_columns col;
    struct zsc_column extra[64]; /* indexed by component bit */
    struct zsc_cell_grid *grid;
    uint32_t capacity, count, free_head, available;
};

bool zsc_ecs_init(struct zsc_ecs_world *, struct zsc_columns, uint32_t capacity,
                  struct zsc_cell_grid *optional_grid);
bool zsc_ecs_bind(struct zsc_ecs_world *, unsigned bit, struct zsc_column);
zsc_entity zsc_ecs_spawn(struct zsc_ecs_world *, uint64_t mask, uint32_t cell);
bool zsc_ecs_destroy(struct zsc_ecs_world *, zsc_entity);
uint32_t zsc_ecs_row(const struct zsc_ecs_world *, zsc_entity); /* UINT32_MAX on failure */
bool zsc_ecs_digest(const struct zsc_ecs_world *, unsigned char out[32]);

struct zsc_range { uint32_t begin, end; };
struct zsc_archetype {
    uint64_t mask;
    struct zsc_range rows;
};
/* Maximal contiguous table starting at row. Pass rows.end to advance. */
bool zsc_ecs_archetype(const struct zsc_ecs_world *, uint32_t row, struct zsc_archetype *);
/* Shared aligned indices[count]. Iterate indices[begin..end) after success. */
bool zsc_ecs_query_slice(const struct zsc_ecs_world *, uint64_t required,
                         uint32_t worker_idx, uint32_t worker_count,
                         uint32_t *indices, size_t length, struct zsc_range *);

enum zsc_op { ZSC_SPAWN, ZSC_DESTROY, ZSC_SET_MASK, ZSC_MOVE_CELL };
struct zsc_command {
    enum zsc_op op;
    zsc_entity entity; /* output for spawn */
    uint64_t mask;
    uint32_t cell;
};
struct zsc_ecs_tx {
    struct zsc_command *commands;
    size_t capacity, count;
    bool failed;
};

bool zsc_ecs_tx_record(struct zsc_ecs_tx *, struct zsc_command);
void zsc_ecs_tx_rollback(struct zsc_ecs_tx *);
/* One buffer per worker. Commit the array in order after workers join. */
bool zsc_ecs_tx_commit(struct zsc_ecs_world *, struct zsc_ecs_tx *buffers, size_t workers);

#ifdef __cplusplus
}
#endif

#endif /* ZSCENE_H */
