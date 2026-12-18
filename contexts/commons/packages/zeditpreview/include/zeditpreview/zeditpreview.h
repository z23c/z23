/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEDITPREVIEW_H
#define ZEDITPREVIEW_H

#include "zcontract/zcontract.h"
#include "zscene/zscene.h"
#include "zworldedit/zworldedit.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZEP_NAME_MAX 63u
#define ZEP_SCENE_ASSET_PROP "zwe.asset"
#define ZEP_SCENE_TAGS_PROP "zwe.tags"

typedef enum {
    ZEP_VIEW_BASELINE = 0,
    ZEP_VIEW_PREVIEW = 1
} zep_view;

typedef enum {
    ZEP_DIFF_CREATE = 1,
    ZEP_DIFF_MODIFY,
    ZEP_DIFF_DELETE
} zep_diff_kind;

enum {
    ZEP_PROP_TRANSFORM = 1u,
    ZEP_PROP_ASSET = 2u,
    ZEP_PROP_TAGS = 4u,
    ZEP_PROP_PARENT = 8u
};

typedef struct {
    zwe_entity base;
    zwe_entity current;
    zscene_node_t base_scene;
    zscene_node_t preview_scene;
} zep_slot;

typedef struct {
    zep_slot *slots;
    zwe_op *steps;
    zscene_node_t *scene_nodes;
    zscene_node_t scene_root;
    void *scene_backup;
    size_t scene_backup_bytes;
    uint32_t slot_cap;
    uint32_t step_cap;
} zep_config;

typedef struct {
    zwe_world *world;
    struct zscene *scene;
    zep_slot *slots;
    zwe_op *steps;
    zscene_node_t *scene_nodes;
    zscene_node_t scene_root;
    void *scene_backup;
    size_t scene_backup_bytes;
    struct zscene scene_snapshot;
    char name[ZEP_NAME_MAX + 1u];
    uint64_t base_epoch;
    uint32_t slot_cap;
    uint32_t step_cap;
    uint32_t step_count;
    uint32_t magic;
    bool active;
} zep_session;

typedef struct {
    zwe_handle handle;
    zwe_entity state;
    zscene_node_t scene_node;
} zep_entity_view;

typedef struct {
    double min[3];
    double max[3];
    bool empty;
} zep_bounds;

typedef struct {
    uint32_t created_count;
    uint32_t modified_count;
    uint32_t deleted_count;
    zep_bounds affected_bounds;
    uint64_t preview_digest;
} zep_diff_summary;

typedef struct {
    zep_diff_kind kind;
    zwe_handle handle;
    uint32_t properties;
    zwe_entity before;
    zwe_entity after;
} zep_entity_diff;

/* Initialize the session to zero before its first open. All configured arrays
 * must be disjoint from each other and from world/scene runtime storage. */
enum zcontract_err zep_open(zep_session *session, const zep_config *config,
                            zwe_world *world, struct zscene *scene,
                            const char *name);
enum zcontract_err zep_discard(zep_session *session);
bool zep_base_stale(const zep_session *session);
uint32_t zep_step_count(const zep_session *session);

/* Supported operation types are CREATE, SET_TRANSFORM, BIND_ASSET, SET_TAGS,
 * and DELETE. A create returns a preview handle usable by later steps. */
enum zcontract_err zep_stage(zep_session *session, const zwe_op *op,
                             zwe_handle *created);
enum zcontract_err zep_undo_step(zep_session *session);

enum zcontract_err zep_get(const zep_session *session, zep_view view,
                           zwe_handle handle, zep_entity_view *out);
enum zcontract_err zep_next(const zep_session *session, zep_view view,
                            uint32_t *cursor, zep_entity_view *out);
enum zcontract_err zep_digest(const zep_session *session, zep_view view,
                              uint64_t *out);

enum zcontract_err zep_diff(const zep_session *session,
                            zep_diff_summary *out);
enum zcontract_err zep_diff_next(const zep_session *session, uint32_t *cursor,
                                 zep_entity_diff *out);

/* A commit is one world-editor transaction. Scene structure is mirrored only
 * after every validation succeeds; its open-time bytes are restored on error.
 * Nonstructural scene edits form one scene undo group. */
enum zcontract_err zep_commit(zep_session *session);

#ifdef __cplusplus
}
#endif

#endif
