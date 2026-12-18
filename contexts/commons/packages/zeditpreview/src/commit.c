/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static enum zcontract_err stage_world(zep_session *session,
                                      const zep_diff_summary *summary)
{
    zwe_status status = zwe_tx_begin(session->world);
    if (status != ZWE_OK)
        return zep_world_status(status);
    for (uint32_t i = 0; i < session->step_count; ++i) {
        const zwe_op *op = &session->steps[i];
        zwe_handle created = ZWE_ROOT;
        status = zwe_tx_add(session->world, op,
                            op->type == ZWE_CREATE ? &created : NULL);
        if (status != ZWE_OK ||
            (op->type == ZWE_CREATE && created != op->entity)) {
            (void)zwe_tx_abort(session->world);
            return status == ZWE_OK ? ZCONTRACT_CORRUPT : zep_world_status(status);
        }
    }
    zwe_preview preview;
    status = zwe_tx_preview(session->world, &preview);
    bool matches = status == ZWE_OK && preview.after_digest == summary->preview_digest &&
        preview.created == summary->created_count &&
        preview.modified == summary->modified_count &&
        preview.deleted == summary->deleted_count;
    if (!matches) {
        (void)zwe_tx_abort(session->world);
        return status == ZWE_OK ? ZCONTRACT_CORRUPT : zep_world_status(status);
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zep_commit(zep_session *session)
{
    if (!session)
        return ZCONTRACT_INVALID_ARG;
    if (!zep_active(session))
        return ZCONTRACT_DENIED;
    if (!session->step_count)
        return ZCONTRACT_NOT_FOUND;
    if (zep_base_stale(session) || session->world->tx_active ||
        session->scene->tx_active)
        return ZCONTRACT_DENIED;
    zep_diff_summary summary;
    enum zcontract_err status = zep_diff(session, &summary);
    if (status != ZCONTRACT_OK)
        return status;
    bool structural = false, nonstructural = false;
    status = zep_scene_preflight(session, &structural, &nonstructural);
    if (status != ZCONTRACT_OK)
        return status;
    status = stage_world(session, &summary);
    if (status != ZCONTRACT_OK)
        return status;
    status = zep_scene_apply(session, structural, nonstructural);
    if (status == ZCONTRACT_OK) {
        zwe_status world_status = zwe_tx_commit(session->world);
        status = zep_world_status(world_status);
    }
    if (status != ZCONTRACT_OK) {
        zep_scene_restore(session);
        if (session->world->tx_active)
            (void)zwe_tx_abort(session->world);
        return status;
    }
    zep_scene_publish_nodes(session);
    zep_close(session);
    return ZCONTRACT_OK;
}
