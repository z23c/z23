/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshshader/zmeshshader.h"

zms_status zms_task_dispatch(const zms_view *view, const zms_scene *scene, zms_dispatch *out);

zms_status zms_dispatch_scene(const zms_view *view, const zms_scene *scene, zms_dispatch *out)
{
    if (!out) return ZMS_INVALID;
    out->count = 0;
    out->stats = (zms_cull_stats){0};
    if (out->capacity > SIZE_MAX / sizeof(zms_task_payload) ||
        (out->capacity && (!out->payloads || !out->commands))) return ZMS_INVALID;
    zms_dispatch result = *out;
    zms_status status = zms_task_dispatch(view, scene, &result);
    if (status == ZMS_OK) *out = result;
    return status;
}
