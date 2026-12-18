/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpk_internal.h"

#include <string.h>

static int find_by_path(const void *items, uint32_t count, size_t stride,
                        const char *path)
{
    const uint8_t *base = items;
    for (uint32_t i = 0; i < count; ++i)
        if (!strncmp((const char *)(base + (size_t)i * stride), path, ZPK_PATH_BYTES))
            return (int)i;
    return -1;
}

static zpk_status upsert_entry(void *items, uint32_t *count, uint32_t capacity,
                               size_t stride, const void *item, bool update)
{
    int found = find_by_path(items, *count, stride, (const char *)item);
    if (update) {
        if (found < 0)
            return ZPK_ERR_NOT_FOUND;
        memcpy((uint8_t *)items + (size_t)found * stride, item, stride);
        return ZPK_OK;
    }
    if (found >= 0)
        return ZPK_ERR_DUPLICATE;
    if (*count == capacity)
        return ZPK_ERR_CAPACITY;
    memcpy((uint8_t *)items + (size_t)(*count)++ * stride, item, stride);
    return ZPK_OK;
}

static zpk_status store_record(zpk_project *project, const void *item,
                               bool is_module, bool update)
{
    size_t stride = is_module ? sizeof *project->modules : sizeof *project->assets;
    zpk_status status = zpk_project_ready(project, item, stride);
    if (status != ZPK_OK)
        return status;
    if (is_module) {
        if (!zpk_module_valid(item))
            return ZPK_ERR_INVALID_ARGUMENT;
        return upsert_entry(project->modules, &project->module_count,
                            ZPK_MAX_MODULES, stride, item, update);
    }
    if (!zpk_asset_shape_valid(item))
        return ZPK_ERR_INVALID_ARGUMENT;
    return upsert_entry(project->assets, &project->asset_count,
                        ZPK_MAX_ASSETS, stride, item, update);
}

zpk_status zpk_add_asset(zpk_project *project, const zpk_asset *asset)
{
    return store_record(project, asset, false, false);
}

zpk_status zpk_update_asset(zpk_project *project, const zpk_asset *asset)
{
    return store_record(project, asset, false, true);
}

zpk_status zpk_add_module(zpk_project *project, const zpk_module *module)
{
    return store_record(project, module, true, false);
}

zpk_status zpk_update_module(zpk_project *project, const zpk_module *module)
{
    return store_record(project, module, true, true);
}
