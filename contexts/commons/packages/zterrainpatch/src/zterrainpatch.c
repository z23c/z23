// SPDX-License-Identifier: Apache-2.0
#include "patch_internal.h"

#include <math.h>
#include <string.h>

bool ztp_layer_valid(const ztp_layer *layer)
{
    return layer && layer->entries && layer->capacity <= UINT32_MAX
           && layer->capacity <= SIZE_MAX / sizeof(ztp_entry)
           && layer->count <= layer->capacity && layer->last_handle <= ZTP_HANDLE_LIMIT;
}

bool ztp_init(ztp_layer *layer, ztp_entry *storage, size_t capacity)
{
    const ztp_layer next = {.entries = storage, .capacity = capacity};
    if (!layer || !ztp_layer_valid(&next))
        return false;
    *layer = next;
    return true;
}

static bool finite_point(struct zcontract_vec3d point)
{
    return isfinite(point.x) && isfinite(point.y) && isfinite(point.z);
}

static bool valid_stamp(const ztp_stamp *stamp)
{
    return stamp && stamp->kind >= ZTP_CRATER && stamp->kind <= ZTP_PAINT_MATERIAL
           && finite_point(stamp->p0) && finite_point(stamp->p1)
           && isfinite(stamp->radius_m) && stamp->radius_m > 0.0
           && isfinite(stamp->skirt_m) && stamp->skirt_m >= 0.0
           && isfinite(stamp->delta_y);
}

static bool bounds_axis(double a, double b, double reach, double *lo, double *hi)
{
    *lo = fmin(a, b) - reach;
    *hi = fmax(a, b) + reach;
    return isfinite(*hi - *lo);
}

static bool valid_segment(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    const double length = hypot(b.x - a.x, b.z - a.z);
    return isfinite(length) && length > 0.0;
}

bool ztp_prepare_entry(const ztp_stamp *stamp, ztp_entry *entry)
{
    if (!valid_stamp(stamp))
        return false;
    const double reach = stamp->radius_m + stamp->skirt_m;
    struct zcontract_vec3d end = stamp->p0;
    if (stamp->kind == ZTP_ROAD_GRADE) {
        end = stamp->p1;
        if (!valid_segment(stamp->p0, end))
            return false;
    }
    *entry = (ztp_entry){.stamp = *stamp};
    return bounds_axis(stamp->p0.x, end.x, reach, &entry->min_x, &entry->max_x)
           && bounds_axis(stamp->p0.z, end.z, reach, &entry->min_z, &entry->max_z);
}

zcontract_handle ztp_next_handle(ztp_layer *layer)
{
    const uint64_t serial = layer->last_handle++;
    return zcontract_handle_pack((uint32_t)serial, (uint32_t)(serial >> 32) + 1, 0x54);
}

bool ztp_append(ztp_layer *layer, const ztp_stamp *stamp, zcontract_handle *out)
{
    ztp_entry entry;
    if (!ztp_layer_valid(layer) || !out || layer->count == layer->capacity
        || layer->last_handle == ZTP_HANDLE_LIMIT || !ztp_prepare_entry(stamp, &entry))
        return false;
    entry.handle = ztp_next_handle(layer);
    layer->entries[layer->count++] = entry;
    *out = entry.handle;
    return true;
}

bool ztp_remove(ztp_layer *layer, zcontract_handle handle)
{
    if (!ztp_layer_valid(layer) || !zcontract_handle_is_valid(handle))
        return false;
    for (size_t i = 0; i < layer->count; ++i) {
        if (layer->entries[i].handle != handle)
            continue;
        --layer->count;
        memmove(&layer->entries[i], &layer->entries[i + 1],
                (layer->count - i) * sizeof(ztp_entry));
        return true;
    }
    return false;
}

bool ztp_undo(ztp_layer *layer)
{
    if (!ztp_layer_valid(layer) || layer->count == 0)
        return false;
    --layer->count;
    return true;
}
