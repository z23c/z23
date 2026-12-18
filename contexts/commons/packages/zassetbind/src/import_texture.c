/* SPDX-License-Identifier: Apache-2.0 */
#include "zab_internal.h"

static uint8_t *reserve_bytes(zab_template *t, size_t count)
{
    if (count > ZAB_TEXTURE_BYTES - t->texture_byte_used)
        return NULL;
    uint8_t *out = t->storage.texture_bytes + t->texture_byte_used;
    t->texture_byte_used += count;
    return out;
}

static bool import_png(zab_template *t, const struct zassetio_gltf_image *source,
                       zab_import_scratch *scratch, zab_texture *out)
{
    zpng_info info;
    if (zpng_probe(source->data, source->length, &info) != ZPNG_OK ||
        info.scratch_size > scratch->texture_scratch_capacity ||
        (info.scratch_size && !scratch->texture_scratch))
        return false;
    uint8_t *rgba = reserve_bytes(t, info.rgba_size);
    if (!rgba)
        return false;
    if (zpng_decode_rgba8(source->data, source->length, scratch->texture_scratch,
                          scratch->texture_scratch_capacity, rgba, info.rgba_size,
                          &info) != ZPNG_OK)
        return false;
    out->kind = ZAB_TEXTURE_RGBA8;
    out->width = info.width;
    out->height = info.height;
    out->bytes = rgba;
    out->byte_count = info.rgba_size;
    out->view = (zktx2_slice){rgba, info.rgba_size, info.rgba_size};
    return true;
}

static bool import_ktx2(zab_template *t, const struct zassetio_gltf_image *source,
                        zab_texture *out)
{
    zktx2_image probe;
    if (zktx2_read(source->data, source->length, &probe) != ZKTX2_OK)
        return false;
    uint8_t *bytes = reserve_bytes(t, source->length);
    if (!bytes)
        return false;
    memcpy(bytes, source->data, source->length);
    if (zktx2_read(bytes, source->length, &out->container) != ZKTX2_OK ||
        zktx2_mip(&out->container, 0, &out->view) != ZKTX2_OK)
        return false;
    out->kind = ZAB_TEXTURE_KTX2;
    out->width = out->container.width;
    out->height = out->container.height;
    out->bytes = bytes;
    out->byte_count = source->length;
    return true;
}

bool zab_import_textures(zab_template *t, const struct zassetio_gltf_scene *s,
                         zab_import_scratch *scratch)
{
    if (s->count.images > ZAB_MAX_IMAGES)
        return false;
    for (uint32_t i = 0; i < s->count.images; ++i) {
        const struct zassetio_gltf_image *source = s->data.images + i;
        zab_texture *out = t->storage.textures + i;
        bool ok = false;
        if (source->mime_type == ZASSETIO_PNG)
            ok = import_png(t, source, scratch, out);
        else if (source->mime_type == ZASSETIO_KTX2)
            ok = import_ktx2(t, source, out);
        if (!ok || !out->width || !out->height || !out->view.data)
            return false;
    }
    t->texture_count = s->count.images;
    return true;
}
