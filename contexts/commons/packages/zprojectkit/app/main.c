/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zprojectkit/zprojectkit.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

typedef struct output {
    zpk_export_entry entries[ZPK_MAX_EXPORT_ENTRIES];
    uint8_t bytes[ZPK_EXPORT_BUFFER_MAX];
    zpk_export_manifest manifest;
} output;

static void hash(uint8_t out[ZPK_HASH_BYTES], unsigned seed)
{
    for (unsigned i = 0; i < ZPK_HASH_BYTES; ++i)
        out[i] = (uint8_t)(seed + i * 17u);
}

static bool add_dependency(zpk_project *p, unsigned index)
{
    static const char names[][ZPK_NAME_BYTES] = {"base/types", "city/world", "render/core"};
    static const char ranges[][ZPK_SEMVER_BYTES] = {"^1.2.3", ">=2.0.0 <3.0.0", "~0.4.2"};
    zpk_dependency value = {0};
    memcpy(value.name, names[index], sizeof value.name);
    memcpy(value.semver_range, ranges[index], sizeof value.semver_range);
    hash(value.sha3, 20u + index * 40u);
    value.content_hash = UINT64_C(0x1001) + index;
    return zpk_add_dependency(p, &value) == ZPK_OK;
}

static bool add_asset(zpk_project *p, unsigned index)
{
    static const char paths[][ZPK_PATH_BYTES] = {"world/city.mesh", "textures/road.tex"};
    static const char origins[][ZPK_ORIGIN_BYTES] = {"catalog/city-mesh", "catalog/road-texture"};
    zpk_asset value = {0};
    memcpy(value.path, paths[index], sizeof value.path);
    memcpy(value.upstream_url_or_origin, origins[index], sizeof value.upstream_url_or_origin);
    memcpy(value.pinned_revision, index ? "rev-22" : "rev-11", sizeof "rev-11");
    value.spdx_license = index ? ZPK_LICENSE_MIT : ZPK_LICENSE_CC0_1_0;
    hash(value.declared_sha3, 80u + index * 30u);
    memcpy(value.content_sha3, value.declared_sha3, ZPK_HASH_BYTES);
    value.content_hash = UINT64_C(0x2002) + index;
    return zpk_add_asset(p, &value) == ZPK_OK;
}

static bool add_module(zpk_project *p, unsigned index)
{
    zpk_module value = {0};
    memcpy(value.path, index ? "src/world.c" : "src/entry.c", sizeof "src/entry.c");
    hash(value.sha3, 160u + index * 20u);
    value.content_hash = UINT64_C(0x3003) + index;
    return zpk_add_module(p, &value) == ZPK_OK;
}

static bool project(zpk_project *p, bool reverse)
{
    zpk_descriptor d;
    if (zpk_project_init(p) != ZPK_OK ||
        zpk_template_descriptor(ZPK_TEMPLATE_NEIGHBORHOOD_CITY, &d) != ZPK_OK)
        return false;
    memcpy(d.name, "acceptance-city", sizeof "acceptance-city");
    if (zpk_scaffold(p, &d) != ZPK_OK)
        return false;
    for (unsigned n = 0; n < 3; ++n)
        if (!add_dependency(p, reverse ? 2 - n : n))
            return false;
    for (unsigned n = 0; n < 2; ++n)
        if (!add_asset(p, reverse ? 1 - n : n) || !add_module(p, reverse ? 1 - n : n))
            return false;
    return zpk_link_dependency(p, "city/world", reverse ? "render/core" : "base/types") == ZPK_OK &&
           zpk_link_dependency(p, "city/world", reverse ? "base/types" : "render/core") == ZPK_OK;
}

int main(void)
{
    zpk_project a, b;
    output oa, ob;
    uint8_t lock_a[ZPK_LOCKFILE_MAX_BYTES], lock_b[ZPK_LOCKFILE_MAX_BYTES];
    size_t size_a, size_b;
    if (!project(&a, false) || !project(&b, true) ||
        zpk_export_lockfile(&a, lock_a, sizeof lock_a, &size_a) != ZPK_OK ||
        zpk_export_lockfile(&b, lock_b, sizeof lock_b, &size_b) != ZPK_OK ||
        size_a != size_b || memcmp(lock_a, lock_b, size_a) ||
        zpk_build_export_manifest(&a, oa.entries, ZPK_MAX_EXPORT_ENTRIES, oa.bytes,
                                  sizeof oa.bytes, &oa.manifest) != ZPK_OK ||
        zpk_build_export_manifest(&b, ob.entries, ZPK_MAX_EXPORT_ENTRIES, ob.bytes,
                                  sizeof ob.bytes, &ob.manifest) != ZPK_OK ||
        oa.manifest.digest != ob.manifest.digest ||
        oa.manifest.byte_count != ob.manifest.byte_count ||
        memcmp(oa.manifest.bytes, ob.manifest.bytes, oa.manifest.byte_count))
        return 1;
    printf("{\"scenario\":\"insertion_order_independent_export\",\"digest\":\"%016" PRIx64
           "\",\"lockfile_bytes\":%zu,\"manifest_bytes\":%zu,\"entries\":%zu}\n",
           oa.manifest.digest, size_a, oa.manifest.byte_count, oa.manifest.entry_count);
    return 0;
}
