/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zassetpipe/zassetpipe.h"

#include <inttypes.h>
#include <stdio.h>

static zap_id add(struct zap *pipe, uint64_t source, uint32_t kind,
                  uint64_t bytes, const zap_id *deps, uint16_t dep_count)
{
    const struct zap_asset asset = {
        zap_hash_64(source), zap_hash_64(UINT64_C(0x2026)),
        bytes, kind, deps, dep_count
    };
    zap_id id = ZAP_ID_NONE;
    return zap_register(pipe, &asset, &id) == ZAP_OK ? id : ZAP_ID_NONE;
}

int main(void)
{
    struct zap_node nodes[4];
    struct zap pipe;
    const struct zap_config config = {1024, 2, 4};
    if (zap_init(&pipe, nodes, 4, &config) != ZAP_OK) return 1;
    zap_id albedo = add(&pipe, 11, ZAP_KIND_TEXTURE, 128, NULL, 0);
    zap_id normal = add(&pipe, 12, ZAP_KIND_TEXTURE, 128, NULL, 0);
    const zap_id material_deps[] = {albedo, normal};
    zap_id material = add(&pipe, 21, ZAP_KIND_MATERIAL, 64, material_deps, 2);
    zap_id mesh = add(&pipe, 31, ZAP_KIND_MESH, 32, &material, 1);
    if (mesh == ZAP_ID_NONE || zap_request(&pipe, mesh, 10) != ZAP_OK) return 2;

    struct zap_job job;
    enum zap_status status;
    while ((status = zap_dispatch(&pipe, &job)) == ZAP_OK) {
        printf("cook id=%u kind=%u bytes=%" PRIu64 "\n",
               (unsigned)job.id, job.kind, job.bytes);
        if (zap_finish(&pipe, job.id, job.generation, ZAP_STATE_READY) != ZAP_OK)
            return 3;
    }
    if (status != ZAP_EMPTY || zap_asset_state(&pipe, mesh) != ZAP_STATE_READY)
        return 4;
    if (zap_request(&pipe, mesh, 10) != ZAP_READY) return 5;
    uint64_t digest;
    if (zap_digest(&pipe, &digest) != ZAP_OK) return 6;
    printf("ready without duplicate cook; digest=%016" PRIx64 "\n", digest);
    return 0;
}
