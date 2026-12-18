/* SPDX-License-Identifier: Apache-2.0 */
#include "zshadercomp/zshadercomp.h"
#include <stdio.h>

int main(void)
{
    zsc_pipeline p = {.stages = ZSC_COMPUTE};
    zsc_key shader = {.target_profile_id = 1};
    zsc_hash first, state, key;
    zsc_cache cache;
    uint8_t slab[256], manifest[64];
    const uint8_t artifact[] = {1, 2, 3, 4};
    const uint8_t *hit;
    size_t size, used;
    if (zsc_link(&p) || zsc_digest("compute", 7, &shader.source_sha3) ||
        zsc_shader_key(&shader, &first) || zsc_digest("layout", 6, &state) ||
        zsc_pipeline_key(&first, NULL, &state, &key) ||
        zsc_cache_init(&cache, slab, sizeof slab, 2) ||
        zsc_put(&cache, &key, artifact, sizeof artifact) ||
        zsc_get(&cache, &key, &hit, &size) ||
        zsc_manifest(&cache, manifest, sizeof manifest, &used)) {
        fputs("Pipeline cache qualification failed\n", stderr);
        return 1;
    }
    printf("Cache hit: %zu bytes, manifest: %zu bytes\n", size, used);
    return 0;
}
