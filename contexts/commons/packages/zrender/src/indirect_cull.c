/* SPDX-License-Identifier: Apache-2.0 */
#include "zrender/zrender.h"

static_assert(sizeof(zrender_indirect_cmd) == 20);
static_assert(offsetof(zrender_indirect_cmd, vertex_offset) == 12);

/* Non-cryptographic stream checksum, including signed offsets modulo 2^32. */
static uint64_t append(uint64_t digest, zrender_indirect_cmd cmd)
{
    uint32_t words[] = {cmd.index_count, cmd.instance_count, cmd.first_index,
                        (uint32_t)cmd.vertex_offset, cmd.first_instance};
    for (unsigned i = 0; i < 5; ++i)
        digest = (digest ^ words[i]) * UINT64_C(1099511628211);
    return digest;
}

bool zrender_cull_indirect(zrender_cull_result *result, const zrender_hiz *h,
                           const float vp[16], const zrender_candidate *input,
                           uint32_t n, zrender_indirect_cmd *output, uint32_t capacity)
{
    zrender_frustum f;
    if (!result || !h || !h->levels || (n && !input) || (capacity && !output) ||
        !zrender_frustum_from_vp(&f, vp))
        return false;
    zrender_cull_result r = {.digest = UINT64_C(14695981039346656037)};
    for (uint32_t i = 0; i < n; ++i) {
        const zrender_candidate *c = input + i;
        if (zrender_frustum_test_aabb(&f, c->min, c->max) == ZRENDER_CULL_OUT)
            ++r.outside;
        else if (!zrender_hiz_visible_aabb(h, vp, c->min, c->max))
            ++r.occluded;
        else if (r.written == capacity)
            ++r.overflow;
        else {
            output[r.written++] = c->cmd;
            r.digest = append(r.digest, c->cmd);
        }
    }
    *result = r;
    return true;
}
