/* SPDX-License-Identifier: Apache-2.0 */
#include "render_math.h"

uint32_t zrender_depth_key(float dist, float znear, float zfar, int transparent)
{
    double span, num, t;
    uint32_t q;
    if (!fin(dist) || !fin(znear) || !fin(zfar) || !(zfar > znear))
        return 0;
    span = (double)zfar - (double)znear;
    num = (double)dist - (double)znear;
    if (!(span > 0.0) || !isfinite(span) || !isfinite(num))
        return 0;
    t = num / span;
    if (!isfinite(t) || t < 0.0)
        t = 0.0;
    if (t > 1.0)
        t = 1.0;
    q = (uint32_t)(t * 16777215.0 + 0.5);
    if (q > 16777215u)
        q = 16777215u;
    if (transparent)
        q = 16777215u - q;
    return q;
}

uint64_t zrender_make_sort_key(uint32_t layer, uint32_t pipeline, uint32_t material,
                               uint32_t depth_u24)
{
    uint64_t key = (uint64_t)(layer & 255u) << 56;
    key |= (uint64_t)(pipeline & 65535u) << 40;
    key |= (uint64_t)(material & 65535u) << 24;
    key |= (uint64_t)(depth_u24 & 16777215u);
    return key;
}

bool zrender_queue_init(zrender_queue *queue, zrender_draw_cmd *storage, uint32_t cap)
{
    if (!queue || !storage || cap == 0u)
        return false;
    queue->cmds = storage;
    queue->count = 0u;
    queue->cap = cap;
    return true;
}

bool zrender_queue_push(zrender_queue *queue, const zrender_draw_cmd *cmd)
{
    if (!queue || !queue->cmds || !cmd || queue->count >= queue->cap)
        return false;
    queue->cmds[queue->count] = *cmd;
    queue->count++;
    return true;
}

static void radix_pass(const zrender_draw_cmd *src, zrender_draw_cmd *dst, uint32_t n,
                       unsigned shift)
{
    uint32_t hist[256];
    uint32_t i, sum;
    for (i = 0; i < 256u; i++)
        hist[i] = 0u;
    for (i = 0; i < n; i++)
        hist[(src[i].sort_key >> shift) & 255u]++;
    sum = 0u;
    for (i = 0; i < 256u; i++) {
        uint32_t h = hist[i];
        hist[i] = sum;
        sum += h;
    }
    for (i = 0; i < n; i++) {
        unsigned b = (unsigned)((src[i].sort_key >> shift) & 255u);
        dst[hist[b]++] = src[i];
    }
}

static int cmd_range_overlap(const zrender_draw_cmd *a, const zrender_draw_cmd *b, uint32_t n)
{
    uintptr_t bytes, as, bs, ae, be;
    uint64_t prod;
    if (n == 0u || !a || !b)
        return 1;
    prod = (uint64_t)n * (uint64_t)sizeof(zrender_draw_cmd);
    if (prod / (uint64_t)sizeof(zrender_draw_cmd) != (uint64_t)n)
        return 1;
    if (prod > (uint64_t)UINTPTR_MAX)
        return 1;
    bytes = (uintptr_t)prod;
    as = (uintptr_t)a;
    bs = (uintptr_t)b;
    if (as > UINTPTR_MAX - bytes || bs > UINTPTR_MAX - bytes)
        return 1;
    ae = as + bytes;
    be = bs + bytes;
    return as < be && bs < ae;
}

bool zrender_queue_sort(zrender_queue *queue, zrender_draw_cmd *scratch)
{
    zrender_draw_cmd *a, *b;
    unsigned shift;
    if (!queue || !queue->cmds || queue->count > queue->cap)
        return false;
    /* Count 0 has an empty range. Count 1 still rejects overlapping scratch. */
    if (queue->count > 0u &&
        (!scratch || cmd_range_overlap(queue->cmds, scratch, queue->count)))
        return false;
    if (queue->count <= 1u)
        return true;
    a = queue->cmds;
    b = scratch;
    for (shift = 0u; shift < 64u; shift += 8u) {
        zrender_draw_cmd *tmp;
        radix_pass(a, b, queue->count, shift);
        tmp = a;
        a = b;
        b = tmp;
    }
    return true;
}

static uint32_t pipeline_of(const zrender_draw_cmd *cmd)
{
    return (uint32_t)((cmd->sort_key >> 40) & 65535u);
}

static uint32_t layer_of(const zrender_draw_cmd *cmd)
{
    return (uint32_t)(cmd->sort_key >> 56);
}

static int contiguous_instances(const zrender_draw_cmd *a, const zrender_draw_cmd *b)
{
    uint64_t end = (uint64_t)a->instance_offset + (uint64_t)a->instance_count;
    if (end != (uint64_t)b->instance_offset)
        return 0;
    return end + (uint64_t)b->instance_count <= 0xffffffffu;
}

static int same_batch(const zrender_draw_cmd *a, const zrender_draw_cmd *b)
{
    if (layer_of(a) != layer_of(b) || pipeline_of(a) != pipeline_of(b))
        return 0;
    if (a->material_id != b->material_id || a->mesh_id != b->mesh_id)
        return 0;
    if (a->flags != b->flags || a->first_index != b->first_index)
        return 0;
    if (a->index_count != b->index_count)
        return 0;
    return contiguous_instances(a, b);
}

bool zrender_queue_batch(zrender_queue *queue, zrender_batch_ratio *ratio)
{
    uint32_t before, w, i;
    if (!queue || !queue->cmds || !ratio || queue->count > queue->cap)
        return false;
    before = queue->count;
    w = 0u;
    for (i = 0; i < before; i++) {
        if (w > 0u && same_batch(&queue->cmds[w - 1u], &queue->cmds[i]))
            queue->cmds[w - 1u].instance_count += queue->cmds[i].instance_count;
        else
            queue->cmds[w++] = queue->cmds[i];
    }
    queue->count = w;
    ratio->before = before;
    ratio->after = w;
    return true;
}
