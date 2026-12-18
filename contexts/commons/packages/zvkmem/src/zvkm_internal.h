/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVKM_INTERNAL_H
#define ZVKM_INTERNAL_H

#include "zvkmem/zvkmem.h"

#define ZVKM_NONE UINT32_MAX
#define ZVKM_HANDLE_TAG 0x6du

struct zvkm_span { const void *data; size_t bytes; };

bool zvkm_disjoint(const struct zvkm_span *spans, size_t count);
bool zvkm_node_bytes(uint32_t cap, size_t *out);
bool zvkm_block_outputs(const struct zvkm_block *block,
                        const struct zvkm_span *outputs, size_t count);

static inline bool zvkm_power2(uint64_t n)
{
    return n && (n & (n - 1)) == 0;
}

static inline bool zvkm_kind_valid(enum zvkm_resource_kind kind)
{
    return kind == ZVKM_LINEAR || kind == ZVKM_OPTIMAL;
}

static inline bool zvkm_align(uint64_t value, uint64_t alignment, uint64_t *out)
{
    uint64_t padding = (0 - value) & (alignment - 1);
    if (padding > UINT64_MAX - value)
        return false;
    *out = value + padding;
    return true;
}

static inline uint64_t zvkm_max(uint64_t a, uint64_t b)
{
    return a > b ? a : b;
}

static inline bool zvkm_after(uint64_t end, uint64_t alignment, uint64_t granularity,
                              bool different, uint64_t *out)
{
    return zvkm_align(end, different ? zvkm_max(alignment, granularity) : alignment, out);
}

static inline zcontract_handle zvkm_handle(const struct zvkm_block *block, uint32_t index)
{
    return zcontract_handle_pack(index, block->nodes[index].generation, ZVKM_HANDLE_TAG);
}

#endif
