/* SPDX-License-Identifier: Apache-2.0 */
#include "zvkm_internal.h"

#include <stdbit.h>

struct flags { uint32_t required, preferred; };

static const struct flags intents[] = {
    [ZVKM_GPU_ONLY] = {ZVKM_DEVICE_LOCAL, 0},
    [ZVKM_CPU_TO_GPU] = {ZVKM_HOST_VISIBLE, ZVKM_DEVICE_LOCAL | ZVKM_HOST_COHERENT},
    [ZVKM_GPU_TO_CPU] = {ZVKM_HOST_VISIBLE, ZVKM_HOST_CACHED | ZVKM_HOST_COHERENT},
    [ZVKM_TRANSIENT_ATTACHMENT] = {ZVKM_DEVICE_LOCAL, ZVKM_LAZILY_ALLOCATED}
};

static bool compatible(struct zvkm_memory_type type, struct flags flags)
{
    return (type.property_flags & flags.required) == flags.required &&
           (!(type.property_flags & ZVKM_LAZILY_ALLOCATED) ||
            (flags.preferred & ZVKM_LAZILY_ALLOCATED));
}

static uint64_t remaining(struct zvkm_heap heap)
{
    return heap.budget > heap.usage ? heap.budget - heap.usage : 0;
}

static bool valid_selection(const struct zvkm_device_caps *caps,
                             enum zvkm_usage usage, uint64_t size, uint32_t *out_index)
{
    const struct zvkm_span spans[] = {{caps, sizeof *caps}, {out_index, sizeof *out_index}};
    return zvkm_disjoint(spans, 2) && size &&
           (unsigned)usage < sizeof intents / sizeof *intents &&
           caps->type_count <= ZVKM_MAX_MEMORY_TYPES && caps->heap_count <= ZVKM_MAX_HEAPS;
}

bool zvkm_select_memory_type(const struct zvkm_device_caps *caps,
                             enum zvkm_usage usage, uint32_t type_bits_mask,
                             uint64_t size, uint32_t *out_index)
{
    if (!valid_selection(caps, usage, size, out_index))
        return false;

    struct flags flags = intents[usage];
    uint32_t best = ZVKM_NONE;
    unsigned best_score = 0;
    uint64_t best_budget = 0;
    for (uint32_t i = 0; i < caps->type_count; ++i) {
        struct zvkm_memory_type type = caps->types[i];
        if (type.heap_index >= caps->heap_count)
            return false;
        if (!(type_bits_mask & (UINT32_C(1) << i)) || !compatible(type, flags))
            continue;
        uint64_t budget = remaining(caps->heaps[type.heap_index]);
        if (size > budget)
            continue;
        unsigned score = stdc_count_ones(type.property_flags & flags.preferred);
        if (best == ZVKM_NONE || score > best_score ||
            (score == best_score && budget > best_budget)) {
            best = i;
            best_score = score;
            best_budget = budget;
        }
    }
    if (best == ZVKM_NONE)
        return false;
    *out_index = best;
    return true;
}
