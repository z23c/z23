/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkr_internal.h"

static bool power_of_two(uint64_t n)
{
    return n && !(n & (n - 1));
}

static bool aligned(uint64_t n, uint64_t alignment, uint64_t *out)
{
    uint64_t padding = (0 - n) & (alignment - 1);
    if (n > UINT64_MAX - padding)
        return false;
    *out = n + padding;
    return true;
}

static enum zcontract_err region_plan(const struct zvkr_sbt_props *props,
    struct zvkr_sbt_records records, bool raygen, struct zvkr_sbt_region *region, uint64_t *end)
{
    if (!records.count)
        return ZCONTRACT_OK;
    uint64_t alignment = raygen ? props->base_alignment : props->handle_alignment;
    if (records.inline_bytes > UINT64_MAX - props->handle_size ||
        !aligned(props->handle_size + records.inline_bytes, alignment, &region->stride))
        return ZCONTRACT_OVERFLOW;
    if (!raygen && region->stride > props->max_stride)
        return ZCONTRACT_OUT_OF_RANGE;
    if (records.count > UINT64_MAX / region->stride ||
        !aligned(*end, props->base_alignment, &region->offset))
        return ZCONTRACT_OVERFLOW;
    region->size = records.count * region->stride;
    if (region->size > UINT64_MAX - region->offset)
        return ZCONTRACT_OVERFLOW;
    *end = region->offset + region->size;
    return ZCONTRACT_OK;
}

enum zcontract_err zvkr_sbt_plan(const struct zvkr_sbt_props *props,
    const struct zvkr_sbt_records records[ZVKR_SBT_COUNT], struct zvkr_sbt_layout *out)
{
    const struct zvkr_range ranges[] = {
        ZVKR_RANGE(props, 1, struct zvkr_sbt_props),
        ZVKR_RANGE(records, ZVKR_SBT_COUNT, struct zvkr_sbt_records),
        ZVKR_RANGE(out, 1, struct zvkr_sbt_layout)
    };
    enum zcontract_err err = zvkr_ranges(ranges, sizeof ranges / sizeof ranges[0]);
    if (err)
        return err;
    if (!props->handle_size || !power_of_two(props->handle_alignment) ||
        !power_of_two(props->base_alignment) || props->base_alignment < props->handle_alignment ||
        !props->max_stride || records[ZVKR_RAYGEN].count != 1)
        return ZCONTRACT_INVALID_ARG;

    struct zvkr_sbt_layout layout = {0};
    for (unsigned i = 0; i < ZVKR_SBT_COUNT; ++i) {
        err = region_plan(props, records[i], i == ZVKR_RAYGEN, &layout.regions[i], &layout.total_size);
        if (err)
            return err;
    }
    *out = layout;
    return ZCONTRACT_OK;
}

static void digest_word(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i)
        bytes[i] = (uint8_t)(value >> (i * 8));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

uint64_t zvkr_scene_digest(const struct zvkr_sbt_layout *layout)
{
    if (!layout)
        return 0;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (unsigned i = 0; i < ZVKR_SBT_COUNT; ++i) {
        digest_word(&digest, layout->regions[i].offset);
        digest_word(&digest, layout->regions[i].stride);
        digest_word(&digest, layout->regions[i].size);
    }
    digest_word(&digest, layout->total_size);
    return zcontract_digest_finish(&digest);
}
