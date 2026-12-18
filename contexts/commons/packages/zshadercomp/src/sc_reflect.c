/* SPDX-License-Identifier: Apache-2.0 */
#include "zsc_internal.h"

static const struct { uint32_t size, alignment; } shapes[] = {
    [ZSC_FLOAT] = {4, 4}, [ZSC_VEC2] = {8, 8}, [ZSC_VEC3] = {12, 16},
    [ZSC_VEC4] = {16, 16}, [ZSC_MAT4] = {64, 16}, [ZSC_UINT] = {4, 4}
};

bool zsc_valid_type(enum zsc_type type)
{
    return (unsigned)type < sizeof shapes / sizeof shapes[0];
}

/* Every operand is at most a 32-bit offset or count times 64. */
static uint64_t aligned(uint64_t n, uint32_t alignment)
{
    return (n + alignment - 1) / alignment * alignment;
}

static enum zsc_status append_member(zsc_layout *layout, size_t index,
                                     enum zsc_standard standard, zsc_member m)
{
    if (!zsc_valid_type(m.type) || !m.count || (!m.array && m.count != 1))
        return ZSC_ERR_INVALID;
    uint32_t a = shapes[m.type].alignment;
    uint32_t size = shapes[m.type].size;
    if (m.array && standard == ZSC_STD140)
        a = 16;
    if (a > layout->alignment)
        layout->alignment = a;
    uint64_t offset = aligned(layout->size, a);
    uint32_t stride = m.array ? (uint32_t)aligned(size, a) : 0;
    uint64_t span = m.array ? (uint64_t)stride * m.count : size;
    if (offset + span > UINT32_MAX)
        return ZSC_ERR_OVERFLOW;
    layout->fields[index] = (zsc_field){(uint32_t)offset, stride, (uint32_t)span};
    layout->size = (uint32_t)(offset + span);
    return ZSC_OK;
}

enum zsc_status zsc_reflect(enum zsc_standard standard, const zsc_member *members,
                            size_t count, zsc_layout *out)
{
    if (!members || !out || !count || count > ZSC_MAX_ITEMS ||
        (unsigned)standard > ZSC_STD430)
        return ZSC_ERR_INVALID;
    zsc_layout layout = {.alignment = standard == ZSC_STD140 ? 16 : 4};
    for (size_t i = 0; i < count; ++i) {
        enum zsc_status status = append_member(&layout, i, standard, members[i]);
        if (status != ZSC_OK)
            return status;
    }
    uint64_t end = aligned(layout.size, layout.alignment);
    if (end > UINT32_MAX)
        return ZSC_ERR_OVERFLOW;
    layout.size = (uint32_t)end;
    *out = layout;
    return ZSC_OK;
}
