/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

static const enum zspv_section sections[] = {
    ZSPV_HEADER, ZSPV_HEADER, ZSPV_ENTRY, ZSPV_ENTRY,
    ZSPV_DECORATIONS, ZSPV_TYPES_GLOBALS, ZSPV_FUNCTIONS
};

static bool output_ok(const struct zspv_builder *builder, uint32_t *out,
                      size_t capacity, size_t *count)
{
    if (!builder || !out || !count || !spv_version(builder->version)
        || capacity < ZSPV_HEADER_WORDS || capacity > SIZE_MAX / sizeof *out)
        return false;
    size_t bytes = capacity * sizeof *out;
    return spv_range(out, bytes) && spv_range(count, sizeof *count)
        && !spv_overlap(out, bytes, count, sizeof *count)
        && spv_builder_disjoint(builder, out, bytes)
        && spv_builder_disjoint(builder, count, sizeof *count);
}

static bool checked_sections(const struct zspv_builder *builder, size_t capacity)
{
    size_t remaining = capacity - ZSPV_HEADER_WORDS;
    size_t memories = 0;
    for (size_t section = 0; section < ZSPV_SECTION_COUNT; ++section) {
        struct zspv_buffer buffer = builder->buffers[section];
        size_t used = builder->used[section];
        if (used > remaining || used > buffer.capacity)
            return false;
        for (size_t i = 0; i < used;) {
            size_t size = buffer.words[i] >> 16;
            unsigned opcode = buffer.words[i] & 0xffffu;
            if (!size || size > used - i || !spv_arity(opcode, size - 1))
                return false;
            if (opcode == ZSPV_OP_MEMORY_MODEL)
                ++memories;
            i += size;
        }
        remaining -= used;
    }
    return memories == 1;
}

static uint32_t *copy_rank(const struct zspv_builder *builder, uint32_t *out, unsigned rank)
{
    enum zspv_section section = sections[rank];
    const uint32_t *words = builder->buffers[section].words;
    size_t used = builder->used[section];
    for (size_t i = 0; i < used;) {
        size_t size = words[i] >> 16;
        const struct zspv_shape *shape = spv_shape(words[i] & 0xffffu);
        if (rank >= SPV_DEC || shape->rank == rank)
            for (size_t word = 0; word < size; ++word)
                spv_write(out++, words[i + word]);
        i += size;
    }
    return out;
}

static bool is_defined(const uint32_t *start, const uint32_t *end, uint32_t wanted)
{
    for (; start < end;) {
        struct zspv_inst inst = spv_inst(start);
        if (spv_read(start + inst.shape->result) == wanted)
            return true;
        start += inst.size;
    }
    return false;
}

static bool ready(const uint32_t *start, const uint32_t *sorted, const uint32_t *candidate)
{
    struct zspv_inst inst = spv_inst(candidate);
    for (size_t i = 1; i < inst.size; ++i) {
        char role = spv_role(&inst, i, 0);
        if (spv_is_reference(role) && !is_defined(start, sorted, spv_read(candidate + i)))
            return false;
    }
    return true;
}

static void reverse_words(uint32_t *start, uint32_t *end)
{
    while (start < end && start < --end) {
        uint32_t value = *start;
        *start++ = *end;
        *end = value;
    }
}

/* First ready declaration wins, using only the destination words. */
static bool order_globals(uint32_t *start, uint32_t *end)
{
    for (uint32_t *sorted = start; sorted < end;) {
        uint32_t *candidate = sorted;
        while (candidate < end && !ready(start, sorted, candidate))
            candidate += spv_inst(candidate).size;
        if (candidate == end)
            return false;
        size_t size = spv_inst(candidate).size;
        if (candidate != sorted) {
            reverse_words(sorted, candidate);
            reverse_words(candidate, candidate + size);
            reverse_words(sorted, candidate + size);
        }
        sorted += size;
    }
    return true;
}

bool zspv_finalize(const struct zspv_builder *builder, uint32_t *out_words,
                   size_t capacity, size_t *out_word_count)
{
    if (!output_ok(builder, out_words, capacity, out_word_count)
        || !checked_sections(builder, capacity) || builder->max_result_id == UINT32_MAX)
        return false;
    uint32_t *out = out_words + ZSPV_HEADER_WORDS;
    for (unsigned rank = SPV_CAP; rank < SPV_GLOBAL; ++rank)
        out = copy_rank(builder, out, rank);
    uint32_t *globals = out;
    out = copy_rank(builder, out, SPV_GLOBAL);
    if (!order_globals(globals, out))
        return false;
    out = copy_rank(builder, out, SPV_CODE);
    uint32_t header[] = {ZSPV_MAGIC, builder->version, ZSPV_GENERATOR,
                         builder->max_result_id + 1, ZSPV_SCHEMA};
    for (size_t i = 0; i < ZSPV_HEADER_WORDS; ++i)
        spv_write(out_words + i, header[i]);
    *out_word_count = (size_t)(out - out_words);
    return true;
}
