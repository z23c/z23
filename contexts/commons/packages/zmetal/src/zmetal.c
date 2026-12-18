/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmt_internal.h"

bool zmt_span(const void *base, size_t count, size_t stride)
{
    if (!count)
        return true;
    return base && count <= SIZE_MAX / stride &&
           count * stride - 1 <= UINTPTR_MAX - (uintptr_t)base;
}

bool zmt_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    if (!a_bytes || !b_bytes)
        return false;
    uintptr_t left = (uintptr_t)a, right = (uintptr_t)b;
    return left <= right ? right - left < a_bytes : left - right < b_bytes;
}

bool zmt_add(uint64_t a, uint64_t b, uint64_t *out)
{
    if (b > UINT64_MAX - a)
        return false;
    *out = a + b;
    return true;
}

bool zmt_mul(uint64_t a, uint64_t b, uint64_t *out)
{
    if (a && b > UINT64_MAX / a)
        return false;
    *out = a * b;
    return true;
}

bool zmt_accesses_valid(const zmt_access *accesses, size_t count, size_t passes, size_t resources)
{
    if (!passes || passes - 1 > UINT32_MAX || (resources && resources - 1 > UINT32_MAX) ||
        !zmt_span(accesses, count, sizeof *accesses))
        return false;
    uint32_t prior = 0;
    for (size_t i = 0; i < count; ++i) {
        zmt_access a = accesses[i];
        if (a.pass >= passes || a.resource >= resources || a.pass < prior)
            return false;
        prior = a.pass;
    }
    return true;
}

uint64_t zmt_hash_bytes(uint64_t hash, const unsigned char *bytes, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        hash = (hash ^ bytes[i]) * ZMT_FNV_PRIME;
    return hash;
}

static uint64_t hash_word(uint64_t hash, uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash = (hash ^ (word & 255)) * ZMT_FNV_PRIME;
        word >>= 8;
    }
    return hash;
}

static uint64_t hash_words(uint64_t hash, const uint64_t *words, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        hash = hash_word(hash, words[i]);
    return hash;
}

#define HASH_WORDS(hash, ...) \
    hash_words(hash, (const uint64_t[]){ __VA_ARGS__ }, \
               sizeof((const uint64_t[]){ __VA_ARGS__ }) / sizeof(uint64_t))

static bool digest_output(uint64_t *out, const void *input, size_t count, size_t stride)
{
    return zmt_span(input, count, stride) && !zmt_overlap(out, sizeof *out, input, count * stride);
}

static bool session_buffers(const zmt_session *s, uint64_t *out)
{
    return zmt_span(out, 1, sizeof *out) && digest_output(out, s, 1, sizeof *s) &&
           digest_output(out, s->storage, 1, sizeof *s->storage) &&
           digest_output(out, s->render_pass, 1, sizeof *s->render_pass) &&
           digest_output(out, s->attachments, s->attachment_count, sizeof *s->attachments) &&
           digest_output(out, s->heap, 1, sizeof *s->heap) &&
           digest_output(out, s->sync, s->sync_count, sizeof *s->sync) &&
           digest_output(out, s->icb, 1, sizeof *s->icb) && zmt_icb_valid(s->icb) &&
           digest_output(out, s->icb->records, s->icb->capacity, ZMT_ICB_STRIDE);
}

zmt_status zmt_session_digest(const zmt_session *s, uint64_t *out)
{
    if (!session_buffers(s, out))
        return ZMT_INVALID;
    const zmt_pass_plan *p = s->render_pass;
    const zmt_icb *icb = s->icb;
    const zmt_heap_stats *h = s->heap;
    uint64_t hash = HASH_WORDS(ZMT_FNV_OFFSET, 1, s->storage->mode, s->storage->staged_blit,
        p->tile_bytes, p->private_dram_bytes, p->planned_dram_bytes, p->dram_saved, s->attachment_count);
    for (size_t i = 0; i < s->attachment_count; ++i) {
        zmt_attachment_plan a = s->attachments[i];
        hash = HASH_WORDS(hash, a.storage, a.load, a.store, a.tile_bytes);
    }
    hash = HASH_WORDS(hash, s->resident_count, s->descriptor_count, icb->inheritance,
        (uint32_t)icb->depth_bias_q16[0], (uint32_t)icb->depth_bias_q16[1],
        (uint32_t)icb->depth_bias_q16[2], icb->count);
    hash = zmt_hash_bytes(hash, icb->records, icb->count * ZMT_ICB_STRIDE);
    hash = HASH_WORDS(hash, h->private_bytes, h->peak_bytes, h->saved_bytes,
        h->reduction_basis_points, s->sync_count);
    for (size_t i = 0; i < s->sync_count; ++i) {
        zmt_sync edge = s->sync[i];
        hash = HASH_WORDS(hash, edge.update_pass, edge.wait_pass, edge.update_queue,
            edge.wait_queue, edge.kind, edge.value);
    }
    *out = hash;
    return ZMT_OK;
}
