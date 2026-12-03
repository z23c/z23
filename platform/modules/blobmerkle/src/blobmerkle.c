/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: implement one canonical SHA3 manifest-tree and proof authority. */
#include "blobmerkle/blobmerkle.h"

#include "codec/cursor.h"
#include "sha3/sha3.h"

#include <string.h>

static_assert(SIZE_MAX / 32 >= BMERK_MAX_LEAVES,
               "bmerk scratch size must fit size_t");
static_assert(SIZE_MAX / sizeof(struct bmerk_item) >= BMERK_MAX_LEAVES,
               "bmerk descriptor size must fit size_t");

/* uintptr_t arithmetic is used only on platforms providing uintptr_t.
 * No potentially wrapping pointer-end expression is formed. */
static bool bmerk_span(const void *p, size_t length)
{
    if (length == 0) return true;
    if (p == NULL) return false;
    return length - 1 <= UINTPTR_MAX - (uintptr_t)p;
}

/* Call only after both spans passed bmerk_span(). */
static bool bmerk_overlap(const void *a, size_t an,
                           const void *b, size_t bn)
{
    if (an == 0 || bn == 0) return false;
    uintptr_t x = (uintptr_t)a;
    uintptr_t y = (uintptr_t)b;
    if (x <= y) return y - x < an;
    return x - y < bn;
}

static bool bmerk_component(const uint8_t *p, size_t length)
{
    if (length == 0) return false;
    if (length == 1 && p[0] == '.') return false;
    if (length == 2 && p[0] == '.' && p[1] == '.') return false;
    return true;
}

/* Caller has checked the nonempty bounded path span and any write aliases. */
static bool bmerk_path(const struct bmerk_item *item)
{
    size_t length = item->path_len;
    size_t start = 0;
    for (size_t i = 0; i < length; ++i) {
        uint8_t c = item->path[i];
        if (c < 0x21 || c > 0x7e || c == '\\' || c == ':')
            return false;
        if (c == '/') {
            if (!bmerk_component(item->path + start, i - start))
                return false;
            start = i + 1;
        }
    }
    return bmerk_component(item->path + start, length - start);
}

static bool bmerk_before(const struct bmerk_item *a,
                          const struct bmerk_item *b)
{
    size_t length = a->path_len;
    if (b->path_len < length) length = b->path_len;
    int order = memcmp(a->path, b->path, length);
    if (order != 0) return order < 0;
    return a->path_len < b->path_len;
}

/* These spans were checked before this helper is called. */
static bool bmerk_input_clear(const void *p, size_t length,
                               uint8_t (*work)[32], size_t work_bytes,
                               const struct bmerk_result *out)
{
    if (bmerk_overlap(p, length, work, work_bytes)) return false;
    return !bmerk_overlap(p, length, out, sizeof(*out));
}

static bool bmerk_entries(const struct bmerk_item *items, size_t count,
                           uint8_t (*work)[32], size_t work_bytes,
                           const struct bmerk_result *out)
{
    for (size_t i = 0; i < count; ++i) {
        if (items[i].path_len == 0 || items[i].path_len > BMERK_MAX_PATH)
            return false;
        if (!bmerk_span(items[i].path, items[i].path_len)) return false;
        if (!bmerk_input_clear(items[i].path, items[i].path_len,
                               work, work_bytes, out))
            return false;
        if (!bmerk_path(&items[i])) return false;
        if (i != 0 && !bmerk_before(&items[i - 1], &items[i]))
            return false;
    }
    return true;
}

static bool bmerk_validate(const struct bmerk_item *items, size_t count,
                            uint8_t (*work)[32], size_t work_rows,
                            const struct bmerk_result *out)
{
    if (count > BMERK_MAX_LEAVES || work_rows < count) return false;
    size_t work_bytes = count * 32;
    size_t item_bytes = count * sizeof(*items);
    if (!bmerk_span(out, sizeof(*out))) return false;
    if (!bmerk_span(items, item_bytes)) return false;
    if (!bmerk_span(work, work_bytes)) return false;
    if (bmerk_overlap(work, work_bytes, out, sizeof(*out))) return false;
    if (!bmerk_input_clear(items, item_bytes, work, work_bytes, out))
        return false;
    return bmerk_entries(items, count, work, work_bytes, out);
}

static void bmerk_begin(struct sha3_256_ctx *ctx, uint8_t type)
{
    static const char *const bmerk_domains[] = {
        "Z23BM/leaf/v1",
        "Z23BM/node/v1",
        "Z23BM/empty/v1"
    };
    sha3_256_init(ctx);
    sha3_256_write(ctx, &type, 1);
    sha3_256_write(ctx, (const unsigned char *)bmerk_domains[type],
                   strlen(bmerk_domains[type]));
}

/* Caller has validated the item. The codec supplies the single u16le
 * encoding authority rather than introducing another byte-order helper. */
static bool bmerk_leaf(const struct bmerk_item *item, uint8_t out[32])
{
    uint8_t length[2];
    struct zcl_codec_writer writer;
    zcl_codec_writer_init(&writer, length, sizeof(length));
    if (!zcl_codec_write_u16le(&writer, (uint16_t)item->path_len))
        return false;
    struct sha3_256_ctx ctx;
    bmerk_begin(&ctx, 0);
    sha3_256_write(&ctx, length, sizeof(length));
    sha3_256_write(&ctx, item->path, item->path_len);
    sha3_256_write(&ctx, item->blob_sha3, sizeof(item->blob_sha3));
    sha3_256_finalize(&ctx, out);
    return true;
}

/* out may alias either child: both children are absorbed before finalize. */
static void bmerk_node(const uint8_t left[32], const uint8_t right[32],
                        uint8_t out[32])
{
    struct sha3_256_ctx ctx;
    bmerk_begin(&ctx, 1);
    sha3_256_write(&ctx, left, 32);
    sha3_256_write(&ctx, right, 32);
    sha3_256_finalize(&ctx, out);
}

static size_t bmerk_reduce(uint8_t (*work)[32], size_t count)
{
    size_t pairs = count / 2;
    for (size_t i = 0; i < pairs; ++i)
        bmerk_node(work[2 * i], work[2 * i + 1], work[i]);
    if ((count & 1) != 0)
        memcpy(work[pairs], work[count - 1], 32);
    return pairs + (count & 1);
}

static void bmerk_finish(uint8_t (*work)[32], size_t count, size_t index,
                          struct bmerk_result *result)
{
    bool proving = index < count;
    while (count > 1) {
        size_t sibling = index ^ (size_t)1;
        if (proving && sibling < count) {
            memcpy(result->siblings[result->used], work[sibling], 32);
            ++result->used;
        }
        count = bmerk_reduce(work, count);
        index /= 2;
    }
    if (count == 0) {
        struct sha3_256_ctx ctx;
        bmerk_begin(&ctx, 2);
        sha3_256_finalize(&ctx, result->root);
    } else memcpy(result->root, work[0], 32);
}

static bool bmerk_run(const struct bmerk_item *items, size_t count,
                       size_t index, uint8_t (*work)[32], size_t work_rows,
                       struct bmerk_result *out)
{
    if (!bmerk_validate(items, count, work, work_rows, out)) return false;
    for (size_t i = 0; i < count; ++i)
        if (!bmerk_leaf(&items[i], work[i])) return false;
    struct bmerk_result result = {0};
    result.count = count;
    result.index = index;
    bmerk_finish(work, count, index, &result);
    *out = result;
    return true;
}

bool bmerk_root(const struct bmerk_item *items, size_t count,
                uint8_t (*work)[32], size_t work_rows,
                struct bmerk_result *out)
{
    return bmerk_run(items, count, count, work, work_rows, out);
}

bool bmerk_prove(const struct bmerk_item *items, size_t count,
                 size_t index, uint8_t (*work)[32], size_t work_rows,
                 struct bmerk_result *out)
{
    if (index >= count) return false;
    return bmerk_run(items, count, index, work, work_rows, out);
}

static bool bmerk_proof_inputs(const struct bmerk_item *item,
                                const struct bmerk_result *proof,
                                const uint8_t expected_root[32],
                                size_t count, size_t index)
{
    if (!bmerk_span(item, sizeof(*item))) return false;
    if (!bmerk_span(proof, sizeof(*proof))) return false;
    if (!bmerk_span(expected_root, 32)) return false;
    if (count == 0 || count > BMERK_MAX_LEAVES) return false;
    if (index >= count) return false;
    if (proof->count != count || proof->index != index) return false;
    if (proof->used > BMERK_MAX_DEPTH) return false;
    if (item->path_len == 0 || item->path_len > BMERK_MAX_PATH) return false;
    if (!bmerk_span(item->path, item->path_len)) return false;
    return bmerk_path(item);
}

static bool bmerk_ascend(const struct bmerk_result *proof,
                          size_t count, size_t index, uint8_t hash[32])
{
    size_t used = 0;
    while (count > 1) {
        if ((index ^ (size_t)1) < count) {
            if (used == proof->used) return false;
            const uint8_t *sibling = proof->siblings[used++];
            if ((index & 1) != 0) bmerk_node(sibling, hash, hash);
            else bmerk_node(hash, sibling, hash);
        }
        index /= 2;
        count = count / 2 + (count & 1);
    }
    return used == proof->used;
}

bool bmerk_verify_proof(const struct bmerk_item *item,
                        const struct bmerk_result *proof,
                        const uint8_t expected_root[32],
                        size_t expected_count, size_t expected_index)
{
    if (!bmerk_proof_inputs(item, proof, expected_root,
                            expected_count, expected_index))
        return false;
    uint8_t hash[32];
    if (!bmerk_leaf(item, hash)) return false;
    if (!bmerk_ascend(proof, expected_count, expected_index, hash))
        return false;
    if (memcmp(proof->root, expected_root, 32) != 0) return false;
    return memcmp(hash, expected_root, 32) == 0;
}
