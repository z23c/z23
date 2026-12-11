/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: implement one canonical SHA3 manifest-tree and proof authority. */
#include "blobmerkle/blobmerkle.h"

#include "base/serialize_le.h"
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

static const uint8_t bmerk_leaf_tag[] = "\000Z23BM/leaf/v1";
static const uint8_t bmerk_node_tag[] = "\001Z23BM/node/v1";
static const uint8_t bmerk_empty_tag[] = "\002Z23BM/empty/v1";

enum {
    BMERK_RATE = SHA3_256_RATE_BITS / 8,
    BMERK_LEAF_PREFIX = sizeof(bmerk_leaf_tag) - 1 + 2,
    BMERK_NODE_BYTES = sizeof(bmerk_node_tag) - 1 + 64,
    BMERK_SINGLE_BLOCK_PATH = BMERK_RATE - BMERK_LEAF_PREFIX - 32 - 1,
    BMERK_BATCH = 8
};

static void bmerk_leaf_prefix(uint8_t prefix[BMERK_LEAF_PREFIX], size_t length)
{
    memcpy(prefix, bmerk_leaf_tag, sizeof(bmerk_leaf_tag) - 1);
    zcl_write_u16_le(prefix + sizeof(bmerk_leaf_tag) - 1, (uint16_t)length);
}

/* Caller has validated the item. */
static void bmerk_leaf(const struct bmerk_item *item, uint8_t out[32])
{
    uint8_t prefix[BMERK_LEAF_PREFIX];
    bmerk_leaf_prefix(prefix, item->path_len);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, prefix, sizeof(prefix));
    sha3_256_write(&ctx, item->path, item->path_len);
    sha3_256_write(&ctx, item->blob_sha3, sizeof(item->blob_sha3));
    sha3_256_finalize(&ctx, out);
}

static void bmerk_node_preimage(uint8_t bytes[BMERK_NODE_BYTES],
                                const uint8_t left[32], const uint8_t right[32])
{
    const size_t tag_len = sizeof(bmerk_node_tag) - 1;
    memcpy(bytes, bmerk_node_tag, tag_len);
    memcpy(bytes + tag_len, left, 32);
    memcpy(bytes + tag_len + 32, right, 32);
}

/* out may alias either child: both children are absorbed before finalize. */
static void bmerk_node(const uint8_t left[32], const uint8_t right[32],
                        uint8_t out[32])
{
    uint8_t bytes[BMERK_NODE_BYTES];
    bmerk_node_preimage(bytes, left, right);
    sha3_256(bytes, sizeof(bytes), out);
}

/* Exactly one rate block: at length 135 both padding bits share the byte. */
static void bmerk_pack(uint64_t state[25], uint8_t block[BMERK_RATE], size_t len)
{
    memset(block + len, 0, BMERK_RATE - len);
    block[len] ^= 0x06;
    block[BMERK_RATE - 1] ^= 0x80;
    for (size_t i = 0; i < SHA3_256_RATE_BUFFERS; ++i)
        state[i] = zcl_read_u64_le(block + 8 * i);
    memset(state + SHA3_256_RATE_BUFFERS, 0,
           (25 - SHA3_256_RATE_BUFFERS) * sizeof(*state));
}

static void bmerk_digest(const uint64_t state[25], uint8_t out[32])
{
    for (size_t i = 0; i < 4; ++i)
        zcl_write_u64_le(out + 8 * i, state[i]);
}

static size_t bmerk_batch_width(size_t pending)
{
    if (pending >= 8) return 8;
    if (pending >= 4) return 4;
    if (pending >= 2) return 2;
    return 1;
}

/* Caller supplies a full batch of width 2, 4 or 8. */
static void bmerk_permute(uint64_t states[BMERK_BATCH][25], size_t width)
{
    uint64_t *lanes[BMERK_BATCH];
    for (size_t i = 0; i < width; ++i) lanes[i] = states[i];
    if (width == 8) keccak_p1600_24_x8(lanes);
    else if (width == 4) keccak_p1600_24_x4(lanes);
    else keccak_p1600_24_x2(lanes);
}

static void bmerk_node_batch(uint8_t (*work)[32], size_t first, size_t width)
{
    uint64_t states[BMERK_BATCH][25];
    /* Absorb every child before writing any parent into overlapping rows. */
    for (size_t j = 0; j < width; ++j) {
        size_t child = 2 * (first + j);
        uint8_t block[BMERK_RATE];
        bmerk_node_preimage(block, work[child], work[child + 1]);
        bmerk_pack(states[j], block, BMERK_NODE_BYTES);
    }
    bmerk_permute(states, width);
    for (size_t j = 0; j < width; ++j)
        bmerk_digest(states[j], work[first + j]);
}

static size_t bmerk_reduce(uint8_t (*work)[32], size_t count)
{
    size_t pairs = count / 2;
    for (size_t i = 0; i < pairs;) {
        size_t width = bmerk_batch_width(pairs - i);
        if (width == 1) bmerk_node(work[2 * i], work[2 * i + 1], work[i]);
        else bmerk_node_batch(work, i, width);
        i += width;
    }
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
    if (count == 0)
        sha3_256(bmerk_empty_tag, sizeof(bmerk_empty_tag) - 1, result->root);
    else memcpy(result->root, work[0], 32);
}

static void bmerk_leaf_batch(const struct bmerk_item *items, uint8_t (*work)[32],
                             const size_t *indices, size_t width)
{
    uint64_t states[BMERK_BATCH][25];
    for (size_t j = 0; j < width; ++j) {
        const struct bmerk_item *item = &items[indices[j]];
        uint8_t block[BMERK_RATE];
        bmerk_leaf_prefix(block, item->path_len);
        memcpy(block + BMERK_LEAF_PREFIX, item->path, item->path_len);
        size_t digest_offset = BMERK_LEAF_PREFIX + item->path_len;
        memcpy(block + digest_offset, item->blob_sha3, 32);
        bmerk_pack(states[j], block, digest_offset + 32);
    }
    bmerk_permute(states, width);
    for (size_t j = 0; j < width; ++j)
        bmerk_digest(states[j], work[indices[j]]);
}

static void bmerk_leaves(const struct bmerk_item *items, size_t count,
                         uint8_t (*work)[32])
{
    size_t indices[BMERK_BATCH];
    size_t pending = 0;
    for (size_t i = 0; i < count; ++i) {
        if (items[i].path_len > BMERK_SINGLE_BLOCK_PATH) {
            bmerk_leaf(&items[i], work[i]);
            continue;
        }
        indices[pending++] = i;
        if (pending == BMERK_BATCH) {
            bmerk_leaf_batch(items, work, indices, BMERK_BATCH);
            pending = 0;
        }
    }
    for (size_t i = 0; i < pending;) {
        size_t width = bmerk_batch_width(pending - i);
        if (width == 1) bmerk_leaf(&items[indices[i]], work[indices[i]]);
        else bmerk_leaf_batch(items, work, indices + i, width);
        i += width;
    }
}

static bool bmerk_run(const struct bmerk_item *items, size_t count,
                       size_t index, uint8_t (*work)[32], size_t work_rows,
                       struct bmerk_result *out)
{
    if (!bmerk_validate(items, count, work, work_rows, out)) return false;
    bmerk_leaves(items, count, work);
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
    bmerk_leaf(item, hash);
    if (!bmerk_ascend(proof, expected_count, expected_index, hash))
        return false;
    if (memcmp(proof->root, expected_root, 32) != 0) return false;
    return memcmp(hash, expected_root, 32) == 0;
}

static uint8_t blobmerkle_depth(uint32_t count, uint32_t index)
{
    uint8_t depth = 0;
    while (count > 1) {
        if ((index ^ 1u) < count) ++depth;
        index /= 2;
        count = count / 2 + (count & 1u);
    }
    return depth;
}

static bool blobmerkle_geometry(uint32_t count, uint32_t index,
                                uint64_t total)
{
    if (count == 0 || count > BMERK_MAX_LEAVES) return false;
    return index < count && total >= count;
}

static bool blobmerkle_proof_valid(const struct blobmerkle_proof *proof)
{
    if (!bmerk_span(proof, sizeof(*proof))) return false;
    if (!blobmerkle_geometry(proof->count, proof->index, proof->total_bytes))
        return false;
    return proof->depth == blobmerkle_depth(proof->count, proof->index);
}

bool blobmerkle_chunk_leaf(uint32_t index, uint32_t count,
                           uint64_t total_bytes, const void *bytes,
                           size_t length, uint8_t out[32])
{
    if (!blobmerkle_geometry(count, index, total_bytes)) return false;
    if (length == 0 || length > total_bytes - (count - 1u)) return false;
    if (!bmerk_span(bytes, length) || !bmerk_span(out, 32)) return false;
    uint8_t meta[24];
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, meta, sizeof(meta));
    if (!zcl_codec_write_u32le(&w, index) ||
        !zcl_codec_write_u32le(&w, count) ||
        !zcl_codec_write_u64le(&w, total_bytes) ||
        !zcl_codec_write_u64le(&w, length)) return false;
    static const uint8_t domain[] = "\003Z23BM/chunk/v1";
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, domain, sizeof(domain) - 1);
    sha3_256_write(&ctx, meta, sizeof(meta));
    sha3_256_write(&ctx, bytes, length);
    sha3_256_finalize(&ctx, out);
    return true;
}

bool blobmerkle_proof_encode(const struct blobmerkle_proof *proof,
                             void *bytes, size_t capacity, size_t *written)
{
    if (!blobmerkle_proof_valid(proof)) return false;
    size_t length = 18u + 32u * proof->depth;
    if (capacity < length || !bmerk_span(bytes, length)) return false;
    if (!bmerk_span(written, sizeof(*written))) return false;
    uint8_t encoded[BLOBMERKLE_PROOF_MAX_BYTES];
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, encoded, length);
    if (!zcl_codec_write_u8(&w, 1) ||
        !zcl_codec_write_u32le(&w, proof->index) ||
        !zcl_codec_write_u32le(&w, proof->count) ||
        !zcl_codec_write_u64le(&w, proof->total_bytes) ||
        !zcl_codec_write_u8(&w, proof->depth) ||
        !zcl_codec_write_bytes(&w, proof->siblings, 32u * proof->depth))
        return false;
    memcpy(bytes, encoded, length);
    *written = length;
    return true;
}

static bool blobmerkle_read_header(struct zcl_codec_reader *r,
                                   struct blobmerkle_proof *p)
{
    uint8_t version;
    return zcl_codec_read_u8(r, &version) && version == 1 &&
        zcl_codec_read_u32le(r, &p->index) &&
        zcl_codec_read_u32le(r, &p->count) &&
        zcl_codec_read_u64le(r, &p->total_bytes) &&
        zcl_codec_read_u8(r, &p->depth);
}

bool blobmerkle_proof_decode(const void *bytes, size_t length,
                             struct blobmerkle_proof *out)
{
    if (!bmerk_span(out, sizeof(*out))) return false;
    if (length < 18 || length > BLOBMERKLE_PROOF_MAX_BYTES) return false;
    if (!bmerk_span(bytes, length)) return false;
    struct blobmerkle_proof p = {0};
    struct zcl_codec_reader r;
    zcl_codec_reader_init(&r, bytes, length);
    if (!blobmerkle_read_header(&r, &p)) return false;
    if (!blobmerkle_proof_valid(&p)) return false;
    if (!zcl_codec_read_bytes(&r, p.siblings, 32u * p.depth)) return false;
    if (!zcl_codec_reader_finish(&r)) return false;
    *out = p;
    return true;
}

bool blobmerkle_verify(const struct blobmerkle_proof *proof,
                       const void *bytes, size_t length,
                       const uint8_t expected_root[32])
{
    if (!blobmerkle_proof_valid(proof)) return false;
    if (!bmerk_span(expected_root, 32)) return false;
    uint8_t hash[32];
    if (!blobmerkle_chunk_leaf(proof->index, proof->count,
                               proof->total_bytes, bytes, length, hash))
        return false;
    struct bmerk_result path = {0};
    path.used = proof->depth;
    memcpy(path.siblings, proof->siblings, sizeof(path.siblings));
    if (!bmerk_ascend(&path, proof->count, proof->index, hash)) return false;
    return memcmp(hash, expected_root, 32) == 0;
}

bool blobmerkle_prove(uint8_t (*work)[32], size_t rows, uint32_t count,
                      uint64_t total_bytes, uint32_t index,
                      struct blobmerkle_proof *out, uint8_t root[32])
{
    if (!blobmerkle_geometry(count, index, total_bytes)) return false;
    if (rows < count || !bmerk_span(work, (size_t)count * 32)) return false;
    if (!bmerk_span(out, sizeof(*out)) || !bmerk_span(root, 32)) return false;
    if (bmerk_overlap(work, (size_t)count * 32, out, sizeof(*out))) return false;
    if (bmerk_overlap(work, (size_t)count * 32, root, 32)) return false;
    if (bmerk_overlap(out, sizeof(*out), root, 32)) return false;
    struct bmerk_result result = {0};
    bmerk_finish(work, count, index, &result);
    struct blobmerkle_proof p = {0};
    p.index = index;
    p.count = count;
    p.total_bytes = total_bytes;
    p.depth = (uint8_t)result.used;
    memcpy(p.siblings, result.siblings, sizeof(p.siblings));
    *out = p;
    memcpy(root, result.root, 32);
    return true;
}

bool blobmerkle_recv_init(struct blobmerkle_recv *recv,
                          const uint8_t root[32],
                          uint64_t total_bytes, uint32_t chunk_size)
{
    if (!bmerk_span(recv, sizeof(*recv)) || !bmerk_span(root, 32)) return false;
    if (chunk_size == 0 || total_bytes == 0) return false;
    uint64_t needed = total_bytes / chunk_size + (total_bytes % chunk_size != 0);
    if (needed > BMERK_MAX_LEAVES) return false;
    uint32_t count = (uint32_t)needed;
    struct blobmerkle_recv next = {0};
    memcpy(next.root, root, 32);
    next.count = count;
    next.total_bytes = total_bytes;
    next.chunk_size = chunk_size;
    next.initialized = true;
    *recv = next;
    return true;
}

static bool blobmerkle_recv_matches(const struct blobmerkle_recv *recv,
                                    const struct blobmerkle_proof *proof,
                                    size_t length)
{
    if (!recv->initialized || !blobmerkle_proof_valid(proof)) return false;
    if (proof->count != recv->count || proof->total_bytes != recv->total_bytes)
        return false;
    uint64_t expected = recv->chunk_size;
    if (proof->index == recv->count - 1u)
        expected = recv->total_bytes - (uint64_t)proof->index * recv->chunk_size;
    if (length != expected) return false;
    return (recv->seen[proof->index / 8] & (1u << (proof->index % 8))) == 0;
}

bool blobmerkle_recv_accept_chunk(struct blobmerkle_recv *recv,
                                  uint32_t chunk_index, const void *bytes,
                                  size_t length,
                                  const struct blobmerkle_proof *proof)
{
    if (!bmerk_span(recv, sizeof(*recv))) return false;
    if (!blobmerkle_recv_matches(recv, proof, length)) return false;
    if (chunk_index != proof->index) return false;
    if (!blobmerkle_verify(proof, bytes, length, recv->root)) return false;
    recv->seen[proof->index / 8] |= (uint8_t)(1u << (proof->index % 8));
    ++recv->received;
    return true;
}

bool blobmerkle_recv_complete(const struct blobmerkle_recv *recv)
{
    return recv != NULL && recv->initialized && recv->received == recv->count;
}

uint32_t blobmerkle_recv_missing_count(const struct blobmerkle_recv *recv)
{
    if (recv == NULL || !recv->initialized) return 0;
    return recv->count - recv->received;
}

uint32_t blobmerkle_recv_next_missing(const struct blobmerkle_recv *recv,
                                       uint32_t start_index)
{
    if (recv == NULL || !recv->initialized) return 0;
    for (uint32_t i = start_index; i < recv->count; ++i)
        if ((recv->seen[i / 8] & (1u << (i % 8))) == 0) return i;
    return recv->count;
}
