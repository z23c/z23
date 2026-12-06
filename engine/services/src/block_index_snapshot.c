/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Pointer-free, digest-sealed block-index snapshot persistence. */

#include "services/block_index_snapshot.h"

#include "base/serialize_le.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/checkpoints.h"
#include "crypto/sha3.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"
#include "platform/read_mapping.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "services/block_index_loader.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BIS_SNAPSHOT_NAME ".block_index.snapshot"
#define BIS_STAMP_NAME ".block_index.snapshot.verified"
#define BIS_VERSION 1u
#define BIS_EXT_PRESENT 8u
#define BIS_FLAGS_KNOWN 15u
#define BIS_WRITER_CAP (64u * 1024u)

static bool bis_unlink(const char *datadir, const char *leaf);

static const uint8_t bis_snapshot_magic[8] = {
    'Z', 'C', 'L', 'B', 'I', 'S', 'N', 'P'
};
static const uint8_t bis_stamp_magic[8] = {
    'Z', 'C', 'L', 'B', 'I', 'S', 'V', 'F'
};

enum {
    BIS_H_VERSION = 8, BIS_H_HEADER_SIZE = 12, BIS_H_RECORD_SIZE = 16,
    BIS_H_RESERVED = 20, BIS_H_COUNT = 24, BIS_H_TIP_HEIGHT = 28,
    BIS_H_TIP_HASH = 32, BIS_H_GENESIS = 64, BIS_H_WORK = 96,
    BIS_H_PAYLOAD = 128, BIS_H_PAYLOAD_SIZE = 160, BIS_H_ZERO = 168
};
enum {
    BIS_S_VERSION = 8, BIS_S_SIZE = 12, BIS_S_COUNT = 16,
    BIS_S_TIP_HEIGHT = 20, BIS_S_TIP_HASH = 24, BIS_S_DIGEST = 56,
    BIS_S_GENESIS = 88, BIS_S_ZERO = 120
};
enum {
    BIS_R_PREV = 32, BIS_R_SKIP = 36, BIS_R_HEIGHT = 40,
    BIS_R_FILE = 44, BIS_R_DATA = 48, BIS_R_UNDO = 52,
    BIS_R_TX = 56, BIS_R_CHAIN_TX = 60, BIS_R_STATUS = 64,
    BIS_R_VERSION = 68, BIS_R_TIME = 72, BIS_R_BITS = 76,
    BIS_R_SEQUENCE = 80, BIS_R_FLAGS = 84, BIS_R_BRANCH = 88,
    BIS_R_SPROUT = 96, BIS_R_CHAIN_SPROUT = 104,
    BIS_R_SAPLING = 112, BIS_R_CHAIN_SAPLING = 120,
    BIS_R_WORK = 128, BIS_R_ROOT = 160, BIS_R_MERKLE = 192,
    BIS_R_NONCE = 224, BIS_R_SOLUTION_OFFSET = 256,
    BIS_R_SOLUTION_SIZE = 264, BIS_R_ZERO = 268
};

struct bis_header {
    const uint8_t *raw;
    uint32_t count;
    int32_t tip_height;
    uint64_t payload_size;
};

struct bis_image {
    struct platform_positioned_file file;
    struct platform_read_mapping mapping;
    struct platform_positioned_file_snapshot before;
    const uint8_t *data;
    size_t size;
};

static void bis_image_init(struct bis_image *image)
{
    memset(image, 0, sizeof(*image));
    platform_positioned_file_init(&image->file);
    platform_read_mapping_init(&image->mapping);
}

static void bis_image_close(struct bis_image *image)
{
    platform_read_mapping_close(&image->mapping);
    platform_positioned_file_close(&image->file);
}

static bool bis_image_open(const char *datadir, const char *leaf,
                           struct bis_image *image)
{
    bis_image_init(image);
    if (!platform_positioned_file_open_beneath(&image->file, datadir, leaf))
        return false; // raw-return-ok:an absent cache uses the normal loader ladder
    if (!platform_positioned_file_is_private(&image->file) ||
        !platform_positioned_file_snapshot(&image->file, &image->before) ||
        image->before.size == 0 || image->before.size > SIZE_MAX) {
        bis_image_close(image);
        return false;
    }
    image->size = (size_t)image->before.size;
    if (!platform_read_mapping_open_positioned(
            &image->mapping, &image->file, image->size)) {
        bis_image_close(image);
        return false;
    }
    image->data = image->mapping.data;
    platform_read_mapping_advise_sequential(&image->mapping);
    return true;
}

static bool bis_image_unchanged(const struct bis_image *image)
{
    struct platform_positioned_file_snapshot after;
    return platform_positioned_file_snapshot(&image->file, &after) &&
           platform_positioned_file_snapshot_equal(&image->before, &after);
}

static bool bis_all_zero(const uint8_t *data, size_t size)
{
    for (size_t i = 0; i < size; i++)
        if (data[i] != 0) return false;
    return true;
}

static struct bis_header bis_header_read(const uint8_t *raw)
{
    struct bis_header header;
    header.raw = raw;
    header.count = zcl_read_u32_le(raw + BIS_H_COUNT);
    header.tip_height = zcl_read_i32_le(raw + BIS_H_TIP_HEIGHT);
    header.payload_size = zcl_read_u64_le(raw + BIS_H_PAYLOAD_SIZE);
    return header;
}

static bool bis_header_static_valid(const struct bis_header *header)
{
    const uint8_t *raw = header->raw;
    return memcmp(raw, bis_snapshot_magic, 8) == 0 &&
           zcl_read_u32_le(raw + BIS_H_VERSION) == BIS_VERSION &&
           zcl_read_u32_le(raw + BIS_H_HEADER_SIZE) ==
               BLOCK_INDEX_SNAPSHOT_HEADER_SIZE &&
           zcl_read_u32_le(raw + BIS_H_RECORD_SIZE) ==
               BLOCK_INDEX_SNAPSHOT_RECORD_SIZE &&
           zcl_read_u32_le(raw + BIS_H_RESERVED) == 0 &&
           bis_all_zero(raw + BIS_H_ZERO, 24) && header->count > 0 &&
           header->count <= BLOCK_INDEX_SNAPSHOT_MAX_ENTRIES &&
           header->tip_height >= 0;
}

static bool bis_header_size_valid(const struct bis_header *header, size_t size)
{
    if (size < BLOCK_INDEX_SNAPSHOT_HEADER_SIZE)
        return false;
#if SIZE_MAX < UINT64_MAX
    if (header->count > (SIZE_MAX - BLOCK_INDEX_SNAPSHOT_HEADER_SIZE) /
                            BLOCK_INDEX_SNAPSHOT_RECORD_SIZE)
        return false;
#endif
    size_t records = (size_t)header->count * BLOCK_INDEX_SNAPSHOT_RECORD_SIZE;
    if (records > header->payload_size ||
        header->payload_size != (uint64_t)(size - BLOCK_INDEX_SNAPSHOT_HEADER_SIZE))
        return false;
    return records <= size - BLOCK_INDEX_SNAPSHOT_HEADER_SIZE;
}

static bool bis_header_expected_valid(
    const struct bis_header *header,
    const struct block_index_snapshot_expectation *expected,
    const struct chain_params *params)
{
    return header->count == expected->entry_count &&
           header->tip_height == expected->tip_height &&
           memcmp(header->raw + BIS_H_TIP_HASH, expected->tip_hash, 32) == 0 &&
           memcmp(header->raw + BIS_H_GENESIS,
                  params->consensus.hashGenesisBlock.data, 32) == 0;
}

static bool bis_header_valid(
    const struct bis_header *header, size_t size,
    const struct block_index_snapshot_expectation *expected,
    const struct chain_params *params)
{
    return bis_header_static_valid(header) &&
           bis_header_size_valid(header, size) &&
           bis_header_expected_valid(header, expected, params);
}

static bool bis_stamp_valid(const uint8_t *stamp,
                            const struct bis_header *header)
{
    return memcmp(stamp, bis_stamp_magic, 8) == 0 &&
           zcl_read_u32_le(stamp + BIS_S_VERSION) == BIS_VERSION &&
           zcl_read_u32_le(stamp + BIS_S_SIZE) ==
               BLOCK_INDEX_SNAPSHOT_STAMP_SIZE &&
           zcl_read_u32_le(stamp + BIS_S_COUNT) == header->count &&
           zcl_read_i32_le(stamp + BIS_S_TIP_HEIGHT) == header->tip_height &&
           memcmp(stamp + BIS_S_TIP_HASH, header->raw + BIS_H_TIP_HASH, 32) == 0 &&
           memcmp(stamp + BIS_S_GENESIS, header->raw + BIS_H_GENESIS, 32) == 0 &&
           bis_all_zero(stamp + BIS_S_ZERO, 8);
}

static void bis_compute_digests(const struct bis_image *image,
                                const struct bis_header *header,
                                uint8_t full[32], uint8_t payload[32],
                                uint8_t work[32])
{
    struct sha3_256_ctx full_hash, payload_hash, work_hash;
    sha3_256_init(&full_hash);
    sha3_256_init(&payload_hash);
    sha3_256_init(&work_hash);
    sha3_256_write(&full_hash, image->data, BLOCK_INDEX_SNAPSHOT_HEADER_SIZE);
    size_t offset = BLOCK_INDEX_SNAPSHOT_HEADER_SIZE;
    for (uint32_t i = 0; i < header->count; i++) {
        const uint8_t *row = image->data + offset;
        sha3_256_write(&full_hash, row, BLOCK_INDEX_SNAPSHOT_RECORD_SIZE);
        sha3_256_write(&payload_hash, row, BLOCK_INDEX_SNAPSHOT_RECORD_SIZE);
        sha3_256_write(&work_hash, row + BIS_R_WORK, 32);
        offset += BLOCK_INDEX_SNAPSHOT_RECORD_SIZE;
    }
    while (offset < image->size) {
        size_t amount = image->size - offset;
        if (amount > BIS_WRITER_CAP) amount = BIS_WRITER_CAP;
        sha3_256_write(&full_hash, image->data + offset, amount);
        sha3_256_write(&payload_hash, image->data + offset, amount);
        offset += amount;
    }
    sha3_256_finalize(&full_hash, full);
    sha3_256_finalize(&payload_hash, payload);
    sha3_256_finalize(&work_hash, work);
}

static bool bis_payload_digests_match(const struct bis_header *header,
                                      const uint8_t payload[32],
                                      const uint8_t work[32])
{
    return memcmp(payload, header->raw + BIS_H_PAYLOAD, 32) == 0 &&
           memcmp(work, header->raw + BIS_H_WORK, 32) == 0;
}

static bool bis_inputs_valid(const struct bis_image *snapshot,
                             const struct bis_image *stamp,
                             const struct bis_header *header)
{
    uint8_t full[32], payload[32], work[32];
    if (stamp->size != BLOCK_INDEX_SNAPSHOT_STAMP_SIZE ||
        !bis_stamp_valid(stamp->data, header))
        return false;
    bis_compute_digests(snapshot, header, full, payload, work);
    if (memcmp(full, stamp->data + BIS_S_DIGEST, 32) != 0 ||
        !bis_payload_digests_match(header, payload, work))
        return false;
    return bis_image_unchanged(snapshot) && bis_image_unchanged(stamp);
}

struct bis_rows {
    struct block_index **items;
    size_t *slots;
    size_t count;
    size_t capacity;
};

static void bis_rows_free(struct bis_rows *rows)
{
    free(rows->slots);
    free(rows->items);
    memset(rows, 0, sizeof(*rows));
}

static bool bis_rows_collect(struct main_state *state, struct bis_rows *rows)
{
    memset(rows, 0, sizeof(*rows));
    rows->count = state->map_block_index.size;
    if (rows->count == 0 || rows->count > BLOCK_INDEX_SNAPSHOT_MAX_ENTRIES)
        return false;
    rows->items = zcl_malloc(rows->count * sizeof(*rows->items),
                             "block_index_snapshot rows");
    if (!rows->items) return false;
    size_t n = 0, iter = 0;
    struct block_index *entry;
    while (block_map_next(&state->map_block_index, &iter, NULL, &entry)) {
        if (entry && n < rows->count) rows->items[n++] = entry;
    }
    if (n != rows->count) {
        bis_rows_free(rows);
        return false;
    }
    block_index_sort_forward_pass_input(rows->items, rows->count);
    return true;
}

static size_t bis_pointer_slot(const struct block_index *row, size_t capacity)
{
    uintptr_t value = (uintptr_t)row;
    value *= (uintptr_t)11400714819323198485ull;
    return (size_t)value & (capacity - 1);
}

static bool bis_rows_index(struct bis_rows *rows)
{
    rows->capacity = 4096;
    while (rows->capacity < rows->count * 2) rows->capacity *= 2;
    rows->slots = zcl_calloc(rows->capacity, sizeof(*rows->slots),
                             "block_index_snapshot index");
    if (!rows->slots) return false;
    for (size_t i = 0; i < rows->count; i++) {
        size_t slot = bis_pointer_slot(rows->items[i], rows->capacity);
        while (rows->slots[slot] != 0) {
            if (rows->items[rows->slots[slot] - 1] == rows->items[i])
                return false;
            slot = (slot + 1) & (rows->capacity - 1);
        }
        rows->slots[slot] = i + 1;
    }
    return true;
}

static size_t bis_rows_lookup(const struct bis_rows *rows,
                              const struct block_index *needle)
{
    size_t slot = bis_pointer_slot(needle, rows->capacity);
    for (size_t probes = 0; probes < rows->capacity; probes++) {
        size_t stored = rows->slots[slot];
        if (stored == 0) return SIZE_MAX;
        if (rows->items[stored - 1] == needle) return stored - 1;
        slot = (slot + 1) & (rows->capacity - 1);
    }
    return SIZE_MAX;
}

struct bis_writer {
    struct platform_private_staging staging;
    struct sha3_256_ctx payload_hash;
    struct sha3_256_ctx work_hash;
    uint8_t buffer[BIS_WRITER_CAP];
    size_t used;
    uint64_t offset;
};

static _Atomic uint64_t bis_staging_nonce;

static bool bis_staging_create(struct platform_private_staging *staging,
                               const char *datadir, const char *leaf)
{
    platform_private_staging_init(staging);
    for (unsigned attempt = 0; attempt < 16; attempt++) {
        char temporary[256];
        uint64_t nonce = atomic_fetch_add_explicit(
            &bis_staging_nonce, 1, memory_order_relaxed);
        int n = snprintf(temporary, sizeof(temporary), "%s.tmp.%llu", leaf,
                         (unsigned long long)nonce);
        if (n < 0 || (size_t)n >= sizeof(temporary))
            return false; // raw-return-ok:the save wrapper reports invalid paths
        if (platform_private_staging_create(staging, datadir, temporary))
            return true;
    }
    return false; // raw-return-ok:staging exhaustion fails the save without a stamp
}

static bool bis_writer_flush(struct bis_writer *writer)
{
    if (writer->used == 0) return true;
    bool ok = platform_private_file_write_at(
        &writer->staging.file, writer->buffer, writer->used, writer->offset);
    if (ok) {
        writer->offset += writer->used;
        writer->used = 0;
    }
    return ok;
}

static bool bis_writer_put(struct bis_writer *writer,
                           const void *data, size_t size)
{
    if (size > sizeof(writer->buffer) - writer->used &&
        !bis_writer_flush(writer))
        return false;
    if (size > sizeof(writer->buffer)) {
        bool ok = platform_private_file_write_at(
            &writer->staging.file, data, size, writer->offset);
        if (ok) writer->offset += size;
        return ok;
    }
    memcpy(writer->buffer + writer->used, data, size);
    writer->used += size;
    return true;
}

static bool bis_writer_payload(struct bis_writer *writer,
                               const void *data, size_t size)
{
    sha3_256_write(&writer->payload_hash, data, size);
    return bis_writer_put(writer, data, size);
}

static bool bis_link_indices(const struct bis_rows *rows, size_t i,
                             int32_t *prev_out, int32_t *skip_out)
{
    const struct block_index *src = rows->items[i];
    size_t prev = src->pprev ? bis_rows_lookup(rows, src->pprev) : SIZE_MAX;
    size_t skip = src->pskip ? bis_rows_lookup(rows, src->pskip) : SIZE_MAX;
    if (src->pprev && (prev == SIZE_MAX || prev >= i)) return false;
    if (src->pskip && (skip == SIZE_MAX || skip >= i)) return false;
    if (prev != SIZE_MAX && rows->items[prev]->nHeight != src->nHeight - 1)
        return false;
    if (skip != SIZE_MAX && rows->items[skip]->nHeight >= src->nHeight)
        return false;
    *prev_out = prev == SIZE_MAX ? -1 : (int32_t)prev;
    *skip_out = skip == SIZE_MAX ? -1 : (int32_t)skip;
    return true;
}

static bool bis_encode_input_valid(const struct bis_rows *rows, size_t i,
                                   const struct block_index_hdrext *ext)
{
    const struct block_index *src = rows->items[i];
    if (!src->phashBlock || (i && src->nHeight < rows->items[i - 1]->nHeight) ||
        (i && src->nHeight == 0))
        return false;
    return !ext || (ext->nSolutionSize <= MAX_SOLUTION_SIZE &&
                    (!ext->nSolutionSize || ext->nSolution));
}

static bool bis_encode_record(const struct bis_rows *rows, size_t i,
                              uint64_t solution_offset,
                              uint8_t out[BLOCK_INDEX_SNAPSHOT_RECORD_SIZE])
{
    const struct block_index *src = rows->items[i];
    const struct block_index_hdrext *ext = block_index_hdrext_peek(src);
    if (!bis_encode_input_valid(rows, i, ext)) return false;
    int32_t prev, skip;
    if (!bis_link_indices(rows, i, &prev, &skip)) return false;
    memset(out, 0, BLOCK_INDEX_SNAPSHOT_RECORD_SIZE);
    memcpy(out, src->phashBlock->data, 32);
    zcl_write_i32_le(out + BIS_R_PREV, prev);
    zcl_write_i32_le(out + BIS_R_SKIP, skip);
    zcl_write_i32_le(out + BIS_R_HEIGHT, src->nHeight);
    zcl_write_i32_le(out + BIS_R_FILE, src->nFile);
    zcl_write_u32_le(out + BIS_R_DATA, src->nDataPos);
    zcl_write_u32_le(out + BIS_R_UNDO, src->nUndoPos);
    zcl_write_u32_le(out + BIS_R_TX, src->nTx);
    zcl_write_u32_le(out + BIS_R_CHAIN_TX, src->nChainTx);
    zcl_write_u32_le(out + BIS_R_STATUS, src->nStatus);
    zcl_write_i32_le(out + BIS_R_VERSION, src->nVersion);
    zcl_write_u32_le(out + BIS_R_TIME, src->nTime);
    zcl_write_u32_le(out + BIS_R_BITS, src->nBits);
    zcl_write_u32_le(out + BIS_R_SEQUENCE, src->nSequenceId);
    uint32_t flags = (src->has_sprout_value ? 1u : 0u) |
                     (src->has_chain_sprout_value ? 2u : 0u) |
                     (src->has_chain_sapling_value ? 4u : 0u) |
                     (ext ? BIS_EXT_PRESENT : 0u);
    zcl_write_u32_le(out + BIS_R_FLAGS, flags);
    zcl_write_i64_le(out + BIS_R_BRANCH, src->nCachedBranchId);
    zcl_write_i64_le(out + BIS_R_SPROUT, src->nSproutValue);
    zcl_write_i64_le(out + BIS_R_CHAIN_SPROUT, src->nChainSproutValue);
    zcl_write_i64_le(out + BIS_R_SAPLING, src->nSaplingValue);
    zcl_write_i64_le(out + BIS_R_CHAIN_SAPLING, src->nChainSaplingValue);
    for (size_t limb = 0; limb < 8; limb++)
        zcl_write_u32_le(out + BIS_R_WORK + limb * 4, src->nChainWork.pn[limb]);
    memcpy(out + BIS_R_ROOT, src->hashFinalSaplingRoot.data, 32);
    if (ext) {
        memcpy(out + BIS_R_MERKLE, ext->hashMerkleRoot.data, 32);
        memcpy(out + BIS_R_NONCE, ext->nNonce.data, 32);
        zcl_write_u32_le(out + BIS_R_SOLUTION_SIZE,
                         (uint32_t)ext->nSolutionSize);
        if (ext->nSolutionSize)
            zcl_write_u64_le(out + BIS_R_SOLUTION_OFFSET, solution_offset);
    }
    return true;
}

static bool bis_stream_records(struct bis_writer *writer,
                               const struct bis_rows *rows)
{
    uint64_t solution_bytes = 0;
    uint64_t solutions_start = BLOCK_INDEX_SNAPSHOT_HEADER_SIZE +
        (uint64_t)rows->count * BLOCK_INDEX_SNAPSHOT_RECORD_SIZE;
    for (size_t i = 0; i < rows->count; i++) {
        const struct block_index_hdrext *ext =
            block_index_hdrext_peek(rows->items[i]);
        size_t solution_size = ext ? ext->nSolutionSize : 0;
        uint8_t record[BLOCK_INDEX_SNAPSHOT_RECORD_SIZE];
        if (!bis_encode_record(rows, i, solutions_start + solution_bytes, record) ||
            !bis_writer_payload(writer, record, sizeof(record)))
            return false;
        sha3_256_write(&writer->work_hash, record + BIS_R_WORK, 32);
        solution_bytes += solution_size;
    }
    for (size_t i = 0; i < rows->count; i++) {
        const struct block_index_hdrext *ext =
            block_index_hdrext_peek(rows->items[i]);
        if (ext && ext->nSolutionSize &&
            !bis_writer_payload(writer, ext->nSolution, ext->nSolutionSize))
            return false;
    }
    return true;
}

static void bis_build_header(struct bis_writer *writer,
                             const struct bis_rows *rows,
                             const struct chain_params *params,
                             const struct block_index *tip,
                             uint8_t header[BLOCK_INDEX_SNAPSHOT_HEADER_SIZE])
{
    memset(header, 0, BLOCK_INDEX_SNAPSHOT_HEADER_SIZE);
    memcpy(header, bis_snapshot_magic, 8);
    zcl_write_u32_le(header + BIS_H_VERSION, BIS_VERSION);
    zcl_write_u32_le(header + BIS_H_HEADER_SIZE,
                     BLOCK_INDEX_SNAPSHOT_HEADER_SIZE);
    zcl_write_u32_le(header + BIS_H_RECORD_SIZE,
                     BLOCK_INDEX_SNAPSHOT_RECORD_SIZE);
    zcl_write_u32_le(header + BIS_H_COUNT, (uint32_t)rows->count);
    zcl_write_i32_le(header + BIS_H_TIP_HEIGHT, tip->nHeight);
    memcpy(header + BIS_H_TIP_HASH, tip->phashBlock->data, 32);
    memcpy(header + BIS_H_GENESIS, params->consensus.hashGenesisBlock.data, 32);
    sha3_256_finalize(&writer->work_hash, header + BIS_H_WORK);
    sha3_256_finalize(&writer->payload_hash, header + BIS_H_PAYLOAD);
    zcl_write_u64_le(header + BIS_H_PAYLOAD_SIZE,
                     writer->offset - BLOCK_INDEX_SNAPSHOT_HEADER_SIZE);
}

static void bis_writer_abort(struct bis_writer *writer)
{
    if (writer->staging.file.native != UINTPTR_MAX)
        (void)platform_private_staging_retire(&writer->staging);
    platform_private_staging_close(&writer->staging);
}

static bool bis_publish_snapshot(const char *datadir,
                                 const struct bis_rows *rows,
                                 const struct chain_params *params,
                                 const struct block_index *tip)
{
    struct bis_writer writer;
    memset(&writer, 0, sizeof(writer));
    if (!bis_staging_create(&writer.staging, datadir, BIS_SNAPSHOT_NAME))
        return false; // raw-return-ok:snapshot staging refusal leaves no new stamp
    sha3_256_init(&writer.payload_hash);
    sha3_256_init(&writer.work_hash);
    uint8_t empty[BLOCK_INDEX_SNAPSHOT_HEADER_SIZE] = {0};
    bool ok = bis_writer_put(&writer, empty, sizeof(empty));
    if (ok) ok = bis_stream_records(&writer, rows);
    if (ok) ok = bis_writer_flush(&writer);
    uint8_t header[BLOCK_INDEX_SNAPSHOT_HEADER_SIZE];
    if (ok) bis_build_header(&writer, rows, params, tip, header);
    if (ok)
        ok = platform_private_file_write_at(
            &writer.staging.file, header, sizeof(header), 0) &&
            platform_private_file_flush(&writer.staging.file);
    if (ok)
        ok = platform_private_staging_replace(&writer.staging,
                                              BIS_SNAPSHOT_NAME);
    if (!ok) {
        bis_writer_abort(&writer);
        return false;
    }
    platform_private_staging_close(&writer.staging);
    return true;
}

static bool bis_verify_published(const char *datadir,
    const struct block_index_snapshot_expectation *expected,
    const struct chain_params *params, uint8_t full_out[32])
{
    struct bis_image image;
    if (!bis_image_open(datadir, BIS_SNAPSHOT_NAME, &image)) return false;
    struct bis_header header = image.size >= BLOCK_INDEX_SNAPSHOT_HEADER_SIZE
        ? bis_header_read(image.data) : (struct bis_header){0};
    uint8_t payload[32], work[32];
    bool ok = header.raw &&
              bis_header_valid(&header, image.size, expected, params);
    if (ok) {
        bis_compute_digests(&image, &header, full_out, payload, work);
        ok = bis_payload_digests_match(&header, payload, work) &&
             bis_image_unchanged(&image);
    }
    bis_image_close(&image);
    return ok;
}

static bool bis_write_snapshot(const char *datadir,
    const struct bis_rows *rows, const struct chain_params *params,
    const struct block_index *tip, uint8_t full[32])
{
    struct block_index_snapshot_expectation expected = {
        .entry_count = (uint32_t)rows->count,
        .tip_height = tip->nHeight,
    };
    memcpy(expected.tip_hash, tip->phashBlock->data, 32);
    return bis_publish_snapshot(datadir, rows, params, tip) &&
           bis_verify_published(datadir, &expected, params, full);
}

static bool bis_write_stamp(const char *datadir,
    const struct block_index_snapshot_expectation *expected,
    const struct chain_params *params, const uint8_t full[32])
{
    uint8_t stamp[BLOCK_INDEX_SNAPSHOT_STAMP_SIZE] = {0};
    memcpy(stamp, bis_stamp_magic, 8);
    zcl_write_u32_le(stamp + BIS_S_VERSION, BIS_VERSION);
    zcl_write_u32_le(stamp + BIS_S_SIZE, BLOCK_INDEX_SNAPSHOT_STAMP_SIZE);
    zcl_write_u32_le(stamp + BIS_S_COUNT, expected->entry_count);
    zcl_write_i32_le(stamp + BIS_S_TIP_HEIGHT, expected->tip_height);
    memcpy(stamp + BIS_S_TIP_HASH, expected->tip_hash, 32);
    memcpy(stamp + BIS_S_DIGEST, full, 32);
    memcpy(stamp + BIS_S_GENESIS, params->consensus.hashGenesisBlock.data, 32);
    struct platform_private_staging staging;
    if (!bis_staging_create(&staging, datadir, BIS_STAMP_NAME))
        return false; // raw-return-ok:stamp staging refusal leaves the cache unverified
    bool ok = platform_private_file_write_at(&staging.file, stamp,
                                              sizeof(stamp), 0) &&
              platform_private_file_flush(&staging.file) &&
              platform_private_staging_replace(&staging, BIS_STAMP_NAME);
    if (!ok && staging.file.native != UINTPTR_MAX)
        (void)platform_private_staging_retire(&staging);
    platform_private_staging_close(&staging);
    if (!ok) (void)bis_unlink(datadir, BIS_STAMP_NAME);
    return ok;
}

static bool bis_unlink(const char *datadir, const char *leaf)
{
    char path[1024];
    int n = snprintf(path, sizeof(path), "%s/%s", datadir, leaf);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    return platform_private_file_unlink_missing_ok(path) &&
           platform_private_parent_flush(datadir);
}

static bool bis_tip_valid(const struct bis_rows *rows,
                          const struct block_index *tip,
                          const struct chain_params *params)
{
    const struct block_index *genesis = rows->items[0];
    if (!tip || !tip->phashBlock || !genesis->phashBlock ||
        genesis->nHeight != 0 || genesis->pprev)
        return false;
    if (memcmp(genesis->phashBlock->data,
               params->consensus.hashGenesisBlock.data, 32) != 0)
        return false;
    return bis_rows_lookup(rows, tip) != SIZE_MAX;
}

struct zcl_result block_index_snapshot_save(
    const char *datadir, struct main_state *state,
    const struct chain_params *params, const struct block_index *tip)
{
    if (!datadir || !datadir[0] || !state || !params)
        return ZCL_ERR(-1, "block index snapshot: invalid save input");
    if (!bis_unlink(datadir, BIS_STAMP_NAME))
        return ZCL_ERR(-2, "block index snapshot: cannot retire old stamp");
    struct bis_rows rows;
    if (!bis_rows_collect(state, &rows))
        return ZCL_ERR(-3, "block index snapshot: cannot collect rows");
    bool indexed = bis_rows_index(&rows);
    bool valid = indexed && bis_tip_valid(&rows, tip, params);
    uint8_t full[32];
    if (valid) valid = bis_write_snapshot(datadir, &rows, params, tip, full);
    if (valid) {
        struct block_index_snapshot_expectation expected = {
            .entry_count = (uint32_t)rows.count,
            .tip_height = tip->nHeight,
        };
        memcpy(expected.tip_hash, tip->phashBlock->data, 32);
        valid = bis_write_stamp(datadir, &expected, params, full);
    }
    bis_rows_free(&rows);
    if (!valid)
        return ZCL_ERR(-4, "block index snapshot: save failed closed");
    return ZCL_OK;
}

struct bis_decoded {
    int32_t prev;
    int32_t skip;
    uint32_t flags;
    uint32_t solution_size;
    uint64_t solution_offset;
};

static void bis_decode_record(struct block_index *row, const uint8_t *raw,
                              struct bis_decoded *decoded)
{
    block_index_init(row);
    memcpy(row->hashBlock.data, raw, 32);
    row->phashBlock = &row->hashBlock;
    decoded->prev = zcl_read_i32_le(raw + BIS_R_PREV);
    decoded->skip = zcl_read_i32_le(raw + BIS_R_SKIP);
    row->nHeight = zcl_read_i32_le(raw + BIS_R_HEIGHT);
    row->nFile = zcl_read_i32_le(raw + BIS_R_FILE);
    row->nDataPos = zcl_read_u32_le(raw + BIS_R_DATA);
    row->nUndoPos = zcl_read_u32_le(raw + BIS_R_UNDO);
    row->nTx = zcl_read_u32_le(raw + BIS_R_TX);
    row->nChainTx = zcl_read_u32_le(raw + BIS_R_CHAIN_TX);
    row->nStatus = zcl_read_u32_le(raw + BIS_R_STATUS);
    row->nVersion = zcl_read_i32_le(raw + BIS_R_VERSION);
    row->nTime = zcl_read_u32_le(raw + BIS_R_TIME);
    row->nBits = zcl_read_u32_le(raw + BIS_R_BITS);
    row->nSequenceId = zcl_read_u32_le(raw + BIS_R_SEQUENCE);
    decoded->flags = zcl_read_u32_le(raw + BIS_R_FLAGS);
    row->has_sprout_value = (decoded->flags & 1u) != 0;
    row->has_chain_sprout_value = (decoded->flags & 2u) != 0;
    row->has_chain_sapling_value = (decoded->flags & 4u) != 0;
    row->nCachedBranchId = zcl_read_i64_le(raw + BIS_R_BRANCH);
    row->nSproutValue = zcl_read_i64_le(raw + BIS_R_SPROUT);
    row->nChainSproutValue = zcl_read_i64_le(raw + BIS_R_CHAIN_SPROUT);
    row->nSaplingValue = zcl_read_i64_le(raw + BIS_R_SAPLING);
    row->nChainSaplingValue = zcl_read_i64_le(raw + BIS_R_CHAIN_SAPLING);
    for (size_t limb = 0; limb < 8; limb++)
        row->nChainWork.pn[limb] =
            zcl_read_u32_le(raw + BIS_R_WORK + limb * 4);
    memcpy(row->hashFinalSaplingRoot.data, raw + BIS_R_ROOT, 32);
    decoded->solution_offset = zcl_read_u64_le(raw + BIS_R_SOLUTION_OFFSET);
    decoded->solution_size = zcl_read_u32_le(raw + BIS_R_SOLUTION_SIZE);
}

static bool bis_indices_valid(const struct bis_decoded *decoded,
                              const struct block_index *rows, size_t i)
{
    if (decoded->prev < -1 || decoded->skip < -1) return false;
    if (decoded->prev >= 0 &&
        ((size_t)decoded->prev >= i ||
         rows[decoded->prev].nHeight != rows[i].nHeight - 1))
        return false;
    if (decoded->skip >= 0 &&
        ((size_t)decoded->skip >= i ||
         rows[decoded->skip].nHeight >= rows[i].nHeight))
        return false;
    return i == 0 || rows[i - 1].nHeight <= rows[i].nHeight;
}

static bool bis_record_shape_valid(const uint8_t *raw,
                                   const struct bis_decoded *decoded)
{
    if (zcl_read_u32_le(raw + BIS_R_ZERO) != 0 ||
        (decoded->flags & ~BIS_FLAGS_KNOWN) != 0 ||
        decoded->solution_size > MAX_SOLUTION_SIZE)
        return false;
    if (!(decoded->flags & BIS_EXT_PRESENT) &&
        (decoded->solution_size != 0 ||
         !bis_all_zero(raw + BIS_R_MERKLE, 64)))
        return false;
    return true;
}

static bool bis_solution_valid(const struct bis_decoded *decoded,
                               size_t image_size, size_t *next)
{
    if (decoded->solution_size == 0)
        return decoded->solution_offset == 0;
    if (*next > image_size || decoded->solution_offset != *next)
        return false;
    if (decoded->solution_size > image_size - *next) return false;
    *next += decoded->solution_size;
    return true;
}

static bool bis_insert_row(struct block_map *map, struct block_index *row)
{
    uint64_t hash;
    memcpy(&hash, row->hashBlock.data, 8);
    size_t slot = hash & (map->capacity - 1);
    for (size_t probes = 0; probes < map->capacity; probes++) {
        if (!map->buckets[slot].index) {
            map->buckets[slot].index = row;
            map->size++;
            return true;
        }
        if (uint256_eq(&map->buckets[slot].index->hashBlock, &row->hashBlock))
            return false;
        slot = (slot + 1) & (map->capacity - 1);
    }
    return false;
}

static bool bis_fill_extension(struct block_index *row, const uint8_t *raw,
                               const struct bis_decoded *decoded,
                               const struct bis_image *image)
{
    if (!(decoded->flags & BIS_EXT_PRESENT)) return true;
    struct block_index_hdrext *ext = block_index_hdrext_get_or_alloc(row);
    if (!ext) return false;
    memcpy(ext->hashMerkleRoot.data, raw + BIS_R_MERKLE, 32);
    memcpy(ext->nNonce.data, raw + BIS_R_NONCE, 32);
    const unsigned char *solution = decoded->solution_size
        ? image->data + decoded->solution_offset : NULL;
    return block_index_set_solution(row, solution, decoded->solution_size);
}

static bool bis_decode_one(struct main_state *state,
                           const struct bis_image *image, size_t i,
                           struct block_index *rows, size_t *next)
{
    const uint8_t *raw = image->data + BLOCK_INDEX_SNAPSHOT_HEADER_SIZE +
        i * BLOCK_INDEX_SNAPSHOT_RECORD_SIZE;
    struct bis_decoded decoded;
    bis_decode_record(&rows[i], raw, &decoded);
    if (!bis_indices_valid(&decoded, rows, i) ||
        !bis_record_shape_valid(raw, &decoded) ||
        !bis_solution_valid(&decoded, image->size, next))
        return false;
    rows[i].pprev = decoded.prev < 0 ? NULL : &rows[decoded.prev];
    rows[i].pskip = decoded.skip < 0 ? NULL : &rows[decoded.skip];
    return bis_insert_row(&state->map_block_index, &rows[i]) &&
           bis_fill_extension(&rows[i], raw, &decoded, image);
}

static void bis_release_attempt(struct main_state *state,
                                struct block_index *rows, size_t count)
{
    for (size_t i = 0; i < state->map_block_index.capacity; i++)
        state->map_block_index.buckets[i].index = NULL;
    state->map_block_index.size = 0;
    for (size_t i = 0; i < count; i++)
        block_index_hdrext_free(&rows[i]);
    free(rows);
}

static bool bis_genesis_valid(const struct block_index *row,
                              const struct chain_params *params)
{
    return row->nHeight == 0 && !row->pprev && row->phashBlock &&
           uint256_eq(row->phashBlock, &params->consensus.hashGenesisBlock);
}

static void bis_load_status(struct block_index *row, size_t i,
                            int32_t checkpoint)
{
    (void)block_index_apply_persisted_failure_trust(row, checkpoint);
    if (chain_research_profile_current() && i == 0)
        row->nStatus &= ~BLOCK_HAVE_DATA;
}

static struct block_index *bis_load_rows(struct main_state *state,
    const struct bis_image *image, const struct bis_header *header,
    const struct chain_params *params)
{
    size_t count = header->count;
    if (!block_map_reserve(&state->map_block_index, count)) return NULL;
    struct block_index *rows = zcl_calloc(count, sizeof(*rows),
                                          "block_index_snapshot arena");
    if (!rows) return NULL;
    size_t next = BLOCK_INDEX_SNAPSHOT_HEADER_SIZE +
                  count * BLOCK_INDEX_SNAPSHOT_RECORD_SIZE;
    bool tip_found = false;
    int32_t checkpoint = chain_research_profile_current()
        ? -1 : get_rom_state_checkpoint()->height;
    for (size_t i = 0; i < count; i++) {
        if (!bis_decode_one(state, image, i, rows, &next) ||
            (i && rows[i].nHeight == 0))
            goto refuse;
        if (i == 0 && !bis_genesis_valid(&rows[i], params)) goto refuse;
        if (rows[i].nHeight == header->tip_height &&
            memcmp(rows[i].hashBlock.data,
                   header->raw + BIS_H_TIP_HASH, 32) == 0)
            tip_found = true;
        bis_load_status(&rows[i], i, checkpoint);
    }
    if (!tip_found || next != image->size) goto refuse;
    return rows;
refuse:
    bis_release_attempt(state, rows, count);
    return NULL;
}

static struct block_index *bis_load_verified(struct main_state *state,
    const struct bis_image *snapshot, const struct bis_image *stamp,
    const struct block_index_snapshot_expectation *expected,
    const struct chain_params *params)
{
    struct bis_header header = snapshot->size >= BLOCK_INDEX_SNAPSHOT_HEADER_SIZE
        ? bis_header_read(snapshot->data) : (struct bis_header){0};
    bool valid = header.raw &&
                 bis_header_valid(&header, snapshot->size, expected, params) &&
                 bis_inputs_valid(snapshot, stamp, &header);
    struct block_index *rows = valid
        ? bis_load_rows(state, snapshot, &header, params) : NULL;
    if (rows && !bis_image_unchanged(snapshot)) {
        bis_release_attempt(state, rows, header.count);
        return NULL;
    }
    return rows;
}

struct zcl_result block_index_snapshot_load(
    const char *datadir, struct main_state *state,
    const struct chain_params *params,
    const struct block_index_snapshot_expectation *expected)
{
    if (!datadir || !datadir[0] || !state || !params || !expected)
        return ZCL_ERR(-1, "block index snapshot: invalid load input");
    if (state->map_block_index.size || state->pindex_best_header ||
        active_chain_cached_height(&state->chain_active) >= 0)
        return ZCL_ERR(-2, "block index snapshot: state is not empty");
    int64_t started = platform_time_monotonic_ms();
    struct bis_image snapshot, stamp;
    bool snapshot_open = bis_image_open(datadir, BIS_SNAPSHOT_NAME, &snapshot);
    bool stamp_open = bis_image_open(datadir, BIS_STAMP_NAME, &stamp);
    bool opened = snapshot_open && stamp_open;
    struct block_index *rows = NULL;
    if (opened)
        rows = bis_load_verified(state, &snapshot, &stamp, expected, params);
    bis_image_close(&stamp);
    bis_image_close(&snapshot);
    if (!rows)
        return ZCL_ERR(-3, "block index snapshot: verification refused");
    printf("Block index snapshot: loaded %u entries in %lldms\n",
           expected->entry_count,
           (long long)(platform_time_monotonic_ms() - started));
    return ZCL_OK;
}

#ifdef ZCL_TESTING
void block_index_snapshot_test_free_rows(struct block_index *rows,
                                         size_t count)
{
    if (!rows) return;
    for (size_t i = 0; i < count; i++)
        block_index_hdrext_free(&rows[i]);
    free(rows);
}
#endif
