/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: verify a chunk capsule before mounting it for bounded RV64 execution. */
#include "rvemu/rvemu_chunk_gate.h"
#include "rvemu/rvemu.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"

#include <string.h>

static bool chunk_manifest(const struct rvemu_chunk_capsule *c, size_t capacity,
                           size_t *size, uint8_t digest[32])
{
    struct bmerk_item items[RVEMU_CHUNK_MAX];
    uint8_t work[RVEMU_CHUNK_MAX][32];
    struct bmerk_result result;
    struct sha3_256_ctx image;
    if (!c->chunks || !c->count || c->count > RVEMU_CHUNK_MAX) return false;
    sha3_256_init(&image);
    *size = 0;
    for (size_t i = 0; i < c->count; ++i) {
        const struct rvemu_chunk *chunk = &c->chunks[i];
        if (!chunk->bytes || !chunk->size || chunk->size > capacity - *size) return false;
        items[i] = chunk->item;
        zcl_sha3_256(chunk->bytes, chunk->size, items[i].blob_sha3);
        if (memcmp(items[i].blob_sha3, chunk->item.blob_sha3, 32)) return false;
        sha3_256_write(&image, chunk->bytes, chunk->size);
        *size += chunk->size;
    }
    sha3_256_finalize(&image, digest);
    return bmerk_root(items, c->count, work, RVEMU_CHUNK_MAX, &result) &&
           memcmp(result.root, c->root, 32) == 0;
}

static bool chunk_authorized(const struct rvemu_chunk_capsule *c,
                             const struct rvemu_chunk_policy *policy)
{
    struct fproof_policy factory = policy->factory;
    uint8_t leaf[32];
    /* Only local execution exists. Even a permissive host cannot grant
     * consensus, custody or unknown capabilities. */
    if (c->requested != RVEMU_CHUNK_EXEC || !(policy->allowed & RVEMU_CHUNK_EXEC))
        return false;
    if (!c->proof || memcmp(factory.candidate_root, c->root, 32) ||
        memcmp(factory.exact_blob_merkle, c->root, 32)) return false;
    zcl_mmb_hash_leaf(c->root, 32, leaf);
    if (memcmp(leaf, c->proof->leaf, 32) ||
        !zcl_mmb_proof_verify(c->proof, policy->mmb_root)) return false;
    factory.distinct_audit_family = true;
    return fproof_admit(&factory, c->candidate, c->evidence, c->evidence_count) == FPROOF_OK;
}

bool rvemu_chunk_gate_admit(struct rvemu_chunk_mount *mount, uint8_t *ram, size_t capacity,
                            const struct rvemu_chunk_capsule *capsule,
                            const struct rvemu_chunk_policy *policy)
{
    if (!mount) return false;
    *mount = (struct rvemu_chunk_mount){0};
    if (!ram || !capsule || !policy) return false;
    uint64_t start = platform_time_monotonic_ns();
    struct rvemu_chunk_mount next = {.ram = ram, .capacity = capacity};
    if (!chunk_manifest(capsule, capacity, &next.image_size, next.digest) ||
        !chunk_authorized(capsule, policy)) return false;
    next.verification_us = (platform_time_monotonic_ns() - start) / 1000;
    for (size_t i = 0; i < capsule->count; ++i) {
        const struct rvemu_chunk *chunk = &capsule->chunks[i];
        memcpy(ram, chunk->bytes, chunk->size);
        ram += chunk->size;
    }
    *mount = next;
    return true;
}

struct rvemu_chunk_result rvemu_chunk_gate_run(const struct rvemu_chunk_mount *mount,
                                               uint64_t max_steps)
{
    struct rvemu_chunk_result result = {.fault = RVEMU_CHUNK_INVALID, .exit_code = -1};
    if (!mount || !mount->ram || !mount->image_size || mount->image_size > mount->capacity)
        return result;
    uint8_t digest[32];
    zcl_sha3_256(mount->ram, mount->image_size, digest);
    if (memcmp(digest, mount->digest, 32)) return result;

    struct rvemu_mem mem = {.bytes = mount->ram, .size = mount->capacity};
    memset(mem.bytes + mount->image_size, 0, mem.size - mount->image_size);
    struct rvemu_hart hart;
    enum rvemu_stop stop;
    rvemu_hart_init(&hart, 0);
    if (rvemu_run(&hart, &mem, max_steps, &stop)) return result;
    result.a0 = hart.x[10];
    result.steps = hart.retired;
    switch (stop) {
    case RVEMU_STOP_ECALL:
    case RVEMU_STOP_EBREAK:
        result.exit_code = (int)(result.a0 & 255u);
        result.fault = RVEMU_CHUNK_OK;
        break;
    case RVEMU_STOP_STEP_LIMIT:
        result.fault = RVEMU_CHUNK_OUT_OF_FUEL;
        break;
    case RVEMU_STOP_OUT_OF_RANGE:
    case RVEMU_STOP_MISALIGNED:
        result.fault = RVEMU_CHUNK_MEM_FAULT;
        break;
    default:
        result.fault = RVEMU_CHUNK_ILLEGAL;
    }
    return result;
}
