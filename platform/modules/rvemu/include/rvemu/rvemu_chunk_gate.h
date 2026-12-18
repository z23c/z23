/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: admit a signed, ordered chunk manifest to a private RV64 RAM window. */
#ifndef ZCL_RVEMU_CHUNK_GATE_H
#define ZCL_RVEMU_CHUNK_GATE_H

#include "blobmerkle/blobmerkle.h"
#include "factoryproof/factoryproof.h"
#include "mmb/mmb_generic.h"

enum {
    RVEMU_CHUNK_MAX = 64,
    RVEMU_CHUNK_EXEC = 1,
    RVEMU_CHUNK_CONSENSUS = 2,
    RVEMU_CHUNK_CUSTODY = 4
};

struct rvemu_chunk {
    struct bmerk_item item;
    const uint8_t *bytes;
    size_t size;
};

/* Concatenate in manifest order. The candidate and audit commit to root,
 * and the MMB leaf is zcl_mmb_hash_leaf(root, 32). */
struct rvemu_chunk_capsule {
    const struct rvemu_chunk *chunks;
    size_t count;
    uint8_t root[32];
    const struct zcl_mmb_proof *proof;
    struct fproof_wire candidate;
    const struct fproof_wire *evidence;
    size_t evidence_count;
    uint64_t requested;
};

struct rvemu_chunk_policy {
    struct fproof_policy factory;
    uint8_t mmb_root[32];
    uint64_t allowed;
};

/* Host-owned admission state. Keep private and unmodified between calls. */
struct rvemu_chunk_mount {
    uint8_t *ram;
    size_t capacity, image_size;
    uint8_t digest[32];
    uint64_t verification_us;
};

enum rvemu_chunk_fault {
    RVEMU_CHUNK_OK, RVEMU_CHUNK_INVALID, RVEMU_CHUNK_OUT_OF_FUEL,
    RVEMU_CHUNK_MEM_FAULT, RVEMU_CHUNK_ILLEGAL
};

struct rvemu_chunk_result {
    enum rvemu_chunk_fault fault;
    int exit_code;
    uint64_t a0, steps;
};

/* Inputs must remain immutable during admission and disjoint from mount
 * and RAM. Failure revokes any previous mount and leaves RAM untouched. */
bool rvemu_chunk_gate_admit(struct rvemu_chunk_mount *mount, uint8_t *ram, size_t capacity,
                            const struct rvemu_chunk_capsule *capsule,
                            const struct rvemu_chunk_policy *policy);

/* Exclusive RAM access. Starts at zero with a cleared tail. ECALL/EBREAK
 * exit with low byte of a0, faults with -1. Steps count retired instructions.
 * Re-admit after guest stores modify the image. */
struct rvemu_chunk_result rvemu_chunk_gate_run(const struct rvemu_chunk_mount *mount,
                                               uint64_t max_steps);
#endif
