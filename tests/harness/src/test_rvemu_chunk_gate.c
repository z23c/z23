/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: exercise real signed RV64 manifests, pre-mount rejection and fuel. */
#include "test/test_core.h"
#include "rvemu/rvemu_chunk_gate.h"
#include "base/cleanse.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"

#include <stdio.h>
#include <string.h>

struct gate_fixture {
    struct rvemu_chunk_capsule capsule;
    struct rvemu_chunk_policy policy;
    struct rvemu_chunk chunks[2];
    struct zcl_mmb_proof proof, unrelated;
    struct fproof_pin pins[3];
    uint8_t sk[3][FPROOF_SK], wire[3][FPROOF_WIRE_MAX];
    struct fproof_wire evidence[2];
};

static struct fproof_id gate_id(const char *s)
{
    struct fproof_id id = {.len = (uint16_t)strlen(s)};
    memcpy(id.bytes, s, id.len);
    return id;
}

static bool gate_random(void *ctx, uint8_t *out, size_t len)
{
    uint32_t *seed = ctx;
    for (size_t i = 0; i < len; ++i) {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 17;
        *seed ^= *seed << 5;
        out[i] = (uint8_t)*seed;
    }
    return true;
}

static bool gate_keys(struct gate_fixture *f)
{
    uint32_t seed = 346;
    for (size_t i = 0; i < 3; ++i) {
        if (zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, gate_random, &seed,
                f->pins[i].pk, FPROOF_PK, f->sk[i], FPROOF_SK) != ZCL_SLHDSA_OK)
            return false;
        f->pins[i].model = gate_id(i == 0 ? "author" : "reviewer");
        f->pins[i].family = gate_id(i == 0 ? "alpha" : "beta");
    }
    f->pins[0].roles = FPROOF_AUTHOR;
    f->pins[1].roles = FPROOF_RUNNER;
    f->pins[2].roles = FPROOF_AUDITOR;
    f->policy.allowed = UINT64_MAX;
    f->policy.factory = (struct fproof_policy){
        .pins = f->pins, .pin_count = 3, .gate_name = gate_id("rv64"),
        .min_runners = 1, .min_auditors = 1, .min_platforms = 1
    };
    memset(f->policy.factory.base_commit, 0x46, 32);
    return true;
}

static bool gate_sign(struct gate_fixture *f)
{
    struct fproof_policy *p = &f->policy.factory;
    struct fproof_object objects[3] = {
        {.kind = FPROOF_CANDIDATE, .candidate.author_model = f->pins[0].model},
        {.kind = FPROOF_RECEIPT, .receipt = {.host_os = gate_id("linux"),
            .host_arch = gate_id("rv64"), .gate_name = p->gate_name, .verdict = 1}},
        {.kind = FPROOF_AUDIT, .audit = {.auditor_model = f->pins[2].model, .verdict = 1}}
    };
    memcpy(objects[0].candidate.base_commit, p->base_commit, 32);
    memcpy(objects[1].receipt.output_digest, f->capsule.root, 32);
    memcpy(objects[2].audit.exact_blob_merkle, f->capsule.root, 32);
    for (size_t i = 0; i < 3; ++i) {
        struct fproof_wire *w = i ? &f->evidence[i - 1] : &f->capsule.candidate;
        memcpy(objects[i].pk, f->pins[i].pk, FPROOF_PK);
        memcpy(objects[i].candidate_root, f->capsule.root, 32);
        w->data = f->wire[i];
        if (!fproof_sign(&objects[i], f->sk[i], f->wire[i], FPROOF_WIRE_MAX, &w->len))
            return false;
    }
    return true;
}

static bool gate_image(struct gate_fixture *f, const uint8_t *bytes, size_t size)
{
    struct bmerk_item items[2];
    struct bmerk_result manifest;
    uint8_t work[2][32], leaf[32];
    f->capsule = (struct rvemu_chunk_capsule){
        .chunks = f->chunks, .count = 2, .proof = &f->proof,
        .evidence = f->evidence, .evidence_count = 2, .requested = RVEMU_CHUNK_EXEC
    };
    for (size_t i = 0; i < 2; ++i) {
        items[i] = (struct bmerk_item){.path = (const uint8_t *)(i ? "1" : "0"), .path_len = 1};
        const uint8_t *part = bytes + i * (size / 2);
        zcl_sha3_256(part, size / 2, items[i].blob_sha3);
        f->chunks[i] = (struct rvemu_chunk){items[i], part, size / 2};
    }
    if (!bmerk_root(items, 2, work, 2, &manifest)) return false;
    memcpy(f->capsule.root, manifest.root, 32);
    memcpy(f->policy.factory.candidate_root, manifest.root, 32);
    memcpy(f->policy.factory.exact_blob_merkle, manifest.root, 32);
    if (!gate_sign(f)) return false;

    struct zcl_mmb_tree tree;
    zcl_mmb_tree_init(&tree);
    zcl_mmb_hash_leaf(manifest.root, 32, leaf);
    bool ok = zcl_mmb_tree_append(&tree, items[0].blob_sha3) &&
              zcl_mmb_tree_append(&tree, leaf) &&
              zcl_mmb_proof_build(&tree, 0, &f->unrelated) &&
              zcl_mmb_proof_build(&tree, 1, &f->proof);
    if (ok) zcl_mmb_tree_root(&tree, f->policy.mmb_root);
    zcl_mmb_tree_free(&tree);
    return ok;
}

static bool gate_rejected(struct gate_fixture *f)
{
    uint8_t ram[80], before[80];
    memset(before, 0xa5, sizeof before);
    memcpy(ram, before, sizeof ram);
    struct rvemu_chunk_mount mount = {.ram = ram};
    return !rvemu_chunk_gate_admit(&mount, ram, sizeof ram, &f->capsule, &f->policy) &&
           !mount.ram && memcmp(before, ram, sizeof ram) == 0;
}

int test_rvemu_chunk_gate(void)
{
    int failures = 0;
    struct gate_fixture f = {0};
    struct rvemu_chunk_mount mount;
    uint8_t ram[80];
    uint8_t sum[] = {
        0x03,0x35,0x00,0x04, /* ld a0,64(zero) */
        0x93,0x02,0xa0,0x00, /* li t0,10 */
        0x33,0x05,0x55,0x00, /* add a0,a0,t0 */
        0x93,0x82,0xf2,0xff, /* addi t0,t0,-1 */
        0xe3,0x9c,0x02,0xfe, /* bnez t0,-8 */
        0x73,0x00,0x00,0x00  /* ecall */
    };
    const uint8_t loop[] = {0x6f,0,0,0}; /* jal zero,0 */
    TEST("rvemu_chunk_gate: signed image, immutable admission and bounded execution") {
        ASSERT(gate_keys(&f));
        ASSERT(gate_image(&f, sum, sizeof sum));
        ASSERT(rvemu_chunk_gate_admit(&mount, ram, sizeof ram, &f.capsule, &f.policy));
        printf("rvemu_chunk_gate verification_us=%llu\n", (unsigned long long)mount.verification_us);
        ASSERT(memcmp(ram, sum, sizeof sum) == 0);
        struct rvemu_chunk_result first = rvemu_chunk_gate_run(&mount, 33);
        ram[64] = 1;
        struct rvemu_chunk_result second = rvemu_chunk_gate_run(&mount, 33);
        ASSERT(first.fault == RVEMU_CHUNK_OK && first.a0 == 55 && first.exit_code == 55);
        ASSERT(first.steps == 32 && second.steps == first.steps);
        ASSERT(second.fault == first.fault && second.a0 == first.a0 && second.exit_code == 55);
        ram[0] ^= 1;
        ASSERT(rvemu_chunk_gate_run(&mount, 33).fault == RVEMU_CHUNK_INVALID);
        ASSERT(rvemu_chunk_gate_admit(&mount, ram, sizeof sum, &f.capsule, &f.policy));
        ASSERT(rvemu_chunk_gate_run(&mount, 33).fault == RVEMU_CHUNK_MEM_FAULT);
        ASSERT(!rvemu_chunk_gate_admit(&mount, ram, sizeof sum - 1, &f.capsule, &f.policy));
        ASSERT(rvemu_chunk_gate_run(&mount, 33).fault == RVEMU_CHUNK_INVALID);

        sum[0] ^= 1;
        ASSERT(gate_rejected(&f));
        sum[0] ^= 1;
        f.chunks[1].size = SIZE_MAX;
        ASSERT(gate_rejected(&f));
        f.chunks[1].size = sizeof sum / 2;
        f.capsule.evidence_count = 1;
        ASSERT(gate_rejected(&f));
        f.capsule.evidence_count = 2;
        f.wire[0][f.capsule.candidate.len - 1] ^= 1;
        ASSERT(gate_rejected(&f));
        f.wire[0][f.capsule.candidate.len - 1] ^= 1;
        f.pins[2].family = f.pins[0].family;
        ASSERT(gate_rejected(&f));
        f.pins[2].family = gate_id("beta");
        f.proof.siblings[0][0] ^= 1;
        ASSERT(gate_rejected(&f));
        f.proof.siblings[0][0] ^= 1;
        ASSERT(zcl_mmb_proof_verify(&f.unrelated, f.policy.mmb_root));
        f.capsule.proof = &f.unrelated;
        ASSERT(gate_rejected(&f));
        f.capsule.proof = &f.proof;
        f.capsule.requested = RVEMU_CHUNK_EXEC | RVEMU_CHUNK_CONSENSUS;
        ASSERT(gate_rejected(&f));
        f.capsule.requested = RVEMU_CHUNK_EXEC | RVEMU_CHUNK_CUSTODY;
        ASSERT(gate_rejected(&f));
        f.capsule.requested = RVEMU_CHUNK_EXEC;
        f.policy.allowed = 0;
        ASSERT(gate_rejected(&f));
        f.policy.allowed = RVEMU_CHUNK_EXEC;

        ASSERT(gate_image(&f, loop, sizeof loop));
        ASSERT(rvemu_chunk_gate_admit(&mount, ram, sizeof ram, &f.capsule, &f.policy));
        struct rvemu_chunk_result limit = rvemu_chunk_gate_run(&mount, 101);
        ASSERT(limit.fault == RVEMU_CHUNK_OUT_OF_FUEL && limit.steps == 101);
        PASS();
    } _test_next:;
    memory_cleanse(f.sk, sizeof f.sk);
    return failures;
}
