/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: exercise a two-store RV64 delta with real SHAKE-192s evidence. */
#include "test/test_core.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "blobmerkle/blobmerkle.h"
#include "platform/clock.h"
#include "plugin/plugin_chunk.h"
#include "plugin/plugin_chunk_head.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { IMAGE = 200 * 1024, BLOCK = PLUGIN_CHUNK_DEFAULT };

struct chunk_fixture {
    struct plugin_chunk_head_slot slot, before;
    char dir[4096], sender[4096], peer[4096], input[4096], output[4096], changed[4096];
    uint8_t image[IMAGE], copy[IMAGE], hashes[4][32], root[32];
    struct plugin_chunk_capsule capsule;
    struct zcl_mmb_tree tree;
    struct zcl_mmb_proof proof;
    struct zcl_mmb_consistency consistency;
    struct fproof_pin pins[3];
    struct fproof_policy policy;
    uint8_t signed_bytes[4][FPROOF_WIRE_MAX];
    struct fproof_wire evidence[3];
    struct plugin_chunk_admission admission;
};

static bool chunk_write(const char *path, const void *data, size_t len)
{
    FILE *file = fopen(path, "wb");
    if (!file)
        return false;
    bool ok = fwrite(data, 1, len, file) == len;
    return fclose(file) == 0 && ok;
}

static bool chunk_read(const char *path, void *data, size_t len)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return false;
    bool ok = fread(data, 1, len, file) == len && fgetc(file) == EOF && !ferror(file);
    return fclose(file) == 0 && ok;
}

static bool chunk_path(char *dst, const char *dir, const char *leaf)
{
    int n = snprintf(dst, 4096, "%s/%s", dir, leaf);
    return n > 0 && n < 4096;
}

static bool chunk_transfer(struct chunk_fixture *f, uint32_t i, size_t length)
{
    char hex[65], src[4096], dst[4096];
    zcl_hex_encode(f->hashes[i], 32, hex);
    return chunk_path(src, f->sender, "chunks") && chunk_path(dst, f->peer, "chunks") &&
           chunk_path(f->input, src, hex) && chunk_path(f->changed, dst, hex) &&
           chunk_read(f->input, f->copy, length) && chunk_write(f->changed, f->copy, length);
}

static struct fproof_id chunk_id(const char *s)
{
    struct fproof_id id = { .len = (uint16_t)strlen(s) };
    memcpy(id.bytes, s, id.len);
    return id;
}

static bool chunk_random(void *ctx, uint8_t *out, size_t len)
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

static bool chunk_sign(struct chunk_fixture *f, unsigned slot, unsigned key,
                       struct fproof_object *obj, const uint8_t *sk)
{
    struct fproof_wire *wire = slot ? &f->evidence[slot - 1] : &f->admission.candidate;
    memcpy(obj->candidate_root, f->policy.candidate_root, 32);
    memcpy(obj->pk, f->pins[key].pk, FPROOF_PK);
    wire->data = f->signed_bytes[slot];
    return fproof_sign(obj, sk, f->signed_bytes[slot], FPROOF_WIRE_MAX, &wire->len);
}

static bool chunk_seal(struct chunk_fixture *f, uint8_t sk[3][FPROOF_SK])
{
    struct fproof_policy *p = &f->policy;
    p->pins = f->pins;
    p->pin_count = 3;
    p->min_runners = p->min_platforms = p->min_auditors = 1;
    p->gate_name = chunk_id("plugin-chunk");
    memcpy(p->base_commit, f->capsule.source_root, 32);
    memcpy(p->exact_blob_merkle, f->capsule.binary_chunk_root, 32);
    if (!plugin_chunk_capsule_hash(&f->capsule, p->candidate_root))
        return false;
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t seed = 17 + i * 43;
        if (zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, chunk_random, &seed,
                f->pins[i].pk, FPROOF_PK, sk[i], FPROOF_SK) != ZCL_SLHDSA_OK)
            return false;
        f->pins[i].model = chunk_id(i ? "reviewer" : "author");
        f->pins[i].family = chunk_id(i ? "family-b" : "family-a");
    }
    f->pins[0].roles = FPROOF_AUTHOR | FPROOF_AUDITOR;
    f->pins[1].roles = FPROOF_RUNNER;
    f->pins[2].roles = FPROOF_AUDITOR;
    struct fproof_object c = { .kind = FPROOF_CANDIDATE };
    c.candidate.author_model = f->pins[0].model;
    memcpy(c.candidate.base_commit, p->base_commit, 32);
    struct fproof_object r = { .kind = FPROOF_RECEIPT };
    r.receipt.host_os = chunk_id("linux");
    r.receipt.host_arch = chunk_id("rv64");
    r.receipt.gate_name = p->gate_name;
    r.receipt.verdict = 1;
    memcpy(r.receipt.output_digest, p->exact_blob_merkle, 32);
    struct fproof_object a = { .kind = FPROOF_AUDIT };
    a.audit.auditor_model = f->pins[2].model;
    a.audit.verdict = 1;
    memcpy(a.audit.exact_blob_merkle, p->exact_blob_merkle, 32);
    f->admission = (struct plugin_chunk_admission){
        .policy = p, .proof = &f->proof, .trusted_mmb_root = f->root,
        .evidence = f->evidence, .evidence_count = 2
    };
    if (!chunk_sign(f, 0, 0, &c, sk[0]) || !chunk_sign(f, 1, 1, &r, sk[1]) ||
        !chunk_sign(f, 2, 2, &a, sk[2]))
        return false;
    a.audit.auditor_model = f->pins[0].model;
    return chunk_sign(f, 3, 0, &a, sk[0]);
}

static enum plugin_chunk_status chunk_run(struct chunk_fixture *f)
{
    return plugin_chunk_admit_and_reassemble(f->peer, &f->capsule, f->hashes, 4,
                                            &f->admission, f->output);
}

static bool chunk_refused(struct chunk_fixture *f, enum plugin_chunk_status expected)
{
    char sentinel[3], tmp[4102];
    int n = snprintf(tmp, sizeof tmp, "%s.part", f->output);
    return n > 0 && (size_t)n < sizeof tmp && chunk_run(f) == expected &&
           chunk_read(f->output, sentinel, 3) && !memcmp(sentinel, "old", 3) &&
           access(tmp, F_OK) != 0;
}

static int chunk_tamper(struct chunk_fixture *f)
{
    int failures = 0;
    TEST_CASE("failed admission preserves the prior image and retires staging") {
        ASSERT(chunk_write(f->output, "old", 3));
        f->signed_bytes[0][f->admission.candidate.len - 1] ^= 1;
        ASSERT(chunk_refused(f, PC_SIGNATURE));
        f->signed_bytes[0][f->admission.candidate.len - 1] ^= 1;
        struct fproof_wire audit = f->evidence[1];
        f->evidence[1] = f->evidence[2];
        ASSERT(chunk_refused(f, PC_SELF_AUDIT));
        f->evidence[1] = audit;
        f->pins[2].family = f->pins[0].family;
        ASSERT(chunk_refused(f, PC_FAMILY));
        f->pins[2].family = chunk_id("family-b");
        f->admission.evidence_count = 1;
        ASSERT(chunk_refused(f, PC_POLICY));
        f->admission.evidence_count = 2;
        f->proof.siblings[0][0] ^= 1;
        ASSERT(chunk_refused(f, PC_MMB));
        f->proof.siblings[0][0] ^= 1;
        f->capsule.binary_chunk_root[0] ^= 1;
        ASSERT(chunk_refused(f, PC_ROOT));
        f->capsule.binary_chunk_root[0] ^= 1;
        f->hashes[0][0] ^= 1;
        ASSERT(chunk_refused(f, PC_ROOT));
        f->hashes[0][0] ^= 1;
        uint8_t *middle = f->image + BLOCK;
        middle[3] ^= 1;
        ASSERT(chunk_write(f->changed, middle, BLOCK));
        ASSERT(chunk_refused(f, PC_CORRUPT));
        middle[3] ^= 1;
        ASSERT(chunk_write(f->changed, middle, BLOCK - 1));
        ASSERT(chunk_refused(f, PC_LENGTH));
        ASSERT_EQ(unlink(f->changed), 0);
        ASSERT(chunk_refused(f, PC_MISSING));
    } TEST_END
    return failures;
}

static int chunk_delta(struct chunk_fixture *f)
{
    int failures = 0;
    struct plugin_chunk_capsule *c = &f->capsule;
    uint8_t old[32], v1[4][32];
    uint32_t indices[4];
    size_t needed;
    TEST_CASE("200 KiB RV64 peer needs only the changed middle chunk") {
        ASSERT(chunk_path(f->peer, f->dir, "peer"));
        ASSERT(chunk_path(f->sender, f->dir, "sender"));
        ASSERT(chunk_path(f->input, f->dir, "input"));
        ASSERT(chunk_path(f->output, f->dir, "image"));
        *c = (struct plugin_chunk_capsule){ .name = "sample", .version = "v1",
            .target_arch = "rv64", .abi_version = 1, .capabilities_mask = 3 };
        uint32_t seed = 42;
        ASSERT(chunk_random(&seed, f->image, IMAGE));
        sha3_256(f->image, IMAGE, c->source_root);
        ASSERT_EQ(plugin_chunk_pack_bytes(f->sender, f->image, IMAGE, c, v1, 4), PC_OK);
        ASSERT_EQ(c->chunk_count, 4u);
        ASSERT_EQ(c->chunk_size, BLOCK);
        ASSERT_EQ(plugin_chunk_mmb_append(&f->tree, c, &f->proof, &f->consistency, old), PC_OK);
        ASSERT_EQ(plugin_chunk_missing(f->peer, v1, 4, NULL, 0, &needed), PC_CAPACITY);
        ASSERT_EQ(needed, 4u);
        ASSERT_EQ(plugin_chunk_pack_bytes(f->peer, f->image, IMAGE, c, f->hashes, 4), PC_OK);
        ASSERT(!memcmp(v1, f->hashes, sizeof v1));
        c->version[1] = '2';
        f->image[BLOCK + 7] ^= 1;
        ASSERT(chunk_write(f->input, f->image, IMAGE));
        ASSERT_EQ(plugin_chunk_pack_file(f->sender, f->input, c, f->hashes, 4), PC_OK);
        ASSERT_EQ(plugin_chunk_missing(f->peer, f->hashes, 4, indices, 4, &needed), PC_OK);
        ASSERT_EQ(needed, 1u);
        ASSERT_EQ(indices[0], 1u);
        ASSERT_EQ(plugin_chunk_mmb_append(&f->tree, c, &f->proof, &f->consistency, f->root), PC_OK);
        ASSERT(zcl_mmb_consistency_verify(&f->consistency, old, f->root));
        ASSERT(zcl_mmb_proof_verify(&f->proof, f->root));
        uint8_t sk[3][FPROOF_SK];
        bool sealed = chunk_seal(f, sk);
        memory_cleanse(sk, sizeof sk);
        ASSERT(sealed);
        int64_t start = clock_now_monotonic_ns();
        ASSERT_EQ(plugin_chunk_verify_manifest(c, f->hashes, 4, &f->admission), PC_OK);
        int64_t proof_ns = clock_now_monotonic_ns() - start;
        printf("plugin_chunk signed manifest verification %lld us\n", (long long)(proof_ns / 1000));
        ASSERT(chunk_transfer(f, indices[0], BLOCK));
        ASSERT_EQ(plugin_chunk_missing(f->peer, f->hashes, 4, indices, 4, &needed), PC_OK);
        ASSERT_EQ(needed, 0u);
        start = clock_now_monotonic_ns();
        ASSERT_EQ(chunk_run(f), PC_OK);
        int64_t elapsed = clock_now_monotonic_ns() - start;
        printf("plugin_chunk verification and atomic assembly %lld us\n", (long long)(elapsed / 1000));
        ASSERT(chunk_read(f->output, f->copy, IMAGE));
        ASSERT(!memcmp(f->copy, f->image, IMAGE));
    } TEST_END
    return failures;
}

static int chunk_bounds(struct chunk_fixture *f)
{
    int failures = 0;
    struct plugin_chunk_capsule c = { .name = "sample", .version = "1",
        .target_arch = "windows-x86_64", .chunk_size = 4095, .dep_count = 1 };
    uint8_t hashes[2][32], work[2][32], before[32], after[32];
    struct bmerk_item items[2] = {
        { .path = (const uint8_t *)"chunk/000000", .path_len = 12 },
        { .path = (const uint8_t *)"chunk/000001", .path_len = 12 }
    };
    struct bmerk_result result;
    TEST_CASE("chunk bounds, repeated content, canonical paths and dependency binding") {
        ASSERT_EQ(plugin_chunk_pack_bytes(f->dir, f->copy, 8192, &c, hashes, 2), PC_INVALID);
        c.chunk_size = 65537;
        ASSERT_EQ(plugin_chunk_pack_bytes(f->dir, f->copy, 8192, &c, hashes, 2), PC_INVALID);
        c.chunk_size = 4096;
        ASSERT_EQ(plugin_chunk_pack_bytes(f->dir, f->copy, 8192, &c, hashes, 1), PC_CAPACITY);
        ASSERT_EQ(plugin_chunk_pack_bytes(f->dir, f->copy, 8192, &c, hashes, 2), PC_OK);
        ASSERT(!memcmp(hashes[0], hashes[1], 32));
        sha3_256(f->copy, 4096, items[0].blob_sha3);
        memcpy(items[1].blob_sha3, items[0].blob_sha3, 32);
        ASSERT(bmerk_root(items, 2, work, 2, &result));
        ASSERT(!memcmp(result.root, c.binary_chunk_root, 32));
        ASSERT(plugin_chunk_capsule_hash(&c, before));
        c.dep_roots[1][0] = 1;
        c.version[3] = 'x';
        ASSERT(plugin_chunk_capsule_hash(&c, after));
        ASSERT(!memcmp(before, after, 32));
        c.dep_roots[0][0] = 1;
        ASSERT(plugin_chunk_capsule_hash(&c, after));
        ASSERT(memcmp(before, after, 32));
        c.dep_count = 17;
        ASSERT(!plugin_chunk_capsule_hash(&c, after));
    } TEST_END
    return failures;
}

static bool head_refused(struct chunk_fixture *f, const struct plugin_chunk_head_record *r)
{
    memcpy(&f->before, &f->slot, sizeof f->slot);
    return !plugin_chunk_head_slot_apply(&f->slot, r, &f->capsule) &&
           !memcmp(&f->before, &f->slot, sizeof f->slot);
}

static int head_checks(struct chunk_fixture *f, struct plugin_chunk_head_record *r,
                       const uint8_t *sk)
{
    int failures = 0;
    uint8_t wire[PLUGIN_CHUNK_HEAD_WIRE], encoded[PLUGIN_CHUNK_HEAD_WIRE];
    struct plugin_chunk_head_record copy;
    TEST_CASE("canonical signed head, independent pins and fail-closed updates") {
        ASSERT(plugin_chunk_head_encode(r, wire, sizeof wire));
        ASSERT_EQ(wire[64], 2);
        ASSERT_EQ(wire[65], 0);
        ASSERT(plugin_chunk_head_decode(wire, sizeof wire, &copy));
        ASSERT(plugin_chunk_head_verify(&copy));
        ASSERT(plugin_chunk_head_encode(&copy, encoded, sizeof encoded));
        ASSERT(!memcmp(wire, encoded, sizeof wire));
        ASSERT(!plugin_chunk_head_decode(wire, sizeof wire - 1, &copy));
        ASSERT(!plugin_chunk_head_decode(wire, sizeof wire + 1, &copy));
        wire[63] = 1;
        ASSERT(!plugin_chunk_head_decode(wire, sizeof wire, &copy));
        wire[63] = 0;
        wire[72] = 2;
        ASSERT(!plugin_chunk_head_decode(wire, sizeof wire, &copy));

        copy = *r;
        copy.slhdsa_sig[0] ^= 1;
        ASSERT(head_refused(f, &copy));
        copy = *r;
        copy.mode ^= 1;
        ASSERT(head_refused(f, &copy));
        copy = *r;
        copy.chunk_root[0] ^= 1;
        ASSERT(!plugin_chunk_head_verify(&copy));
        ASSERT(head_refused(f, &copy));
        f->capsule.binary_chunk_root[0] ^= 1;
        ASSERT(head_refused(f, r));
        f->capsule.binary_chunk_root[0] ^= 1;
        f->slot.author_pk[0] ^= 1;
        ASSERT(head_refused(f, r));
        f->slot.author_pk[0] ^= 1;
        f->slot.part_name[0] ^= 1;
        ASSERT(head_refused(f, r));
        f->slot.part_name[0] ^= 1;
        copy = *r;
        copy.prev_root[0] ^= 1;
        ASSERT(plugin_chunk_head_sign(&copy, sk, PLUGIN_CHUNK_HEAD_SK));
        ASSERT(plugin_chunk_head_verify(&copy));
        ASSERT(head_refused(f, &copy));
    } TEST_END
    return failures;
}

static int head_history(struct chunk_fixture *f, struct plugin_chunk_head_record *r,
                        const uint8_t *sk)
{
    int failures = 0;
    const struct plugin_chunk_head_record *out = NULL;
    TEST_CASE("rollback preserves the publication tip and evicts only the oldest revision") {
        struct plugin_chunk_head_slot *s = &f->slot;
        int64_t start = clock_now_monotonic_ns();
        bool ok = plugin_chunk_head_slot_rollback(s, 1, &out);
        int64_t elapsed = clock_now_monotonic_ns() - start;
        ASSERT(ok && out == &s->history[s->active]);
        ASSERT_EQ(out->revision, 1u);
        ASSERT_EQ(s->revision, 1u);
        ASSERT(!memcmp(out->chunk_root, s->history[1].prev_root, 32));
        printf("plugin_chunk head rollback %lld ns\n", (long long)elapsed);
        ASSERT(head_refused(f, r));
        memcpy(r->prev_root, r->chunk_root, 32);
        for (unsigned i = 4; i <= 17; ++i) {
            r->revision = i;
            ASSERT(plugin_chunk_head_sign(r, sk, PLUGIN_CHUNK_HEAD_SK));
            ASSERT(plugin_chunk_head_slot_apply(s, r, &f->capsule));
            ASSERT(head_refused(f, r));
        }
        ASSERT(head_refused(f, &s->history[15]));
        ASSERT(!plugin_chunk_head_slot_rollback(s, 1, &out));
        ASSERT(!plugin_chunk_head_slot_rollback(s, 0, &out));
        ASSERT_EQ(s->revision, 17u);
        for (unsigned i = 2; i <= 17; ++i) {
            ASSERT(plugin_chunk_head_slot_rollback(s, i, &out));
            ASSERT_EQ(out->revision, i);
        }
    } TEST_END
    return failures;
}

static int chunk_heads(struct chunk_fixture *f)
{
    int failures = 0;
    uint32_t seed = 413, index;
    size_t needed;
    uint8_t sk[PLUGIN_CHUNK_HEAD_SK];
    struct plugin_chunk_head_record r = {
        .part_name = "world/skycombat/part/plane_mesh", .mode = PLUGIN_CHUNK_HEAD_PUBLIC
    };
    struct plugin_chunk_capsule *c = &f->capsule;
    TEST_CASE("signed part revisions track exactly one changed chunk per update") {
        ASSERT_EQ(zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_128S, chunk_random, &seed,
            r.slhdsa_pk, sizeof r.slhdsa_pk, sk, sizeof sk), ZCL_SLHDSA_OK);
        ASSERT(plugin_chunk_head_slot_init(&f->slot, r.part_name, r.slhdsa_pk));
        ASSERT(chunk_random(&seed, f->image, IMAGE));
        ASSERT_EQ(plugin_chunk_pack_bytes(f->peer, f->image, IMAGE, c, f->hashes, 4), PC_OK);
        for (unsigned rev = 1; rev <= 3; ++rev) {
            if (rev > 1)
                f->image[(rev - 1) * BLOCK] ^= 1;
            ASSERT_EQ(plugin_chunk_pack_bytes(f->sender, f->image, IMAGE, c, f->hashes, 4), PC_OK);
            r.revision = rev;
            r.payload_bytes = c->total_bytes;
            r.chunk_count = c->chunk_count;
            memcpy(r.prev_root, r.chunk_root, 32);
            memcpy(r.chunk_root, c->binary_chunk_root, 32);
            ASSERT(plugin_chunk_head_sign(&r, sk, sizeof sk));
            if (rev == 2)
                failures += head_checks(f, &r, sk);
            if (rev > 1) {
                ASSERT_EQ(plugin_chunk_missing(f->peer, f->hashes, 4, &index, 1, &needed), PC_OK);
                ASSERT_EQ(needed, 1u);
                ASSERT_EQ(index, rev - 1);
                ASSERT(chunk_transfer(f, index, BLOCK));
            }
            ASSERT_EQ(plugin_chunk_missing(f->peer, f->hashes, 4, NULL, 0, &needed), PC_OK);
            ASSERT_EQ(needed, 0u);
            int64_t start = clock_now_monotonic_ns();
            ASSERT(plugin_chunk_head_slot_apply(&f->slot, &r, c));
            int64_t elapsed = clock_now_monotonic_ns() - start;
            printf("plugin_chunk head verify and apply %lld us\n", (long long)(elapsed / 1000));
            ASSERT_EQ(f->slot.revision, rev);
        }
        failures += head_history(f, &r, sk);
    } TEST_END
    memory_cleanse(sk, sizeof sk);
    return failures;
}

int test_plugin_chunk(void)
{
    struct chunk_fixture *f = zcl_calloc(1, sizeof *f, "plugin chunk fixture");
    if (!f)
        return 1;
    zcl_mmb_tree_init(&f->tree);
    int failures = 1;
    if (test_mkdtemp(f->dir, sizeof f->dir, "plugin_chunk")) {
        failures = chunk_bounds(f);
        failures += chunk_delta(f);
        if (!failures)
            failures += chunk_tamper(f);
        if (!failures)
            failures += chunk_heads(f);
        (void)test_rm_rf_recursive(f->dir);
    }
    zcl_mmb_tree_free(&f->tree);
    free(f);
    return failures;
}
