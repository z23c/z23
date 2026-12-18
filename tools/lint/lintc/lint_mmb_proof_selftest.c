/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: exercise signed snapshots, append proofs and fail-closed reuse. */
#include "lint_mmb_proof.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "lintc.h"
#include "mmb/mmb_generic.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"
#include <inttypes.h>

enum { BASE_N = 1024, TOTAL = BASE_N + 30 * 7 };
struct fixture {
    struct lint_mmb_leaf v[TOTAL];
    char paths[TOTAL][64];
    struct lint_mmb_pin pin;
    FILE *snapshot;
    size_t indices[TOTAL];
    struct lint_mmb_delta delta;
};

static bool test_leaf_vector(void)
{
    static const uint8_t expected[32] = {
        0x72,0x12,0x18,0xc6,0x02,0xb5,0x72,0x6b,0xc0,0xf1,0xe6,0xe0,0x4f,0x3a,0x1f,0xe1,
        0xeb,0x2b,0xda,0xd2,0x12,0x5f,0x09,0x7b,0xf3,0xb4,0xe5,0xb8,0xc2,0x08,0x43,0x27
    };
    struct lint_mmb_leaf leaf = {.path = "a.c", .verdict = 1};
    uint8_t h[32];
    return zcl_lint_mmb_leaf_hash(&leaf, h) && !memcmp(h, expected, 32);
}

static bool test_seed(void *ctx, uint8_t *out, size_t n)
{
    uint8_t *counter = ctx;
    for (size_t i = 0; i < n; i++) out[i] = (*counter)++;
    return true;
}

static bool create_fixture(struct fixture *t)
{
    for (size_t i = 0; i < TOTAL; i++) {
        char *p = t->paths[i];
        size_t j = i - BASE_N;
        int len = i < BASE_N ? snprintf(p, 64, "base/%04zu.c", i) :
            snprintf(p, 64, "commons/package%02zu/file%zu.c", j / 7, j % 7);
        if (len <= 0 || len >= 64) return false;
        t->v[i] = (struct lint_mmb_leaf){.path = p, .policy = {1}, .dep_root = {2}, .verdict = 1};
        sha3_256((const uint8_t *)p, (size_t)len, t->v[i].blob);
    }
    t->delta.indices = t->indices;
    sha3_256((const uint8_t *)"base", 4, t->pin.commit);
    uint8_t counter = 1, sk[FPROOF_SK];
    bool ok = zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, test_seed, &counter,
                                 t->pin.pk, FPROOF_PK, sk, sizeof sk) == ZCL_SLHDSA_OK &&
              zcl_lint_mmb_seal(t->snapshot, t->v, BASE_N, &t->pin, sk);
    memory_cleanse(sk, sizeof sk);
    return ok;
}

static bool verify(struct fixture *t, size_t n)
{
    return fseek(t->snapshot, 0, SEEK_SET) == 0 &&
           zcl_lint_mmb_verify_delta(t->snapshot, &t->pin, t->v, n, &t->delta);
}

static bool test_append(struct fixture *t)
{
    struct lint_mmb_delta *d = &t->delta;
    if (!verify(t, BASE_N) || d->count || d->proven != BASE_N) return false;
    if (!verify(t, TOTAL) || d->count != TOTAL - BASE_N || d->proven != BASE_N) return false;
    for (size_t i = 0; i < d->count; i++)
        if (d->indices[i] != BASE_N + i) return false;
    printf("mmb-proof: FPROOF_OK base=%d unchanged=%zu delta=%zu "
           "mmb_build_us=%" PRId64 " consistency_verify_us=%" PRId64
           " multiproof_verify_us=%" PRId64 " slh_dsa_verify_us=%" PRId64 "\n",
           BASE_N, d->proven, d->count, d->build_us, d->consistency_us,
           d->multi_us, d->signature_us);
    t->v[63].blob[0] ^= 1;
    bool ok = verify(t, TOTAL) && d->proven == BASE_N - 1 &&
              d->count == TOTAL - BASE_N + 1 && d->indices[0] == 63;
    t->v[63].blob[0] ^= 1;
    return ok;
}

static bool test_order(struct fixture *t)
{
    struct lint_mmb_leaf extra = t->v[BASE_N];
    size_t bytes = (BASE_N - 32) * sizeof *t->v;
    memmove(t->v + 33, t->v + 32, bytes);
    bool ok = !verify(t, BASE_N + 1);
    t->v[32].path = "base/0000.c";
    ok = ok && !verify(t, BASE_N + 1);
    t->v[32].path = "base/0031.h";
    ok = ok && verify(t, BASE_N + 1) && t->delta.count == 1 &&
         t->indices[0] == 32 && t->delta.proven == BASE_N;
    memmove(t->v + 32, t->v + 33, bytes);
    t->v[BASE_N] = extra;
    return ok;
}

static bool test_truncated(struct fixture *t)
{
    FILE *short_file = lintc_tmpfile();
    if (!short_file) return false;
    uint8_t prefix[64];
    bool ok = !fseek(t->snapshot, 0, SEEK_SET) &&
              fread(prefix, 1, sizeof prefix, t->snapshot) == sizeof prefix &&
              fwrite(prefix, 1, sizeof prefix, short_file) == sizeof prefix &&
              !fseek(short_file, 0, SEEK_SET) &&
              !zcl_lint_mmb_verify_delta(short_file, &t->pin, t->v, TOTAL, &t->delta);
    return fclose(short_file) == 0 && ok;
}

static bool rejects_change(struct fixture *t, uint8_t *byte)
{
    *byte ^= 1;
    bool rejected = !verify(t, TOTAL) && !t->delta.count && !t->delta.proven;
    *byte ^= 1;
    return rejected;
}

static bool flip(FILE *f, long offset)
{
    if (fseek(f, offset, SEEK_SET)) return false;
    int c = fgetc(f);
    return c != EOF && !fseek(f, offset, SEEK_SET) && fputc(c ^ 1, f) != EOF;
}

static bool rejects_corruption(struct fixture *t, long offset)
{
    return flip(t->snapshot, offset) && !verify(t, TOTAL) && flip(t->snapshot, offset);
}

static bool test_tamper(struct fixture *t)
{
    if (fseek(t->snapshot, 0, SEEK_END)) return false;
    long last = ftell(t->snapshot) - 1;
    long blob = 5 + 4 + 4 + (long)strlen(t->paths[0]);
    if (last <= blob || !rejects_corruption(t, blob) || !rejects_corruption(t, last))
        return false;
    if (!rejects_change(t, t->pin.pk) || !rejects_change(t, t->pin.commit) ||
        !rejects_change(t, t->v[800].policy) || !rejects_change(t, t->v[900].dep_root))
        return false;
    if (verify(t, BASE_N - 1) || !verify(t, TOTAL)) return false;
    return fputc(0, t->snapshot) != EOF && !verify(t, TOTAL);
}

static bool test_bad_proofs(struct fixture *t)
{
    struct zcl_mmb_tree tree;
    zcl_mmb_tree_init(&tree);
    struct zcl_mmb_multiproof multi;
    struct zcl_mmb_consistency proof;
    uint64_t indices[] = {0, 2};
    uint8_t h[32], root[32], next[32];
    bool ok = false;
    for (size_t i = 0; i < 4; i++) {
        if (!zcl_lint_mmb_leaf_hash(&t->v[i], h) || !zcl_mmb_tree_append(&tree, h))
            goto done;
        if (i == 2) zcl_mmb_tree_root(&tree, root);
    }
    zcl_mmb_tree_root(&tree, next);
    if (!zcl_mmb_multiproof_build(&tree, indices, 2, &multi) ||
        !zcl_mmb_consistency_build(&tree, 3, &proof) ||
        !zcl_mmb_multiproof_verify(&multi, next) ||
        !zcl_mmb_consistency_verify(&proof, root, next)) goto done;
    multi.items[0].leaf[0] ^= 1;
    proof.items[0].peak[0] ^= 1;
    ok = !zcl_mmb_multiproof_verify(&multi, next) &&
         !zcl_mmb_consistency_verify(&proof, root, next);
done:
    zcl_mmb_tree_free(&tree);
    return ok;
}

int check_mmb_lint_proof_selftest(void)
{
    struct fixture *t = zcl_calloc(1, sizeof *t, "lint.mmb.fixture");
    if (!t) return 1;
    t->snapshot = lintc_tmpfile();
    bool ok = t->snapshot && test_leaf_vector() && create_fixture(t) &&
              test_append(t) && test_order(t) && test_truncated(t) &&
              test_tamper(t) && test_bad_proofs(t);
    if (t->snapshot && fclose(t->snapshot)) ok = false;
    free(t);
    if (!ok) return die("mmb-proof: cryptographic selftest failed\n", "");
    puts("mmb-proof: selftest passed");
    return 0;
}
