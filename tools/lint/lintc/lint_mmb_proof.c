/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bind a sorted lint manifest to one pinned SLH-DSA runner receipt. */
#include "lint_mmb_proof.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "lintc.h"
#include "mmb/mmb_generic.h"
#include "platform/clock.h"
#include "sha3/sha3.h"
#include <stdlib.h>
#include <string.h>

enum { MAX_FILES = 262144, MAX_PATH_BYTES = 4095 };
static const uint8_t magic[] = {'Z','L','M','B',1};
static const struct fproof_id gate = {sizeof "lint.mmb.v1" - 1, "lint.mmb.v1"};

static bool valid_path(const char *s)
{
    if (!s || !*s || *s == '/' || strlen(s) > MAX_PATH_BYTES || strpbrk(s, "\r\n\\"))
        return false;
    for (;;) {
        size_t n = strcspn(s, "/");
        if (!n || (n == 1 && *s == '.') || (n == 2 && !memcmp(s, "..", 2)))
            return false;
        if (!s[n]) return true;
        s += n + 1;
    }
}

bool zcl_lint_mmb_leaf_hash(const struct lint_mmb_leaf *leaf, uint8_t out[32])
{
    static const uint8_t domain[] = "z23.lint.mmb.leaf.v1";
    if (!leaf || !out || !valid_path(leaf->path)) return false;
    uint8_t len[4];
    size_t n = strlen(leaf->path);
    zcl_write_u32_le(len, (uint32_t)n);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, domain, sizeof domain);
    sha3_256_write(&ctx, len, sizeof len);
    sha3_256_write(&ctx, (const uint8_t *)leaf->path, n);
    sha3_256_write(&ctx, leaf->blob, 32);
    sha3_256_write(&ctx, leaf->dep_root, 32);
    sha3_256_write(&ctx, leaf->policy, 32);
    sha3_256_write(&ctx, &leaf->verdict, 1);
    sha3_256_finalize(&ctx, out);
    return true;
}

static bool sorted(const struct lint_mmb_leaf *v, size_t n)
{
    if (!v || !n || n > MAX_FILES) return false;
    for (size_t i = 0; i < n; i++) {
        if (!valid_path(v[i].path) || v[i].verdict != 1) return false;
        if (i && strcmp(v[i-1].path, v[i].path) >= 0) return false;
    }
    return true;
}

static bool append(struct zcl_mmb_tree *tree, const struct lint_mmb_leaf *leaf)
{
    uint8_t h[32];
    return zcl_lint_mmb_leaf_hash(leaf, h) && zcl_mmb_tree_append(tree, h);
}

static bool build(const struct lint_mmb_leaf *v, size_t n, struct zcl_mmb_tree *tree,
                  uint8_t root[32])
{
    if (!sorted(v, n)) return false;
    for (size_t i = 0; i < n; i++)
        if (!append(tree, &v[i])) return false;
    zcl_mmb_tree_root(tree, root);
    return true;
}

/* The unsigned manifest is also the snapshot prefix. Fixed-size digests
 * follow each length-prefixed path. The remaining bytes are one fproof wire. */
static bool put32(FILE *f, uint32_t value)
{
    uint8_t b[4];
    zcl_write_u32_le(b, value);
    return fwrite(b, 1, sizeof b, f) == sizeof b;
}

static bool write_manifest(FILE *f, const struct lint_mmb_leaf *v, size_t n)
{
    if (fwrite(magic, 1, sizeof magic, f) != sizeof magic || !put32(f, (uint32_t)n))
        return false;
    for (size_t i = 0; i < n; i++) {
        size_t len = strlen(v[i].path);
        if (!put32(f, (uint32_t)len) || fwrite(v[i].path, 1, len, f) != len ||
            fwrite(v[i].blob, 1, 32, f) != 32 || fwrite(v[i].dep_root, 1, 32, f) != 32 ||
            fwrite(v[i].policy, 1, 32, f) != 32 || fputc(v[i].verdict, f) == EOF)
            return false;
    }
    return true;
}

bool zcl_lint_mmb_seal(FILE *out, const struct lint_mmb_leaf *base, size_t count,
                       const struct lint_mmb_pin *pin, const uint8_t sk[FPROOF_SK])
{
    if (!out || !pin || !sk) return false;
    struct fproof_object obj = {.kind = FPROOF_RECEIPT,
        .receipt = {.host_os = {8, "portable"}, .host_arch = {3, "c23"},
                    .gate_name = gate, .verdict = 1}};
    memcpy(obj.pk, pin->pk, FPROOF_PK);
    memcpy(obj.candidate_root, pin->commit, 32);
    struct zcl_mmb_tree tree;
    zcl_mmb_tree_init(&tree);
    bool ok = build(base, count, &tree, obj.receipt.output_digest);
    zcl_mmb_tree_free(&tree);
    uint8_t wire[FPROOF_WIRE_MAX];
    size_t len;
    return ok && fproof_sign(&obj, sk, wire, sizeof wire, &len) &&
           write_manifest(out, base, count) && fwrite(wire, 1, len, out) == len &&
           fflush(out) == 0;
}

static uint32_t get32(FILE *f)
{
    uint8_t b[4];
    return fread(b, 1, sizeof b, f) == sizeof b ? zcl_read_u32_le(b) : 0;
}

static bool read_leaf(FILE *f, struct lint_mmb_leaf *leaf)
{
    uint32_t n = get32(f);
    if (!n || n > MAX_PATH_BYTES) return false;
    char *path = zcl_malloc(n + 1, "lint.mmb.path");
    if (!path) return false;
    leaf->path = path;
    path[n] = 0;
    if (fread(path, 1, n, f) != n || memchr(path, 0, n)) return false;
    return fread(leaf->blob, 1, 32, f) == 32 && fread(leaf->dep_root, 1, 32, f) == 32 &&
           fread(leaf->policy, 1, 32, f) == 32 && fread(&leaf->verdict, 1, 1, f) == 1;
}

struct manifest {
    struct lint_mmb_leaf *v;
    size_t n;
};

static void dispose(struct manifest m)
{
    for (size_t i = 0; i < m.n; i++) free((void *)m.v[i].path);
    free(m.v);
}

static bool read_manifest(FILE *f, struct manifest *m, size_t limit)
{
    uint8_t tag[sizeof magic];
    if (fread(tag, 1, sizeof tag, f) != sizeof tag || memcmp(tag, magic, sizeof tag))
        return false;
    uint32_t n = get32(f);
    if (!n || n > limit) return false;
    m->v = zcl_calloc(n, sizeof *m->v, "lint.mmb.manifest");
    if (!m->v) return false;
    m->n = n;
    for (size_t i = 0; i < n; i++)
        if (!read_leaf(f, &m->v[i])) return false;
    return true;
}

static bool authenticate(FILE *f, const struct lint_mmb_pin *pin,
                         uint8_t root[32], struct lint_mmb_delta *d)
{
    uint8_t wire[FPROOF_WIRE_MAX];
    size_t n = fread(wire, 1, sizeof wire, f);
    if (fgetc(f) != EOF || ferror(f)) return false;
    struct fproof_object obj;
    int64_t start = clock_now_monotonic_raw_us();
    enum fproof_result result = fproof_verify((struct fproof_wire){wire, n}, &obj);
    d->signature_us = clock_now_monotonic_raw_us() - start;
    if (result != FPROOF_OK || obj.kind != FPROOF_RECEIPT ||
        memcmp(obj.pk, pin->pk, FPROOF_PK) || memcmp(obj.candidate_root, pin->commit, 32) ||
        obj.receipt.verdict != 1 || obj.receipt.gate_name.len != gate.len ||
        memcmp(obj.receipt.gate_name.bytes, gate.bytes, gate.len)) return false;
    memcpy(root, obj.receipt.output_digest, 32);
    return true;
}

struct batch {
    size_t n;
    uint64_t indices[ZCL_MMB_MAX_MULTI_LEAVES];
    const struct lint_mmb_leaf *leaves[ZCL_MMB_MAX_MULTI_LEAVES];
};

static bool prove(const struct zcl_mmb_tree *tree, const uint8_t root[32],
                  struct batch *b, struct lint_mmb_delta *d)
{
    if (!b->n) return true;
    struct zcl_mmb_multiproof proof;
    if (!zcl_mmb_multiproof_build(tree, b->indices, b->n, &proof) ||
        proof.count != b->n || proof.num_leaves != tree->mmb.num_leaves) return false;
    for (size_t i = 0; i < b->n; i++) {
        uint8_t h[32];
        if (proof.items[i].index != b->indices[i] ||
            !zcl_lint_mmb_leaf_hash(b->leaves[i], h) ||
            memcmp(proof.items[i].leaf, h, 32)) return false;
    }
    int64_t start = clock_now_monotonic_raw_us();
    if (!zcl_mmb_multiproof_verify(&proof, root)) return false;
    d->multi_us += clock_now_monotonic_raw_us() - start;
    d->proven += b->n;
    b->n = 0;
    return true;
}

/* Only an exact prefix extension is an append-only candidate. Never label
 * a replacement or an insertion in the middle as a consistency proof. */
static bool extension(struct zcl_mmb_tree *tree, const uint8_t root[32],
                      const struct lint_mmb_leaf *v, size_t n, struct lint_mmb_delta *d)
{
    size_t old = tree->mmb.num_leaves;
    if (old == n || d->proven != old || d->indices[0] != old) return true;
    for (size_t i = old; i < n; i++)
        if (!append(tree, &v[i])) return false;
    uint8_t next[32];
    zcl_mmb_tree_root(tree, next);
    struct zcl_mmb_consistency proof;
    if (!zcl_mmb_consistency_build(tree, old, &proof) ||
        proof.n1 != old || proof.n2 != n) return false;
    int64_t start = clock_now_monotonic_raw_us();
    bool ok = zcl_mmb_consistency_verify(&proof, root, next);
    d->consistency_us = clock_now_monotonic_raw_us() - start;
    return ok;
}

static bool compare_lists(struct manifest base, const struct lint_mmb_leaf *v, size_t n,
                          struct zcl_mmb_tree *tree, const uint8_t root[32],
                          struct lint_mmb_delta *d)
{
    struct batch b = {0};
    size_t j = 0;
    for (size_t i = 0; i < n; i++) {
        int cmp = j == base.n ? -1 : strcmp(v[i].path, base.v[j].path);
        if (cmp > 0) return false;
        if (cmp < 0) {
            d->indices[d->count++] = i;
            continue;
        }
        const struct lint_mmb_leaf *old = &base.v[j];
        if (memcmp(old->policy, v[i].policy, 32) ||
            memcmp(old->dep_root, v[i].dep_root, 32)) return false;
        if (memcmp(old->blob, v[i].blob, 32)) {
            d->indices[d->count++] = i;
        } else {
            b.indices[b.n] = j;
            b.leaves[b.n++] = &v[i];
            if (b.n == ZCL_MMB_MAX_MULTI_LEAVES && !prove(tree, root, &b, d))
                return false;
        }
        j++;
    }
    return j == base.n && prove(tree, root, &b, d) && extension(tree, root, v, n, d);
}

bool zcl_lint_mmb_verify_delta(FILE *snapshot, const struct lint_mmb_pin *pin,
                               const struct lint_mmb_leaf *candidate, size_t count,
                               struct lint_mmb_delta *delta)
{
    if (!delta) return false;
    *delta = (struct lint_mmb_delta){.indices = delta->indices};
    if (!snapshot || !pin || !delta->indices || !sorted(candidate, count)) return false;
    struct lint_mmb_delta result = *delta;
    struct manifest base = {0};
    struct zcl_mmb_tree tree;
    zcl_mmb_tree_init(&tree);
    uint8_t root[32], signed_root[32];
    bool ok = read_manifest(snapshot, &base, count) &&
              authenticate(snapshot, pin, signed_root, &result);
    if (ok) {
        int64_t start = clock_now_monotonic_raw_us();
        ok = build(base.v, base.n, &tree, root);
        result.build_us = clock_now_monotonic_raw_us() - start;
    }
    if (ok && !memcmp(root, signed_root, 32) &&
        compare_lists(base, candidate, count, &tree, root, &result))
        *delta = result;
    else
        ok = false;
    zcl_mmb_tree_free(&tree);
    dispose(base);
    return ok;
}

static bool load_pin(const char *path, struct lint_mmb_pin *pin)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    bool ok = fread(pin->commit, 1, 32, f) == 32 &&
              fread(pin->pk, 1, FPROOF_PK, f) == FPROOF_PK && fgetc(f) == EOF && !ferror(f);
    return fclose(f) == 0 && ok;
}

static bool emit_delta(FILE *f, struct manifest m, const struct lint_mmb_pin *pin)
{
    struct lint_mmb_delta d = {.indices = zcl_calloc(m.n, sizeof(size_t), "lint.mmb.delta")};
    bool ok = zcl_lint_mmb_verify_delta(f, pin, m.v, m.n, &d);
    for (size_t i = 0; ok && i < d.count; i++)
        ok = puts(m.v[d.indices[i]].path) >= 0;
    free(d.indices);
    return ok && fflush(stdout) == 0;
}

static bool run_delta(const char *snapshot, const char *candidate, const char *identity)
{
    struct lint_mmb_pin pin;
    if (!load_pin(identity, &pin)) return false;
    FILE *f = fopen(candidate, "rb");
    if (!f) return false;
    struct manifest m = {0};
    bool ok = read_manifest(f, &m, MAX_FILES) && fgetc(f) == EOF && !ferror(f);
    if (fclose(f)) ok = false;
    if (ok) {
        f = fopen(snapshot, "rb");
        ok = f && emit_delta(f, m, &pin);
        if (f && fclose(f)) ok = false;
    }
    dispose(m);
    return ok;
}

int check_mmb_lint_proof_run(int argc, char **argv)
{
    if (!argc || (argc == 1 && (!strcmp(argv[0], "--selftest") || !strcmp(argv[0], "--bench"))))
        return check_mmb_lint_proof_selftest();
    if (argc == 4 && !strcmp(argv[0], "--delta")) {
        if (run_delta(argv[1], argv[2], argv[3])) return 0;
        return die("mmb-proof: delta unavailable, full scan required\n", "");
    }
    return die("usage: z23-lint mmb-proof --bench | --selftest | --delta SNAPSHOT MANIFEST PIN\n"
               "PIN is base commit SHA3 (32 bytes) then trusted runner public key (48 bytes).\n"
               "MANIFEST is the snapshot prefix without the factoryproof receipt.\n", "");
}
