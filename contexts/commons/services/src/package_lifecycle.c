/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_lifecycle — THE one ZCODE install lifecycle state machine. See
 * services/package_lifecycle.h for the contract; the adapters it drives are
 * package_lifecycle_store.c (read) and package_lifecycle_install.c (write).
 *
 * This file decides; it does not do. Every filesystem touch, every spawn,
 * every hash is behind a pkgl_* adapter call, and no package byte is ever
 * interpreted as code here. */
#include "package_lifecycle_internal.h"
#include "base/hex.h"
#include "base/log_macros.h"
#include "base/result.h"
#include "base/text_fit.h"
#include "base/safe_alloc.h"
#include "base/cleanse.h"
#include "vcs/package_release_pq.h"
#include "vcs/package_reproduce_pq.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "platform/time_compat.h"
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* ── the DAG loader ─────────────────────────────────────────────────── */

struct pkgl_source {
    const struct pkgl_ctx *ctx;
};

/* Report a root's REAL name/semver (from its release envelope) and its
 * declared direct dependencies. False = unresolvable, which the resolver
 * turns into a named ERR_UNRESOLVED rather than a silent skip. */
static bool pkgl_src_load(void *vctx, const uint8_t root[32],
                          char name_out[VCS_PACKAGE_RELEASE_NAME_MAX + 1u],
                          char semver_out[VCS_PACKAGE_RELEASE_SEMVER_MAX + 1u],
                          struct vcs_package_deps *deps_out)
{
    struct pkgl_source *src = vctx;
    if (!src || !src->ctx)
        LOG_FAIL(PKGL_LOG, "dependency loader has no context");
    const struct vcs_package_release *rel =
        pkgl_release_for_root(src->ctx, root);
    if (!rel)
        return false; /* ERR_UNRESOLVED, named by the resolver */
    (void)snprintf(name_out, VCS_PACKAGE_RELEASE_NAME_MAX + 1u, "%s",
                   rel->name);
    (void)snprintf(semver_out, VCS_PACKAGE_RELEASE_SEMVER_MAX + 1u, "%s",
                   rel->semver);
    struct zcl_result r = pkgl_load_declared_deps(src->ctx, root, deps_out);
    if (!r.ok)
        LOG_FAIL(PKGL_LOG, "%s", r.message);
    return true;
}

/* ── small helpers ──────────────────────────────────────────────────── */

static void pkgl_note(char *rule, size_t rule_cap, char *detail,
                      size_t detail_cap, const char *rule_text,
                      const char *detail_text)
{
    (void)zcl_text_fit(rule, rule_cap, rule_text, PKGL_LOG, "rule");
    (void)zcl_text_fit(detail, detail_cap, detail_text, PKGL_LOG, "detail");
}

static const struct vcs_package_release *pkgl_release_for_name_semver(
    const struct pkgl_ctx *ctx, const char *name, size_t name_len,
    const char *semver)
{
    if (!ctx || !name || name_len == 0 ||
        name_len > VCS_PACKAGE_RELEASE_NAME_MAX || !semver || !semver[0])
        return NULL;
    const struct vcs_package_release *best = NULL;
    for (size_t i = 0; i < ctx->release_count; i++) {
        const struct vcs_package_release *release = &ctx->releases[i];
        if (strlen(release->name) != name_len ||
            memcmp(release->name, name, name_len) != 0 ||
            strcmp(release->semver, semver) != 0)
            continue;
        if (!best || release->publisher_sequence > best->publisher_sequence)
            best = release;
    }
    return best;
}

/* `name_or_root` is 64 hex (identity), "publisher/package@semver" (an exact
 * version selection), or "publisher/package" (a selection that resolves to
 * the highest published semver). Every later lifecycle step is root-pinned. */
struct zcl_result pkgl_resolve_target(const struct pkgl_ctx *ctx,
                                      const char *name_or_root,
                                      uint8_t out_root[32])
{
    if (!name_or_root || !name_or_root[0])
        return ZCL_ERR(-1, "Choose a package: enter publisher/package or its 64-character package ID.");
    if (strlen(name_or_root) == 64u &&
        zcl_hex_decode_lower(name_or_root, out_root, 32)) {
        if (!pkgl_release_for_root(ctx, out_root))
            return ZCL_ERR(-1, "No published release matches package ID %s; check the ID or choose a published package name.",
                           name_or_root);
        return ZCL_OK;
    }
    const char *at = strrchr(name_or_root, '@');
    const struct vcs_package_release *rel = at
        ? pkgl_release_for_name_semver(
              ctx, name_or_root, (size_t)(at - name_or_root), at + 1)
        : pkgl_release_for_name(ctx, name_or_root);
    if (!rel) {
        if (at)
            return ZCL_ERR(-1,
                           "no exact release '%s' is published here; use "
                           "publisher/package to select the latest published "
                           "version, or retry with a published name@version",
                           name_or_root);
        return ZCL_ERR(-1, "no package named '%s' is published here",
                       name_or_root);
    }
    memcpy(out_root, rel->package_root, 32);
    return ZCL_OK;
}

static struct zcl_result pkgl_lock_for(const struct pkgl_ctx *ctx,
                                       const uint8_t target_root[32],
                                       struct vcs_package_lock *lock,
                                       uint8_t lock_root[32])
{
    struct pkgl_source src_ctx = { .ctx = ctx };
    struct vcs_package_deps_source src = { .ctx = &src_ctx,
                                           .load = pkgl_src_load };
    char detail[160];
    detail[0] = '\0';
    enum vcs_package_deps_error err = vcs_package_lock_resolve(
        target_root, &src, lock, detail, sizeof(detail));
    if (err != VCS_PACKAGE_DEPS_OK)
        return ZCL_ERR(-1, "%s%s%s", vcs_package_deps_error_string(err),
                       detail[0] ? ": " : "", detail);
    err = vcs_package_lock_root(lock, lock_root);
    if (err != VCS_PACKAGE_DEPS_OK)
        return ZCL_ERR(-1, "cannot hash the dependency lock: %s",
                       vcs_package_deps_error_string(err));
    return ZCL_OK;
}

/* PQ pins are local policy, never copied from a received envelope. The
 * marker is sticky across missing or stripped sidecars: only removing the
 * owner's policy opts a store back into legacy verification. */
static struct zcl_result pkgl_pq_required(const struct pkgl_ctx *ctx,
                                          bool *required)
{
    char path[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_join(ctx, "pq/required", path, sizeof(path)));
    return pkgl_exists(path, required);
}

static struct zcl_result pkgl_pq_read(const struct pkgl_ctx *ctx,
    const char *relative, uint8_t *out, size_t bytes)
{
    char path[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_join(ctx, relative, path, sizeof(path)));
    uint8_t *wire = NULL;
    size_t n = 0;
    struct zcl_result r = pkgl_read_file(path, bytes, &wire, &n);
    if (r.ok && n != bytes)
        r = ZCL_ERR(-1, "PQ_POLICY_INVALID: %s must contain %zu raw bytes",
                    relative, bytes);
    if (r.ok) memcpy(out, wire, bytes);
    if (wire) memory_cleanse(wire, n);
    free(wire);
    return r;
}

static struct zcl_result pkgl_pq_secret(const struct pkgl_ctx *ctx,
    const char *relative, uint8_t out[96])
{
    char path[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_join(ctx, relative, path, sizeof(path)));
    struct platform_private_file file;
    platform_private_file_init(&file);
    uint64_t bytes = 0;
    bool ok = platform_private_file_open_observation(path, &file) &&
        platform_private_file_validate_owner_private(&file) &&
        platform_private_file_size(&file, &bytes) && bytes == 96 &&
        platform_private_file_read_at(&file, out, 96, 0);
    platform_private_file_close(&file);
    if (!ok) return ZCL_ERR(-1, "PQ_KEY_UNAVAILABLE: %s must be an owner-private 96-byte key", relative);
    return ZCL_OK;
}

struct zcl_result package_lifecycle_pq_publisher(
    const char *datadir, uint8_t publisher_pk[48])
{
    if (!publisher_pk) return ZCL_ERR(-1, "PQ_POLICY_INVALID: missing key output");
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));
    struct zcl_result r = pkgl_pq_read(&ctx, "pq/publisher.pk", publisher_pk, 48);
    pkgl_ctx_close(&ctx);
    return r;
}

static struct zcl_result pkgl_pq_release_claim(const struct pkgl_ctx *ctx,
    const uint8_t root[32], struct vcs_package_release_pq *claim)
{
    const struct vcs_package_release *release = pkgl_release_for_root(ctx, root);
    if (!release) return ZCL_ERR(-1, "PQ_RELEASE_INVALID: no matching release");
    if (strlen(release->name) >= sizeof(claim->package_name) ||
        strlen(release->semver) >= sizeof(claim->version))
        return ZCL_ERR(-1, "PQ_RELEASE_UNSUPPORTED: release name or version exceeds PQ bounds");
    memset(claim, 0, sizeof(*claim));
    (void)snprintf(claim->package_name, sizeof(claim->package_name), "%s", release->name);
    (void)snprintf(claim->version, sizeof(claim->version), "%s", release->semver);
    memcpy(claim->source_manifest_root, root, 32);
    struct vcs_package_lock lock;
    ZCL_CHECK(pkgl_lock_for(ctx, root, &lock, claim->dependency_lock_root));
    return pkgl_pq_read(ctx, "pq/publisher.pk", claim->publisher_pk, 48);
}

struct zcl_result pkgl_verify_pq_release(const struct pkgl_ctx *ctx,
    const uint8_t root[32], char *rule, size_t rule_cap)
{
    bool required = false;
    struct zcl_result r = pkgl_pq_required(ctx, &required);
    char hex[65], relative[96], path[PKGL_PATH_MAX];
    zcl_hex_encode(root, 32, hex);
    (void)snprintf(relative, sizeof(relative), "releases/%s.pq", hex);
    uint8_t *wire = NULL;
    size_t n = 0;
    if (r.ok) r = pkgl_join(ctx, relative, path, sizeof(path));
    bool present = false;
    if (r.ok) r = pkgl_exists(path, &present);
    if (r.ok && !required && !present) return ZCL_OK;
    struct vcs_package_release_pq expected, verified;
    if (r.ok) r = pkgl_pq_release_claim(ctx, root, &expected);
    if (r.ok) r = pkgl_read_file(path, VCS_RELEASE_PQ_WIRE_MAX, &wire, &n);
    struct vcs_release_pq_pin pin = {0};
    if (r.ok) {
        memcpy(pin.publisher_pk, expected.publisher_pk, sizeof(pin.publisher_pk));
        struct vcs_release_pq_policy policy = {&pin, 1,
            expected.source_manifest_root, expected.dependency_lock_root};
        if (!vcs_package_release_pq_verify(wire, n, &policy, &verified) ||
            strcmp(verified.package_name, expected.package_name) ||
            strcmp(verified.version, expected.version))
            r = ZCL_ERR(-1, "PQ_RELEASE_INVALID: signature, publisher pin or release binding failed");
    }
    free(wire);
    if (!r.ok && rule && rule_cap)
        (void)snprintf(rule, rule_cap, "pq-release-invalid");
    return r;
}

struct zcl_result package_lifecycle_pq_release_sign(
    const char *datadir, const uint8_t root[32], const uint8_t publisher_pin[48],
    uint8_t *wire, size_t wire_cap, size_t *wire_len)
{
    if (!root || !publisher_pin || !wire || !wire_len)
        return ZCL_ERR(-1, "PQ_RELEASE_INVALID: root and sidecar output are required");
    *wire_len = 0;
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));
    struct vcs_package_release_pq claim = {0};
    struct zcl_result r = pkgl_pq_release_claim(&ctx, root, &claim);
    if (r.ok && memcmp(publisher_pin, claim.publisher_pk, 48))
        r = ZCL_ERR(-1, "PQ_POLICY_CHANGED: publisher pin changed since plan");
    uint8_t sk[96] = {0};
    if (r.ok) r = pkgl_pq_secret(&ctx, "pq/publisher.sk", sk);
    int64_t now = platform_time_wall_unix();
    claim.released_at = now > 0 ? (uint64_t)now : 0;
    if (r.ok && !vcs_package_release_pq_sign(&claim, sk, sizeof(sk), wire, wire_cap, wire_len))
        r = ZCL_ERR(-1, "PQ_SIGNING_FAILED: SLH-DSA signer or configured key refused");
    memory_cleanse(sk, sizeof(sk));
    pkgl_ctx_close(&ctx);
    return r;
}

static struct zcl_result pkgl_pq_publish(const char *path,
    const uint8_t *wire, size_t n)
{
    uint8_t random[16]; char hex[33], staged[PKGL_PATH_MAX];
    if (!rng_fill(random, sizeof(random))) return ZCL_ERR(-1, "PQ_WRITE_FAILED: temporary name unavailable");
    zcl_hex_encode(random, sizeof(random), hex);
    int len = snprintf(staged, sizeof(staged), "%s.%s.tmp", path, hex);
    if (len <= 0 || (size_t)len >= sizeof(staged)) return ZCL_ERR(-1, "PQ_WRITE_FAILED: path exceeds bounds");
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool created = platform_private_file_create(staged, &file), exists = false;
    bool ok = created && platform_private_file_write_at(&file, wire, n, 0) &&
        platform_private_file_flush(&file) &&
        platform_private_file_publish_no_clobber(&file, staged, path, &exists);
    if (created && (!ok || exists)) {
        bool retired = platform_private_file_retire(&file, staged);
        if (!retired) ok = false;
    }
    platform_private_file_close(&file);
    if (!ok) return ZCL_ERR(-1, "PQ_WRITE_FAILED: signed reproduction could not be published");
    return ZCL_OK;
}

static struct zcl_result pkgl_pq_sign_reproduction(const struct pkgl_ctx *ctx,
    const struct vcs_package_build_receipt *receipt, const char *name,
    const uint8_t reproducer[48], const uint8_t builder[48], const char *path)
{
    struct vcs_package_reproduce_pq claim = {0};
    if (strlen(name) >= sizeof(claim.package_name))
        return ZCL_ERR(-1, "PQ_REPRO_UNSUPPORTED: package name exceeds PQ bounds");
    memcpy(claim.source_root, receipt->package_root, 32);
    memcpy(claim.recipe_root, receipt->recipe_root, 32);
    memcpy(claim.artifact_sha3, receipt->outputs[0].sha3, 32);
    memcpy(claim.reproducer_pk, reproducer, 48);
    memcpy(claim.builder_pk, builder, 48);
    claim.artifact_bytes = receipt->outputs[0].bytes;
    int64_t now = platform_time_wall_unix();
    claim.reproduced_at_unix = now > 0 ? (uint64_t)now : 0;
    (void)snprintf(claim.package_name, sizeof(claim.package_name), "%s", name);
#if defined(__x86_64__) && defined(__linux__)
    (void)snprintf(claim.target_triple, sizeof(claim.target_triple), "x86_64-linux-gnu");
#elif defined(__aarch64__) && defined(__linux__)
    (void)snprintf(claim.target_triple, sizeof(claim.target_triple), "aarch64-linux-gnu");
#elif defined(__aarch64__) && defined(__APPLE__)
    (void)snprintf(claim.target_triple, sizeof(claim.target_triple), "aarch64-apple-darwin");
#elif defined(__x86_64__) && defined(__APPLE__)
    (void)snprintf(claim.target_triple, sizeof(claim.target_triple), "x86_64-apple-darwin");
#else
    return ZCL_ERR(-1, "PQ_REPRO_UNSUPPORTED: native target is not supported");
#endif
    uint8_t sk[96] = {0}, wire[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN];
    size_t n = 0;
    struct zcl_result r = pkgl_pq_secret(ctx, "pq/reproducer.sk", sk);
    if (r.ok && vcs_package_reproduce_pq_sign(&claim, sk, sizeof(sk), wire,
        sizeof(wire), &n) != VCS_PACKAGE_REPRODUCE_PQ_OK)
        r = ZCL_ERR(-1, "PQ_REPRO_SIGNING_FAILED: SLH-DSA signer or independent key refused");
    memory_cleanse(sk, sizeof(sk));
    if (r.ok) r = pkgl_pq_publish(path, wire, n);
    return r;
}

/* A supplied remote claim is checked against the local rebuild. The
 * owner's reproduce-sign marker instead explicitly enables signing this
 * local rebuild with the independently pinned reproducer identity. Key
 * inequality is enforced by the codec; it proves no host independence.
 * The codec names one artifact; multiple outputs fail closed. */
static struct zcl_result pkgl_pq_reproduction(const struct pkgl_ctx *ctx,
    const struct vcs_package_build_receipt *receipt, const char *name, bool allow_sign)
{
    bool required = false;
    ZCL_CHECK(pkgl_pq_required(ctx, &required));
    char hex[65], relative[112], path[PKGL_PATH_MAX];
    zcl_hex_encode(receipt->package_root, 32, hex);
    (void)snprintf(relative, sizeof(relative), "pq/reproductions/%s.pq", hex);
    ZCL_CHECK(pkgl_join(ctx, relative, path, sizeof(path)));
    bool present = false;
    ZCL_CHECK(pkgl_exists(path, &present));
    char marker[PKGL_PATH_MAX];
    bool sign_local = false;
    ZCL_CHECK(pkgl_join(ctx, "pq/reproduce-sign", marker, sizeof(marker)));
    ZCL_CHECK(pkgl_exists(marker, &sign_local));
    if (!required && !present && !sign_local) return ZCL_OK;
    if (receipt->output_count != 1)
        return ZCL_ERR(-1, "PQ_REPRO_UNSUPPORTED: exactly one artifact is required");
    uint8_t pin[48], builder[48];
    ZCL_CHECK(pkgl_pq_read(ctx, "pq/reproducer.pk", pin, sizeof(pin)));
    ZCL_CHECK(pkgl_pq_read(ctx, "pq/builder.pk", builder, sizeof(builder)));
    if (allow_sign && sign_local && !present)
        ZCL_CHECK(pkgl_pq_sign_reproduction(ctx, receipt, name, pin, builder, path));
    uint8_t *wire = NULL;
    size_t n = 0;
    ZCL_CHECK(pkgl_read_file(path, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN, &wire, &n));
    struct vcs_package_reproduce_pq claim;
    bool verified = vcs_package_reproduce_pq_verify(wire, n, pin, sizeof(pin), &claim) == VCS_PACKAGE_REPRODUCE_PQ_OK;
    free(wire);
    if (!verified || memcmp(claim.builder_pk, builder, sizeof(builder)) ||
        !vcs_package_reproduce_pq_matches_repro(&claim, receipt->package_root,
            receipt->recipe_root, receipt->outputs[0].sha3) ||
        claim.artifact_bytes != receipt->outputs[0].bytes || strcmp(claim.package_name, name))
        return ZCL_ERR(-1, "PQ_REPRO_INVALID: independent pins, signature or rebuilt artifact binding failed");
    return ZCL_OK;
}

struct zcl_result pkgl_verify_pq_reproduction(const struct pkgl_ctx *ctx,
    const struct vcs_package_build_receipt *receipt, const char *name)
{
    return pkgl_pq_reproduction(ctx, receipt, name, true);
}

static struct zcl_result pkgl_pq_probe(const char *datadir,
    const uint8_t root[32], bool reproduction, bool *active)
{
    if (!datadir) return ZCL_ERR(-1, "PQ_POLICY_INVALID: datadir is required");
    struct pkgl_ctx ctx = {0};
    int n = snprintf(ctx.zcode_dir, sizeof(ctx.zcode_dir), "%s/zcode", datadir);
    if (n <= 0 || (size_t)n >= sizeof(ctx.zcode_dir))
        return ZCL_ERR(-1, "PQ_POLICY_INVALID: datadir path exceeds bounds");
    bool required = false, present = false, sign_local = false;
    ZCL_CHECK(pkgl_pq_required(&ctx, &required));
    char hex[65], relative[112], path[PKGL_PATH_MAX];
    zcl_hex_encode(root, 32, hex);
    (void)snprintf(relative, sizeof(relative), "%s/%s.pq",
        reproduction ? "pq/reproductions" : "releases", hex);
    ZCL_CHECK(pkgl_join(&ctx, relative, path, sizeof(path)));
    ZCL_CHECK(pkgl_exists(path, &present));
    if (reproduction) {
        ZCL_CHECK(pkgl_join(&ctx, "pq/reproduce-sign", path, sizeof(path)));
        ZCL_CHECK(pkgl_exists(path, &sign_local));
    }
    *active = required || present || sign_local;
    return ZCL_OK;
}

struct zcl_result package_lifecycle_pq_release_check(
    const char *datadir, const uint8_t root[32])
{
    if (!root) return ZCL_ERR(-1, "PQ_RELEASE_INVALID: root is required");
    bool active = false;
    ZCL_CHECK(pkgl_pq_probe(datadir, root, false, &active));
    if (!active) return ZCL_OK;
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));
    char rule[64];
    struct zcl_result r = pkgl_verify_pq_release(&ctx, root, rule, sizeof(rule));
    pkgl_ctx_close(&ctx);
    return r;
}

struct zcl_result package_lifecycle_pq_reproduction_check(
    const char *datadir, const uint8_t root[32], const uint8_t *reference_id)
{
    if (!root) return ZCL_ERR(-1, "PQ_REPRO_INVALID: root is required");
    bool active = false;
    ZCL_CHECK(pkgl_pq_probe(datadir, root, true, &active));
    if (!active) return ZCL_OK;
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));
    const struct vcs_package_release *release = pkgl_release_for_root(&ctx, root);
    struct vcs_package_build_receipt receipt = {0};
    memcpy(receipt.package_root, root, 32);
    struct zcl_result r = release ? ZCL_OK :
        ZCL_ERR(-1, "PQ_REPRO_INVALID: no matching release");
    if (r.ok && reference_id) {
        r = package_lifecycle_receipt_read(datadir, reference_id, &receipt);
        if (r.ok && (!vcs_package_build_installable(&receipt) ||
            memcmp(receipt.package_root, root, 32) ||
            memcmp(receipt.recipe_root, release->recipe_root, 32)))
            r = ZCL_ERR(-1, "PQ_REPRO_INVALID: reference receipt does not match the release");
    }
    if (r.ok) r = pkgl_pq_reproduction(&ctx, &receipt, release->name, false);
    if (!r.ok && !reference_id)
        r = ZCL_ERR(-1, "PQ_REPRO_REFERENCE_UNAVAILABLE: a PQ claim requires an identified build receipt");
    pkgl_ctx_close(&ctx);
    return r;
}

static struct zcl_result pkgl_plan_path(const struct pkgl_ctx *ctx,
                                        const uint8_t plan_id[32], char *out,
                                        size_t cap)
{
    char hex[65];
    zcl_hex_encode(plan_id, 32, hex);
    char rel[96];
    (void)snprintf(rel, sizeof(rel), "addplans/%s", hex);
#ifndef _WIN32
    char parent[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_join(ctx, "addplans", parent, sizeof(parent)));
    struct stat st;
    if (lstat(parent, &st) == 0) {
        if (!S_ISDIR(st.st_mode))
            return ZCL_ERR(-1, "plan parent is not a real directory; "
                               "inspect the substituted path and restore "
                               "the local addplans directory: %s", parent);
    } else if (errno != ENOENT) {
        return ZCL_ERR(-1, "inspect plan parent %s: %s", parent,
                       strerror(errno));
    }
#endif
    return pkgl_join(ctx, rel, out, cap);
}

struct zcl_result package_lifecycle_receipt_read(
    const char *datadir, const uint8_t receipt_id[32],
    struct vcs_package_build_receipt *out)
{
    if (!receipt_id || !out)
        return ZCL_ERR(-1, "receipt id and output are required");
    memset(out, 0, sizeof(*out));
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open_paths(&ctx, datadir));
    char id_hex[65], relative[96], path[PKGL_PATH_MAX];
    zcl_hex_encode(receipt_id, 32, id_hex);
    (void)snprintf(relative, sizeof(relative), "receipts/%s", id_hex);
    struct zcl_result result = pkgl_join(&ctx, relative, path, sizeof(path));
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (result.ok)
        result = pkgl_read_file(path, VCS_PACKAGE_BUILD_MAX_WIRE_BYTES,
                                &wire, &wire_len);
    if (result.ok) {
        enum vcs_package_build_error parsed =
            vcs_package_build_parse(wire, wire_len, out);
        if (parsed != VCS_PACKAGE_BUILD_OK)
            result = ZCL_ERR(-1, "filed receipt: %s",
                             vcs_package_build_error_string(parsed));
    }
    uint8_t rederived[32];
    if (result.ok &&
        (vcs_package_build_id(out, rederived) != VCS_PACKAGE_BUILD_OK ||
         memcmp(rederived, receipt_id, 32) != 0))
        result = ZCL_ERR(-1, "filed receipt does not hash to its exact id");
    free(wire);
    pkgl_ctx_close(&ctx);
    if (!result.ok) memset(out, 0, sizeof(*out));
    return result;
}

/* ── plan ───────────────────────────────────────────────────────────── */

// long-function-ok:one-plan-derivation — resolving the target, locking the
// DAG, surveying every node and stamping the expiry are one derivation; a
// caller must never be able to obtain a plan whose steps were surveyed
// against a different lock than the one it commits to.
static void pkgl_plan_installed(const struct pkgl_ctx *ctx,
                               struct vcs_package_plan_step *step,
                               struct package_lifecycle_plan_report *out)
{
    struct package_lifecycle_step inspected = {0};
    bool installed = false;
    struct zcl_result result = pkgl_installed_inspect_ctx(
        ctx, step->root, &inspected, &installed, NULL, NULL, 0);
    if (result.ok && installed && inspected.receipt_reused) {
        step->state = VCS_PACKAGE_LIFECYCLE_INSTALLED;
        return;
    }
    step->installed = false;
    step->state = VCS_PACKAGE_LIFECYCLE_DISCOVERED;
    out->ready = false;
    if (!out->rule[0])
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "installed-receipt-invalid",
                  result.ok ? "installed evidence does not match the current dependency lock; inspect and reinstall the exact root"
                            : result.message);
}

static struct zcl_result pkgl_plan_bind_lock(
    struct pkgl_ctx *ctx, const char *name_or_root, int64_t now_unix,
    struct vcs_package_lock *lock, struct package_lifecycle_plan_report *out)
{
    uint8_t target[32];
    struct zcl_result r = pkgl_resolve_target(ctx, name_or_root, target);
    if (!r.ok) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "target-unresolved", r.message);
        pkgl_ctx_close(ctx);
        return r;
    }

    uint8_t lock_root[32];
    r = pkgl_lock_for(ctx, target, lock, lock_root);
    if (!r.ok) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "dependency-lock", r.message);
        pkgl_ctx_close(ctx);
        return r;
    }

    memcpy(out->plan.target_root, target, 32);
    memcpy(out->plan.lock_root, lock_root, 32);
    out->plan.created_unix = now_unix;
    out->plan.expires_unix = now_unix + VCS_PACKAGE_PLAN_TTL_SECONDS;
    out->plan.step_count = lock->count;
    out->ready = true;
    return ZCL_OK;
}

static struct zcl_result pkgl_plan_fill_step(
    const struct pkgl_ctx *ctx, const struct vcs_package_lock_node *n,
    struct vcs_package_plan_step *s)
{
    memcpy(s->root, n->root, 32);
    (void)snprintf(s->name, sizeof(s->name), "%s", n->name);
    (void)snprintf(s->semver, sizeof(s->semver), "%s", n->semver);
    s->depth = n->depth;
    const struct vcs_package_release *rel = pkgl_release_for_root(ctx, n->root);
    if (rel)
        (void)snprintf(s->license, sizeof(s->license), "%s", rel->license);

    char installed[PKGL_PATH_MAX];
    struct zcl_result r =
        pkgl_installed_dir(ctx, n->root, installed, sizeof(installed));
    if (r.ok)
        r = pkgl_exists(installed, &s->installed);
    if (r.ok)
        r = pkgl_survey_package(ctx, n->root, &s->complete, &s->total_bytes,
                                &s->total_chunks);
    return r;
}

static void pkgl_plan_classify_step(const struct pkgl_ctx *ctx,
                                    const struct vcs_package_lock_node *n,
                                    struct vcs_package_plan_step *s,
                                    struct package_lifecycle_plan_report *out)
{
    if (s->installed) {
        pkgl_plan_installed(ctx, s, out);
    } else if (!s->complete) {
        /* Honest phase boundary: this layer does not fetch. */
        s->state = VCS_PACKAGE_LIFECYCLE_FETCHING;
        out->ready = false;
        if (!out->rule[0])
            pkgl_note(out->rule, sizeof(out->rule), out->detail,
                      sizeof(out->detail), "package-incomplete", s->name);
    } else {
        char vrule[PACKAGE_LIFECYCLE_RULE_MAX + 1u];
        struct zcl_result vr =
            pkgl_verify_package(ctx, n->root, vrule, sizeof(vrule));
        if (vr.ok) {
            s->state = VCS_PACKAGE_LIFECYCLE_VERIFIED;
        } else {
            s->state = VCS_PACKAGE_LIFECYCLE_DISCOVERED;
            out->ready = false;
            if (!out->rule[0])
                pkgl_note(out->rule, sizeof(out->rule), out->detail,
                          sizeof(out->detail),
                          vrule[0] ? vrule : "verify-failed", vr.message);
        }
    }
}

static struct zcl_result pkgl_plan_survey_steps(
    struct pkgl_ctx *ctx, const struct vcs_package_lock *lock,
    struct package_lifecycle_plan_report *out)
{
    for (size_t i = 0; i < lock->count; i++) {
        const struct vcs_package_lock_node *n = &lock->nodes[i];
        struct vcs_package_plan_step *s = &out->plan.steps[i];
        struct zcl_result r = pkgl_plan_fill_step(ctx, n, s);
        if (!r.ok) {
            pkgl_note(out->rule, sizeof(out->rule), out->detail,
                      sizeof(out->detail), "survey-failed", r.message);
            pkgl_ctx_close(ctx);
            return r;
        }
        pkgl_plan_classify_step(ctx, n, s, out);
    }
    return ZCL_OK;
}

static struct zcl_result pkgl_plan_validate_write(
    struct pkgl_ctx *ctx, struct package_lifecycle_plan_report *out)
{
    enum vcs_package_install_error perr = vcs_package_plan_validate(&out->plan);
    if (perr == VCS_PACKAGE_INSTALL_OK)
        perr = vcs_package_plan_id(&out->plan, out->plan_id);
    if (perr != VCS_PACKAGE_INSTALL_OK) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "plan-invalid",
                  vcs_package_install_error_string(perr));
        pkgl_ctx_close(ctx);
        return ZCL_ERR(-1, "plan rejected: %s",
                       vcs_package_install_error_string(perr));
    }

    uint8_t *wire = NULL;
    size_t wire_len = 0;
    perr = vcs_package_plan_serialize(&out->plan, &wire, &wire_len);
    if (perr != VCS_PACKAGE_INSTALL_OK) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "plan-encode",
                  vcs_package_install_error_string(perr));
        pkgl_ctx_close(ctx);
        return ZCL_ERR(-1, "cannot encode the plan: %s",
                       vcs_package_install_error_string(perr));
    }
    char path[PKGL_PATH_MAX];
    struct zcl_result r = pkgl_plan_path(ctx, out->plan_id, path, sizeof(path));
    if (r.ok) {
        char dir[PKGL_PATH_MAX];
        r = pkgl_join(ctx, "addplans", dir, sizeof(dir));
        if (r.ok)
            r = pkgl_mkdir_p(dir);
        if (r.ok)
            r = pkgl_write_atomic(path, wire, wire_len);
    }
    free(wire);
    pkgl_ctx_close(ctx);
    if (!r.ok) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "plan-write", r.message);
        return r;
    }
    return ZCL_OK;
}

struct zcl_result package_lifecycle_plan(
    const char *datadir, const char *name_or_root, int64_t now_unix,
    struct package_lifecycle_plan_report *out)
{
    if (!out)
        return ZCL_ERR(-1, "null plan report");
    memset(out, 0, sizeof(*out));
    vcs_package_plan_init(&out->plan);

    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));

    struct vcs_package_lock lock;
    struct zcl_result r = pkgl_plan_bind_lock(&ctx, name_or_root, now_unix,
                                              &lock, out);
    if (!r.ok)
        return r;
    r = pkgl_plan_survey_steps(&ctx, &lock, out);
    if (!r.ok)
        return r;
    return pkgl_plan_validate_write(&ctx, out);
}

/* ── commit ─────────────────────────────────────────────────────────── */

/* Load the plan named by `plan_id`, refusing an edited file (the id is a
 * commitment to every field, so an edit renames it) and an expired one. */
static struct zcl_result pkgl_load_plan(const struct pkgl_ctx *ctx,
                                        const uint8_t plan_id[32],
                                        int64_t now_unix,
                                        struct vcs_package_plan *out,
                                        char *rule, size_t rule_cap)
{
    char path[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_plan_path(ctx, plan_id, path, sizeof(path)));
    bool present = false;
    ZCL_CHECK(pkgl_exists(path, &present));
    if (!present) {
        (void)snprintf(rule, rule_cap, "plan-unknown");
        return ZCL_ERR(-1, "no such plan — run 'zcode package add plan' "
                           "first, or the plan was already pruned");
    }
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    ZCL_CHECK(pkgl_read_file(path, VCS_PACKAGE_PLAN_MAX_WIRE_BYTES, &wire,
                             &wire_len));
    enum vcs_package_install_error err =
        vcs_package_plan_parse(wire, wire_len, out);
    free(wire);
    if (err != VCS_PACKAGE_INSTALL_OK) {
        (void)snprintf(rule, rule_cap, "plan-invalid");
        return ZCL_ERR(-1, "stored plan: %s",
                       vcs_package_install_error_string(err));
    }
    uint8_t recomputed[32];
    if (vcs_package_plan_id(out, recomputed) != VCS_PACKAGE_INSTALL_OK ||
        memcmp(recomputed, plan_id, 32) != 0) {
        (void)snprintf(rule, rule_cap, "plan-tampered");
        return ZCL_ERR(-1, "the stored plan does not hash to its own id");
    }
    if (vcs_package_plan_expired(out, now_unix)) {
        (void)snprintf(rule, rule_cap, "plan-expired");
        return ZCL_ERR(-1,
                       "this plan expired at %lld (now %lld) — a plan is a "
                       "proposal, not a standing authorization; re-plan",
                       (long long)out->expires_unix, (long long)now_unix);
    }
    return ZCL_OK;
}

/* Collect the direct dependency roots of one node, all of which the commit
 * loop has already installed (build order guarantees it). */
static struct zcl_result pkgl_direct_deps(const struct pkgl_ctx *ctx,
                                          const uint8_t root[32],
                                          uint8_t (*out)[32],
                                          size_t *count_out)
{
    struct vcs_package_deps deps;
    ZCL_CHECK(pkgl_load_declared_deps(ctx, root, &deps));
    if (deps.count > VCS_PACKAGE_BUILD_MAX_DEPS)
        return ZCL_ERR(-1, "%zu direct dependencies exceeds the bound",
                       deps.count);
    for (size_t i = 0; i < deps.count; i++)
        memcpy(out[i], deps.items[i].root, 32);
    *count_out = deps.count;
    return ZCL_OK;
}

static struct zcl_result pkgl_declared_evidence(
    const char *datadir, const uint8_t root[32],
    struct vcs_package_build_receipt *receipt, uint8_t receipt_id[32],
    uint8_t lock_root[32], char installed[PKGL_PATH_MAX])
{
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));
    const struct vcs_package_release *release = pkgl_release_for_root(&ctx, root);
    struct zcl_result result = release ? ZCL_OK :
        ZCL_ERR(-1, "no release names the declared output package root");
    struct vcs_package_lock lock;
    uint8_t deps[VCS_PACKAGE_BUILD_MAX_DEPS][32];
    size_t count = 0;
    if (result.ok) result = pkgl_installed_dir(&ctx, root, installed, PKGL_PATH_MAX);
    if (result.ok) result = pkgl_lock_for(&ctx, root, &lock, lock_root);
    if (result.ok) result = pkgl_direct_deps(&ctx, root, deps, &count);
    if (result.ok) result = pkgl_installed_evidence(&ctx, root, release,
        (const uint8_t (*)[32])deps, count, receipt, receipt_id);
    if (result.ok && memcmp(lock_root, receipt->lock_root, 32) != 0)
        result = ZCL_ERR(-1, "declared output receipt names a stale dependency lock");
    pkgl_ctx_close(&ctx);
    return result;
}

static struct zcl_result pkgl_declared_open_inputs(
    const char *datadir, const uint8_t root[32], const char *relative_path,
    struct package_lifecycle_declared_output **out)
{
    if (!datadir || !root || !relative_path || !out || *out)
        return ZCL_ERR(-1, "declared output requires inputs and an empty handle output");
    if (strlen(datadir) >= PKGL_PATH_MAX || !vcs_package_path_valid(relative_path))
        return ZCL_ERR(-1, "declared output datadir or relative path is invalid");
    return ZCL_OK;
}

struct zcl_result package_lifecycle_declared_output_open(
    const char *datadir, const uint8_t root[32], const char *relative_path,
    uint64_t max_artifact_bytes, uint64_t max_verification_bytes,
    struct package_lifecycle_declared_output **out)
{
    ZCL_CHECK(pkgl_declared_open_inputs(datadir, root, relative_path, out));
    struct package_lifecycle_declared_output *handle = zcl_calloc(1, sizeof(*handle), "retained declared output handle");
    if (!handle) return ZCL_ERR(-1, "cannot allocate retained declared output");
    platform_positioned_file_init(&handle->file);
    memcpy(handle->root, root, 32);
    memcpy(handle->datadir, datadir, strlen(datadir) + 1u);
    struct vcs_package_build_receipt *receipt = zcl_calloc(1, sizeof(*receipt), "retained declared output receipt");
    struct zcl_result result = receipt ? ZCL_OK :
        ZCL_ERR(-1, "cannot allocate declared output receipt");
    char installed[PKGL_PATH_MAX];
    if (result.ok) result = pkgl_declared_evidence(handle->datadir, handle->root,
        receipt, handle->receipt_id, handle->lock_root, installed);
    if (result.ok) result = pkgl_declared_open_bytes(handle, receipt, relative_path,
        max_artifact_bytes, max_verification_bytes, installed);
    uint8_t receipt_id[32], lock_root[32];
    if (result.ok) result = pkgl_declared_evidence(handle->datadir, handle->root,
        receipt, receipt_id, lock_root, installed);
    if (result.ok && (memcmp(receipt_id, handle->receipt_id, 32) ||
                      memcmp(lock_root, handle->lock_root, 32)))
        result = ZCL_ERR(-1, "installed output receipt or lock changed during open");
    free(receipt);
    if (!result.ok) { package_lifecycle_declared_output_close(&handle); return result; }
    *out = handle;
    return ZCL_OK;
}

static struct zcl_result pkgl_declared_current(
    const struct package_lifecycle_declared_output *handle)
{
    struct vcs_package_build_receipt *receipt = zcl_calloc(1, sizeof(*receipt), "retained declared output receipt");
    if (!receipt) return ZCL_ERR(-1, "cannot allocate current output evidence");
    uint8_t receipt_id[32], lock_root[32];
    char installed[PKGL_PATH_MAX];
    struct zcl_result result = pkgl_declared_evidence(handle->datadir,
        handle->root, receipt, receipt_id, lock_root, installed);
    free(receipt);
    if (!result.ok) return result;
    if (memcmp(receipt_id, handle->receipt_id, 32) ||
        memcmp(lock_root, handle->lock_root, 32))
        return ZCL_ERR(-1, "retained output installed receipt or lock is no longer current");
    return ZCL_OK;
}

struct zcl_result package_lifecycle_declared_output_read_verified(
    struct package_lifecycle_declared_output *handle, void *buffer,
    size_t capacity, size_t *produced)
{
    if (produced) *produced = 0;
    if (!handle || !produced || (!buffer && handle->bytes) || capacity < handle->bytes)
        return ZCL_ERR(-1, "retained output read requires sufficient capacity");
    ZCL_CHECK(pkgl_declared_current(handle));
    size_t copied = 0;
    ZCL_CHECK(pkgl_declared_copy(handle, buffer, capacity, &copied));
    struct zcl_result result = pkgl_declared_current(handle);
    if (!result.ok) {
        pkgl_declared_copy_clear(buffer, copied);
        return result;
    }
    *produced = copied;
    return ZCL_OK;
}

struct zcl_result package_lifecycle_declared_output_host_executable(
    const struct package_lifecycle_declared_output *handle)
{
    if (!handle) return ZCL_ERR(-1, "host executable requires a retained declared output");
    ZCL_CHECK(pkgl_declared_current(handle));
    return pkgl_declared_host_executable(handle);
}

/* Verify installed state on an already-opened view: release, optional PQ
 * publisher policy, receipt, installed bytes, and optional resolved dir.
 * Commit opens a new view. */
struct zcl_result pkgl_installed_inspect_ctx(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    struct package_lifecycle_step *out, bool *installed_out,
    struct vcs_package_build_receipt *receipt_out,
    char *install_dir_out, size_t install_dir_cap)
{
    const struct vcs_package_release *release =
        pkgl_release_for_root(ctx, root);
    struct zcl_result result = release
        ? ZCL_OK : ZCL_ERR(-1, "no release names the inspected package root");
    if (result.ok)
        result = pkgl_verify_pq_release(ctx, root, out->rule, sizeof(out->rule));
    char installed[PKGL_PATH_MAX];
    bool present = false;
    if (result.ok)
        result = pkgl_installed_dir(ctx, root, installed, sizeof(installed));
    if (result.ok)
        result = pkgl_exists(installed, &present);
    if (result.ok && present) {
        struct vcs_package_lock lock;
        uint8_t lock_root[32];
        result = pkgl_lock_for(ctx, root, &lock, lock_root);
        uint8_t deps[VCS_PACKAGE_BUILD_MAX_DEPS][32];
        size_t dep_count = 0;
        if (result.ok)
            result = pkgl_direct_deps(ctx, root, deps, &dep_count);
        if (result.ok)
            result = pkgl_verify_installed_receipt(
                ctx, root, release, lock_root,
                (const uint8_t (*)[32])deps, dep_count, out, receipt_out);
        if (result.ok && install_dir_out)
            result = pkgl_resolve_install_dir(installed, install_dir_out,
                                              install_dir_cap);
        if (result.ok) {
            memcpy(out->root, root, 32);
            (void)snprintf(out->name, sizeof(out->name), "%s", release->name);
            (void)snprintf(out->semver, sizeof(out->semver), "%s",
                           release->semver);
            out->state = VCS_PACKAGE_LIFECYCLE_INSTALLED;
            out->already_installed = true;
            *installed_out = true;
        }
    }
    return result;
}

struct zcl_result package_lifecycle_installed_inspect(
    const char *datadir, const uint8_t root[32],
    struct package_lifecycle_step *out, bool *installed_out)
{
    if (!datadir || !root || !out || !installed_out)
        return ZCL_ERR(-1, "datadir, root, output and installed flag are required");
    memset(out, 0, sizeof(*out));
    *installed_out = false;
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));
    struct zcl_result result = pkgl_installed_inspect_ctx(
        &ctx, root, out, installed_out, NULL, NULL, 0);
    pkgl_ctx_close(&ctx);
    return result;
}

/* Advance ONE locked step from wherever it is to PINNED. */
static struct zcl_result pkgl_commit_step(const struct pkgl_ctx *ctx,
                                          const struct vcs_package_plan *plan,
                                          size_t index, int64_t now_unix,
                                          struct package_lifecycle_step *step,
                                          uint8_t prev_root[32],
                                          bool *had_previous)
{
    const struct vcs_package_plan_step *ps = &plan->steps[index];
    memcpy(step->root, ps->root, 32);
    (void)snprintf(step->name, sizeof(step->name), "%s", ps->name);
    (void)snprintf(step->semver, sizeof(step->semver), "%s", ps->semver);
    step->depth = ps->depth;
    step->state = VCS_PACKAGE_LIFECYCLE_DISCOVERED;
    struct zcl_result pq = pkgl_verify_pq_release(ctx, ps->root, step->rule, sizeof(step->rule));
    if (!pq.ok) {
        (void)snprintf(step->detail, sizeof(step->detail), "%.191s", pq.message);
        return pq;
    }

    char installed[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_installed_dir(ctx, ps->root, installed, sizeof(installed)));
    ZCL_CHECK(pkgl_exists(installed, &step->already_installed));

    /* A receipt belongs to this package's own exact transitive closure, not
     * to whichever larger application happened to request it. This keeps a
     * dependency's evidence reusable when an unrelated downstream root
     * changes while still binding every dependency byte. */
    struct vcs_package_lock step_lock;
    uint8_t step_lock_root[32];
    struct zcl_result sl =
        pkgl_lock_for(ctx, ps->root, &step_lock, step_lock_root);
    if (!sl.ok) {
        pkgl_note(step->rule, sizeof(step->rule), step->detail,
                  sizeof(step->detail), "step-lock", sl.message);
        return sl;
    }

    if (!step->already_installed) {
        char vrule[PACKAGE_LIFECYCLE_RULE_MAX + 1u];
        struct zcl_result vr =
            pkgl_verify_package(ctx, ps->root, vrule, sizeof(vrule));
        if (!vr.ok) {
            pkgl_note(step->rule, sizeof(step->rule), step->detail,
                      sizeof(step->detail), vrule[0] ? vrule : "verify-failed",
                      vr.message);
            return vr;
        }
        step->state = VCS_PACKAGE_LIFECYCLE_VERIFIED;

        const struct vcs_package_release *rel =
            pkgl_release_for_root(ctx, ps->root);
        if (!rel) {
            pkgl_note(step->rule, sizeof(step->rule), step->detail,
                      sizeof(step->detail), "release-missing", ps->name);
            return ZCL_ERR(-1, "no release envelope for %s", ps->name);
        }
        uint8_t deps[VCS_PACKAGE_BUILD_MAX_DEPS][32];
        size_t dep_count = 0;
        struct zcl_result dr =
            pkgl_direct_deps(ctx, ps->root, deps, &dep_count);
        if (!dr.ok) {
            pkgl_note(step->rule, sizeof(step->rule), step->detail,
                      sizeof(step->detail), "dependency-read", dr.message);
            return dr;
        }
        ZCL_CHECK(pkgl_build_and_install(ctx, ps->root, rel, step_lock_root,
                                         (const uint8_t (*)[32])deps,
                                         dep_count, step));
    } else {
        const struct vcs_package_release *rel =
            pkgl_release_for_root(ctx, ps->root);
        if (!rel) {
            pkgl_note(step->rule, sizeof(step->rule), step->detail,
                      sizeof(step->detail), "release-missing", ps->name);
            return ZCL_ERR(-1, "no release envelope for %s", ps->name);
        }
        uint8_t deps[VCS_PACKAGE_BUILD_MAX_DEPS][32];
        size_t dep_count = 0;
        struct zcl_result dr =
            pkgl_direct_deps(ctx, ps->root, deps, &dep_count);
        if (!dr.ok) {
            pkgl_note(step->rule, sizeof(step->rule), step->detail,
                      sizeof(step->detail), "dependency-read", dr.message);
            return dr;
        }
        struct zcl_result er = pkgl_verify_installed_receipt(
            ctx, ps->root, rel, step_lock_root,
            (const uint8_t (*)[32])deps, dep_count, step, NULL);
        if (!er.ok) {
            pkgl_note(step->rule, sizeof(step->rule), step->detail,
                      sizeof(step->detail), "installed-receipt-invalid",
                      er.message);
            return er;
        }
        step->state = VCS_PACKAGE_LIFECYCLE_INSTALLED;
    }

    struct zcl_result ar = pkgl_activate(ctx, ps->name, ps->root, now_unix,
                                         prev_root, had_previous);
    if (!ar.ok) {
        pkgl_note(step->rule, sizeof(step->rule), step->detail,
                  sizeof(step->detail), "activate-failed", ar.message);
        return ar;
    }

    /* Pinning is what makes the package seedable to other peers. A refusal
     * (a full pins pool, an untracked root) is reported on the step and does
     * not undo a correct install. */
    struct zcl_result pr = pkgl_pin(ctx, ps->root);
    if (!pr.ok)
        pkgl_note(step->rule, sizeof(step->rule), step->detail,
                  sizeof(step->detail), "pin-refused", pr.message);
    else
        step->state = VCS_PACKAGE_LIFECYCLE_PINNED;
    return ZCL_OK;
}

struct zcl_result package_lifecycle_commit(
    const char *datadir, const uint8_t plan_id[32], int64_t now_unix,
    struct package_lifecycle_commit_report *out)
{
    if (!out || !plan_id)
        return ZCL_ERR(-1, "null commit report");
    memset(out, 0, sizeof(*out));
    memcpy(out->plan_id, plan_id, 32);

    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));

    struct vcs_package_plan plan;
    struct zcl_result r = pkgl_load_plan(&ctx, plan_id, now_unix, &plan,
                                         out->rule, sizeof(out->rule));
    if (!r.ok) {
        (void)zcl_text_fit(out->detail, sizeof(out->detail), r.message,
                           PKGL_LOG, "commit.detail");
        pkgl_ctx_close(&ctx);
        return r;
    }

    /* The plan is a proposal about a store that may have changed under it.
     * Re-derive the lock now and require it to be the same one. */
    struct vcs_package_lock lock;
    uint8_t lock_root[32];
    r = pkgl_lock_for(&ctx, plan.target_root, &lock, lock_root);
    if (!r.ok) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "dependency-lock", r.message);
        pkgl_ctx_close(&ctx);
        return r;
    }
    if (memcmp(lock_root, plan.lock_root, 32) != 0 ||
        lock.count != plan.step_count) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "lock-changed",
                  "the dependency lock changed since this plan was made");
        pkgl_ctx_close(&ctx);
        return ZCL_ERR(-1, "the dependency lock changed since this plan was "
                           "made — re-plan before committing");
    }

    out->step_count = plan.step_count;
    for (size_t i = 0; i < plan.step_count; i++) {
        uint8_t prev[32];
        bool had_prev = false;
        r = pkgl_commit_step(&ctx, &plan, i, now_unix, &out->steps[i], prev,
                             &had_prev);
        if (!r.ok) {
            (void)zcl_text_fit(out->rule, sizeof(out->rule),
                               out->steps[i].rule, PKGL_LOG, "commit.rule");
            (void)zcl_text_fit(out->detail, sizeof(out->detail),
                               out->steps[i].detail, PKGL_LOG,
                               "commit.detail");
            pkgl_ctx_close(&ctx);
            return r;
        }
        if (i + 1u == plan.step_count) {
            out->installed = true;
            memcpy(out->active_root, plan.steps[i].root, 32);
            out->had_previous = had_prev;
            if (had_prev)
                memcpy(out->previous_root, prev, 32);
        }
    }
    pkgl_ctx_close(&ctx);
    return ZCL_OK;
}

/* ── rollback + read ────────────────────────────────────────────────── */

/* Consider one "<publisher>/<package>" generation log as a candidate for
 * "the package whose active version changed most recently". */
static struct zcl_result pkgl_last_consider(
    const struct pkgl_ctx *ctx, const char *name, char *best_name, size_t cap,
    int64_t *best_unix, bool *found)
{
    struct vcs_package_generations gens = {0};
    struct zcl_result r = pkgl_generations_load(ctx, name, &gens);
    if (!r.ok)
        return ZCL_ERR(-1, "read generation log for %s: %s", name,
                       r.message);
    if (gens.count == 0)
        return ZCL_OK;
    int64_t when = gens.items[gens.count - 1u].activated_unix;
    /* Ties resolve to the lexicographically smaller name so two packages
     * activated in the same second still give one deterministic answer. */
    if (*found && (when < *best_unix ||
                   (when == *best_unix && strcmp(name, best_name) >= 0)))
        return ZCL_OK;
    (void)snprintf(best_name, cap, "%s", name);
    *best_unix = when;
    *found = true;
    return ZCL_OK;
}

static struct zcl_result pkgl_last_scan_publisher(
    const struct pkgl_ctx *ctx, const char *root, const char *publisher,
    char *best_name, size_t cap, int64_t *best_unix, bool *found)
{
    char pubdir[PKGL_PATH_MAX];
    int n = snprintf(pubdir, sizeof(pubdir), "%s/%s", root, publisher);
    if (n <= 0 || (size_t)n >= sizeof(pubdir))
        return ZCL_ERR(-1, "generation publisher path too long under %s",
                       root);
    DIR *pkgs = opendir(pubdir);
    if (!pkgs)
        return ZCL_ERR(-1, "opendir %s: %s", pubdir, strerror(errno));
    struct zcl_result res = ZCL_OK;
    for (;;) {
        errno = 0;
        struct dirent *pkg = readdir(pkgs);
        if (!pkg) {
            if (errno != 0)
                res = ZCL_ERR(-1, "readdir %s: %s", pubdir,
                              strerror(errno));
            break;
        }
        if (pkg->d_name[0] == '.' ||
            strlen(pkg->d_name) > VCS_PACKAGE_RELEASE_NAME_HALF_MAX)
            continue;
        char name[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
        n = snprintf(name, sizeof(name), "%s/%s", publisher, pkg->d_name);
        if (n <= 0 || (size_t)n >= sizeof(name)) {
            res = ZCL_ERR(-1, "generation package name too long under %s",
                          pubdir);
            break;
        }
        res = pkgl_last_consider(ctx, name, best_name, cap, best_unix, found);
        if (!res.ok)
            break;
    }
    if (closedir(pkgs) != 0 && res.ok)
        res = ZCL_ERR(-1, "closedir %s: %s", pubdir, strerror(errno));
    return res;
}

/* Name the package whose newest generation was activated last — the "what I
 * just changed" answer that lets a user go back without knowing an
 * identifier. This reads ONLY the local generation logs: no network, no
 * build, no release index, and nothing from the package's own bytes. That
 * is deliberate — it must answer even when the version just activated is
 * broken, because that is precisely when it is asked. */
static struct zcl_result pkgl_last_activated(const struct pkgl_ctx *ctx,
                                             char *name_out, size_t cap,
                                             bool *present_out)
{
    *present_out = false;
    name_out[0] = '\0';
    char root[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_join(ctx, "generations", root, sizeof(root)));
    DIR *pubs = opendir(root);
    if (!pubs)
        return errno == ENOENT ? ZCL_OK
                               : ZCL_ERR(-1, "opendir %s: %s", root,
                                         strerror(errno));
    int64_t best_unix = 0;
    struct zcl_result res = ZCL_OK;
    for (;;) {
        errno = 0;
        struct dirent *pub = readdir(pubs);
        if (!pub) {
            if (errno != 0)
                res = ZCL_ERR(-1, "readdir %s: %s", root, strerror(errno));
            break;
        }
        /* Only entries that could be a legal publisher half are considered;
         * a directory that cannot be part of a package name is not one. */
        if (pub->d_name[0] == '.' ||
            strlen(pub->d_name) > VCS_PACKAGE_RELEASE_NAME_HALF_MAX)
            continue;
        res = pkgl_last_scan_publisher(ctx, root, pub->d_name, name_out, cap,
                                       &best_unix, present_out);
        if (!res.ok)
            break;
    }
    if (closedir(pubs) != 0 && res.ok)
        res = ZCL_ERR(-1, "closedir %s: %s", root, strerror(errno));
    return res;
}

struct zcl_result package_lifecycle_last_activated(
    const char *datadir, char *name_out, size_t name_cap, bool *present_out)
{
    if (!name_out || !name_cap || !present_out)
        return ZCL_ERR(-1, "null argument naming the last activated package");
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));
    struct zcl_result r =
        pkgl_last_activated(&ctx, name_out, name_cap, present_out);
    pkgl_ctx_close(&ctx);
    return r;
}

static struct zcl_result pkgl_rollback_target_verify(
    const char *datadir, const char *name, const uint8_t root[32])
{
    struct package_lifecycle_step inspected;
    bool installed = false;
    struct zcl_result r = package_lifecycle_installed_inspect(
        datadir, root, &inspected, &installed);
    if (!r.ok)
        return ZCL_ERR(-1, "rollback target for %s is invalid; quarantine "
                           "the damaged install, reinstall the exact root, "
                           "and retry rollback: %s", name, r.message);
    if (!installed)
        return ZCL_ERR(-1, "rollback target for %s is not installed; "
                           "reinstall the exact root and retry rollback", name);
    return ZCL_OK;
}

struct zcl_result package_lifecycle_rollback(
    const char *datadir, const char *name, int64_t now_unix,
    struct package_lifecycle_rollback_report *out)
{
    if (!out)
        return ZCL_ERR(-1, "null rollback report");
    memset(out, 0, sizeof(*out));

    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));

    /* No name means "go back one step" — the package whose active version
     * changed most recently. */
    if (!name || !name[0]) {
        bool present = false;
        struct zcl_result lr = pkgl_last_activated(&ctx, out->name,
                                                   sizeof(out->name),
                                                   &present);
        if (!lr.ok) {
            pkgl_note(out->rule, sizeof(out->rule), out->detail,
                      sizeof(out->detail), "generations-unreadable",
                      lr.message);
            pkgl_ctx_close(&ctx);
            return lr;
        }
        if (!present) {
            pkgl_note(out->rule, sizeof(out->rule), out->detail,
                      sizeof(out->detail), "nothing-installed",
                      "no package has ever been activated here");
            pkgl_ctx_close(&ctx);
            return ZCL_ERR(-1, "there is nothing to go back from");
        }
        out->selected_by_default = true;
    } else {
        (void)snprintf(out->name, sizeof(out->name), "%s", name);
    }
    name = out->name;

    struct vcs_package_generations gens = {0};
    struct zcl_result r = pkgl_generations_load(&ctx, name, &gens);
    if (!r.ok) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "generations-unreadable", r.message);
        pkgl_ctx_close(&ctx);
        return r;
    }
    out->generation_count = gens.count;
    if (gens.count == 0) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "never-installed", name);
        pkgl_ctx_close(&ctx);
        return ZCL_ERR(-1, "'%s' was never installed here", name);
    }
    memcpy(out->from_root, gens.items[gens.count - 1].root, 32);
    if (!vcs_package_generations_previous(&gens, out->to_root)) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "no-previous-generation",
                  "only one generation of this package was ever active");
        pkgl_ctx_close(&ctx);
        return ZCL_ERR(-1, "nothing to roll back to for '%s'", name);
    }

    r = pkgl_rollback_target_verify(datadir, name, out->to_root);
    if (!r.ok) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "rollback-target-invalid",
                  "quarantine the damaged install, reinstall the exact root, "
                  "and retry rollback");
        pkgl_ctx_close(&ctx);
        return r;
    }

    uint8_t prev[32];
    bool had_prev = false;
    r = pkgl_activate(&ctx, name, out->to_root, now_unix, prev, &had_prev);
    if (!r.ok) {
        pkgl_note(out->rule, sizeof(out->rule), out->detail,
                  sizeof(out->detail), "activate-failed", r.message);
        pkgl_ctx_close(&ctx);
        return r;
    }
    out->generation_count = gens.count + 1u;
    pkgl_ctx_close(&ctx);
    return ZCL_OK;
}

struct zcl_result package_lifecycle_data_dir(const char *datadir,
                                             const char *name, char *out,
                                             size_t cap)
{
    if (!name || !out || cap == 0)
        return ZCL_ERR(-1, "null argument reading a package data directory");
    out[0] = '\0';
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open_paths(&ctx, datadir));
    struct zcl_result r = pkgl_data_dir(&ctx, name, out, cap);
    pkgl_ctx_close(&ctx);
    if (!r.ok)
        out[0] = '\0';
    return r;
}

struct zcl_result pkgl_active_ctx(
    const struct pkgl_ctx *ctx, const char *name, uint8_t out_root[32],
    size_t *generation_count_out, bool *present_out)
{
    if (!ctx || !name || !out_root || !generation_count_out || !present_out)
        return ZCL_ERR(-1, "null argument reading the active package");
    memset(out_root, 0, 32);
    *generation_count_out = 0;
    *present_out = false;

    struct vcs_package_generations gens = {0};
    ZCL_CHECK(pkgl_generations_load(ctx, name, &gens));
    ZCL_CHECK(pkgl_active_pointer_matches(
        ctx, name,
        gens.count ? gens.items[gens.count - 1u].root : NULL,
        gens.count > 0));
    *generation_count_out = gens.count;
    if (gens.count == 0)
        return ZCL_OK;
    memcpy(out_root, gens.items[gens.count - 1].root, 32);
    *present_out = true;
    return ZCL_OK;
}

struct zcl_result package_lifecycle_active(
    const char *datadir, const char *name, uint8_t out_root[32],
    size_t *generation_count_out, bool *present_out)
{
    if (!name || !out_root || !generation_count_out || !present_out)
        return ZCL_ERR(-1, "null argument reading the active package");
    memset(out_root, 0, 32);
    *generation_count_out = 0;
    *present_out = false;

    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open_paths(&ctx, datadir));
    struct zcl_result r = pkgl_active_ctx(&ctx, name, out_root,
                                          generation_count_out, present_out);
    pkgl_ctx_close(&ctx);
    return r;
}
