/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_lifecycle_reproduce — the SECOND-RECEIPT adapter of the ZCODE
 * install lifecycle. Given one ALREADY-INSTALLED package root it re-runs
 * the fixed verifier worker over the exact committed inputs — the source
 * tree re-materialized from the chunk-verified CAS, the canonical recipe
 * wire, and the install receipt's own lock root and dependency set — under
 * the STANDARD build profile. Only when the rebuild receipt is
 * byte-identical on every committed output (vcs_package_reproduce_compare
 * == MATCH) AND hashes to a DISTINCT receipt id is it filed beside the
 * install receipt under <datadir>/zcode/receipts/<receipt-id-hex>. Two
 * distinct receipt ids with byte-identical output sets is the reproduction
 * fact vcs_package_reproduce_scan reports as reproduced=true.
 *
 * The store/emit worker shape the install build uses has no profile input
 * (it is always the quick profile), so the reproduce run feeds the worker
 * the materialized source and recipe explicitly — the same argv shape
 * build_fabric_package_prepare assembles for a standard-profile candidate
 * build. The reference is the receipt that TRAVELS WITH THE INSTALL
 * (installed/<root>/build-report), which install cross-checked
 * byte-for-byte against the filed copy before activating anything.
 *
 * The same boundaries hold as everywhere in this layer: nothing compiles
 * in this process, no package byte is executed here, there is no dlopen,
 * and every refusal is named in the report's rule/detail. */

#include "package_lifecycle_internal.h"

#include "base/hex.h"
#include "base/log_macros.h"
#include "base/result.h"
#include "base/safe_alloc.h"
#include "platform/file_metadata.h"
#include "platform/private_directory.h"
#include "util/spawn.h"
#include "vcs/package_reproduce.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* The standard-profile rebuild gets the same cpu bound the package factory
 * gives its second-receipt run. */
#define PKGL_REPRODUCE_CPU_SECONDS 120u

struct pkgl_reproduce_paths {
    char worker[PKGL_PATH_MAX];
    char work[PKGL_PATH_MAX];
    char src[PKGL_PATH_MAX];
    char emit[PKGL_PATH_MAX];
    char recipe[PKGL_PATH_MAX];
};

static void pkgl_repro_note(struct package_lifecycle_reproduce_report *out,
                            const char *rule, const char *detail)
{
    if (!out)
        return;
    (void)snprintf(out->rule, sizeof(out->rule), "%s", rule);
    (void)snprintf(out->detail, sizeof(out->detail), "%.191s", detail);
}

/* One named refusal, logged with its context: a reproduce that cannot run
 * or cannot match files NOTHING. */
static struct zcl_result pkgl_reproduce_refused(
    struct package_lifecycle_reproduce_report *out, const char *rule,
    struct zcl_result r)
{
    pkgl_repro_note(out, rule, r.message);
    LOG_ERROR(PKGL_LOG, "reproduce refused (%s): %s", rule, r.message);
    return r;
}

static struct zcl_result pkgl_reproduce_paths_init(
    const struct pkgl_ctx *ctx, const uint8_t recipe_root[32],
    struct pkgl_reproduce_paths *p)
{
    p->work[0] = '\0';
    ZCL_CHECK(pkgl_worker_path(p->worker, sizeof(p->worker)));
    char rhex[65], rel[128];
    zcl_hex_encode(recipe_root, 32, rhex);
    (void)snprintf(rel, sizeof(rel), "recipes/%s", rhex);
    return pkgl_join(ctx, rel, p->recipe, sizeof(p->recipe));
}

#if !defined(_WIN32)
static _Atomic uint64_t g_pkgl_repro_seq = 0;

static bool pkgl_reproduce_make_run_dir(
    int parent_fd, const char *parent, char *work, size_t work_cap)
{
    unsigned long pid = (unsigned long)getpid();
    for (unsigned attempt = 0; attempt < 32u; attempt++) {
        uint64_t seq = atomic_fetch_add(&g_pkgl_repro_seq, 1u);
        char leaf[64];
        (void)snprintf(leaf, sizeof(leaf), "repro-%lu-%llu",
                       pid, (unsigned long long)seq);
        if (mkdirat(parent_fd, leaf, 0700) == 0) {
            int n = snprintf(work, work_cap, "%s/%s", parent, leaf);
            uintptr_t child = 0;
            if (n > 0 && (size_t)n < work_cap &&
                platform_private_directory_open_validated(work, &child)) {
                platform_private_directory_close(child);
                return true;
            }
            (void)unlinkat(parent_fd, leaf, AT_REMOVEDIR);
            return false;
        }
        if (errno != EEXIST)
            return false;
    }
    return false;
}
#endif

/* Only a successful exclusive create populates work. Concurrent rebuilds
 * of the same root never share a source, emit directory or cleanup path. */
static struct zcl_result pkgl_reproduce_stage_begin(
    const struct pkgl_ctx *ctx, void *owner, const char **destination)
{
#if defined(_WIN32)
    (void)ctx;
    (void)owner;
    (void)destination;
    return ZCL_ERR(-1, "package materialization is disabled on Windows until "
                       "the sandbox and immutable staging lane qualify");
#else
    struct pkgl_reproduce_paths *p = owner;
    char parent[PKGL_PATH_MAX];
    p->work[0] = '\0';
    ZCL_CHECK(pkgl_join(ctx, "buildwork", parent, sizeof(parent)));
    if (!platform_private_directory_create(parent) && errno != EEXIST)
        return ZCL_ERR(-1, "cannot create buildwork: %s", strerror(errno));
    uintptr_t handle;
    if (!platform_private_directory_open_validated(parent, &handle))
        return ZCL_ERR(-1, "buildwork must be a private directory without links");
    bool made = pkgl_reproduce_make_run_dir((int)handle, parent,
                                            p->work, sizeof(p->work));
    platform_private_directory_close(handle);
    if (!made) {
        p->work[0] = '\0';
        return ZCL_ERR(-1, "cannot create a private reproduction directory under buildwork");
    }
    int n = snprintf(p->src, sizeof(p->src), "%s/src", p->work);
    if (n <= 0 || (size_t)n >= sizeof(p->src))
        return ZCL_ERR(-1, "The rebuild source folder path is too long; use a shorter data folder path and try again.");
    n = snprintf(p->emit, sizeof(p->emit), "%s/emit", p->work);
    if (n <= 0 || (size_t)n >= sizeof(p->emit))
        return ZCL_ERR(-1, "The rebuild output folder path is too long; use a shorter data folder path and try again.");
    *destination = p->src;
    return ZCL_OK;
#endif
}

/* A fast_cache that is NULL or only whitespace IS the cold rebuild: the
 * worker argv must stay byte-for-byte today's, so the flag is dropped
 * rather than passed empty (an empty --fast-cache= makes the worker refuse
 * the whole run). */
static bool pkgl_fast_cache_blank(const char *s)
{
    if (!s)
        return true;
    for (; *s; s++)
        if (*s != ' ' && *s != '\t' && *s != '\n' && *s != '\r')
            return false;
    return true;
}

/* The worker ends a cache-fed run with one stats line,
 *   zbuild-package-fast-cache=v1 hits=N misses=N reused_bytes=N
 *   admission=<token>
 * Parse the FIRST such line into the report. A worker that printed none
 * (a refusal, or a run the cache never applied to) leaves the counters at
 * zero — reported as zero, never silently dropped. */
static bool pkgl_fast_counter(const char **cursor, const char *label, uint64_t *out)
{
    size_t length = strlen(label);
    if (strncmp(*cursor, label, length) != 0) return false;
    const char *digits = *cursor + length;
    if (*digits < '0' || *digits > '9') return false;
    const char *digits_end = digits;
    while (*digits_end >= '0' && *digits_end <= '9') ++digits_end;
    char *end = NULL;
    errno = 0;
    unsigned long long value = strtoull(digits, &end, 10);
    if (errno == ERANGE || end != digits_end || value > UINT64_MAX) return false;
    *out = (uint64_t)value;
    *cursor = end;
    return true;
}

static bool pkgl_fast_stats_line(struct package_lifecycle_reproduce_report *out,
    const char *line, size_t length)
{
    const char prefix[] = "zbuild-package-fast-cache=v1";
    if (length >= 1024 || strncmp(line, prefix, sizeof(prefix) - 1) != 0) return false;
    const char *cursor = line + sizeof(prefix) - 1;
    uint64_t hits = 0, misses = 0, bytes = 0;
    if (!pkgl_fast_counter(&cursor, " hits=", &hits) ||
        !pkgl_fast_counter(&cursor, " misses=", &misses) ||
        !pkgl_fast_counter(&cursor, " reused_bytes=", &bytes) ||
        strncmp(cursor, " admission=", 11) != 0) return false;
    cursor += 11;
    const char *end = line + length;
    size_t admission_length = (size_t)(end - cursor);
    if (!admission_length || admission_length >= sizeof(out->fast_cache_admission)) return false;
    for (const char *p = cursor; p < end; ++p)
        if ((unsigned char)*p <= 32 || (unsigned char)*p > 126) return false;
    out->fast_cache_hits = hits;
    out->fast_cache_misses = misses;
    out->fast_cache_reused_bytes = bytes;
    memcpy(out->fast_cache_admission, cursor, admission_length);
    out->fast_cache_admission[admission_length] = '\0';
    return true;
}

static void pkgl_fast_stats_consume(
    struct package_lifecycle_reproduce_report *out, const char *vout)
{
    const char *line = vout;
    while (line && *line) {
        const char *nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        if (pkgl_fast_stats_line(out, line, len)) return;
        line = nl ? nl + 1 : NULL;
    }
}

bool package_lifecycle_fast_stats_for_test(const char *line, uint64_t *hits)
{
    struct package_lifecycle_reproduce_report report = {0};
    bool valid = pkgl_fast_stats_line(&report, line, strlen(line));
    *hits = report.fast_cache_hits;
    return valid;
}

/* One --dep=<hex>,<installed-dir> argv slot per committed dependency root,
 * each locked root still required to be installed exactly as the install
 * receipt committed it; the caller owns dep_args. */
static struct zcl_result pkgl_reproduce_dep_slots(
    const struct pkgl_ctx *ctx,
    const struct vcs_package_build_receipt *reference, char *dep_args,
    size_t dep_stride, const char **argv, size_t *argc)
{
    for (size_t i = 0; i < reference->dep_count; i++) {
        char dep_hex[65];
        zcl_hex_encode(reference->dep_roots[i], 32, dep_hex);
        char install[PKGL_PATH_MAX];
        struct zcl_result ir = pkgl_installed_dir(
            ctx, reference->dep_roots[i], install, sizeof(install));
        if (!ir.ok)
            return ir;
        bool present = false;
        struct zcl_result er = pkgl_exists(install, &present);
        if (!er.ok || !present)
            return er.ok
                ? ZCL_ERR(-1, "locked dependency %s is no longer installed",
                          dep_hex)
                : er;
        char *slot = dep_args + dep_stride * i;
        (void)snprintf(slot, dep_stride, "--dep=%s,%s", dep_hex, install);
        argv[(*argc)++] = slot;
    }
    return ZCL_OK;
}

/* The worker run's tail: a completed cache-fed run's stats line is
 * consumed into the report, exit 4 is named as the host's isolation
 * boundary, and any other failure is trimmed to one line of detail. */
static struct zcl_result pkgl_reproduce_worker_exit(
    int rc, char *out, bool use_fast,
    struct package_lifecycle_reproduce_report *rep,
    bool *full_isolation_unavailable)
{
    if (use_fast) {
        rep->fast_cache_used = true;
        /* The stats line is printed only by a run that completed, so a
         * refused rebuild honestly reports the all-zero outcome. */
        if (rc == 0)
            pkgl_fast_stats_consume(rep, out);
    }
    if (rc != 0) {
        /* Exit 4 is the fixed verifier's documented fail-closed response to
         * --require-full-isolation on a host with no qualified backend. Name
         * that platform boundary instead of reducing it to an opaque worker
         * number; no output or receipt is admitted either way. */
        if (rc == 4) {
            *full_isolation_unavailable = true;
            return ZCL_ERR(
                -1,
                "full package-build isolation is unavailable on this host; "
                "the rebuild did not run and no reproduction receipt was "
                "filed");
        }
        /* Trim the captured stdout to one line for the operator's detail. */
        char *nl = strchr(out, '\n');
        if (nl)
            *nl = '\0';
        return ZCL_ERR(-1, "rebuild worker exit %d%s%s", rc,
                       out[0] ? ": " : "", out);
    }
    return ZCL_OK;
}

/* Rebuild one installed root under the standard profile in candidate mode.
 * The dependency argv comes from the reference (install) receipt's own
 * committed set — never from a re-derived lock — so the rebuild is fed
 * exactly the inputs the install-time validation committed to. When
 * fast_cache names a directory, the confined worker gets it as
 * --fast-cache=<dir> — the same candidate-mode flag the package factory's
 * second-receipt run uses — so a node holding the objects rebuilds with
 * zero compiler spawns. The worker quarantines and re-verifies every cache
 * entry itself; this layer only hands the path over, unchanged. */
static struct zcl_result pkgl_run_reproduce_worker(
    const struct pkgl_ctx *ctx, const struct pkgl_reproduce_paths *p,
    const char *name, const struct vcs_package_build_receipt *reference,
    const char *fast_cache, struct package_lifecycle_reproduce_report *rep,
    bool *full_isolation_unavailable)
{
    *full_isolation_unavailable = false;
    char root_hex[65];
    zcl_hex_encode(reference->package_root, 32, root_hex);
    char lock_hex[65];
    zcl_hex_encode(reference->lock_root, 32, lock_hex);
    char source_arg[PKGL_PATH_MAX + 32];
    (void)snprintf(source_arg, sizeof(source_arg),
                   "--zbuild-package-source=%s", p->src);
    char recipe_arg[PKGL_PATH_MAX + 32];
    (void)snprintf(recipe_arg, sizeof(recipe_arg),
                   "--zbuild-package-recipe=%s", p->recipe);
    char name_arg[VCS_PACKAGE_RELEASE_NAME_MAX + 32];
    (void)snprintf(name_arg, sizeof(name_arg), "--zbuild-package-name=%s",
                   name);
    char cpu_arg[64];
    (void)snprintf(cpu_arg, sizeof(cpu_arg),
                   "--zbuild-package-max-cpu-seconds=%u",
                   PKGL_REPRODUCE_CPU_SECONDS);
    char emit_arg[PKGL_PATH_MAX + 16];
    (void)snprintf(emit_arg, sizeof(emit_arg), "--emit=%s", p->emit);
    char lock_arg[96];
    (void)snprintf(lock_arg, sizeof(lock_arg), "--lock-root=%s", lock_hex);
    char fast_arg[PKGL_PATH_MAX + 16];
    bool use_fast = !pkgl_fast_cache_blank(fast_cache);
    int fn = 0;
    if (use_fast) {
        fn = snprintf(fast_arg, sizeof(fast_arg), "--fast-cache=%s",
                      fast_cache);
        if (fn <= 0 || (size_t)fn >= sizeof(fast_arg))
            return ZCL_ERR(-1, "fast-cache arg path too long");
    }

    char *dep_args = NULL;
    const size_t dep_stride = PKGL_PATH_MAX + 96u;
    if (reference->dep_count) {
        dep_args = zcl_malloc(dep_stride * reference->dep_count,
                              "pkgl.repro_dep_args");
        if (!dep_args)
            return ZCL_ERR(-1, "cannot allocate the dependency argv");
    }
    const char *argv[13u + VCS_PACKAGE_BUILD_MAX_DEPS];
    size_t argc = 0;
    argv[argc++] = p->worker;
    argv[argc++] = root_hex;
    argv[argc++] = source_arg;
    argv[argc++] = recipe_arg;
    argv[argc++] = name_arg;
    argv[argc++] = "--zbuild-package-profile=standard";
    argv[argc++] = cpu_arg;
    argv[argc++] = emit_arg;
    argv[argc++] = lock_arg;
    struct zcl_result dr = pkgl_reproduce_dep_slots(
        ctx, reference, dep_args, dep_stride, argv, &argc);
    if (!dr.ok) {
        free(dep_args);
        return dr;
    }
    /* The cache flag sits where the factory's second-receipt run puts it:
     * after the committed dependency set, before the isolation demand. */
    if (use_fast)
        argv[argc++] = fast_arg;
    argv[argc++] = "--require-full-isolation";
    /* Reproduce rebuilds an ALREADY-accepted package to check byte-identity,
     * not to compose admission evidence, so it opts out of the
     * evidence-track refusal of testless standard-profile builds. */
    argv[argc++] = "--allow-testless-standard";
    argv[argc] = NULL;

    char out[8192];
    int rc = zcl_spawn_capture(argv, out, sizeof(out), PKGL_BUILD_TIMEOUT_MS);
    free(dep_args);
    return pkgl_reproduce_worker_exit(rc, out, use_fast, rep,
                                      full_isolation_unavailable);
}

/* Reproduction is a fact about an install: the reference receipt is the
 * one that travels with the installed tree. */
static struct zcl_result pkgl_reproduce_locate_installed(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release, char *installed,
    size_t installed_size, struct package_lifecycle_reproduce_report *out)
{
    struct zcl_result r = pkgl_installed_dir(ctx, root, installed,
                                             installed_size);
    bool present = false;
    if (r.ok)
        r = pkgl_exists(installed, &present);
    if (!r.ok)
        return pkgl_reproduce_refused(out, "not-installed", r);
    if (!present)
        return pkgl_reproduce_refused(
            out, "not-installed",
            ZCL_ERR(-1, "%s is not installed on this node — install it "
                        "before asking for a reproduction", release->name));
    return ZCL_OK;
}

/* Read dependencies from the verified staging tree so the declaration
 * comes from the same bytes as the worker's source. */
static struct zcl_result pkgl_reproduce_dependencies(
    const char *source, struct vcs_package_deps *deps)
{
    vcs_package_deps_init(deps);
    char path[PKGL_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", source,
                     VCS_PACKAGE_DEPS_META_PATH);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return ZCL_ERR(-1, "staged dependency declaration path too long");
    enum platform_file_shape shape = platform_file_shape_read(path);
    if (shape == PLATFORM_FILE_SHAPE_MISSING)
        return ZCL_OK;
    if (shape != PLATFORM_FILE_SHAPE_REGULAR)
        return ZCL_ERR(-1, "staged dependency declaration is not a regular file");
    uint8_t *wire = NULL;
    size_t len = 0;
    ZCL_CHECK(pkgl_read_file(path, VCS_PACKAGE_DEPS_META_MAX_BYTES, &wire, &len));
    char detail[160] = "";
    enum vcs_package_deps_error err =
        vcs_package_deps_parse_meta(wire, len, deps, detail, sizeof(detail));
    free(wire);
    if (err != VCS_PACKAGE_DEPS_OK)
        return ZCL_ERR(-1, "%s: %s %s", VCS_PACKAGE_DEPS_META_PATH,
                       vcs_package_deps_error_string(err), detail);
    return ZCL_OK;
}

static struct zcl_result pkgl_reproduce_installed(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release, const char *installed,
    const char *source, struct vcs_package_build_receipt *reference,
    uint8_t receipt_id[32])
{
    struct vcs_package_deps declared;
    ZCL_CHECK(pkgl_reproduce_dependencies(source, &declared));
    if (declared.count > VCS_PACKAGE_BUILD_MAX_DEPS)
        return ZCL_ERR(-1, "%zu direct dependencies exceeds the bound",
                       declared.count);
    uint8_t deps[VCS_PACKAGE_BUILD_MAX_DEPS][32];
    for (size_t i = 0; i < declared.count; i++)
        memcpy(deps[i], declared.items[i].root, 32);
    ZCL_CHECK(pkgl_installed_evidence(ctx, root, release, deps, declared.count,
                                     reference, receipt_id));
    return pkgl_outputs_match(installed, reference, true);
}

/* Verify and stage the committed inputs before checking install evidence. */
static struct zcl_result pkgl_reproduce_verify_inputs(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release, const char *installed,
    struct vcs_package_build_receipt *reference, struct pkgl_reproduce_paths *p,
    struct package_lifecycle_reproduce_report *out)
{
    /* Path lookup is read-only. Preserve input refusal precedence even
     * when the worker is absent, in which case there is nothing to stage. */
    struct zcl_result paths =
        pkgl_reproduce_paths_init(ctx, release->recipe_root, p);
    char rule[64];
    rule[0] = '\0';
    struct zcl_result r = pkgl_verify_and_stage_package(ctx, root,
        paths.ok ? pkgl_reproduce_stage_begin : NULL, p, rule, sizeof(rule));
    if (!r.ok) {
        if (p->work[0])
            ZCL_IGNORE_RESULT(pkgl_rm_rf(p->work), "failed private staging removed");
        return pkgl_reproduce_refused(
            out, rule[0] ? rule : "package-verify-failed", r);
    }
    if (!paths.ok)
        return pkgl_reproduce_refused(out, "worker-missing", paths);
    r = pkgl_reproduce_installed(ctx, root, release, installed, p->src,
                                 reference, out->reference_receipt_id);
    if (!r.ok) {
        ZCL_IGNORE_RESULT(pkgl_rm_rf(p->work), "unusable private staging removed");
        return pkgl_reproduce_refused(out, "installed-receipt-invalid", r);
    }
    return ZCL_OK;
}

/* Only a fully verified, completely staged tree reaches the worker. */
static struct zcl_result pkgl_reproduce_confined_rebuild(
    const struct pkgl_ctx *ctx,
    const struct vcs_package_release *release, const char *fast_cache,
    struct pkgl_reproduce_paths *p,
    const struct vcs_package_build_receipt *reference,
    struct package_lifecycle_reproduce_report *out)
{
    bool full_isolation_unavailable = false;
    struct zcl_result r = pkgl_run_reproduce_worker(
        ctx, p, release->name, reference, fast_cache, out, &full_isolation_unavailable);
    if (!r.ok) {
        ZCL_IGNORE_RESULT(pkgl_rm_rf(p->work),
                          "failed reproduce work removed");
        return pkgl_reproduce_refused(
            out,
            full_isolation_unavailable ? "full-isolation-unavailable"
                                       : "build-failed",
            r);
    }
    return ZCL_OK;
}

/* Parse the rebuild's receipt, record the compare verdict, and hold the
 * two gates — MATCH on every committed output and a DISTINCT receipt id —
 * before any second receipt is allowed to exist for filing. */
static struct zcl_result pkgl_reproduce_compare_rebuild(
    struct vcs_package_build_receipt *reference, uint8_t *wire,
    size_t wire_len, struct pkgl_reproduce_paths *paths, uint8_t rebuild_id[32],
    struct package_lifecycle_reproduce_report *out)
{
    struct vcs_package_build_receipt rebuild;
    enum vcs_package_build_error berr =
        vcs_package_build_parse(wire, wire_len, &rebuild);
    memset(rebuild_id, 0, 32);
    if (berr == VCS_PACKAGE_BUILD_OK &&
        vcs_package_build_id(&rebuild, rebuild_id) != VCS_PACKAGE_BUILD_OK)
        berr = VCS_PACKAGE_BUILD_ERR_ROOT;
    struct vcs_reproduce_verdict verdict;
    memset(&verdict, 0, sizeof(verdict));
    if (berr == VCS_PACKAGE_BUILD_OK) {
        vcs_package_reproduce_compare(reference, &rebuild, &verdict);
        out->matched = verdict.reproduced;
        out->compare_rule = verdict.rule;
        (void)snprintf(out->compare_detail, sizeof(out->compare_detail),
                       "%s", verdict.detail);
    }
    if (berr != VCS_PACKAGE_BUILD_OK || !verdict.reproduced ||
        memcmp(rebuild_id, out->reference_receipt_id, 32) == 0) {
        free(wire);
        ZCL_IGNORE_RESULT(pkgl_rm_rf(paths->work), "failed reproduce work removed");
        if (berr != VCS_PACKAGE_BUILD_OK)
            return pkgl_reproduce_refused(
                out, "build-report-invalid",
                ZCL_ERR(-1, "rebuild receipt: %s",
                        vcs_package_build_error_string(berr)));
        if (!verdict.reproduced)
            return pkgl_reproduce_refused(
                out, "reproduce-mismatch",
                ZCL_ERR(-1, "the standard-profile rebuild does NOT reproduce "
                            "the install build: %s %s",
                        vcs_reproduce_rule_string(
                            (enum vcs_reproduce_rule)verdict.rule),
                        verdict.detail));
        return pkgl_reproduce_refused(
            out, "receipt-not-distinct",
            ZCL_ERR(-1, "the rebuild produced the install build's own "
                        "receipt id — no second build event exists"));
    }
    /* Matching reports alone do not establish that the worker finished
     * writing each declared output. Modes are applied only at install. */
    struct zcl_result checked = pkgl_outputs_match(paths->emit, &rebuild, false);
    if (!checked.ok) {
        out->matched = false;
        free(wire);
        ZCL_IGNORE_RESULT(pkgl_rm_rf(paths->work), "incomplete rebuild removed");
        return pkgl_reproduce_refused(out, "rebuild-output-invalid", checked);
    }
    memcpy(out->receipt_id, rebuild_id, 32);
    return ZCL_OK;
}

/* File the second receipt by its exact id, with the install path's
 * atomic-write discipline. */
static struct zcl_result pkgl_reproduce_file_receipt(
    const struct pkgl_ctx *ctx, struct pkgl_reproduce_paths *p,
    const uint8_t rebuild_id[32], uint8_t *wire, size_t wire_len,
    struct package_lifecycle_reproduce_report *out)
{
    char id_hex[65];
    zcl_hex_encode(rebuild_id, 32, id_hex);
    char rel[96];
    (void)snprintf(rel, sizeof(rel), "receipts/%s", id_hex);
    char filed[PKGL_PATH_MAX];
    struct zcl_result r = pkgl_join(ctx, rel, filed, sizeof(filed));
    if (r.ok) {
        char parent[PKGL_PATH_MAX];
        (void)snprintf(parent, sizeof(parent), "%s", filed);
        char *slash = strrchr(parent, '/');
        if (!slash)
            r = ZCL_ERR(-1, "filed receipt path has no parent");
        else {
            *slash = '\0';
            r = pkgl_mkdir_p(parent);
        }
    }
    if (r.ok)
        r = pkgl_write_atomic(filed, wire, wire_len);
    free(wire);
    ZCL_IGNORE_RESULT(pkgl_rm_rf(p->work), "reproduce work is not kept");
    if (!r.ok)
        return pkgl_reproduce_refused(out, "receipt-write", r);
    out->filed = true;
    return ZCL_OK;
}

// long-function-ok:one-reproduce-transaction — the reference load, the
// input re-verification, the confined rebuild, the byte-identity compare,
// and the conditional filing are ONE transaction: a split would create a
// reachable state where a second receipt exists without the MATCH and
// distinct-id gates having been applied to it.
static struct zcl_result pkgl_reproduce_run(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release, const char *fast_cache,
    struct package_lifecycle_reproduce_report *out)
{
    char installed[PKGL_PATH_MAX];
    struct zcl_result r = pkgl_reproduce_locate_installed(
        ctx, root, release, installed, sizeof(installed), out);
    if (!r.ok)
        return r;

    struct vcs_package_build_receipt reference;
    struct pkgl_reproduce_paths p;
    r = pkgl_reproduce_verify_inputs(ctx, root, release, installed,
                                     &reference, &p, out);
    if (!r.ok)
        return r;

    r = pkgl_reproduce_confined_rebuild(ctx, release, fast_cache, &p,
                                        &reference, out);
    if (!r.ok)
        return r;

    /* The rebuild's own account of what it produced. */
    char report_path[PKGL_PATH_MAX];
    int n = snprintf(report_path, sizeof(report_path), "%s/build-report",
                     p.emit);
    if (n <= 0 || (size_t)n >= sizeof(report_path)) {
        ZCL_IGNORE_RESULT(pkgl_rm_rf(p.work), "failed reproduce work removed");
        return pkgl_reproduce_refused(
            out, "build-report-path", ZCL_ERR(-1, "emit path too long"));
    }
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    r = pkgl_read_file(report_path, VCS_PACKAGE_BUILD_MAX_WIRE_BYTES, &wire,
                       &wire_len);
    if (!r.ok) {
        ZCL_IGNORE_RESULT(pkgl_rm_rf(p.work), "failed reproduce work removed");
        return pkgl_reproduce_refused(out, "build-report-missing", r);
    }

    uint8_t rebuild_id[32];
    r = pkgl_reproduce_compare_rebuild(&reference, wire, wire_len, &p,
                                       rebuild_id, out);
    if (!r.ok)
        return r;

    struct vcs_package_build_receipt pq_receipt;
    if (vcs_package_build_parse(wire, wire_len, &pq_receipt) != VCS_PACKAGE_BUILD_OK)
        r = ZCL_ERR(-1, "PQ_REPRO_INVALID: rebuild receipt cannot be parsed");
    else
        r = pkgl_verify_pq_reproduction(ctx, &pq_receipt, release->name);
    if (!r.ok) {
        free(wire);
        ZCL_IGNORE_RESULT(pkgl_rm_rf(p.work), "failed reproduce work removed");
        return pkgl_reproduce_refused(out, "pq-reproduction-invalid", r);
    }
    return pkgl_reproduce_file_receipt(ctx, &p, rebuild_id, wire, wire_len,
                                       out);
}

struct zcl_result package_lifecycle_reproduce(
    const char *datadir, const char *name_or_root, const char *fast_cache,
    struct package_lifecycle_reproduce_report *out)
{
    if (!out)
        return ZCL_ERR(-1, "null reproduce report");
    memset(out, 0, sizeof(*out));
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open(&ctx, datadir));

    uint8_t root[32];
    struct zcl_result r = pkgl_resolve_target(&ctx, name_or_root, root);
    /* resolve_target already required a release envelope for the root; the
     * lookup is identity, never a selection. */
    const struct vcs_package_release *release =
        r.ok ? pkgl_release_for_root(&ctx, root) : NULL;
    if (r.ok && !release)
        r = ZCL_ERR(-1, "no release names the resolved package root");
    if (!r.ok) {
        pkgl_repro_note(out, "target-unresolved", r.message);
        LOG_ERROR(PKGL_LOG, "reproduce refused (target-unresolved): %s",
                  r.message);
        pkgl_ctx_close(&ctx);
        return r;
    }
    (void)snprintf(out->name, sizeof(out->name), "%s", release->name);
    (void)snprintf(out->semver, sizeof(out->semver), "%s", release->semver);
    memcpy(out->root, root, 32);
    r = pkgl_reproduce_run(&ctx, root, release, fast_cache, out);
    pkgl_ctx_close(&ctx);
    return r;
}
