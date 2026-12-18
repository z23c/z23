/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_lifecycle_install — the WRITE adapter of the ZCODE install
 * lifecycle: spawn the confined build worker, re-hash everything it emitted,
 * install atomically, append the generation log, swap the active pointer,
 * and pin.
 *
 * The node NEVER compiles anything and NEVER loads a package's output. The
 * only compilation is inside the fixed package verifier --emit; the
 * only thing that crosses back is bytes on disk, and every one of those bytes
 * is re-hashed here against the worker's own receipt before it is installed.
 * There is no dlopen anywhere in this file by design. */

/* realpath() reaches this TU only through the glibc fortify inline that
 * -D_FORTIFY_SOURCE=2 pulls in at -O1 and above; the build's
 * -D_POSIX_C_SOURCE=200809L declares it nowhere. Without this the file
 * compiles by accident of optimisation and breaks at -O0, under
 * -U_FORTIFY_SOURCE, and on any non-glibc libc. It must precede every
 * include: after them it does nothing. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "package_lifecycle_internal.h"

#include "base/hex.h"
#include "base/log_macros.h"
#include "base/result.h"
#include "base/safe_alloc.h"
#include "crypto/sha3.h"
#include "platform/os_proc.h"
#include "platform/private_directory.h"
#include "platform/process_lock.h"
#include "util/spawn.h"
#include "vcs/package_store.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef _WIN32
#include <io.h>
#else
#include <fcntl.h>
#include <stdatomic.h>
#endif

#define PKGL_DEV_WORKER_NAME "z23-package-verify-dev"
#define PKGL_RELEASE_WORKER_NAME "z23-package-verify"
/* Pre-rename names: migration symlinks, and the only names in release trees
 * shipped before the z23-* rename. Searched after the z23-* names. */
#define PKGL_DEV_WORKER_LEGACY_NAME "zclassic23-package-verify-dev"
#define PKGL_RELEASE_WORKER_LEGACY_NAME "zclassic23-package-verify"

#ifndef _WIN32
static struct zcl_result pkgl_parent_shape(const char *path,
                                           const char *role);
#endif

static struct zcl_result pkgl_receipt_path(const struct pkgl_ctx *ctx,
    const uint8_t id[32], bool create, char *out, size_t cap)
{
    char parent[PKGL_PATH_MAX], hex[65];
    ZCL_CHECK(pkgl_join(ctx, "receipts", parent, sizeof(parent)));
#ifndef _WIN32
    ZCL_CHECK(pkgl_parent_shape(parent, "receipt"));
#endif
    zcl_hex_encode(id, 32, hex);
    int n = snprintf(out, cap, "%s/%s", parent, hex);
    if (n <= 0 || (size_t)n >= cap)
        return ZCL_ERR(-1, "filed receipt path is too long");
    return create ? pkgl_mkdir_p(parent) : ZCL_OK;
}

/* ── worker discovery ───────────────────────────────────────────────── */

static bool pkgl_worker_runnable(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return false;
#ifdef _WIN32
    return true; /* Windows execution uses the file extension. */
#else
    return access(path, X_OK) == 0;
#endif
}

/* The worker ships beside this binary, never from PATH. The one fallback
 * is build/bin, for the fast-test lane's per-epoch subdirectory. */
static char *pkgl_exe_dir_split(char *exe)
{
    char *slash = strrchr(exe, '/');
#ifdef _WIN32
    char *bslash = strrchr(exe, '\\');
    if (bslash && (!slash || bslash > slash))
        slash = bslash;
#endif
    return slash;
}

struct zcl_result pkgl_worker_path_for_executable(const char *executable,
                                                 char *out, size_t cap)
{
    char exe[PKGL_PATH_MAX];
    if (!executable)
        return ZCL_ERR(-1, "executable path is required");
    int n = snprintf(exe, sizeof(exe), "%s", executable);
    if (n < 0 || (size_t)n >= sizeof(exe))
        return ZCL_ERR(-1, "executable path too long");
    char *slash = pkgl_exe_dir_split(exe);
    if (!slash)
        return ZCL_ERR(-1, "resolved executable path has no directory component");
    *slash = '\0';
    const char *names[] = {
        PKGL_DEV_WORKER_NAME,
        PKGL_RELEASE_WORKER_NAME,
        PKGL_DEV_WORKER_LEGACY_NAME,
        PKGL_RELEASE_WORKER_LEGACY_NAME,
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int w = snprintf(out, cap, "%s/%s", exe, names[i]);
        if (w <= 0 || (size_t)w >= cap)
            return ZCL_ERR(-1, "worker path too long");
        if (pkgl_worker_runnable(out))
            return ZCL_OK;
    }
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int w = snprintf(out, cap, "build/bin/%s", names[i]);
        if (w <= 0 || (size_t)w >= cap)
            return ZCL_ERR(-1, "worker path too long");
        if (pkgl_worker_runnable(out))
            return ZCL_OK;
    }
    return ZCL_ERR(-1,
                   "no executable regular development or release package "
                   "verifier beside this binary or in build/bin — build the "
                   "development helper (make dev-bin), or repair its file "
                   "type and execute permission before installing packages");
}

struct zcl_result pkgl_worker_path(char *out, size_t cap)
{
    char exe[PKGL_PATH_MAX];
    if (!os_proc_exe_path(exe, sizeof(exe)))
        return ZCL_ERR(-1, "cannot resolve own executable path");
    return pkgl_worker_path_for_executable(exe, out, cap);
}

/* ── streaming copy that hashes what it wrote ───────────────────────── */

static struct zcl_result pkgl_copy_hashed(const char *src, const char *dst,
                                          uint8_t out32[32],
                                          uint64_t *bytes_out)
{
    char parent[PKGL_PATH_MAX];
    int n = snprintf(parent, sizeof(parent), "%s", dst);
    if (n <= 0 || (size_t)n >= sizeof(parent))
        return ZCL_ERR(-1, "install path too long");
    char *slash = strrchr(parent, '/');
    if (slash) {
        *slash = '\0';
        ZCL_CHECK(pkgl_mkdir_p(parent));
    }
    FILE *in = fopen(src, "rb");
    if (!in)
        return ZCL_ERR(-1, "fopen %s: %s", src, strerror(errno));
    FILE *outf = fopen(dst, "wb");
    if (!outf) {
        fclose(in);
        return ZCL_ERR(-1, "fopen %s: %s", dst, strerror(errno));
    }
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    uint8_t buf[65536];
    uint64_t total = 0;
    size_t got;
    bool bad = false;
    while ((got = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, got, outf) != got) {
            bad = true;
            break;
        }
        sha3_256_write(&ctx, buf, got);
        total += got;
    }
    if (ferror(in))
        bad = true;
    fclose(in);
    if (fflush(outf) != 0)
        bad = true;
    else if (!vcs_package_store_deferred_sync_enabled()
#ifdef _WIN32
             && _commit(_fileno(outf)) != 0
#else
             && fsync(fileno(outf)) != 0
#endif
    )
        bad = true;
    if (fclose(outf) != 0)
        bad = true;
    if (bad)
        return ZCL_ERR(-1, "copy %s -> %s failed: %s", src, dst,
                       strerror(errno));
    sha3_256_finalize(&ctx, out32);
    *bytes_out = total;
    return ZCL_OK;
}

/* An output whose receipt path is under bin/ is the PROGRAM a person runs,
 * so it is staged — and therefore installed, the stage is renamed into
 * place — with the executable bit set. Everything else (the static archive,
 * the public headers) is data and stays 0644. The mode is deliberately NOT
 * a receipt field: the receipt commits BYTES, and two verifiers under
 * different umasks must still agree on every hash, so the permission is
 * decided here, by the layer that owns the install layout, from the path
 * the receipt already commits. On Windows there is no executable bit — the
 * file extension decides — so there is nothing to set. */
static struct zcl_result pkgl_apply_output_mode(const char *path,
                                                const char *rel)
{
#ifdef _WIN32
    (void)path;
    (void)rel;
#else
    mode_t mode = strncmp(rel, "bin/", 4) == 0 ? (mode_t)0755 : (mode_t)0644;
    if (chmod(path, mode) != 0)
        return ZCL_ERR(-1, "chmod %o %s: %s", (unsigned)mode, path,
                       strerror(errno));
#endif
    return ZCL_OK;
}

/* ── the receipt cross-check ────────────────────────────────────────── */

static struct zcl_result pkgl_receipt_inputs_match(
    const struct vcs_package_build_receipt *receipt,
    const uint8_t root[32], const struct vcs_package_release *release,
    const uint8_t (*dep_roots)[32], size_t dep_count)
{
    if (memcmp(receipt->package_root, root, 32) != 0)
        return ZCL_ERR(-1, "receipt names a different package root");
    if (memcmp(receipt->recipe_root, release->recipe_root, 32) != 0)
        return ZCL_ERR(-1, "receipt names a different recipe root");
    if (receipt->dep_count != dep_count)
        return ZCL_ERR(-1, "receipt lists %zu dependencies, package has %zu",
                       receipt->dep_count, dep_count);
    for (size_t i = 0; i < dep_count; i++) {
        bool found = false;
        for (size_t j = 0; j < receipt->dep_count && !found; j++)
            found = memcmp(receipt->dep_roots[j], dep_roots[i], 32) == 0;
        if (!found)
            return ZCL_ERR(-1, "receipt omits an exact dependency root");
    }
    return ZCL_OK;
}

static struct zcl_result pkgl_receipt_matches(
    const struct vcs_package_build_receipt *receipt,
    const uint8_t root[32], const struct vcs_package_release *release,
    const uint8_t lock_root[32], const uint8_t (*dep_roots)[32],
    size_t dep_count)
{
    ZCL_CHECK(pkgl_receipt_inputs_match(receipt, root, release, dep_roots,
                                        dep_count));
    if (memcmp(receipt->lock_root, lock_root, 32) != 0)
        return ZCL_ERR(-1, "receipt names a different dependency lock");
    return ZCL_OK;
}

struct zcl_result pkgl_outputs_match(const char *directory,
    const struct vcs_package_build_receipt *receipt, bool installed)
{
    (void)installed;
    for (size_t i = 0; i < receipt->output_count; i++) {
        const struct vcs_package_build_output *output = &receipt->outputs[i];
        char path[PKGL_PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s/%s", directory,
                         output->path);
        if (n <= 0 || (size_t)n >= sizeof(path))
            return ZCL_ERR(-1, "package output path is too long");
        uint8_t digest[32];
        uint64_t bytes = 0;
        ZCL_CHECK(pkgl_sha3_file_beneath(directory, output->path,
                                         digest, &bytes));
        if (bytes != output->bytes || memcmp(digest, output->sha3, 32) != 0)
            return ZCL_ERR(-1, "package output %s does not match receipt",
                           output->path);
#ifndef _WIN32
        if (installed && strncmp(output->path, "bin/", 4) == 0 &&
            access(path, X_OK) != 0)
            return ZCL_ERR(-1, "program lacks executable permission; "
                               "restore mode 0755 or reinstall the exact "
                               "root: %s", output->path);
#endif
    }
    return ZCL_OK;
}

static struct zcl_result pkgl_installed_filed_match(
    const struct pkgl_ctx *ctx, const uint8_t receipt_id[32],
    const uint8_t *wire, size_t wire_len)
{
    char filed[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_receipt_path(ctx, receipt_id, false, filed, sizeof(filed)));
    uint8_t *filed_wire = NULL;
    size_t filed_len = 0;
    ZCL_CHECK(pkgl_read_file(filed, VCS_PACKAGE_BUILD_MAX_WIRE_BYTES,
                             &filed_wire, &filed_len));
    bool filed_equal = filed_len == wire_len &&
        memcmp(filed_wire, wire, wire_len) == 0;
    free(filed_wire);
    if (!filed_equal)
        return ZCL_ERR(-1, "filed receipt bytes do not match install");
    return ZCL_OK;
}

struct zcl_result pkgl_installed_evidence(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release,
    const uint8_t (*dep_roots)[32], size_t dep_count,
    struct vcs_package_build_receipt *receipt_out, uint8_t receipt_id_out[32])
{
    if (!ctx || !root || !release || !receipt_out || !receipt_id_out)
        return ZCL_ERR(-1, "null argument verifying installed evidence");
    char installed[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_installed_dir(ctx, root, installed, sizeof(installed)));
    char report[PKGL_PATH_MAX];
    int n = snprintf(report, sizeof(report), "%s/build-report", installed);
    if (n <= 0 || (size_t)n >= sizeof(report))
        return ZCL_ERR(-1, "installed receipt path is too long");
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    ZCL_CHECK(pkgl_read_file(report, VCS_PACKAGE_BUILD_MAX_WIRE_BYTES,
                             &wire, &wire_len));
    enum vcs_package_build_error parsed =
        vcs_package_build_parse(wire, wire_len, receipt_out);
    if (parsed != VCS_PACKAGE_BUILD_OK) {
        free(wire);
        return ZCL_ERR(-1, "installed receipt: %s",
                       vcs_package_build_error_string(parsed));
    }
    struct zcl_result matched = pkgl_receipt_inputs_match(
        receipt_out, root, release, dep_roots, dep_count);
    if (!matched.ok || !vcs_package_build_installable(receipt_out)) {
        free(wire);
        return matched.ok ? ZCL_ERR(-1, "installed receipt is not installable")
                          : matched;
    }
    uint8_t receipt_id[32];
    if (vcs_package_build_id(receipt_out, receipt_id) != VCS_PACKAGE_BUILD_OK) {
        free(wire);
        return ZCL_ERR(-1, "installed receipt id cannot be rederived");
    }
    struct zcl_result filed = pkgl_installed_filed_match(ctx, receipt_id, wire, wire_len);
    free(wire);
    if (!filed.ok) return filed;
    memcpy(receipt_id_out, receipt_id, 32);
    return ZCL_OK;
}

struct zcl_result pkgl_verify_installed_receipt(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release, const uint8_t lock_root[32],
    const uint8_t (*dep_roots)[32], size_t dep_count,
    struct package_lifecycle_step *step,
    struct vcs_package_build_receipt *receipt_out)
{
    if (!ctx || !root || !release || !lock_root || !step)
        return ZCL_ERR(-1, "null argument verifying installed evidence");
    struct vcs_package_build_receipt receipt;
    uint8_t receipt_id[32] = {0};
    ZCL_CHECK(pkgl_installed_evidence(ctx, root, release, dep_roots,
                                      dep_count, &receipt, receipt_id));
    char installed[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_installed_dir(ctx, root, installed, sizeof(installed)));
    ZCL_CHECK(pkgl_outputs_match(installed, &receipt, true));
    step->has_receipt = true;
    step->receipt_reused = memcmp(receipt.lock_root, lock_root, 32) == 0;
    memcpy(step->receipt_id, receipt_id, 32);
    if (receipt_out)
        *receipt_out = receipt;
    return ZCL_OK;
}

static void pkgl_step_fail(struct package_lifecycle_step *step,
                           const char *rule, const char *detail)
{
    if (!step)
        return;
    (void)snprintf(step->rule, sizeof(step->rule), "%s", rule);
    (void)snprintf(step->detail, sizeof(step->detail), "%.191s", detail);
}

/* ── build + install one root ───────────────────────────────────────── */

struct pkgl_build_paths {
    char worker[PKGL_PATH_MAX];
    char emit[PKGL_PATH_MAX];
    char stage[PKGL_PATH_MAX];
    char final[PKGL_PATH_MAX];
#if !defined(_WIN32)
    uintptr_t emit_dir;
    uintptr_t stage_dir;
#endif
};

#if !defined(_WIN32)
static _Atomic uint64_t pkgl_install_sequence;

/* Once a trusted owner-only prefix blocks traversal, permissions on
 * directories below it cannot grant another user access to this path. */
static bool pkgl_install_path_controlled(const char *path)
{
    char prefix[PKGL_PATH_MAX];
    size_t len = strlen(path);
    if (path[0] != '/' || len >= sizeof(prefix))
        return false;
    memcpy(prefix, path, len + 1);
    bool private_prefix = false;
    for (size_t i = 1; i <= len; i++) {
        if (prefix[i] && prefix[i] != '/')
            continue;
        prefix[i] = '\0';
        struct stat st;
        if (lstat(prefix, &st) != 0 || !S_ISDIR(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != geteuid()))
            return false;
        prefix[i] = path[i];
        if (!private_prefix && (st.st_mode & 0022) &&
            !(st.st_uid == 0 && (st.st_mode & 01000)))
            return false;
        private_prefix |= (st.st_mode & 0011) == 0;
    }
    return true;
}

static bool pkgl_install_same_dir(uintptr_t handle, const struct stat *named)
{
    struct stat held;
    return fstat((int)handle, &held) == 0 &&
        held.st_dev == named->st_dev && held.st_ino == named->st_ino;
}

static bool pkgl_install_dir_matches(const char *path, uintptr_t handle)
{
    struct stat named;
    return pkgl_install_path_controlled(path) &&
        lstat(path, &named) == 0 && S_ISDIR(named.st_mode) &&
        named.st_uid == geteuid() && (named.st_mode & 0777) == 0700 &&
        pkgl_install_same_dir(handle, &named);
}

static void pkgl_install_dir_close(const char *path, uintptr_t handle,
                                    bool remove_dir)
{
    /* The path check covers traversal authority as well as inode identity,
     * so recursive cleanup cannot walk a name another user can redirect. */
    if (remove_dir) {
        if (pkgl_install_dir_matches(path, handle))
            ZCL_IGNORE_RESULT(pkgl_rm_rf(path), "private install work removed");
        else
            LOG_ERROR(PKGL_LOG, "private install directory changed: %s", path);
    }
    platform_private_directory_close(handle);
}

static bool pkgl_install_create_child(int parent_fd, const char *leaf,
                                       const char *path, uintptr_t *child)
{
    int fd = openat(parent_fd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    uintptr_t handle = (uintptr_t)fd;
    if (pkgl_install_dir_matches(path, handle)) {
        *child = handle;
        return true;
    }
    struct stat named;
    if (fstatat(parent_fd, leaf, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
        pkgl_install_same_dir(handle, &named))
        (void)unlinkat(parent_fd, leaf, AT_REMOVEDIR);
    platform_private_directory_close(handle);
    errno = EACCES;
    return false;
}

static bool pkgl_install_make_run_dir(int parent_fd, const char *parent,
                                      const char *prefix, char *path,
                                      uintptr_t *child)
{
    for (unsigned attempt = 0; attempt < 32u; attempt++) {
        uint64_t seq = atomic_fetch_add(&pkgl_install_sequence, 1u);
        char leaf[64];
        (void)snprintf(leaf, sizeof(leaf), "%s-%ld-%llu", prefix,
                       (long)getpid(), (unsigned long long)seq);
        int n = snprintf(path, PKGL_PATH_MAX, "%s/%s", parent, leaf);
        if (n <= 0 || (size_t)n >= PKGL_PATH_MAX) {
            errno = ENAMETOOLONG;
            return false;
        }
        if (mkdirat(parent_fd, leaf, 0700) == 0)
            return pkgl_install_create_child(parent_fd, leaf, path, child);
        if (errno != EEXIST)
            return false;
    }
    return false;
}

static struct zcl_result pkgl_install_make_work(const char *parent,
    const char *prefix, char *path, uintptr_t *child)
{
    if (mkdir(parent, 0700) != 0 && errno != EEXIST)
        return ZCL_ERR(-1, "create install parent %s: %s", parent, strerror(errno));
    uintptr_t handle;
    if (!platform_private_directory_open_validated(parent, &handle))
        return ZCL_ERR(-1, "install parent must be a private directory without links: %s",
                       parent);
    bool made = pkgl_install_make_run_dir((int)handle, parent, prefix, path, child);
    int err = errno;
    platform_private_directory_close(handle);
    if (!made)
        return ZCL_ERR(-1, "create private install work under %s: %s",
                       parent, strerror(err));
    return ZCL_OK;
}

#endif

static struct zcl_result pkgl_build_paths_init(const struct pkgl_ctx *ctx,
                                               const uint8_t root[32],
                                               struct pkgl_build_paths *p)
{
    ZCL_CHECK(pkgl_worker_path(p->worker, sizeof(p->worker)));
    ZCL_CHECK(pkgl_installed_dir(ctx, root, p->final, sizeof(p->final)));
#if !defined(_WIN32)
    struct pkgl_ctx local = *ctx;
    if (!realpath(ctx->zcode_dir, local.zcode_dir))
        return ZCL_ERR(-1, "resolve install store %s: %s", ctx->zcode_dir,
                       strerror(errno));
    if (!pkgl_install_path_controlled(local.zcode_dir))
        return ZCL_ERR(-1, "install store path has an uncontrolled directory: %s",
                       local.zcode_dir);
    char buildwork[PKGL_PATH_MAX], installed[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_join(&local, "buildwork", buildwork, sizeof(buildwork)));
    ZCL_CHECK(pkgl_join(&local, "installed", installed, sizeof(installed)));
    ZCL_CHECK(pkgl_installed_dir(&local, root, p->final, sizeof(p->final)));
    ZCL_CHECK(pkgl_install_make_work(buildwork, "build", p->emit, &p->emit_dir));
    struct zcl_result staged =
        pkgl_install_make_work(installed, ".stage", p->stage, &p->stage_dir);
    if (!staged.ok)
        pkgl_install_dir_close(p->emit, p->emit_dir, true);
    return staged;
#else
    return ZCL_ERR(-1, "native Windows package install is disabled");
#endif
}

/* Pin the same signed release that the lifecycle verified for this step. */
static struct zcl_result pkgl_run_worker(const struct pkgl_ctx *ctx,
                                         const struct pkgl_build_paths *p,
                                         const uint8_t root[32],
                                         const struct vcs_package_release *release,
                                         const uint8_t lock_root[32],
                                         const uint8_t (*dep_roots)[32],
                                         size_t dep_count, char *out,
                                         size_t out_cap)
{
    if (dep_count > VCS_PACKAGE_BUILD_MAX_DEPS)
        return ZCL_ERR(-1, "%zu dependencies exceeds the worker bound", dep_count);
    uint8_t id[32];
    if (memcmp(root, release->package_root, 32) ||
        vcs_package_release_id(release, id) != VCS_PACKAGE_RELEASE_OK)
        return ZCL_ERR(-1, "cannot identify the worker's selected release");
    char root_hex[65], lock_arg[96] = "--lock-root=", release_arg[96] = "--release-id=";
    zcl_hex_encode(root, 32, root_hex);
    zcl_hex_encode(lock_root, 32, lock_arg + strlen(lock_arg));
    zcl_hex_encode(id, 32, release_arg + strlen(release_arg));
    char store_arg[PKGL_PATH_MAX + 16], emit_arg[PKGL_PATH_MAX + 16];
    (void)snprintf(store_arg, sizeof(store_arg), "--store=%s", ctx->zcode_dir);
    (void)snprintf(emit_arg, sizeof(emit_arg), "--emit=%s", p->emit);

    char *dep_args = NULL;
    const size_t dep_stride = PKGL_PATH_MAX + 96u;
    if (dep_count) {
        dep_args = zcl_malloc(dep_stride * dep_count, "pkgl.dep_args");
        if (!dep_args)
            return ZCL_ERR(-1, "cannot allocate the dependency argv");
    }
    const char *argv[8u + VCS_PACKAGE_BUILD_MAX_DEPS];
    size_t argc = 0;
    argv[argc++] = p->worker;
    argv[argc++] = root_hex;
    argv[argc++] = store_arg;
    argv[argc++] = emit_arg;
    argv[argc++] = lock_arg;
    argv[argc++] = release_arg;
    for (size_t i = 0; i < dep_count; i++) {
        char dep_hex[65];
        zcl_hex_encode(dep_roots[i], 32, dep_hex);
        char *slot = dep_args + dep_stride * i;
        char install[PKGL_PATH_MAX];
        struct zcl_result ir =
            pkgl_installed_dir(ctx, dep_roots[i], install, sizeof(install));
        if (!ir.ok) {
            free(dep_args);
            return ir;
        }
        (void)snprintf(slot, dep_stride, "--dep=%s,%s", dep_hex, install);
        argv[argc++] = slot;
    }
    argv[argc] = NULL;

    int rc = zcl_spawn_capture(argv, out, out_cap, PKGL_BUILD_TIMEOUT_MS);
    free(dep_args);
    if (rc != 0) {
        /* Trim the captured stdout to one line for the operator's detail. */
        char *nl = strchr(out, '\n');
        if (nl)
            *nl = '\0';
        return ZCL_ERR(-1, "build worker exit %d%s%s", rc,
                       out[0] ? ": " : "", out);
    }
    return ZCL_OK;
}

/* Find the diagnostic for this verdict at the start of a worker output line. */
static const char *pkgl_failure_detail(const char *worker_out, const char *marker)
{
    size_t len = strlen(marker);
    const char *line = worker_out;
    while (line) {
        if (strncmp(line, marker, len) == 0)
            return line + len;
        const char *newline = strchr(line, '\n');
        line = newline ? newline + 1 : NULL;
    }
    return NULL;
}

static void pkgl_not_installable_detail(
    const struct vcs_package_build_receipt *receipt, const char *worker_out,
    char *detail, size_t cap)
{
    char why_line[192];
    bool build_failed = receipt->result_class == VCS_PACKAGE_BUILD_RESULT_BUILD_FAIL;
    const char *why = pkgl_failure_detail(worker_out, build_failed ?
        "build-failure-detail=" : "test-failure-detail=");
    if (why && *why && *why != '\n' && *why != '\r') {
        snprintf(why_line, sizeof(why_line), ": %s", why);
        why_line[strcspn(why_line, "\r\n")] = '\0';
    } else {
        why_line[0] = '\0';
    }
    if (build_failed) {
        snprintf(detail, cap, "verdict build-fail%s", why_line);
        return;
    }
    snprintf(detail, cap, "verdict %s (test exit %u)%s",
             vcs_package_build_result_string(
                 (enum vcs_package_build_result)receipt->result_class),
             receipt->test_exit_code, why_line);
}

static struct zcl_result pkgl_build_parse_report(
    const struct pkgl_build_paths *p, struct package_lifecycle_step *step,
    struct vcs_package_build_receipt *receipt)
{
    /* The worker's own account of what it produced. */
    char report[PKGL_PATH_MAX];
    int n = snprintf(report, sizeof(report), "%s/build-report", p->emit);
    if (n <= 0 || (size_t)n >= sizeof(report)) {
        pkgl_step_fail(step, "build-report-path", "emit path too long");
        return ZCL_ERR(-1, "emit path too long");
    }
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    struct zcl_result rr = pkgl_read_file(
        report, VCS_PACKAGE_BUILD_MAX_WIRE_BYTES, &wire, &wire_len);
    if (!rr.ok) {
        pkgl_step_fail(step, "build-report-missing", rr.message);
        return rr;
    }
    enum vcs_package_build_error berr =
        vcs_package_build_parse(wire, wire_len, receipt);
    free(wire);
    if (berr != VCS_PACKAGE_BUILD_OK) {
        pkgl_step_fail(step, "build-report-invalid",
                       vcs_package_build_error_string(berr));
        return ZCL_ERR(-1, "build report: %s",
                       vcs_package_build_error_string(berr));
    }
    return ZCL_OK;
}

static struct zcl_result pkgl_build_install_outputs(
    const struct pkgl_build_paths *p,
    const struct vcs_package_build_receipt *receipt,
    struct package_lifecycle_step *step)
{
    /* Re-hash and install ONLY what the receipt declares. An artifact the
     * worker produced but did not commit to simply never lands. */
    char src[PKGL_PATH_MAX];
    char dst[PKGL_PATH_MAX];
    for (size_t i = 0; i < receipt->output_count; i++) {
        const struct vcs_package_build_output *o = &receipt->outputs[i];
        int sn = snprintf(src, sizeof(src), "%s/%s", p->emit, o->path);
        int dn = snprintf(dst, sizeof(dst), "%s/%s", p->stage, o->path);
        if (sn <= 0 || (size_t)sn >= sizeof(src) || dn <= 0 ||
            (size_t)dn >= sizeof(dst)) {
            pkgl_step_fail(step, "output-path-too-long", o->path);
            return ZCL_ERR(-1, "output path too long: %s", o->path);
        }
        uint8_t got[32];
        uint64_t bytes = 0;
        struct zcl_result cr = pkgl_copy_hashed(src, dst, got, &bytes);
        if (!cr.ok) {
            pkgl_step_fail(step, "output-missing", cr.message);
            return cr;
        }
        if (bytes != o->bytes || memcmp(got, o->sha3, 32) != 0) {
            pkgl_step_fail(step, "output-hash-mismatch", o->path);
            return ZCL_ERR(-1,
                           "%s does not match the hash the build receipt "
                           "commits — refusing to install it", o->path);
        }
        struct zcl_result moded = pkgl_apply_output_mode(dst, o->path);
        if (!moded.ok) {
            pkgl_step_fail(step, "output-mode", moded.message);
            return moded;
        }
    }
    return ZCL_OK;
}

static struct zcl_result pkgl_build_file_receipt(
    const struct pkgl_ctx *ctx, const struct pkgl_build_paths *p,
    struct vcs_package_build_receipt *receipt, uint8_t receipt_id[32],
    struct package_lifecycle_step *step)
{
    char dst[PKGL_PATH_MAX];
    /* The receipt travels with the install and is also filed by its id, so
     * "what produced this tree" is answerable from either end. */
    uint8_t *rwire = NULL;
    size_t rwire_len = 0;
    if (vcs_package_build_serialize(receipt, &rwire, &rwire_len) !=
        VCS_PACKAGE_BUILD_OK) {
        pkgl_step_fail(step, "receipt-serialize", "cannot re-encode receipt");
        return ZCL_ERR(-1, "cannot re-encode the build receipt");
    }
    if (vcs_package_build_id(receipt, receipt_id) != VCS_PACKAGE_BUILD_OK) {
        free(rwire);
        pkgl_step_fail(step, "receipt-id", "cannot compute receipt id");
        return ZCL_ERR(-1, "cannot compute the build receipt id");
    }
    int dst_len = snprintf(dst, sizeof(dst), "%s/build-report", p->stage);
    if (dst_len <= 0 || (size_t)dst_len >= sizeof(dst)) {
        free(rwire);
        pkgl_step_fail(step, "receipt-store", "build report path is too long");
        return ZCL_ERR(-1, "build report path is too long");
    }
    struct zcl_result sw = pkgl_write_atomic(dst, rwire, rwire_len);
    if (sw.ok)
        sw = pkgl_receipt_path(ctx, receipt_id, true, dst, sizeof(dst));
    if (sw.ok)
        sw = pkgl_write_atomic(dst, rwire, rwire_len);
    free(rwire);
    if (!sw.ok)
        pkgl_step_fail(step, "receipt-write", sw.message);
    return sw;
}

static struct zcl_result pkgl_install_transaction(
    const struct pkgl_build_paths *p,
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release, const uint8_t lock_root[32],
    const uint8_t (*dep_roots)[32], size_t dep_count,
    struct package_lifecycle_step *step)
{
    char worker_out[8192];
    struct zcl_result wr =
        pkgl_run_worker(ctx, p, root, release, lock_root, dep_roots, dep_count,
                        worker_out, sizeof worker_out);
    if (!wr.ok) {
        pkgl_step_fail(step, "build-failed", wr.message);
        return wr;
    }

    struct vcs_package_build_receipt receipt;
    ZCL_CHECK(pkgl_build_parse_report(p, step, &receipt));
    struct zcl_result mr = pkgl_receipt_matches(&receipt, root, release,
                                                lock_root, dep_roots,
                                                dep_count);
    if (!mr.ok) {
        pkgl_step_fail(step, "build-report-mismatch", mr.message);
        return mr;
    }
    step->state = VCS_PACKAGE_LIFECYCLE_BUILT;
    if (!vcs_package_build_installable(&receipt)) {
        char detail[PACKAGE_LIFECYCLE_DETAIL_MAX + 1u];
        pkgl_not_installable_detail(&receipt, worker_out, detail,
                                    sizeof(detail));
        pkgl_step_fail(step, "build-not-installable", detail);
        return ZCL_ERR(-1, "%s", detail);
    }
    step->state = VCS_PACKAGE_LIFECYCLE_TESTED;

    ZCL_CHECK(pkgl_build_install_outputs(p, &receipt, step));

    uint8_t receipt_id[32];
    ZCL_CHECK(pkgl_build_file_receipt(ctx, p, &receipt, receipt_id, step));

#ifndef _WIN32
    if (!pkgl_install_dir_matches(p->stage, p->stage_dir)) {
        pkgl_step_fail(step, "install-rename", "private install stage changed");
        return ZCL_ERR(-1, "private install stage changed: %s", p->stage);
    }
    /* Even an empty destination belongs to the other writer. */
    if (!platform_private_directory_publish_no_clobber(p->stage, p->final)) {
        int err = errno;
        if (err == EEXIST || err == ENOTEMPTY) {
            pkgl_step_fail(step, "install-conflict", "installed tree appeared during build");
            return ZCL_ERR(-1, "installed tree appeared during build; replan to verify it");
        }
        pkgl_step_fail(step, "install-rename", strerror(err));
        return ZCL_ERR(-1, "rename %s -> %s: %s", p->stage, p->final, strerror(err));
    }
#else
    return ZCL_ERR(-1, "native Windows package install is disabled");
#endif

    step->state = VCS_PACKAGE_LIFECYCLE_INSTALLED;
    step->has_receipt = true;
    memcpy(step->receipt_id, receipt_id, 32);
    return ZCL_OK;
}

struct zcl_result pkgl_build_and_install(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release, const uint8_t lock_root[32],
    const uint8_t (*dep_roots)[32], size_t dep_count,
    struct package_lifecycle_step *step)
{
    if (!ctx || !root || !release || !lock_root || !step)
        return ZCL_ERR(-1, "null argument installing a package");
#ifdef _WIN32
    /* Package builds execute untrusted recipes and activation publishes their
     * output.  Keep the native boundary closed until the restricted-token /
     * Job Object sandbox and immutable generation transaction are qualified. */
    pkgl_step_fail(step, "windows-package-install-disabled",
                   "native package install awaits sandbox qualification");
    return ZCL_ERR(-1,
                   "native Windows package install is disabled until the "
                   "sandbox and secure immutable generation activation pass "
                   "qualification");
#endif

    struct pkgl_build_paths p;
    struct zcl_result pr = pkgl_build_paths_init(ctx, root, &p);
    if (!pr.ok) {
        pkgl_step_fail(step, "worker-missing", pr.message);
        return pr;
    }
    /* Both paths now belong exclusively to this attempt. */
    struct zcl_result result = pkgl_install_transaction(
        &p, ctx, root, release, lock_root, dep_roots, dep_count, step);
#if !defined(_WIN32)
    pkgl_install_dir_close(p.stage, p.stage_dir, !result.ok);
    pkgl_install_dir_close(p.emit, p.emit_dir, true);
#endif
    return result;
}

/* ── generations + activation ───────────────────────────────────────── */

#ifndef _WIN32
static struct zcl_result pkgl_parent_shape(const char *path,
                                           const char *role)
{
    struct stat st;
    if (lstat(path, &st) != 0)
        return errno == ENOENT
            ? ZCL_OK
            : ZCL_ERR(-1, "inspect %s parent %s: %s", role, path,
                      strerror(errno));
    if (!S_ISDIR(st.st_mode))
        return ZCL_ERR(-1, "%s parent is not a real directory; inspect "
                           "the substituted path and restore the local "
                           "%s directory: %s", role, role, path);
    return ZCL_OK;
}
#endif

static struct zcl_result pkgl_named_path(
    const struct pkgl_ctx *ctx, const char *name, const char *dir,
    const char *role, char *out, size_t cap)
{
    char publisher[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
    char package[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
    if (!vcs_package_name_split(name, publisher, package))
        return ZCL_ERR(-1, "'%s' is not a publisher/package name", name);
    char rel[2u * (VCS_PACKAGE_RELEASE_NAME_MAX + 1u) + 32u];
    int n = snprintf(rel, sizeof(rel), "%s/%s/%s", dir, publisher, package);
    if (n <= 0 || (size_t)n >= sizeof(rel))
        return ZCL_ERR(-1, "%s path too long for %s", role, name);
#ifndef _WIN32
    char parent[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_join(ctx, dir, parent, sizeof(parent)));
    ZCL_CHECK(pkgl_parent_shape(parent, role));
    n = snprintf(parent, sizeof(parent), "%s/%s/%s", ctx->zcode_dir, dir,
                 publisher);
    if (n <= 0 || (size_t)n >= sizeof(parent))
        return ZCL_ERR(-1, "%s publisher path too long for %s", role, name);
    ZCL_CHECK(pkgl_parent_shape(parent, role));
#endif
    return pkgl_join(ctx, rel, out, cap);
}

static struct zcl_result pkgl_generations_path(const struct pkgl_ctx *ctx,
                                               const char *name, char *out,
                                               size_t cap)
{
    return pkgl_named_path(ctx, name, "generations", "generation", out, cap);
}

#ifndef _WIN32
static struct zcl_result pkgl_active_path(const struct pkgl_ctx *ctx,
                                          const char *name, char *out,
                                          size_t cap)
{
    return pkgl_named_path(ctx, name, "active", "active", out, cap);
}

static struct zcl_result pkgl_active_target_matches(
    const struct pkgl_ctx *ctx, const char *name,
    const uint8_t expected_root[32], const char *actual)
{
    char canonical[PKGL_PATH_MAX], expected[PKGL_PATH_MAX], hex[65];
    if (!realpath(ctx->zcode_dir, canonical))
        return ZCL_ERR(-1, "cannot resolve package store %s: %s",
                       ctx->zcode_dir, strerror(errno));
    zcl_hex_encode(expected_root, 32, hex);
    int n = snprintf(expected, sizeof(expected), "%s/installed/%s",
                     canonical, hex);
    if (n <= 0 || (size_t)n >= sizeof(expected))
        return ZCL_ERR(-1, "expected active pointer path is too long");
    struct stat installed;
    if (lstat(expected, &installed) != 0 || !S_ISDIR(installed.st_mode))
        return ZCL_ERR(-1,
                       "active installed root for %s is missing or not a "
                       "directory; inspect the install and reinstall the "
                       "exact verified root", name);
    char relative[sizeof("../../installed/") + 64u];
    (void)snprintf(relative, sizeof(relative), "../../installed/%s", hex);
    if (strcmp(actual, relative) == 0) return ZCL_OK;
    if (actual[0] != '/')
        return ZCL_ERR(-1, "active pointer and generation log disagree for %s; "
                           "inspect both and retry activation of the exact "
                           "verified root", name);
    if (strcmp(actual, expected) != 0) {
        /* Older absolute links may contain a spelling of the same parent
         * through a symlink. Accept only if both paths resolve to the same
         * installed directory; a missing tree needs exact pointer bytes. */
        struct stat observed;
        if (stat(actual, &observed) != 0 ||
            observed.st_dev != installed.st_dev ||
            observed.st_ino != installed.st_ino)
            return ZCL_ERR(-1,
                           "active pointer and generation log disagree for %s; "
                           "inspect both and retry activation of the exact "
                           "verified root", name);
    }
    return ZCL_OK;
}
#endif

struct zcl_result pkgl_active_pointer_matches(
    const struct pkgl_ctx *ctx, const char *name,
    const uint8_t expected_root[32], bool expected_present)
{
    if (!ctx || !name || (expected_present && !expected_root))
        return ZCL_ERR(-1, "active pointer check needs a package and root");
#ifdef _WIN32
    (void)expected_root;
    (void)expected_present;
    return ZCL_OK; /* Native package activation is disabled on Windows. */
#else
    char link[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_active_path(ctx, name, link, sizeof(link)));
    struct stat st;
    if (lstat(link, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR)
            return expected_present
                ? ZCL_ERR(-1, "generation log names %s but its active pointer "
                               "is missing; inspect the install and retry "
                               "activation of the exact verified root", name)
                : ZCL_OK;
        return ZCL_ERR(-1, "inspect active pointer %s: %s", link,
                       strerror(errno));
    }
    if (!expected_present || !S_ISLNK(st.st_mode))
        return ZCL_ERR(-1, "active pointer and generation log disagree for %s; "
                           "inspect both and retry activation of the exact "
                           "verified root", name);
    char actual[PKGL_PATH_MAX];
    ssize_t len = readlink(link, actual, sizeof(actual) - 1u);
    if (len < 0 || (size_t)len >= sizeof(actual) - 1u)
        return ZCL_ERR(-1, "cannot read active pointer %s: %s", link,
                       len < 0 ? strerror(errno) : "target path too long");
    actual[len] = '\0';
    return pkgl_active_target_matches(ctx, name, expected_root, actual);
#endif
}

struct zcl_result pkgl_data_dir(const struct pkgl_ctx *ctx, const char *name,
                                char *out, size_t cap)
{
    if (!ctx || !name || !out)
        return ZCL_ERR(-1, "null argument resolving a package data directory");
    return pkgl_named_path(ctx, name, "data", "data", out, cap);
}

struct zcl_result pkgl_generations_load(const struct pkgl_ctx *ctx,
                                        const char *name,
                                        struct vcs_package_generations *out)
{
    if (!ctx || !name || !out)
        return ZCL_ERR(-1, "null argument loading the generation log");
    vcs_package_generations_init(out);
    char path[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_generations_path(ctx, name, path, sizeof(path)));
    bool present = false;
    ZCL_CHECK(pkgl_exists(path, &present));
    if (!present)
        return ZCL_OK;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    ZCL_CHECK(pkgl_read_file(path, VCS_PACKAGE_GENERATION_MAX_WIRE_BYTES,
                             &wire, &wire_len));
    enum vcs_package_install_error err =
        vcs_package_generations_parse(wire, wire_len, out);
    free(wire);
    if (err != VCS_PACKAGE_INSTALL_OK)
        return ZCL_ERR(-1, "generation log for %s: %s", name,
                       vcs_package_install_error_string(err));
    return ZCL_OK;
}

/* Point active/<publisher>/<package> at installed/<root>. The swap is a
 * rename over a fresh symlink, so a reader either sees the old generation or
 * the new one — never a missing or half-written pointer. */
#ifndef _WIN32
static struct zcl_result pkgl_clear_stale_active_link(const char *tmp)
{
    struct stat st;
    if (lstat(tmp, &st) != 0)
        return errno == ENOENT
            ? ZCL_OK
            : ZCL_ERR(-1, "inspect active temporary path %s: %s", tmp,
                      strerror(errno));
    if (!S_ISLNK(st.st_mode))
        return ZCL_ERR(-1, "active temporary path is not a symlink; inspect "
                           "and move it before retrying activation: %s", tmp);
    if (unlink(tmp) != 0)
        return ZCL_ERR(-1, "unlink stale active symlink %s: %s", tmp,
                       strerror(errno));
    return ZCL_OK;
}
struct pkgl_active_link_state {
    bool had_prior_link;
    char target[PKGL_PATH_MAX];
};

static struct zcl_result pkgl_read_active_link(
    const char *link, struct pkgl_active_link_state *state)
{
    state->had_prior_link = false;
    ssize_t n = readlink(link, state->target, sizeof(state->target));
    if (n < 0 && errno == ENOENT)
        return ZCL_OK;
    if (n < 0)
        return ZCL_ERR(-1, "cannot read active symlink %s: %s", link, strerror(errno));
    if ((size_t)n >= sizeof(state->target))
        return ZCL_ERR(-1, "active symlink target too long: %s", link);
    state->target[n] = '\0';
    state->had_prior_link = true;
    return ZCL_OK;
}

static struct zcl_result pkgl_replace_active_link(const char *link,
                                                  const char *target)
{
    char tmp[PKGL_PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s.zplnew.%ld", link, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp))
        return ZCL_ERR(-1, "active temp path too long");
    ZCL_CHECK(pkgl_clear_stale_active_link(tmp));
    if (symlink(target, tmp) != 0)
        return ZCL_ERR(-1, "symlink %s: %s", tmp, strerror(errno));
    if (rename(tmp, link) != 0) {
        int e = errno;
        ZCL_IGNORE_RESULT(pkgl_clear_stale_active_link(tmp),
                          "failed active swap symlink cleaned up");
        return ZCL_ERR(-1, "activate %s: %s", link, strerror(e));
    }
    return ZCL_OK;
}

static struct zcl_result pkgl_swap_active(
    const struct pkgl_ctx *ctx, const char *name, const uint8_t root[32],
    struct pkgl_active_link_state *prior)
{
    char link[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_active_path(ctx, name, link, sizeof(link)));
    char parent[PKGL_PATH_MAX];
    (void)snprintf(parent, sizeof(parent), "%s", link);
    char *slash = strrchr(parent, '/');
    if (!slash)
        return ZCL_ERR(-1, "active path has no parent");
    *slash = '\0';
    ZCL_CHECK(pkgl_mkdir_p(parent));

    char target[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_installed_dir(ctx, root, target, sizeof(target)));
    bool present = false;
    ZCL_CHECK(pkgl_exists(target, &present));
    if (!present)
        return ZCL_ERR(-1, "cannot activate a root that is not installed");
    struct stat target_st;
    if (lstat(target, &target_st) != 0)
        return ZCL_ERR(-1, "inspect installed root %s: %s", target,
                       strerror(errno));
    if (!S_ISDIR(target_st.st_mode))
        return ZCL_ERR(-1,
                       "installed root %s is not a directory; quarantine "
                       "the invalid path and reinstall the exact root",
                       target);
    /* Both directories move together with the profile. */
    char hex[65], relative_target[sizeof("../../installed/") + 64u];
    zcl_hex_encode(root, 32, hex);
    (void)snprintf(relative_target, sizeof(relative_target), "../../installed/%s", hex);
    ZCL_CHECK(pkgl_read_active_link(link, prior));
    return pkgl_replace_active_link(link, relative_target);
}

/* Finish all fallible directory and file writes before changing the active
 * pointer. Only the short final rename remains after the pointer swap. */
static struct zcl_result pkgl_prepare_generation_log(
    const struct pkgl_ctx *ctx, const char *name,
    const struct vcs_package_generations *gens,
    char path[PKGL_PATH_MAX], char staged[PKGL_PATH_MAX])
{
    staged[0] = '\0';
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    enum vcs_package_install_error err =
        vcs_package_generations_serialize(gens, &wire, &wire_len);
    if (err != VCS_PACKAGE_INSTALL_OK)
        return ZCL_ERR(-1, "generation serialize for %s: %s", name,
                       vcs_package_install_error_string(err));
    struct zcl_result r = pkgl_generations_path(ctx, name, path,
                                                PKGL_PATH_MAX);
    if (r.ok) {
        char parent[PKGL_PATH_MAX];
        (void)snprintf(parent, sizeof(parent), "%s", path);
        char *slash = strrchr(parent, '/');
        if (!slash)
            r = ZCL_ERR(-1, "generation log path has no parent for %s", name);
        else {
            *slash = '\0';
            r = pkgl_mkdir_p(parent);
        }
    }
    if (r.ok) {
        int n = snprintf(staged, PKGL_PATH_MAX, "%s.zplprep.%ld", path,
                         (long)getpid());
        if (n <= 0 || (size_t)n >= PKGL_PATH_MAX) {
            staged[0] = '\0';
            r = ZCL_ERR(-1, "generation staging path too long for %s", name);
        } else
            r = pkgl_write_atomic(staged, wire, wire_len);
    }
    free(wire);
    if (!r.ok)
        return ZCL_ERR(-1, "prepare generation log for %s: %s; inspect the "
                           "log path and retry activation", name, r.message);
    return ZCL_OK;
}

static void pkgl_activate_note_previous(
    const struct vcs_package_generations *gens, bool already_active,
    uint8_t prev_root_out[32], bool *had_previous_out)
{
    if (gens->count > 0 && !already_active) {
        memcpy(prev_root_out, gens->items[gens->count - 1].root, 32);
        *had_previous_out = true;
    } else if (already_active) {
        *had_previous_out =
            vcs_package_generations_previous(gens, prev_root_out);
    }
}

/* Compensate a failed log publish only while the link still identifies
 * the root we just swapped in. */
static struct zcl_result pkgl_restore_active(
    const struct pkgl_ctx *ctx, const char *name, const uint8_t root[32],
    const struct pkgl_active_link_state *prior)
{
    char link[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_active_path(ctx, name, link, sizeof(link)));
    struct pkgl_active_link_state current;
    ZCL_CHECK(pkgl_read_active_link(link, &current));
    char hex[65], expected[sizeof("../../installed/") + 64u];
    zcl_hex_encode(root, 32, hex);
    (void)snprintf(expected, sizeof(expected), "../../installed/%s", hex);
    if (!current.had_prior_link || strcmp(current.target, expected) != 0)
        return ZCL_ERR(-1, "active symlink changed during generation publication: %s",
                       link);
    if (prior->had_prior_link)
        return pkgl_replace_active_link(link, prior->target);
    return pkgl_clear_stale_active_link(link);
}

static struct zcl_result pkgl_activate_locked(
    const struct pkgl_ctx *ctx, const char *name, const uint8_t root[32],
    int64_t now_unix, uint8_t prev_root_out[32], bool *had_previous_out);
#endif

struct zcl_result pkgl_activate(const struct pkgl_ctx *ctx, const char *name,
                                const uint8_t root[32], int64_t now_unix,
                                uint8_t prev_root_out[32],
                                bool *had_previous_out)
{
    if (!ctx || !name || !root || !prev_root_out || !had_previous_out)
        return ZCL_ERR(-1, "null argument activating a package");
    memset(prev_root_out, 0, 32);
    *had_previous_out = false;
#ifdef _WIN32
    (void)now_unix;
    return ZCL_ERR(-1,
                   "native Windows package activation is disabled until the "
                   "sandbox and secure immutable generation activation pass "
                   "qualification");
#else

    /* Keep the lock inode separate from the paths replaced by rename.
     * Neither validated name component can contain a dot. */
    char publisher[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
    char package[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
    if (!vcs_package_name_split(name, publisher, package))
        return ZCL_ERR(-1, "'%s' is not a publisher/package name", name);
    char lock_path[PKGL_PATH_MAX];
    int n = snprintf(lock_path, sizeof(lock_path), "%s/.activate.%s.%s.lock",
                     ctx->zcode_dir, publisher, package);
    if (n <= 0 || (size_t)n >= sizeof(lock_path))
        return ZCL_ERR(-1, "activation lock path too long for %s", name);
    struct platform_process_lock lock;
    platform_process_lock_init(&lock);
    if (!platform_process_lock_try_acquire(&lock, lock_path, true))
        return ZCL_ERR(-1, "cannot acquire activation lock for %s; retry "
                           "or inspect %s", name, lock_path);
    /* Serialize the generation snapshot, pointer swap and any recovery. */
    struct zcl_result result = pkgl_activate_locked(
        ctx, name, root, now_unix, prev_root_out, had_previous_out);
    platform_process_lock_release(&lock);
    return result;
#endif
}

#if !defined(_WIN32)
static struct zcl_result pkgl_activate_locked(
    const struct pkgl_ctx *ctx, const char *name, const uint8_t root[32],
    int64_t now_unix, uint8_t prev_root_out[32], bool *had_previous_out)
{
    struct vcs_package_generations gens;
    ZCL_CHECK(pkgl_generations_load(ctx, name, &gens));
    bool already_active =
        gens.count > 0 && memcmp(gens.items[gens.count - 1].root, root, 32) == 0;
    pkgl_activate_note_previous(&gens, already_active, prev_root_out,
                                had_previous_out);

    /* The package's persistent data directory is created before the swap
     * and is never removed by an install, an update, or a rollback — those
     * only ever move the active pointer between content-addressed trees.
     * Creating it here rather than at first install means every path that
     * makes a version current also guarantees the place the user's own data
     * lives, including a rollback onto a generation installed before this
     * directory existed. mkdir_p is idempotent, so re-activation is a
     * no-op and an existing directory is left exactly as the user left it. */
    char data_dir[PKGL_PATH_MAX];
    ZCL_CHECK(pkgl_data_dir(ctx, name, data_dir, sizeof(data_dir)));
    ZCL_CHECK(pkgl_mkdir_p(data_dir));

    struct pkgl_active_link_state prior;
    if (already_active)
        return pkgl_swap_active(ctx, name, root, &prior);

    enum vcs_package_install_error err =
        vcs_package_generations_append(&gens, root, now_unix);
    if (err != VCS_PACKAGE_INSTALL_OK)
        return ZCL_ERR(-1, "generation append for %s: %s", name,
                       vcs_package_install_error_string(err));
    char path[PKGL_PATH_MAX], staged[PKGL_PATH_MAX];
    struct zcl_result prepared =
        pkgl_prepare_generation_log(ctx, name, &gens, path, staged);
    if (!prepared.ok) {
        if (staged[0])
            ZCL_IGNORE_RESULT(pkgl_rm_rf(staged),
                              "failed generation staging cleaned up");
        return prepared;
    }
    struct zcl_result swapped = pkgl_swap_active(ctx, name, root, &prior);
    if (!swapped.ok) {
        ZCL_IGNORE_RESULT(pkgl_rm_rf(staged), "unused generation staged file");
        return swapped;
    }
    if (rename(staged, path) != 0) {
        int e = errno;
        ZCL_IGNORE_RESULT(pkgl_rm_rf(staged), "failed generation staged file");
        struct zcl_result restored = pkgl_restore_active(
            ctx, name, root, &prior);
        if (restored.ok)
            return ZCL_ERR(-1, "publish generation log for %s: %s; restored prior activation",
                           name, strerror(e));
        return ZCL_ERR(-1, "publish generation log for %s: %s; the active "
                           "pointer may have changed, so inspect both and "
                           "retry activation of the exact verified root",
                       name, strerror(e));
    }
    return ZCL_OK;
}
#endif

/* ── pinning ────────────────────────────────────────────────────────── */

struct zcl_result pkgl_pin(const struct pkgl_ctx *ctx, const uint8_t root[32])
{
    if (!ctx || !root)
        return ZCL_ERR(-1, "null argument pinning a package");
    struct vcs_package_store *store =
        vcs_package_store_open(ctx->datadir, vcs_package_store_quota_bytes());
    if (!store)
        return ZCL_ERR(-1, "cannot open the package store under %s",
                       ctx->datadir);
    enum vcs_package_store_result r =
        vcs_package_store_pin(store, root, true);
    vcs_package_store_close(store);
    if (r != VCS_PACKAGE_STORE_OK)
        return ZCL_ERR(-1, "pin refused: %s",
                       vcs_package_store_result_string(r));
    return ZCL_OK;
}

/* ── the programs an install hands a person ─────────────────────────── */

static struct zcl_result pkgl_programs_check_install(
    const char *datadir, const uint8_t root[32])
{
    struct package_lifecycle_step inspected;
    bool verified_install = false;
    struct zcl_result inspection = package_lifecycle_installed_inspect(
        datadir, root, &inspected, &verified_install);
    if (!inspection.ok)
        return ZCL_ERR(-1,
                       "cannot list programs from an invalid install: %s; "
                       "quarantine the damaged tree and reinstall the exact root",
                       inspection.message);
    if (!verified_install)
        return ZCL_ERR(-1,
                       "cannot list programs from a root that is not installed; "
                       "install the exact root first");
    return ZCL_OK;
}

struct zcl_result pkgl_resolve_install_dir(const char *installed,
                                           char *out, size_t cap)
{
    if (out && cap > 0)
        out[0] = '\0';
    if (!installed || !out || cap == 0)
        return ZCL_ERR(-1, "invalid install directory output buffer");
    /* An operator is handed a path to RUN, so report the resolved absolute
     * one: a relative datadir would otherwise produce a command that only
     * works from whichever directory the node happened to be started in. */
#ifdef _WIN32
    int n = snprintf(out, cap, "%s", installed);
    if (n <= 0 || (size_t)n >= cap)
        return ZCL_ERR(-1, "installed directory path is too long");
    return ZCL_OK;
#else
    char resolved[PKGL_PATH_MAX];
    if (!realpath(installed, resolved))
        return ZCL_ERR(-1, "cannot resolve %s: %s", installed,
                       strerror(errno));
    int n = snprintf(out, cap, "%s", resolved);
    if (n <= 0 || (size_t)n >= cap)
        return ZCL_ERR(-1, "installed directory path is too long");
    return ZCL_OK;
#endif
}

static struct zcl_result pkgl_programs_resolve_dir(
    const char *installed, struct package_lifecycle_programs *out)
{
    return pkgl_resolve_install_dir(installed, out->install_dir,
                                    sizeof(out->install_dir));
}

static struct zcl_result pkgl_programs_collect_bins(
    const struct vcs_package_build_receipt *receipt,
    struct package_lifecycle_programs *out)
{
    for (size_t i = 0; i < receipt->output_count; i++) {
        const char *path = receipt->outputs[i].path;
        if (strncmp(path, "bin/", 4) != 0)
            continue;
        if (out->count >= PACKAGE_LIFECYCLE_MAX_PROGRAMS)
            return ZCL_ERR(-1, "receipt names more than %u programs",
                           (unsigned)PACKAGE_LIFECYCLE_MAX_PROGRAMS);
        (void)snprintf(out->output[out->count],
                       sizeof(out->output[out->count]), "%s", path);
        out->count++;
    }
    return ZCL_OK;
}

struct zcl_result package_lifecycle_installed_programs(
    const char *datadir, const uint8_t root[32],
    struct package_lifecycle_programs *out)
{
    if (!out)
        return ZCL_ERR(-1, "null installed-programs report");
    memset(out, 0, sizeof(*out));
    if (!root)
        return ZCL_ERR(-1, "null package root");
    ZCL_CHECK(pkgl_programs_check_install(datadir, root));
    struct pkgl_ctx ctx;
    ZCL_CHECK(pkgl_ctx_open_paths(&ctx, datadir));
    char installed[PKGL_PATH_MAX];
    struct zcl_result r =
        pkgl_installed_dir(&ctx, root, installed, sizeof(installed));
    bool present = false;
    if (r.ok)
        r = pkgl_exists(installed, &present);
    if (r.ok && !present)
        r = ZCL_ERR(-1, "this package root is not installed under %s",
                    ctx.datadir);
    if (r.ok)
        r = pkgl_programs_resolve_dir(installed, out);
    char report[PKGL_PATH_MAX];
    if (r.ok) {
        int n = snprintf(report, sizeof(report), "%s/build-report", installed);
        if (n <= 0 || (size_t)n >= sizeof(report))
            r = ZCL_ERR(-1, "installed receipt path is too long");
    }
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (r.ok)
        r = pkgl_read_file(report, VCS_PACKAGE_BUILD_MAX_WIRE_BYTES, &wire,
                           &wire_len);
    if (!r.ok) {
        pkgl_ctx_close(&ctx);
        return r;
    }
    struct vcs_package_build_receipt receipt;
    enum vcs_package_build_error parsed =
        vcs_package_build_parse(wire, wire_len, &receipt);
    free(wire);
    pkgl_ctx_close(&ctx);
    if (parsed != VCS_PACKAGE_BUILD_OK)
        return ZCL_ERR(-1, "installed receipt: %s",
                       vcs_package_build_error_string(parsed));
    return pkgl_programs_collect_bins(&receipt, out);
}
