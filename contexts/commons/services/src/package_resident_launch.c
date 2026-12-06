/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: own installed app snapshot lifetime around the existing resident seam. */
#include "services/package_resident.h"
#include "services/package_resident_manifest.h"
#include "platform/os_proc.h"
#include "platform/file_metadata.h"
#include "platform/temp_directory.h"
#include "base/hex.h"
#include "sha3/sha3.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif
#if defined(__APPLE__)
#include <sys/clonefile.h>
#endif

/* Largest installed image that is copied into an independent snapshot. */
#define PACKAGE_RESIDENT_IMAGE_LIMIT (64u * 1024u * 1024u)

void package_resident_init(struct package_resident *app)
{
    memset(app, 0, sizeof(*app));
    resident_launch_init(&app->launch);
}

struct zcl_result package_resident_close(struct package_resident *app)
{
    char error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    if (!app) return ZCL_ERR(-1, "resident-close: missing app owner");
    if (app->launch.spawned &&
        !resident_launch_cancel(&app->launch, 300, error, sizeof(error)))
        return ZCL_ERR(-1, "resident-cancel: %s", error);
    resident_launch_close(&app->launch);
#if !defined(_WIN32)
    if (app->snapshot_image[0] && unlink(app->snapshot_image) != 0 && errno != ENOENT)
        return ZCL_ERR(-1, "resident-snapshot-unlink: %s", strerror(errno));
    app->snapshot_image[0] = 0;
    if (app->snapshot_directory[0] && rmdir(app->snapshot_directory) != 0 && errno != ENOENT)
        return ZCL_ERR(-1, "resident-snapshot-directory-cleanup: %s", strerror(errno));
    app->snapshot_directory[0] = 0;
    platform_ram_scratch_release(&app->snapshot_lease);
#endif
    return ZCL_OK;
}

/* Constant-time equality over n bytes: no early exit and no data-dependent
 * branch or index, so comparing a digest, a nonce or a file identity never
 * reveals where two values first differ. n == 0 answers true. */
static bool pr_bytes_equal(const void *a, const void *b, size_t n)
{
    const unsigned char *x = a, *y = b;
    volatile unsigned char difference = 0;
    for (size_t i = 0; i < n; ++i)
        difference = (unsigned char)(difference | (unsigned char)(x[i] ^ y[i]));
    return difference == 0;
}

/* Decode a SHA3-256 digest written as RESIDENT_LAUNCH_DIGEST_HEX lowercase
 * hex characters and terminated INSIDE its fixed-size field. The field is not
 * a C string until its last byte is checked: strlen() on an unterminated
 * 65-byte field would read past it. False for every other shape (the codec
 * zeroes `out` when it runs). */
static bool pr_digest_bytes(const char hex[RESIDENT_LAUNCH_DIGEST_HEX + 1u],
                            uint8_t out[32])
{
    return hex[RESIDENT_LAUNCH_DIGEST_HEX] == '\0' &&
           zcl_hex_decode_lower(hex, out, 32);
}

/* The two well-formed digests name the same SHA3-256 value (constant time). */
static bool pr_same_digest(const char a[RESIDENT_LAUNCH_DIGEST_HEX + 1u],
                           const char b[RESIDENT_LAUNCH_DIGEST_HEX + 1u])
{
    uint8_t x[32], y[32];
    return pr_digest_bytes(a, x) && pr_digest_bytes(b, y) &&
           pr_bytes_equal(x, y, sizeof(x));
}

#if !defined(_WIN32)
#ifdef ZCL_TESTING
/* Test seam: how many times this process began staging an independent
 * snapshot. An admission refusal precedes every side effect, so it leaves
 * this count untouched. */
static unsigned g_pr_snapshot_attempts;
unsigned package_resident_snapshot_attempts_for_testing(void);
unsigned package_resident_snapshot_attempts_for_testing(void)
{
    return g_pr_snapshot_attempts;
}
#endif

/* True when `path` has a ".." component. */
static bool pr_has_dotdot(const char *path)
{
    for (const char *p = path; *p;) {
        const char *end = strchr(p, '/');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len == 2 && p[0] == '.' && p[1] == '.') return true;
        p += len;
        if (*p == '/') ++p;
    }
    return false;
}

/* Walk from the root, holding each parent open until its child is pinned.
 * The final open is nonblocking so non-regular files can be refused safely. */
static int pr_open_locator(char *path)
{
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    char *part = path + strspn(path, "/");
    while (fd >= 0 && *part) {
        char *slash = strchr(part, '/');
        if (slash) *slash = '\0';
        int next = openat(fd, part, O_RDONLY | O_NOFOLLOW | O_CLOEXEC |
                          O_NONBLOCK | (slash ? O_DIRECTORY : 0));
        int open_error = errno;
        (void)close(fd);
        if (next < 0) errno = open_error;
        fd = next;
        if (!slash) break;
        part = slash + 1 + strspn(slash + 1, "/");
    }
    return fd;
}

/* Admit the locator on the same descriptor that will supply the bytes. */
static struct zcl_result pr_locator_admit(const struct package_resident_artifact *artifact,
    struct platform_positioned_file *source, struct platform_positioned_file_snapshot *before)
{
    const char *locator = artifact->locator;
    if (!memchr(locator, '\0', sizeof(artifact->locator)) || locator[0] != '/' ||
        pr_has_dotdot(locator))
        return ZCL_ERR(-1, "resident-artifact-locator: the installed program path must be absolute, terminated and free of '..' components");
    char path[sizeof(artifact->locator)];
    memcpy(path, locator, strlen(locator) + 1);
    int fd = pr_open_locator(path);
    if (fd < 0)
        return ZCL_ERR(-1, "resident-artifact-locator: cannot open the installed program without following symbolic links: %s", strerror(errno));
    source->native = (uintptr_t)fd;
    if (!platform_positioned_file_snapshot(source, before)) {
        platform_positioned_file_close(source);
        return ZCL_ERR(-1, "resident-artifact-locator: the installed program must be an inspectable regular file");
    }
    return ZCL_OK;
}

/* Everything an artifact must declare before one byte is copied: a
 * well-formed SHA3-256 digest (not the all-zero placeholder a zero-filled
 * record carries), a bounded size and an admissible locator. Refused here
 * means nothing was staged, copied, hashed or removed. */
static struct zcl_result pr_artifact_admit(const struct package_resident_artifact *artifact,
    struct platform_positioned_file *source, struct platform_positioned_file_snapshot *before)
{
    static const uint8_t placeholder[32] = {0};
    uint8_t digest[32];
    const struct resident_launch_accepted *accepted = &artifact->accepted;
    if (!pr_digest_bytes(accepted->image_sha3_hex, digest) ||
        pr_bytes_equal(digest, placeholder, sizeof(placeholder)))
        return ZCL_ERR(-1, "resident-artifact-digest: the accepted image digest must be 64 lowercase hex characters (SHA3-256), not empty, malformed or the all-zero placeholder");
    if (accepted->image_size == 0 || accepted->image_size > PACKAGE_RESIDENT_IMAGE_LIMIT)
        return ZCL_ERR(-1, "resident-artifact-size: the accepted image size must be 1..%u bytes", PACKAGE_RESIDENT_IMAGE_LIMIT);
    return pr_locator_admit(artifact, source, before);
}

static bool pr_copy(int source, int target, uint64_t length)
{
    for (uint64_t offset = 0; offset < length;) {
        unsigned char bytes[4096];
        size_t want = length - offset < sizeof(bytes) ? (size_t)(length - offset) : sizeof(bytes);
        ssize_t n = pread(source, bytes, want, (off_t)offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        for (ssize_t written = 0; written < n;) {
            ssize_t count = write(target, bytes + written, (size_t)(n - written));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return false;
            written += count;
        }
        offset += (uint64_t)n;
    }
    return true;
}

static int pr_snapshot_target(int in, int dir, bool *cloned)
{
#if defined(__APPLE__)
    if (fclonefileat(in, dir, "image", CLONE_NOFOLLOW) == 0) *cloned = true;
    else if (errno != ENOTSUP && errno != EXDEV) return -1;
#else
    (void)in;
#endif
    return openat(dir, "image", O_RDWR | O_NOFOLLOW | O_CLOEXEC |
                    (*cloned ? 0 : O_CREAT | O_EXCL), 0600);
}

static bool pr_snapshot_hash(int target, uint64_t size, uint8_t out[32])
{
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    for (uint64_t offset = 0; offset < size;) {
        unsigned char bytes[4096];
        size_t want = size - offset < sizeof(bytes) ? (size_t)(size - offset) : sizeof(bytes);
        ssize_t n = pread(target, bytes, want, (off_t)offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sha3_256_write(&hash, bytes, (size_t)n);
        offset += (uint64_t)n;
    }
    sha3_256_finalize(&hash, out);
    return true;
}

/* The snapshot is accepted only when it is a DIFFERENT object of the
 * accepted size whose bytes hash to the artifact's digest (constant time). */
static bool pr_snapshot_accept(int target,
    const struct platform_positioned_file_snapshot *before,
    const struct package_resident_artifact *artifact,
    struct resident_launch_accepted *accepted)
{
    uint8_t digest[32], expected[32];
    struct stat st;
    if (fstat(target, &st) != 0 || (uint64_t)st.st_size != before->size ||
        ((uint64_t)st.st_ino == before->file_low &&
         (uint64_t)st.st_dev == before->volume) ||
        !pr_snapshot_hash(target, before->size, digest) ||
        !pr_digest_bytes(artifact->accepted.image_sha3_hex, expected) ||
        !pr_bytes_equal(digest, expected, sizeof(digest)))
        return false;
    zcl_hex_encode(digest, sizeof(digest), accepted->image_sha3_hex);
    accepted->image_volume = (uint64_t)st.st_dev;
    accepted->image_low = (uint64_t)st.st_ino;
    accepted->image_high = 0;
    accepted->image_size = before->size;
    return true;
}

static bool pr_snapshot_fill(int in, int target, int dir, uint64_t size, bool cloned)
{
    return target >= 0 && (cloned || pr_copy(in, target, size)) &&
        fchmod(target, 0500) == 0 && fsync(target) == 0 && fsync(dir) == 0;
}

static bool pr_snapshot_directory(struct package_resident *app, uint64_t size)
{
    char root[128];
    if (platform_ram_scratch_private_root(root, sizeof(root)) &&
        platform_ram_scratch_reserve_private(root, size, &app->snapshot_lease)) {
        if (platform_temp_directory_create_under(root, "z23-resident-",
                app->snapshot_directory, sizeof(app->snapshot_directory))) return true;
        platform_ram_scratch_release(&app->snapshot_lease);
    }
    (void)snprintf(app->snapshot_directory, sizeof(app->snapshot_directory),
                   "/tmp/z23-resident-XXXXXX");
    if (mkdtemp(app->snapshot_directory)) return true;
    app->snapshot_directory[0] = 0;
    return false;
}

/* <snapshot_directory>/image, whole or not at all: a truncated path would
 * name another object for the rest of the lifetime. */
static bool pr_snapshot_image_path(struct package_resident *app)
{
    int written = snprintf(app->snapshot_image, sizeof(app->snapshot_image),
                           "%s/image", app->snapshot_directory);
    if (written > 0 && (size_t)written < sizeof(app->snapshot_image)) return true;
    app->snapshot_image[0] = 0;
    return false;
}

/* Stage the independent snapshot: a private directory, a sealed copy (or
 * clone) of the installed bytes and the digest proof over that copy.
 * Returns why it could not be done, or NULL once `*accepted` names the
 * snapshot. The caller owns the source descriptor and `app` owns staged
 * files until package_resident_close() removes them. */
static const char *pr_snapshot(struct package_resident *app, int in,
                               const struct platform_positioned_file_snapshot *before,
                               struct resident_launch_accepted *accepted)
{
    int dir = -1, target = -1;
    bool cloned = false;
    const char *fault = "the installed image size differs from the accepted size";
#ifdef ZCL_TESTING
    ++g_pr_snapshot_attempts;
#endif
    if (before->size != app->artifact.accepted.image_size) goto done;
    fault = "a private snapshot directory cannot be created";
    if (!pr_snapshot_directory(app, before->size)) goto done;
    fault = "the snapshot directory cannot be opened";
    dir = open(app->snapshot_directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) goto done;
    fault = "the snapshot image path does not fit its buffer";
    if (!pr_snapshot_image_path(app)) goto done;
    fault = "the snapshot copy cannot be written and sealed";
    target = pr_snapshot_target(in, dir, &cloned);
    if (!pr_snapshot_fill(in, target, dir, before->size, cloned)) goto done;
    fault = "the snapshot bytes do not match the accepted digest or identity";
    if (pr_snapshot_accept(target, before, &app->artifact, accepted)) fault = NULL;
done:
    if (target >= 0 && close(target) != 0) fault = "the snapshot descriptor cannot be closed";
    if (dir >= 0 && close(dir) != 0) fault = "the snapshot directory descriptor cannot be closed";
    return fault;
}

/* The startup budget: begun here unless the caller already began one. */
static bool pr_startup_budget(struct package_resident *app, char *error, size_t error_size)
{
    return (app->startup.platform_ms ||
            resident_startup_begin(&app->startup, RESIDENT_STARTUP_PLATFORM_MS,
                                   RESIDENT_STARTUP_PROTOCOL_MS, error, error_size)) &&
           resident_startup_check(&app->startup, error, error_size);
}

/* A refused preparation leaves the owner holding nothing: the artifact copy
 * goes and whatever was staged is removed. A cleanup failure is reported in
 * the refusal's place, because a snapshot left behind outranks the reason
 * it was refused. */
static struct zcl_result pr_prepare_refused(struct package_resident *app,
                                            struct zcl_result refusal)
{
    memset(&app->artifact, 0, sizeof(app->artifact));
    struct zcl_result cleanup = package_resident_close(app);
    return cleanup.ok ? refusal : cleanup;
}
#endif

struct zcl_result package_resident_prepare(struct package_resident *app,
    const struct package_resident_artifact *artifact)
{
    if (!app || !artifact || app->launch.spawned || app->snapshot_directory[0])
        return ZCL_ERR(-1, "resident-prepare: an unused owner and accepted artifact are required");
#if defined(_WIN32)
    return ZCL_ERR(-1, "resident-unavailable: exact process launch is not qualified on Windows");
#else
    /* Admission is named and precedes every side effect: a malformed
     * artifact stages nothing and the owner keeps no copy of it. */
    struct platform_positioned_file source;
    struct platform_positioned_file_snapshot before;
    platform_positioned_file_init(&source);
    struct zcl_result admitted = pr_artifact_admit(artifact, &source, &before);
    if (!admitted.ok) return admitted;
    app->artifact = *artifact;
    struct resident_launch_accepted snapshot = {0};
    char error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    if (!pr_startup_budget(app, error, sizeof(error))) {
        platform_positioned_file_close(&source);
        return pr_prepare_refused(app, ZCL_ERR(-1, "resident-startup-budget: %s", error));
    }
    const char *fault = pr_snapshot(app, (int)platform_positioned_file_native_fd(&source),
                                    &before, &snapshot);
    platform_positioned_file_close(&source);
    if (!fault &&
        !resident_launch_prepare(&app->launch, app->snapshot_image, &snapshot, error, sizeof(error)))
        fault = "the independent snapshot is not an executable image";
    if (fault)
        return pr_prepare_refused(app, ZCL_ERR(-1, "resident-snapshot-refused: %s%s%s",
                                                fault, error[0] ? ": " : "", error));
    return ZCL_OK;
#endif
}

struct zcl_result package_resident_prepare_reuse(struct package_resident *app,
    const struct package_resident_artifact *artifact)
{
    if (!app || !artifact || app->launch.spawned || !app->snapshot_image[0] ||
        !pr_same_digest(app->launch.accepted.image_sha3_hex, artifact->accepted.image_sha3_hex) ||
        app->launch.accepted.image_size != artifact->accepted.image_size)
        return ZCL_ERR(-1, "resident-reuse: idle independent snapshot of the exact artifact required");
    struct resident_launch_accepted accepted = app->launch.accepted;
    resident_launch_close(&app->launch);
    char error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    if (!resident_startup_begin(&app->startup, RESIDENT_STARTUP_PLATFORM_MS,
            RESIDENT_STARTUP_PROTOCOL_MS, error, sizeof(error)) ||
        !resident_launch_prepare(&app->launch, app->snapshot_image, &accepted, error, sizeof(error))) {
        struct zcl_result cleanup = package_resident_close(app);
        if (!cleanup.ok) return cleanup;
        return ZCL_ERR(-1, "resident-reuse: independent snapshot verification failed: %s", error);
    }
    app->artifact = *artifact;
    memset(&app->receipt, 0, sizeof(app->receipt));
    return ZCL_OK;
}

static bool pr_receipt_process_valid(const struct package_resident *app)
{
    const struct resident_receipt *r = &app->receipt;
    uint64_t token = 0;
    bool proof = false;
#if defined(__APPLE__)
    proof = strcmp(r->mapped_proof, "cdhash_suspended") == 0;
#elif defined(__linux__)
    proof = strcmp(r->mapped_proof, "proc_exe_triple") == 0 ||
            strcmp(r->mapped_proof, "fexecve_inode") == 0;
#endif
    return proof && r->pid && r->pid == app->launch.pid && r->start_token &&
        r->start_token == app->launch.start_token &&
        os_proc_pid_start_token(r->pid, &token) && token == r->start_token &&
        pr_bytes_equal(r->nonce, app->launch.nonce, sizeof(r->nonce));
}

/* The receipt's image is the accepted one: its digest and its positioned
 * file identity, both compared in constant time. */
static bool pr_receipt_image_valid(const struct package_resident *app)
{
    const struct resident_receipt *r = &app->receipt;
    const struct resident_launch_accepted *a = &app->launch.accepted;
    volatile uint64_t difference = r->image_volume ^ a->image_volume;
    difference |= r->image_low ^ a->image_low;
    difference |= r->image_high ^ a->image_high;
    difference |= r->image_size ^ a->image_size;
    return difference == 0 &&
        pr_same_digest(r->image_sha3_hex, app->artifact.accepted.image_sha3_hex);
}

static struct zcl_result pr_runtime_grants(struct package_resident_confinement *c)
{
    static const struct {
        const char *path;
        enum package_resident_grant grant;
    } paths[] = {
        {"/usr/lib", PACKAGE_RESIDENT_GRANT_EXECUTE},
        {"/usr/lib64", PACKAGE_RESIDENT_GRANT_EXECUTE},
        {"/etc/ld.so.cache", PACKAGE_RESIDENT_GRANT_READ},
        {"/dev/null", PACKAGE_RESIDENT_GRANT_WRITE},
        {"/dev/urandom", PACKAGE_RESIDENT_GRANT_READ},
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        if (platform_file_shape_read(paths[i].path) == PLATFORM_FILE_SHAPE_MISSING)
            continue;
        ZCL_CHECK(package_resident_confinement_add(c, paths[i].path, paths[i].grant));
    }
    return ZCL_OK;
}

static bool pr_spawn_confined(struct package_resident *app, char *const argv[],
                              char *const envp[], char *error, size_t error_size)
{
    struct package_resident_manifest manifest;
    struct package_resident_confinement confinement;
    package_resident_manifest_init(&manifest);
    struct zcl_result built = package_resident_manifest_profile(
        &manifest, app->snapshot_image, &confinement);
    if (built.ok) built = pr_runtime_grants(&confinement);
    if (!built.ok) {
        (void)snprintf(error, error_size, "%s", built.message);
        package_resident_confinement_release(&confinement);
        return false;
    }
    app->launch.allow_dynamic_image = true;
    bool spawned = resident_launch_spawn_confined(&app->launch, argv, envp,
        &confinement.profile, &app->receipt, error, error_size);
    package_resident_confinement_release(&confinement);
    return spawned;
}

struct zcl_result package_resident_start(struct package_resident *app)
{
    if (!app || app->launch.spawned || !app->snapshot_image[0])
        return ZCL_ERR(-1, "resident-start: prepared unused app required");
    char error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    char *argv[] = {app->snapshot_image, "--resident", app->launch.nonce, NULL};
    char *env[] = {"Z23_RESIDENT_STARTUP_V2=1", NULL};
    if (!resident_startup_check(&app->startup, error, sizeof(error)))
        return ZCL_ERR(-1, "resident-startup-budget: %s", error);
    if (!pr_spawn_confined(app, argv, env, error, sizeof(error)))
        return ZCL_ERR(-1, "resident-spawn-refused: %s", error);
    if (!pr_receipt_process_valid(app) || !pr_receipt_image_valid(app)) {
        struct zcl_result cleanup = package_resident_close(app);
        if (!cleanup.ok) return cleanup;
        return ZCL_ERR(-1, "resident-receipt-refused: accepted image, mapped proof or process identity differs");
    }
    return ZCL_OK;
}
