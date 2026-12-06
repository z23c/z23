/* Copyright 2026 Rhett Creighton - Apache 2.0 */
/*
 * Exact resident-launch acceptance. Proves the four invariants the seam
 * sells: a live image that differs from the accepted record is refused
 * before any process exists; a result frame from another launch is refused
 * by name; a failed candidate leaves an already-serving launch intact; a
 * full launch/cancel cycle leaves neither descriptors nor children behind.
 * The real spawn path runs on POSIX (Linux fexecve proof, macOS suspended
 * CodeDirectory proof); Windows asserts the named refusal.
 *
 * The consumer side (package_resident) is held to the same standard: an
 * installed artifact with a malformed digest, a path-escaping or symbolic
 * link locator, a manifest that was never initialised, or a NULL argument
 * is refused BY NAME before anything is staged or spawned, and every
 * refusal leaves no descriptor, child or staged byte behind.
 */
#include "test/test_core.h"

#include "base/hex.h"
#include "platform/os_sandbox.h"
#include "platform/positioned_file.h"
#include "platform/resident_launch.h"
#include "services/package_resident.h"
#include "services/package_resident_manifest.h"
#include "sha3/sha3.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#if !defined(_WIN32)
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define RL_CHECK(name, expr) do {                                         \
    printf("resident_launch: %s... ", (name));                            \
    fflush(stdout);                                                       \
    if (expr) printf("OK\n");                                             \
    else { printf("FAIL\n"); failures++; }                                \
} while (0)

/* A tiny executable fixture: enough for prepare()'s digest/triple checks
 * (no exec happens on the refusal paths). */
static const char rl_script[] = "#!/bin/sh\nexit 0\n";

static bool rl_write_fixture(const char *path)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(rl_script, 1, sizeof(rl_script) - 1, f) ==
              sizeof(rl_script) - 1;
    if (fclose(f) != 0) ok = false;
    if (ok && chmod(path, 0755) != 0) ok = false;
    return ok;
}

/* Capture the acceptance record for a file as it stands right now. */
static bool rl_accept_of(const char *path, struct resident_launch_accepted *a)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot snap;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path) ||
        !platform_positioned_file_snapshot(&file, &snap)) {
        platform_positioned_file_close(&file);
        return false;
    }
    unsigned char digest[32];
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    unsigned char chunk[4096];
    uint64_t offset = 0;
    for (;;) {
        int64_t got = platform_positioned_file_read(&file, chunk, sizeof(chunk),
                                                    offset);
        if (got < 0) { platform_positioned_file_close(&file); return false; }
        if (got == 0) break;
        sha3_256_write(&ctx, chunk, (size_t)got);
        offset += (uint64_t)got;
    }
    sha3_256_finalize(&ctx, digest);
    platform_positioned_file_close(&file);
    zcl_hex_encode(digest, sizeof(digest), a->image_sha3_hex);
    a->image_volume = snap.volume;
    a->image_low = snap.file_low;
    a->image_high = snap.file_high;
    a->image_size = snap.size;
    return true;
}

#if defined(_WIN32)
int test_resident_launch(void)
{
    int failures = 0;
    struct resident_launch wrong;
    struct resident_launch_accepted accepted = {{0}, 0, 0, 0, 0};
    char error[RESIDENT_LAUNCH_ERROR_MAX];
    resident_launch_init(&wrong);
    RL_CHECK("prepare refuses on a platform without descriptor-bound exec",
             !resident_launch_prepare(&wrong, "no-such-image", &accepted,
                                      error, sizeof(error)) &&
             errno == ENOTSUP && error[0]);
    resident_launch_close(&wrong);
    printf("resident_launch: %s (%d failure(s))\n",
           failures ? "FAIL" : "PASS", failures);
    return failures;
}
#else /* POSIX */

static int rl_open_fd_count(void)
{
    int count = 0;
    for (int fd = 3; fd < 1024; fd++) {
        if (fcntl(fd, F_GETFD) != -1) count++;
    }
    return count;
}

static bool rl_wait_reaped(uint64_t pid)
{
    return waitpid((pid_t)pid, NULL, WNOHANG) == -1 && errno == ECHILD;
}

/* Everything prepare() must refuse, before any process exists. */
static int rl_refusal_checks(const char *fixture,
                             const struct resident_launch_accepted *accepted)
{
    int failures = 0;
    char error[RESIDENT_LAUNCH_ERROR_MAX];
    struct resident_launch wrong;
    struct resident_launch_accepted tampered = *accepted;
    tampered.image_sha3_hex[0] = tampered.image_sha3_hex[0] == '0' ? '1' : '0';
    resident_launch_init(&wrong);
    error[0] = '\0';
    RL_CHECK("prepare refuses a tampered digest before any process exists",
             !resident_launch_prepare(&wrong, fixture, &tampered, error,
                                      sizeof(error)) &&
             errno == ESTALE &&
             strstr(error, "accepted record") != NULL);
    resident_launch_close(&wrong);

    struct resident_launch_accepted wrong_triple = *accepted;
    wrong_triple.image_low ^= 1;
    resident_launch_init(&wrong);
    error[0] = '\0';
    RL_CHECK("prepare refuses a replaced positioned-file identity",
             !resident_launch_prepare(&wrong, fixture, &wrong_triple, error,
                                      sizeof(error)) &&
             errno == ESTALE);
    resident_launch_close(&wrong);

    /* Mutate the file AFTER capturing acceptance: the live bytes must not
     * match the accepted record even though the digest field claims it. */
    FILE *swap = fopen(fixture, "wb");
    bool swapped = swap &&
        fputs("#!/bin/sh\nexit 3\n", swap) >= 0 && fclose(swap) == 0 &&
        chmod(fixture, 0755) == 0;
    RL_CHECK("mutate the fixture on disk", swapped);
    struct resident_launch stale_live;
    resident_launch_init(&stale_live);
    error[0] = '\0';
    RL_CHECK("prepare refuses mutated live bytes against the old record",
             !resident_launch_prepare(&stale_live, fixture, accepted, error,
                                      sizeof(error)) &&
             errno == ESTALE);
    resident_launch_close(&stale_live);
    (void)rl_write_fixture(fixture);
    return failures;
}

/* The frame codec: current-nonce results accepted, stale-nonce refused by
 * name. No child process is needed — the peer end of the channel is driven
 * from this test. */
static int rl_codec_checks(const char *fixture,
                           const struct resident_launch_accepted *accepted)
{
    int failures = 0;
    char error[RESIDENT_LAUNCH_ERROR_MAX];
    struct resident_launch codec;
    resident_launch_init(&codec);
    RL_CHECK("prepare accepts the intact image",
             resident_launch_prepare(&codec, fixture, accepted, error,
                                     sizeof(error)));
    int peer[2] = {-1, -1};
    RL_CHECK("codec test channel",
             socketpair(AF_UNIX, SOCK_STREAM, 0, peer) == 0);
    codec.ipc_native = (uintptr_t)peer[0];
    codec.spawned = true;
    struct resident_result_header header;
    unsigned char payload[64];
    struct resident_result_header frame;
    memset(&frame, 0, sizeof(frame));
    (void)snprintf(frame.magic, sizeof(frame.magic), "%s", "z23-res-run-v1");
    (void)snprintf(frame.nonce, sizeof(frame.nonce), "%s", codec.nonce);
    frame.payload_len = 3;
    error[0] = '\0';
    (void)send(peer[1], &frame, sizeof(frame), 0);
    (void)send(peer[1], "ok!", 3, 0);
    RL_CHECK("current-nonce result frame is accepted",
             resident_result_read(&codec, &header, payload, sizeof(payload),
                                  2000, error, sizeof(error)) &&
             header.payload_len == 3 && memcmp(payload, "ok!", 3) == 0);
    memset(&frame, 0, sizeof(frame));
    (void)snprintf(frame.magic, sizeof(frame.magic), "%s", "z23-res-run-v1");
    memset(frame.nonce, 'f', RESIDENT_LAUNCH_NONCE_HEX);
    frame.payload_len = 0;
    (void)send(peer[1], &frame, sizeof(frame), 0);
    error[0] = '\0';
    RL_CHECK("stale-nonce result frame is refused by name",
             !resident_result_read(&codec, &header, payload, sizeof(payload),
                                   2000, error, sizeof(error)) &&
             errno == ESTALE && strstr(error, "result_stale_launch") != NULL);
    close(peer[0]);
    close(peer[1]);
    codec.ipc_native = (uintptr_t)-1;
    codec.spawned = false;
    resident_launch_close(&codec);
    return failures;
}

/* A real, long-lived executable: the receipt's start_token and the
 * /proc/<pid>/exe re-proof are only observable while the child lives, and
 * the cancel path must prove real reaping of a live process. Then a failed
 * candidate against the steady state, and the no-leak proof. */
static int rl_cycle_checks(void)
{
    int failures = 0;
#if defined(__APPLE__)
    const char *sleeper_path = "build/fixtures/rlc_child_v1";
#else
    const char *sleeper_path = "/bin/sleep";
#endif
    char error[RESIDENT_LAUNCH_ERROR_MAX];
    struct resident_launch_accepted sleeper;
    RL_CHECK("capture sleeper acceptance record",
             rl_accept_of(sleeper_path, &sleeper));
    int fds_before = rl_open_fd_count();
    struct resident_launch serving;
    resident_launch_init(&serving);
    error[0] = '\0';
    RL_CHECK("prepare the serving launch",
             resident_launch_prepare(&serving, sleeper_path, &sleeper, error,
                                     sizeof(error)));
    struct resident_receipt receipt;
    memset(&receipt, 0, sizeof(receipt));
#if defined(__APPLE__)
    /* The native thin fixture is within the Darwin launch contract;
     * the system sleep executable may be a universal Mach-O. */
    char *const argv[] = {"rlc_child_v1", "--resident", serving.nonce, "park", NULL};
#else
    char *const argv[] = {"sleep", "30", NULL};
#endif
    char *const envp[] = {NULL};
    bool spawned_serving = resident_launch_spawn(
        &serving, argv, envp, &receipt, error, sizeof(error));
    if (!spawned_serving)
        printf("resident_launch: spawn error: %s (errno=%d)\n",
               error[0] ? error : "<none>", errno);
    RL_CHECK("spawn proves the exact mapped image and issues a receipt",
             spawned_serving && receipt.pid > 0 &&
             receipt.image_sha3_hex[0] &&
             (strcmp(receipt.mapped_proof, "fexecve_inode") == 0 ||
              strcmp(receipt.mapped_proof, "proc_exe_triple") == 0 ||
              strcmp(receipt.mapped_proof, "cdhash_suspended") == 0) &&
             receipt.start_token > 0);
#if defined(__linux__)
    /* The post-exec re-proof must actually run: the receipt names
     * "proc_exe_triple"; "fexecve_inode" means the proof was skipped. */
    RL_CHECK("the /proc/<pid>/exe re-proof ran and named itself on the"
             " receipt",
             strcmp(receipt.mapped_proof, "proc_exe_triple") == 0);
#endif

    int fds_steady = rl_open_fd_count();
    struct resident_launch candidate;
    struct resident_launch_accepted bad_candidate = sleeper;
    bad_candidate.image_high ^= 1;
    resident_launch_init(&candidate);
    error[0] = '\0';
    RL_CHECK("failed candidate is refused before any process exists",
             !resident_launch_prepare(&candidate, sleeper_path,
                                      &bad_candidate, error, sizeof(error)) &&
             errno == ESTALE);
    resident_launch_close(&candidate);
    RL_CHECK("refused candidate leaked no descriptors",
             rl_open_fd_count() == fds_steady);
    RL_CHECK("the serving launch is still current after the refusal",
             serving.spawned && serving.pid == receipt.pid);

    error[0] = '\0';
    RL_CHECK("cancel stops and reaps the resident",
             resident_launch_cancel(&serving, 300, error, sizeof(error)));
    RL_CHECK("the resident left no child behind", rl_wait_reaped(receipt.pid));
    resident_launch_close(&serving);
    RL_CHECK("full cycle leaked no descriptors",
             rl_open_fd_count() == fds_before);
    return failures;
}

/* Stream `in` into the already-open `out`, recording the byte count. */
static bool rl_copy_stream(FILE *in, FILE *out, size_t *size_out)
{
    unsigned char buf[4096];
    size_t total = 0;
    for (;;) {
        size_t got = fread(buf, 1, sizeof(buf), in);
        if (got > 0 && fwrite(buf, 1, got, out) != got) return false;
        total += got;
        if (got < sizeof(buf)) {
            *size_out = total;
            return !ferror(in);
        }
    }
}

/* Copy `src` to `dst`, append `pad` zero bytes (trailing bytes past the
 * ELF's own layout do not change how it executes), and record the original
 * byte count so the caller can flip a byte inside the padding: that yields
 * a same-inode, same-size, different-bytes image that still runs. */
static bool rl_copy_padded(const char *src, const char *dst, size_t pad,
                           size_t *plain_size_out)
{
    FILE *in = fopen(src, "rb");
    if (!in) return false;
    FILE *out = fopen(dst, "wb");
    if (!out) { (void)fclose(in); return false; }
    bool ok = rl_copy_stream(in, out, plain_size_out);
    unsigned char zeros[512] = {0};
    size_t left = pad;
    while (ok && left > 0) {
        size_t chunk = left < sizeof(zeros) ? left : sizeof(zeros);
        if (fwrite(zeros, 1, chunk, out) != chunk) { ok = false; break; }
        left -= chunk;
    }
    if (fclose(out) != 0) ok = false;
    (void)fclose(in);
    if (ok && chmod(dst, 0755) != 0) ok = false;
    return ok;
}

/* Overwrite one byte IN PLACE at `offset`: same inode, same size, changed
 * content — exactly the swap a metadata-only check cannot reliably see on
 * a multigrain-timestamp kernel. */
static bool rl_flip_byte(const char *path, size_t offset)
{
    FILE *f = fopen(path, "r+b");
    if (!f) return false;
    bool ok = fseek(f, (long)offset, SEEK_SET) == 0 && fputc('X', f) == 'X';
    if (fclose(f) != 0) ok = false;
    return ok;
}

/* A same-size, same-inode content swap between prepare and spawn must
 * refuse before fork: ESTALE, a named byte change, and no child. The
 * flipped byte sits in zero padding past the ELF layout, so the swapped
 * image still executes and a missing refusal shows as a successful spawn. */
static int rl_swap_refusal_checks(const char *dir)
{
    int failures = 0;
    char error[RESIDENT_LAUNCH_ERROR_MAX];
    char image[512];
    (void)snprintf(image, sizeof(image), "%s/padded-true", dir);
    size_t plain_size = 0;
#if defined(__APPLE__)
    const char *image_source = "build/fixtures/rlc_child_v1";
#else
    const char *image_source = "/bin/true";
#endif
    RL_CHECK("stage a padded executable image",
             rl_copy_padded(image_source, image, 4096, &plain_size));
    struct resident_launch_accepted accepted;
    RL_CHECK("capture the padded image acceptance record",
             rl_accept_of(image, &accepted));
    int fds_before = rl_open_fd_count();
    struct resident_launch swap;
    resident_launch_init(&swap);
    error[0] = '\0';
    RL_CHECK("prepare accepts the padded image",
             resident_launch_prepare(&swap, image, &accepted, error,
                                     sizeof(error)));
    RL_CHECK("swap same-size bytes in place after prepare",
             rl_flip_byte(image, plain_size + 100));
    struct resident_receipt receipt;
    memset(&receipt, 0, sizeof(receipt));
    char *const argv[] = {"true", NULL};
    char *const envp[] = {NULL};
    error[0] = '\0';
    bool spawned = resident_launch_spawn(&swap, argv, envp, &receipt, error,
                                         sizeof(error));
    RL_CHECK("spawn refuses a same-size content swap before fork",
             !spawned && errno == ESTALE && !swap.spawned && swap.pid == 0 &&
             strstr(error, "bytes changed") != NULL);
    if (spawned) {
        /* Reap the child if the refusal failed so
         * the regression leaves no process behind. */
        char cleanup_error[RESIDENT_LAUNCH_ERROR_MAX];
        (void)resident_launch_cancel(&swap, 300, cleanup_error,
                                     sizeof(cleanup_error));
    }
    resident_launch_close(&swap);
    RL_CHECK("the pre-fork refusal leaked no descriptors",
             rl_open_fd_count() == fds_before);
    return failures;
}

/* ── Installed-app admission and fail-closed launch (package_resident) ────
 *
 * Wave 6 hardening of the consumer side of the seam. A refused admission
 * must be NAMED, must precede every side effect (nothing staged, copied,
 * hashed or removed) and must leave the owner exactly as _init left it. The
 * staging counter is the production unit's own ZCL_TESTING seam: a refusal
 * that stages first and cleans up afterwards cannot pass. A refused
 * confined launch must leave no child and no descriptor behind, and the
 * owner's later close must remove every staged byte. */
static unsigned rl_staging_attempts(void)
{
    extern unsigned package_resident_snapshot_attempts_for_testing(void);
    return package_resident_snapshot_attempts_for_testing();
}

/* Stage `source` as the installed program `path` and build an artifact
 * whose acceptance record was captured from that very file. */
static bool rl_artifact_for(const char *source, const char *path,
                            struct package_resident_artifact *artifact)
{
    size_t plain_size = 0;
    memset(artifact, 0, sizeof(*artifact));
    int written = snprintf(artifact->locator, sizeof(artifact->locator),
                           "%s", path);
    return rl_copy_padded(source, path, 0, &plain_size) && written > 0 &&
           (size_t)written < sizeof(artifact->locator) &&
           rl_accept_of(path, &artifact->accepted);
}

/* True when `refused` is the named refusal `tag`, raised without staging
 * anything and leaving the owner exactly as _init did. Nothing may run
 * between prepare() returning and this check. */
static bool rl_refused_cleanly(const struct package_resident *app,
                               const struct zcl_result *refused,
                               const char *tag, unsigned attempts)
{
    return !refused->ok && refused->message[0] &&
           strstr(refused->message, tag) != NULL &&
           rl_staging_attempts() == attempts &&
           !app->artifact.locator[0] &&
           !app->artifact.accepted.image_sha3_hex[0] &&
           !app->snapshot_directory[0] && !app->snapshot_image[0] &&
           !app->snapshot_lease.held && !app->launch.spawned &&
           app->launch.pinned_native == (uintptr_t)-1;
}

/* One admission refusal, judged and printed under one name. */
static int rl_admission_case(const struct package_resident_artifact *artifact,
                             const char *tag, const char *what)
{
    int failures = 0;
    struct package_resident app;
    package_resident_init(&app);
    unsigned attempts = rl_staging_attempts();
    struct zcl_result refused = package_resident_prepare(&app, artifact);
    bool clean = rl_refused_cleanly(&app, &refused, tag, attempts);
    bool closed = package_resident_close(&app).ok;
    if (!clean || !closed)
        fprintf(stderr, "resident admission: %s: %s (closed=%d)\n", what,
                refused.message, (int)closed);
    RL_CHECK(what, clean && closed);
    return failures;
}

/* 64 characters each; the canonical alphabet is [0-9a-f] only. */
static const char rl_digest_zero[] =
    "0000000000000000000000000000000000000000000000000000000000000000";
static const char rl_digest_upper[] =
    "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
static const char rl_digest_nonhex[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg";

/* A malformed digest is refused BY NAME and BEFORE one byte is staged:
 * empty, truncated, non-hex, non-canonical (uppercase) and the all-zero
 * placeholder a zero-filled record carries. */
static int rl_digest_refusals(const struct package_resident_artifact *good,
                              int fds)
{
    static const char *const malformed[] = {
        "", "abc", rl_digest_zero, rl_digest_upper, rl_digest_nonhex,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
    };
    int failures = 0;
    char what[128];
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); ++i) {
        struct package_resident_artifact artifact = *good;
        memset(artifact.accepted.image_sha3_hex, 0,
               sizeof(artifact.accepted.image_sha3_hex));
        (void)snprintf(artifact.accepted.image_sha3_hex,
                       sizeof(artifact.accepted.image_sha3_hex), "%s",
                       malformed[i]);
        (void)snprintf(what, sizeof(what),
                       "prepare refuses malformed digest case %zu by name before staging",
                       i + 1u);
        failures += rl_admission_case(&artifact, "resident-artifact-digest", what);
    }
    /* No terminator anywhere in the 65-byte field: the longest malformed
     * shape, and the one a strlen() would read past. */
    struct package_resident_artifact artifact = *good;
    memset(artifact.accepted.image_sha3_hex, 'a',
           sizeof(artifact.accepted.image_sha3_hex));
    failures += rl_admission_case(&artifact, "resident-artifact-digest",
        "prepare refuses an unterminated digest field by name before staging");
    RL_CHECK("digest refusals leaked no descriptor", rl_open_fd_count() == fds);
    return failures;
}

static int rl_size_refusals(const struct package_resident_artifact *good,
                            int fds)
{
    int failures = 0;
    struct package_resident_artifact artifact = *good;
    artifact.accepted.image_size = 0;
    failures += rl_admission_case(&artifact, "resident-artifact-size",
        "prepare refuses a zero image size by name before staging");
    artifact = *good;
    artifact.accepted.image_size = 64u * 1024u * 1024u + 1u;
    failures += rl_admission_case(&artifact, "resident-artifact-size",
        "prepare refuses an oversized image by name before staging");
    RL_CHECK("size refusals leaked no descriptor", rl_open_fd_count() == fds);
    return failures;
}

static bool rl_same_file(const char *a, const char *b)
{
    struct stat left, right;
    return stat(a, &left) == 0 && stat(b, &right) == 0 &&
           left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

/* Repeat the containing directory after ".." to resolve to the same image. */
static bool rl_with_dotdot(const char *path, char *out, size_t cap)
{
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) return false;
    const char *parent = slash;
    while (parent > path && parent[-1] != '/') --parent;
    int written = snprintf(out, cap, "%.*s/../%s", (int)(slash - path), path, parent);
    return written > 0 && (size_t)written < cap && rl_same_file(path, out);
}

/* A cwd-relative home for a copy of the fixture: ./test-tmp/<name>_<pid>.
 * The harness tmp root may sit off the cwd (ZCL_TEST_TMPROOT), so a relative
 * locator cannot be derived from the group's own directory. */
static bool rl_relative_image_path(char *relative, size_t cap)
{
    char directory[96];
    int written = snprintf(directory, sizeof(directory),
                           "test-tmp/resident_launch_relative_%d", (int)getpid());
    if (written <= 0 || (size_t)written >= sizeof(directory)) return false;
    if (mkdir("test-tmp", 0700) != 0 && errno != EEXIST) return false;
    if (mkdir(directory, 0700) != 0) return false;
    written = snprintf(relative, cap, "%s/image", directory);
    return written > 0 && (size_t)written < cap;
}

/* Remove the copy and the directory rl_relative_image_path() created. */
static void rl_unstage_relative(const char *relative)
{
    char *directory;
    (void)unlink(relative);
    char *slash = strrchr(relative, '/');
    if (!slash) return;
    directory = strndup(relative, (size_t)(slash - relative));
    if (!directory) return;
    (void)rmdir(directory);
    free(directory);
}

/* Path escapes that still name the accepted bytes: the digest would match,
 * so only the shape of the locator can refuse them. */
static int rl_locator_shape_refusals(const struct package_resident_artifact *good,
                                     int fds)
{
    static const char tag[] = "resident-artifact-locator";
    int failures = 0;
    struct package_resident_artifact artifact = *good;
    char other[1024];
    bool staged = rl_relative_image_path(other, sizeof(other)) &&
                  rl_artifact_for("build/fixtures/rcc_child", other, &artifact);
    RL_CHECK("stage the accepted bytes at a cwd-relative locator", staged);
    if (staged) {
        failures += rl_admission_case(&artifact, tag,
            "prepare refuses a relative locator even though the bytes match");
        rl_unstage_relative(other);
    }
    bool escaping = rl_with_dotdot(good->locator, other, sizeof(other));
    RL_CHECK("derive a '..' locator of the same bytes", escaping);
    if (escaping) {
        artifact = *good;
        (void)snprintf(artifact.locator, sizeof(artifact.locator), "%s", other);
        failures += rl_admission_case(&artifact, tag,
            "prepare refuses a '..' path escape even though the bytes match");
    }
    artifact = *good;
    artifact.locator[0] = '\0';
    failures += rl_admission_case(&artifact, tag,
        "prepare refuses an empty locator by name before staging");
    memset(artifact.locator, 'x', sizeof(artifact.locator));
    failures += rl_admission_case(&artifact, tag,
        "prepare refuses an unterminated locator field by name before staging");
    RL_CHECK("locator shape refusals leaked no descriptor",
             rl_open_fd_count() == fds);
    return failures;
}

/* Locators that name something other than a regular installed file. */
static int rl_locator_object_refusals(const char *dir,
                                      const struct package_resident_artifact *good,
                                      int fds)
{
    static const char tag[] = "resident-artifact-locator";
    int failures = 0;
    char link[1024];
    (void)snprintf(link, sizeof(link), "%s/installed-link", dir);
    RL_CHECK("plant a symbolic link to the accepted bytes",
             symlink(good->locator, link) == 0);
    struct package_resident_artifact artifact = *good;
    (void)snprintf(artifact.locator, sizeof(artifact.locator), "%s", link);
    failures += rl_admission_case(&artifact, tag,
        "prepare refuses a symbolic-link locator even though the bytes match");
    (void)snprintf(artifact.locator, sizeof(artifact.locator), "%s", dir);
    failures += rl_admission_case(&artifact, tag,
        "prepare refuses a directory locator by name before staging");
    (void)snprintf(artifact.locator, sizeof(artifact.locator), "%s/absent", dir);
    failures += rl_admission_case(&artifact, tag,
        "prepare refuses a missing locator by name before staging");
    (void)unlink(link);
    RL_CHECK("locator object refusals leaked no descriptor",
             rl_open_fd_count() == fds);
    return failures;
}

static int rl_locator_parent_refusal(const char *dir,
    const struct package_resident_artifact *good, int fds)
{
    int failures = 0;
    char link[1024];
    (void)snprintf(link, sizeof(link), "%s/parent-link", dir);
    bool linked = symlink("installed", link) == 0;
    struct package_resident_artifact artifact = *good;
    int written = snprintf(artifact.locator, sizeof(artifact.locator), "%s/image", link);
    bool resolves = linked && written > 0 && (size_t)written < sizeof(artifact.locator) &&
                    rl_same_file(artifact.locator, good->locator);
    RL_CHECK("symlinked parent resolves to the original installed image", resolves);
    if (resolves)
        failures += rl_admission_case(&artifact, "resident-artifact-locator",
            "prepare refuses a symlinked parent even though the bytes match");
    if (linked) (void)unlink(link);
    RL_CHECK("symlinked parent refusal leaked no descriptor", rl_open_fd_count() == fds);
    return failures;
}

/* The positive control that makes every refusal above meaningful: the same
 * bytes by their plain absolute path are admitted, staged exactly once,
 * re-verified for reuse and removed by close; a well-formed digest of OTHER
 * bytes is still refused once the staged copy has been hashed. */
static int rl_admission_control(const struct package_resident_artifact *good,
                                int fds)
{
    int failures = 0;
    struct package_resident app;
    struct stat st;
    package_resident_init(&app);
    unsigned attempts = rl_staging_attempts();
    struct zcl_result prepared = package_resident_prepare(&app, good);
    char directory[sizeof(app.snapshot_directory)];
    (void)snprintf(directory, sizeof(directory), "%s", app.snapshot_directory);
    RL_CHECK("control: the well-formed artifact prepares and stages exactly once",
             prepared.ok && rl_staging_attempts() == attempts + 1u &&
             app.snapshot_image[0]);
    RL_CHECK("control: the independent snapshot re-verifies for reuse",
             package_resident_prepare_reuse(&app, good).ok);
    bool closed = package_resident_close(&app).ok;
    RL_CHECK("control: close removes the staged snapshot, directory and lease",
             closed && lstat(directory, &st) != 0 && errno == ENOENT &&
             !app.snapshot_lease.held && !app.snapshot_image[0]);

    struct package_resident_artifact other = *good;
    other.accepted.image_sha3_hex[0] =
        other.accepted.image_sha3_hex[0] == '0' ? '1' : '0';
    package_resident_init(&app);
    struct zcl_result refused = package_resident_prepare(&app, &other);
    bool released = package_resident_close(&app).ok;
    RL_CHECK("a well-formed digest of other bytes is refused and released",
             !refused.ok && strstr(refused.message, "resident-snapshot-refused") != NULL &&
             released && !app.snapshot_image[0] && !app.snapshot_lease.held);
    RL_CHECK("the control cycle leaked no descriptor", rl_open_fd_count() == fds);
    return failures;
}

/* True where the host can arm the Linux sandbox. This gates the behavioural
 * control only: every refusal below holds on every POSIX host. */
static bool rl_confined_host(void)
{
#if defined(__linux__)
    return os_sandbox_landlock_abi() >= 1 && os_sandbox_seccomp_supported();
#else
    return false;
#endif
}

/* Every confined run below gets the same generous budget; the fixture exits
 * at once, so the budget only bounds a regression. */
static struct zcl_result rl_run_confined(struct package_resident *app,
    const struct package_resident_manifest *manifest, const char *const *args,
    size_t n_args, struct package_resident_exit *exit_out)
{
    return package_resident_run_confined(app, manifest, args, n_args, 20000,
                                         exit_out);
}

static int rl_confined_argument_checks(struct package_resident *app, int fds)
{
    int failures = 0;
    struct package_resident_manifest manifest;
    struct package_resident_exit exit_out;
    /* The same vector with and without the hole: "exit" with no argument
     * exits 0, so a silently truncated argv LOOKS like a clean run. */
    static const char *const plain[] = {"exit", "7"};
    static const char *const holed[] = {"exit", NULL, "7"};
    static const char *const many[PACKAGE_RESIDENT_MANIFEST_ARGS + 1u] = {
        "exit", "7"};
    package_resident_manifest_init(&manifest);
    struct zcl_result ran = rl_run_confined(app, &manifest, plain, 2, &exit_out);
    if (rl_confined_host()) {
        RL_CHECK("confined control: a well-formed argument vector runs to exit 7",
                 ran.ok && exit_out.exited && exit_out.code == 7);
        /* Run-to-exit: the reaped child leaves the parent's IPC end without
         * a reader. It must be gone now, or a repeat run on this owner
         * overwrites and leaks it. */
        RL_CHECK("a completed run releases its IPC end and leaves no descriptor behind",
                 app->launch.ipc_native == (uintptr_t)-1 && rl_open_fd_count() == fds);
    } else {
        printf("resident_launch: confined control... SKIP (this host cannot arm the sandbox)\n");
    }

    struct zcl_result refused = rl_run_confined(app, &manifest, holed, 3, &exit_out);
    RL_CHECK("a NULL argument is refused by name, never a silently truncated argv",
             !refused.ok && strstr(refused.message, "args[1]") != NULL);
    RL_CHECK("the refused launch left no child and no descriptor",
             !app->launch.spawned && rl_open_fd_count() == fds);
    refused = package_resident_run_confined(app, &manifest, plain, 2, 0, &exit_out);
    RL_CHECK("a zero timeout is refused before any process",
             !refused.ok && !app->launch.spawned);
    refused = package_resident_run_confined(app, &manifest, plain, 2,
        PACKAGE_RESIDENT_RUN_TIMEOUT_MAX_MS + 1u, &exit_out);
    RL_CHECK("an over-maximum timeout is refused before any process",
             !refused.ok && !app->launch.spawned);
    refused = rl_run_confined(app, &manifest, many,
                              PACKAGE_RESIDENT_MANIFEST_ARGS + 1u, &exit_out);
    RL_CHECK("too many arguments are refused before any process",
             !refused.ok && !app->launch.spawned);
    return failures;
}

static int rl_confined_manifest_checks(struct package_resident *app,
                                       const char *dir, int fds)
{
    int failures = 0;
    struct package_resident_manifest manifest, zero;
    struct package_resident_exit exit_out;
    static const char *const plain[] = {"exit", "7"};
    char link[1024];
    (void)snprintf(link, sizeof(link), "%s/grant-link", dir);
    /* Never _init'ed: every limit is 0 and every grant absent. */
    memset(&zero, 0, sizeof(zero));
    struct zcl_result refused = rl_run_confined(app, &zero, plain, 2, &exit_out);
    RL_CHECK("a zero-initialized manifest is refused by name before any process",
             !refused.ok && strstr(refused.message, "resident-manifest") != NULL &&
             !app->launch.spawned);
    package_resident_manifest_init(&manifest);
    manifest.rlimits.cpu_seconds = 0;
    refused = rl_run_confined(app, &manifest, plain, 2, &exit_out);
    RL_CHECK("a zero CPU limit is refused by name, never run",
             !refused.ok && strstr(refused.message, "resident-manifest") != NULL &&
             !app->launch.spawned);
    RL_CHECK("plant a symbolic-link grant", symlink(dir, link) == 0);
    package_resident_manifest_init(&manifest);
    manifest.read_paths[0] = link;
    manifest.n_read = 1;
    refused = rl_run_confined(app, &manifest, plain, 2, &exit_out);
    RL_CHECK("a symbolic-link grant is refused before any process",
             !refused.ok && !app->launch.spawned);
    manifest.read_paths[0] = "/etc/../etc";
    refused = rl_run_confined(app, &manifest, plain, 2, &exit_out);
    RL_CHECK("a '..' grant is refused before any process",
             !refused.ok && !app->launch.spawned);
    RL_CHECK("the refused manifests left no child and no descriptor",
             !app->launch.spawned && rl_open_fd_count() == fds);
    (void)unlink(link);
    return failures;
}

/* One translator call: its result and how many grant descriptors it left
 * open. Whatever it opened is released before returning, so a check that
 * fails (or a manifest the translator wrongly admits) cannot leak into the
 * descriptor counts of the checks after it. */
static struct zcl_result rl_profile_call(const struct package_resident_manifest *manifest,
    const char *image, struct package_resident_confinement *conf, size_t *opened)
{
    memset(conf, 0, sizeof(*conf));
    struct zcl_result built = package_resident_manifest_profile(manifest, image, conf);
    *opened = conf->n_grant_fds;
    package_resident_confinement_release(conf);
    return built;
}

/* The translator rejects a zero-filled manifest and preserves explicit
 * zero file-size limits. */
static int rl_profile_limit_checks(const char *image)
{
    static const char *const names[] = {"as_bytes", "cpu_seconds", "nofile"};
    int failures = 0;
    struct package_resident_manifest manifest;
    struct package_resident_confinement conf;
    size_t opened = 0;
    char what[96];
    memset(&manifest, 0, sizeof(manifest));
    struct zcl_result refused = rl_profile_call(&manifest, image, &conf, &opened);
    RL_CHECK("profile: a zero-initialized manifest is refused by name and opens nothing",
             !refused.ok && strstr(refused.message, "resident-manifest") != NULL && opened == 0);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        uint64_t *const fields[] = {&manifest.rlimits.as_bytes, &manifest.rlimits.cpu_seconds,
                                    &manifest.rlimits.nofile};
        package_resident_manifest_init(&manifest);
        *fields[i] = 0;
        struct zcl_result r = rl_profile_call(&manifest, image, &conf, &opened);
        (void)snprintf(what, sizeof(what), "profile: a zero %s limit is refused by name", names[i]);
        RL_CHECK(what, !r.ok && strstr(r.message, "resident-manifest") != NULL && opened == 0);
    }
    package_resident_manifest_init(&manifest);
    manifest.rlimits.fsize_bytes = 0;
    struct zcl_result built = rl_profile_call(&manifest, image, &conf, &opened);
    if (built.ok || rl_confined_host())
        RL_CHECK("profile: an explicit zero file-size limit is accepted and preserved",
                 built.ok && conf.profile.rlimits.fsize_bytes == 0);
    else
        RL_CHECK("profile: a zero file-size limit reaches the grant-pinning refusal",
                 !built.ok && strstr(built.message, "grant-pinning-unavailable") != NULL &&
                 opened == 0);
    return failures;
}

/* The translator itself, grants: a relative, '..' or symbolic-link path is
 * refused without leaving a descriptor open; the plain manifest still builds
 * the full confinement, owning exactly the image grant. */
static int rl_profile_checks(const char *dir, const char *image, int fds)
{
    int failures = 0;
    struct package_resident_manifest manifest;
    struct package_resident_confinement conf;
    size_t opened = 0;
    char link[1024];
    (void)snprintf(link, sizeof(link), "%s/profile-link", dir);
    RL_CHECK("plant a symbolic-link grant for the translator",
             symlink(image, link) == 0);
    failures += rl_profile_limit_checks(image);
    package_resident_manifest_init(&manifest);
    manifest.read_paths[0] = link;
    manifest.n_read = 1;
    struct zcl_result refused = rl_profile_call(&manifest, image, &conf, &opened);
    RL_CHECK("profile: a symbolic-link grant is refused and leaves no descriptor open",
             !refused.ok && opened == 0 && rl_open_fd_count() == fds);
    manifest.read_paths[0] = "relative/grant";
    refused = rl_profile_call(&manifest, image, &conf, &opened);
    RL_CHECK("profile: a relative grant is refused", !refused.ok);
    manifest.read_paths[0] = "/etc/../etc";
    refused = rl_profile_call(&manifest, image, &conf, &opened);
    RL_CHECK("profile: a '..' grant is refused", !refused.ok);
    manifest.n_read = 0;
    struct zcl_result built = rl_profile_call(&manifest, image, &conf, &opened);
    if (rl_confined_host())
        RL_CHECK("profile: the plain manifest still builds nnp, Landlock and seccomp",
                 built.ok && opened == 1 && conf.profile.no_new_privs &&
                 conf.profile.landlock && conf.profile.seccomp);
    else
        printf("resident_launch: profile build... SKIP (this host cannot pin grants)\n");
    RL_CHECK("profile checks leaked no descriptor", rl_open_fd_count() == fds);
    (void)unlink(link);
    return failures;
}

/* The launch side of fail-closed: each refusal leaves the owner usable, and
 * the close that follows removes every staged byte and descriptor. */
static int rl_confined_checks(const struct package_resident_artifact *good,
                              const char *dir)
{
    int failures = 0;
    struct package_resident app, spare;
    struct package_resident_manifest manifest;
    struct package_resident_exit exit_out;
    struct stat st;
    static const char *const plain[] = {"exit", "7"};
    char directory[sizeof(app.snapshot_directory)];
    package_resident_init(&app);
    struct zcl_result prepared = package_resident_prepare(&app, good);
    (void)snprintf(directory, sizeof(directory), "%s", app.snapshot_directory);
    RL_CHECK("confined: the admitted artifact prepares", prepared.ok);
    int fds = rl_open_fd_count();
    failures += rl_confined_argument_checks(&app, fds);
    failures += rl_confined_manifest_checks(&app, dir, fds);
    package_resident_manifest_init(&manifest);
    struct zcl_result again = rl_run_confined(&app, &manifest, plain, 2, &exit_out);
    if (rl_confined_host())
        RL_CHECK("the owner still runs to exit 7 after its refusals",
                 again.ok && exit_out.code == 7);
    struct zcl_result twice = package_resident_prepare(&app, good);
    RL_CHECK("a prepared owner refuses a second prepare and keeps its snapshot",
             !twice.ok && strcmp(app.snapshot_directory, directory) == 0 &&
             lstat(app.snapshot_image, &st) == 0);
    package_resident_init(&spare);
    RL_CHECK("start on an unprepared owner is refused by name",
             !package_resident_start(&spare).ok && !spare.launch.spawned);
    RL_CHECK("close on a never-prepared owner is a clean no-op",
             package_resident_close(&spare).ok);
    bool closed = package_resident_close(&app).ok;
    RL_CHECK("close after the refused launches removes every staged byte and descriptor",
             closed && lstat(directory, &st) != 0 && errno == ENOENT &&
             !app.snapshot_lease.held && rl_open_fd_count() == fds - 1);
    return failures;
}

#if defined(__linux__)
static bool rl_start_exchange(struct package_resident *app)
{
    char error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    if (!resident_startup_read(&app->launch, &app->startup, error, sizeof(error))) {
        printf("resident start: startup exchange failed: %s\n", error);
        return false;
    }
    if (!resident_launch_send_frame(&app->launch, "probe", 5, 2000,
                                    error, sizeof(error))) {
        printf("resident start: probe send failed: %s\n", error);
        return false;
    }
    struct resident_result_header header;
    char output[32] = {0};
    bool read = resident_result_read(&app->launch, &header, output,
                                     sizeof(output) - 1, 2000, error, sizeof(error));
    printf("resident start: probe read=%d len=%u text=%.*s error=%s\n", (int)read,
           read ? (unsigned)header.payload_len : 0,
           read ? (int)header.payload_len : 0, read ? output : "", error);
    return read && header.payload_len == 13 &&
           memcmp(output, "CANARY_DENIED", 13) == 0;
}

static int rl_start_confinement(const char *dir)
{
    int failures = 0;
    char installed[512], image[640];
    (void)snprintf(installed, sizeof(installed), "%s/start", dir);
    (void)snprintf(image, sizeof(image), "%s/image", installed);
    RL_CHECK("resident start: lay out an installed dynamic image", mkdir(installed, 0700) == 0);
    struct package_resident_artifact artifact;
    RL_CHECK("resident start: stage the protocol fixture with its acceptance record",
             rl_artifact_for("build/fixtures/rlc_child_v1", image, &artifact));
    struct package_resident app;
    package_resident_init(&app);
    int fds = rl_open_fd_count();
    struct zcl_result prepared = package_resident_prepare(&app, &artifact);
    RL_CHECK("resident start: independent dynamic snapshot prepares", prepared.ok);
    char canary[1024];
    bool planted = false;
    if (prepared.ok) {
        (void)snprintf(canary, sizeof(canary), "%s/canary", app.snapshot_directory);
        planted = rl_write_fixture(canary);
    }
    RL_CHECK("resident start: plant an out-of-manifest canary", planted);
    struct zcl_result started = package_resident_start(&app);
    if (!rl_confined_host()) {
        RL_CHECK("resident start: unavailable OS confinement refuses closed",
                 !started.ok && !app.launch.spawned);
        RL_CHECK("resident start: refusal cleanup", package_resident_close(&app).ok);
        return failures;
    }
    RL_CHECK("resident start: dynamic image launches confined", started.ok);
    bool denied = started.ok && rl_start_exchange(&app);
    RL_CHECK("resident start: child cannot read the snapshot canary", denied);
    int status = 0;
    pid_t reaped = -1;
    if (denied) {
        do { reaped = waitpid((pid_t)app.launch.pid, &status, 0); }
        while (reaped < 0 && errno == EINTR);
    }
    RL_CHECK("resident start: inet socket attempt is killed with SIGSYS",
             denied && reaped == (pid_t)app.launch.pid &&
             WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS);
    if (reaped == (pid_t)app.launch.pid) app.launch.spawned = false;
    RL_CHECK("resident start: remove the test canary", unlink(canary) == 0);
    RL_CHECK("resident start: close removes every staged byte and descriptor",
             package_resident_close(&app).ok && rl_open_fd_count() == fds);
    return failures;
}
#endif

static int rl_package_admission_checks(const char *dir)
{
    int failures = 0;
    char installed[512], image[640];
    (void)snprintf(installed, sizeof(installed), "%s/installed", dir);
    (void)snprintf(image, sizeof(image), "%s/image", installed);
    RL_CHECK("lay out an installed-program directory", mkdir(installed, 0700) == 0);
    /* The static-PIE confined fixture: the only image a confined run admits. */
    struct package_resident_artifact good;
    RL_CHECK("stage the static fixture as an installed program with its acceptance record",
             rl_artifact_for("build/fixtures/rcc_child", image, &good));
    int fds = rl_open_fd_count();
    failures += rl_admission_control(&good, fds);
    failures += rl_digest_refusals(&good, fds);
    failures += rl_size_refusals(&good, fds);
    failures += rl_locator_shape_refusals(&good, fds);
    failures += rl_locator_object_refusals(dir, &good, fds);
    failures += rl_locator_parent_refusal(dir, &good, fds);
    failures += rl_profile_checks(dir, image, fds);
    failures += rl_confined_checks(&good, dir);
#if defined(__linux__)
    failures += rl_start_confinement(dir);
#endif
    return failures;
}

/* Child-only redirection is tested in a forked fixture so fd 3 can be
 * occupied deliberately without replacing a descriptor in the harness. */
static bool rl_stdio_unchanged(const struct stat before[3], const int flags[3])
{
    for (int fd = 0; fd < 3; ++fd) {
        struct stat now;
        if (fstat(fd, &now) != 0 || fcntl(fd, F_GETFD) != flags[fd] ||
            now.st_dev != before[fd].st_dev || now.st_ino != before[fd].st_ino ||
            now.st_rdev != before[fd].st_rdev) return false;
    }
    return true;
}

static bool rl_stdio_wait_log(int fd)
{
    char body[128];
    for (unsigned i = 0; i < 500; ++i) {
        ssize_t n = pread(fd, body, sizeof(body) - 1, 0);
        if (n > 0) {
            body[n] = 0;
            if (strstr(body, "stdout-marker\n") && strstr(body, "stderr-marker\n")) return true;
        }
        struct timespec delay = { .tv_nsec = 10000000 };
        nanosleep(&delay, NULL); /* real-clock: a forked OS child writes these log markers; its scheduling has no injected clock seam. */
    }
    return false;
}

static int rl_stdio_refusals(struct resident_launch *launch, char *const argv[], char *const envp[],
    int logfd, const char *path)
{
    int failures = 0;
    char error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    struct resident_receipt receipt;
    int closedfd = fcntl(logfd, F_DUPFD_CLOEXEC, 20);
    if (closedfd >= 0) close(closedfd);
    launch->log_stdio_fd = closedfd;
    RL_CHECK("closed log refused before spawn", closedfd >= 0 &&
        !resident_launch_spawn(launch, argv, envp, &receipt, error, RESIDENT_LAUNCH_ERROR_MAX) && !launch->spawned);
    int readonly = open(path, O_RDONLY | O_CLOEXEC);
    launch->log_stdio_fd = readonly;
    RL_CHECK("read-only log refused before spawn", readonly >= 0 &&
        !resident_launch_spawn(launch, argv, envp, &receipt, error, RESIDENT_LAUNCH_ERROR_MAX) && !launch->spawned);
    if (readonly >= 0) close(readonly);
    launch->log_stdio_fd = logfd; launch->null_stdio = true;
    RL_CHECK("conflicting stdio policies refused", !resident_launch_spawn(launch, argv, envp, &receipt, error, RESIDENT_LAUNCH_ERROR_MAX) && !launch->spawned);
    launch->null_stdio = false;
    return failures;
}

static int rl_stdio_closed_standard(const char *image, int logfd, int closed_fd)
{
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        close(closed_fd);
        struct resident_launch_accepted accepted;
        struct resident_launch launch; resident_launch_init(&launch);
        char error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
        bool prepared = rl_accept_of(image, &accepted) &&
            resident_launch_prepare(&launch, image, &accepted, error, sizeof(error));
        char *const argv[] = { "rlc_child_v1", "--stdio-probe", NULL };
        char *const envp[] = { NULL };
        struct resident_receipt receipt;
        launch.log_stdio = true; launch.log_stdio_fd = logfd;
        bool refused = prepared && !resident_launch_spawn(&launch, argv, envp, &receipt, error, sizeof(error)) && !launch.spawned;
        if (prepared) resident_launch_close(&launch);
        _exit(refused ? 0 : 1);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return 1;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

static int rl_stdio_no_inherited_log(const char *image, int logfd)
{
    int failures = 0;
    int borrowed = fcntl(logfd, F_DUPFD, 20);
    RL_CHECK("non-CLOEXEC borrowed log available", borrowed >= 20 && !(fcntl(borrowed, F_GETFD) & FD_CLOEXEC));
    if (borrowed < 0) return failures + 1;
    char number[32], error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    (void)snprintf(number, sizeof(number), "%d", borrowed);
    char *const argv[] = { "rlc_child_v1", "--stdio-probe", number, NULL };
    char *const envp[] = { NULL };
    struct resident_launch_accepted accepted;
    struct resident_launch launch; resident_launch_init(&launch);
    bool prepared = rl_accept_of(image, &accepted) && resident_launch_prepare(&launch, image, &accepted, error, sizeof(error));
    RL_CHECK("non-CLOEXEC fixture prepared", prepared);
    if (prepared) {
        struct resident_receipt receipt;
        launch.log_stdio = true; launch.log_stdio_fd = borrowed;
        RL_CHECK("clear previous output", ftruncate(logfd, 0) == 0 && lseek(logfd, 0, SEEK_SET) == 0);
        bool spawned = resident_launch_spawn(&launch, argv, envp, &receipt, error, sizeof(error));
        RL_CHECK("child cannot inherit original log descriptor", spawned && rl_stdio_wait_log(logfd));
        RL_CHECK("borrowed parent fd and flags preserved", fcntl(borrowed, F_GETFD) == 0);
        if (spawned) RL_CHECK("non-CLOEXEC child reaped", resident_launch_cancel(&launch, 20, error, sizeof(error)) && rl_wait_reaped(receipt.pid));
        resident_launch_close(&launch);
    }
    close(borrowed);
    return failures;
}

/* An unconfined child sweeps every ungranted descriptor too: a deliberate
 * non-CLOEXEC parent pipe is closed before the exec (the probe demands
 * EBADF at that number, so its markers only appear when the sweep ran),
 * while the parent's own pipe ends stay open. */
static int rl_no_inherited_pipe(const char *image, int logfd)
{
    int failures = 0;
    int fds[2] = {-1, -1};
    RL_CHECK("non-CLOEXEC parent pipe available", pipe(fds) == 0 && fcntl(fds[0], F_GETFD) == 0);
    if (fds[0] < 0) return failures + 1;
    char number[32], error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    (void)snprintf(number, sizeof(number), "%d", fds[0]);
    char *const argv[] = { "rlc_child_v1", "--stdio-probe", number, NULL };
    char *const envp[] = { NULL };
    struct resident_launch_accepted accepted;
    struct resident_launch launch; resident_launch_init(&launch);
    bool prepared = rl_accept_of(image, &accepted) && resident_launch_prepare(&launch, image, &accepted, error, sizeof(error));
    RL_CHECK("pipe probe fixture prepared", prepared);
    if (prepared) {
        struct resident_receipt receipt;
        launch.log_stdio = true; launch.log_stdio_fd = logfd;
        RL_CHECK("clear previous output", ftruncate(logfd, 0) == 0 && lseek(logfd, 0, SEEK_SET) == 0);
        bool spawned = resident_launch_spawn(&launch, argv, envp, &receipt, error, sizeof(error));
        RL_CHECK("unconfined child closes the non-CLOEXEC parent pipe fd",
                 spawned && rl_stdio_wait_log(logfd) && fcntl(fds[0], F_GETFD) >= 0);
        if (spawned) RL_CHECK("pipe probe child canceled and reaped", resident_launch_cancel(&launch, 20, error, sizeof(error)) && rl_wait_reaped(receipt.pid));
        resident_launch_close(&launch);
    }
    close(fds[0]);
    close(fds[1]);
    return failures;
}

static bool rl_stdio_parent_signals_unchanged(void)
{
    sigset_t current;
    struct sigaction after;
    return sigprocmask(SIG_SETMASK, NULL, &current) == 0 &&
        sigismember(&current, SIGTERM) == 1 &&
        sigaction(SIGPIPE, NULL, &after) == 0 && after.sa_handler == SIG_IGN;
}

static int rl_stdio_signal_child(const char *image, int logfd)
{
    sigset_t blocked;
    sigemptyset(&blocked); sigaddset(&blocked, SIGTERM);
    struct sigaction ignored = {.sa_handler = SIG_IGN};
    if (sigprocmask(SIG_BLOCK, &blocked, NULL) != 0 || sigaction(SIGPIPE, &ignored, NULL) != 0)
        return 1;
    struct resident_launch_accepted accepted;
    struct resident_launch launch; resident_launch_init(&launch);
    char error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    if (!rl_accept_of(image, &accepted) || !resident_launch_prepare(&launch, image, &accepted, error, sizeof(error))) return 1;
    char *const argv[] = { "rlc_child_v1", "--stdio-probe", "signals", NULL };
    char *const envp[] = { NULL };
    struct resident_receipt receipt;
    launch.log_stdio = true; launch.log_stdio_fd = logfd; launch.desktop_signals = true;
    bool cleared = ftruncate(logfd, 0) == 0 && lseek(logfd, 0, SEEK_SET) == 0;
    bool spawned = cleared && resident_launch_spawn(&launch, argv, envp, &receipt, error, sizeof(error));
    bool ok = spawned && rl_stdio_wait_log(logfd) && rl_stdio_parent_signals_unchanged();
    if (spawned) ok = resident_launch_cancel(&launch, 20, error, sizeof(error)) && rl_wait_reaped(receipt.pid) && ok;
    resident_launch_close(&launch);
    return ok ? 0 : 1;
}

static int rl_stdio_signals(const char *image, int logfd)
{
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) _exit(rl_stdio_signal_child(image, logfd));
    int status = 0;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) return 1;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

static bool rl_stdio_capture_parent(struct stat parent[3], int flags[3])
{
    for (int i = 0; i < 3; ++i) {
        flags[i] = fcntl(i, F_GETFD);
        if (flags[i] < 0 || fstat(i, &parent[i]) != 0) return false;
    }
    return true;
}

static int rl_stdio_child(const char *directory)
{
    int failures = 0;
    const char *image = "build/fixtures/rlc_child_v1";
    char path[1024], error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    (void)snprintf(path, sizeof(path), "%s/stdio.log", directory);
    (void)close(3);
    int logfd = open(path, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
    RL_CHECK("stdio test occupies IPC slot 3", logfd == RESIDENT_LAUNCH_CHILD_FD);
    if (logfd != RESIDENT_LAUNCH_CHILD_FD) { if (logfd >= 0) close(logfd); return failures + 1; }
    int fds_before = rl_open_fd_count();
    struct stat parent[3] = {0}; int flags[3];
    if (!rl_stdio_capture_parent(parent, flags)) { close(logfd); return failures + 1; }
    struct resident_launch_accepted accepted;
    struct resident_launch launch; resident_launch_init(&launch);
    bool prepared = rl_accept_of(image, &accepted) &&
        resident_launch_prepare(&launch, image, &accepted, error, sizeof(error));
    RL_CHECK("stdio fixture exact image prepared", prepared);
    if (!prepared) { close(logfd); return failures; }
    char *const argv[] = { "rlc_child_v1", "--stdio-probe", NULL };
    char *const envp[] = { NULL };
    struct resident_receipt receipt;
    launch.log_stdio = true;
    failures += rl_stdio_refusals(&launch, argv, envp, logfd, path);
    bool spawned = resident_launch_spawn(&launch, argv, envp, &receipt, error, sizeof(error));
    if (!spawned) fprintf(stderr, "resident stdio spawn: %s\n", error);
    RL_CHECK("stdio spawn retains exact image proof", spawned && receipt.pid > 0 &&
        (strcmp(receipt.mapped_proof, "fexecve_inode") == 0 ||
         strcmp(receipt.mapped_proof, "proc_exe_triple") == 0 ||
         strcmp(receipt.mapped_proof, "cdhash_suspended") == 0));
    RL_CHECK("stdout and stderr captured; stdin is EOF", spawned && rl_stdio_wait_log(logfd));
    RL_CHECK("parent standard descriptors unchanged", rl_stdio_unchanged(parent, flags));
    if (spawned) RL_CHECK("stdio child canceled and reaped", resident_launch_cancel(&launch, 20, error, sizeof(error)) && rl_wait_reaped(receipt.pid));
    resident_launch_close(&launch);
    RL_CHECK("borrowed log remains open", fcntl(logfd, F_GETFD) >= 0);
    RL_CHECK("stdio spawn closes temporary descriptors", rl_open_fd_count() == fds_before);
    failures += rl_stdio_no_inherited_log(image, logfd);
    failures += rl_no_inherited_pipe(image, logfd);
    RL_CHECK("desktop child signals reset and parent unchanged", rl_stdio_signals(image, logfd) == 0);
    for (int fd = 0; fd < 3; ++fd)
        RL_CHECK("closed standard descriptor refused", rl_stdio_closed_standard(image, logfd, fd) == 0);
    close(logfd);
    RL_CHECK("stdio log removed", unlink(path) == 0);
    return failures;
}

static int rl_stdio_checks(const char *directory)
{
    pid_t child = fork();
    if (child < 0) { perror("resident stdio test fork"); return 1; }
    if (child == 0) _exit(rl_stdio_child(directory) ? 1 : 0);
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) continue;
        return 1;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

int test_resident_launch(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "resident_launch", "x");
    char fixture[512];
    (void)snprintf(fixture, sizeof(fixture), "%s/app.sh", dir);
    RL_CHECK("write executable fixture", rl_write_fixture(fixture));
    struct resident_launch_accepted accepted;
    RL_CHECK("capture the acceptance record",
             rl_accept_of(fixture, &accepted));
    failures += rl_refusal_checks(fixture, &accepted);
    failures += rl_codec_checks(fixture, &accepted);
    failures += rl_swap_refusal_checks(dir);
    failures += rl_package_admission_checks(dir);
    failures += rl_cycle_checks();
    failures += rl_stdio_checks(dir);
    test_rm_rf(dir);
    { extern int resident_result_fragments_run(void);
      failures += resident_result_fragments_run(); }
    printf("resident_launch: %s (%d failure(s))\n",
           failures ? "FAIL" : "PASS", failures);
    return failures;
}
#endif /* POSIX */
