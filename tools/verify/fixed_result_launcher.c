/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0.
 * Root-owned fixed-result launcher preflight over the test_fast profile and
 * pins v2 (z23verify.fixed_result.v2). No observation is issued by
 * this binary until the separate worker/ACK and publisher protocol qualifies. */
#if defined(_WIN32)
#include <errno.h>
#include <stdio.h>
static void frl_win_refuse(void)
{
    errno = ENOSYS;
    fputs("fixed_result_launcher_refuse=unavailable_on_windows\n", stderr);
    fputs("The verification launcher is a POSIX process-tree check and cannot run on Windows.\n", stderr);
}
#else
#define _GNU_SOURCE
#include "base/hex.h"
#include "platform/os_proc.h"
#include "sha3/sha3.h"
#include "verify/fixed_result_contract.h"
#include "verify/fixed_result_source.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define POLICY "/etc/z23verify/fixed_result.policy"
#define PINS "/etc/z23verify/fixed_result.pins"
#define ARGS "/etc/z23verify/fixed_result_fast.args"
#define FILTER "/etc/z23verify/fixed_result.seccomp.bpf"
#define WORKER "/usr/local/libexec/z23-fixed-result-worker"
#define BWRAP "/usr/bin/bwrap"
#define TREE "/usr/local/libexec/z23-tree-closure"
#define SOURCE_IMAGE "/var/lib/z23verify/images/fixed_result/source"
#define TOOL_IMAGE "/var/lib/z23verify/images/fixed_result/tool"
#define CHECK_IMAGE "/var/lib/z23verify/images/fixed_result/check"
#define FILE_LIMIT (128 * 1024 * 1024)
/* Every trust path is opened without following a symlink and without
 * waiting on a FIFO or device, then judged through the descriptor. */
#define DIR_OPEN \
    (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
#define FILE_OPEN (O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
/* Mode bits no trust component carries: setuid, setgid, sticky, and write
 * permission for group or world. */
#define UNSAFE_BITS (07000 | 0022)

static const char *const policy_text =
    "z23verify.fixed_result.policy.v1\n"
    "compiler_uid=60093\n"
    "compiler_gid=60093\n"
    "recorded_cwd=/zclassic23\n"
    "source_image=" SOURCE_IMAGE "\n"
    "tool_image=" TOOL_IMAGE "\n"
    "check_image=" CHECK_IMAGE "\n"
    "worker=" WORKER "\n"
    "bwrap=" BWRAP "\n"
    "tree_closure=" TREE "\n"
    "seccomp_filter=" FILTER "\n"
    "launches=/var/lib/z23verify/launches\n"
    "socket=/run/z23verify/fixed_result.launch.sock\n"
    "request_timeout_ms=30000\n"
    "worker_timeout_ms=30000\n"
    "mounts=tool_ro,source_ro,work_private_tmpfs,tmp_private_tmpfs,dev_null\n"
    "namespaces=user,mount,net,pid,ipc,uts,cgroup\n"
    "network=none\n"
    "fd_inheritance=stdio_only\n";

static int refuse(const char *reason)
{
    fprintf(stderr, "fixed_result_launcher_refuse=%s\n"
            "The verification launcher could not continue. Use the code above "
            "to check the request and the installed verifier configuration "
            "before trying again.\n", reason);
    return 2;
}

/* Byte equality in time independent of where the bytes differ, for SHA3-256
 * digests, image roots and pins. */
static bool bytes_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    if (!a || !b) return false;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < n; i++)
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    return diff == 0;
}

/* A regular file's custody: owned by `owner`, one link, no group or world
 * write, no setuid, setgid or sticky bit, and at most `limit` bytes. */
static bool safe_file(const struct stat *st, uid_t owner, off_t limit)
{
    return S_ISREG(st->st_mode) && st->st_uid == owner && st->st_nlink == 1 &&
           (st->st_mode & UNSAFE_BITS) == 0 &&
           st->st_size >= 0 && st->st_size <= limit;
}

static bool stable_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

/* One opened component, judged through the descriptor itself: owned by
 * `owner`, no group or world write and no setuid, setgid or sticky bit;
 * a directory or a single-link regular file. */
static bool owned_component(int fd, uid_t owner, bool directory)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_uid != owner ||
        (st.st_mode & UNSAFE_BITS) != 0)
        return false;
    return directory ? S_ISDIR(st.st_mode)
                     : safe_file(&st, owner, FILE_LIMIT);
}

/* A component that is neither empty nor "." or "..": the walk never names
 * its own directory or leaves it. */
static bool plain_name(const char *name)
{
    if (name[0] == '\0') return false;
    if (name[0] != '.') return true;
    return name[1] != '\0' && !(name[1] == '.' && name[2] == '\0');
}

/* Walk `rel` (below "/", no leading slash) from the directory `start`, one
 * openat per component. A symlink, a FIFO or device, a foreign owner, a
 * second link, the wrong kind or a "." or ".." component refuses; no
 * lstat-to-open gap remains, and this also refuses a fixture under the
 * shared checkout. The leaf's descriptor, or -1. */
static int open_below(int start, const char *rel, uid_t owner, bool directory)
{
    char part[PATH_MAX];
    size_t len = rel ? strlen(rel) : 0u;
    if (start < 0 || len == 0 || len >= sizeof(part) || rel[0] == '/')
        return -1;
    memcpy(part, rel, len + 1u);
    int fd = dup(start);
    for (char *name = part, *next; fd >= 0 && name; name = next) {
        next = strchr(name, '/');
        if (next) *next++ = '\0';
        bool file = next == NULL && !directory;
        int flags = file ? FILE_OPEN : DIR_OPEN;
        int child = plain_name(name) ? openat(fd, name, flags) : -1;
        (void)close(fd);
        fd = child;
        if (fd >= 0 && !owned_component(fd, owner, !file)) {
            (void)close(fd);
            fd = -1;
        }
    }
    return fd;
}

/* `path`, absolute: every component from "/" down is owned by `owner` and
 * not group- or world-writable; the leaf is a directory or a single-link
 * regular file. The leaf's descriptor, or -1. */
static int open_trusted(const char *path, uid_t owner, bool directory)
{
    if (!path || path[0] != '/' || path[1] == '\0') return -1;
    int anchor = open("/", DIR_OPEN);
    if (anchor < 0) return -1;
    int fd = owned_component(anchor, owner, true)
                 ? open_below(anchor, path + 1, owner, directory) : -1;
    if (close(anchor) != 0 && fd >= 0) {
        (void)close(fd);
        fd = -1;
    }
    return fd;
}

static bool hash_stream(int fd, off_t limit, struct sha3_256_ctx *h)
{
    uint8_t bytes[16384];
    off_t count = 0;
    for (;;) {
        ssize_t n = read(fd, bytes, sizeof(bytes));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return false;
        if (n == 0) return count == limit;
        count += n;
        if (count > limit) return false;
        sha3_256_write(h, bytes, (size_t)n);
    }
}

/* SHA3-256 of the whole file at `fd` into `digest`, which a refusal leaves
 * zeroed: the same single-link inode, size and timestamps before and after
 * the read. */
static bool hash_fd(int fd, uid_t owner, off_t limit, uint8_t digest[32])
{
    if (!digest) return false;
    memset(digest, 0, 32u);
    struct stat before, after;
    if (fstat(fd, &before) != 0 || !safe_file(&before, owner, limit))
        return false;
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    bool ok = hash_stream(fd, before.st_size, &h);
    bool after_ok = fstat(fd, &after) == 0;
    if (!ok || !after_ok || !stable_file(&before, &after)) return false;
    sha3_256_finalize(&h, digest);
    return true;
}

/* The file at `fd` hashes to `expected`. */
static bool pin_fd(int fd, uid_t owner, const uint8_t expected[32])
{
    uint8_t actual[32];
    if (!expected) return false;
    return hash_fd(fd, owner, FILE_LIMIT, actual) &&
           bytes_equal(actual, expected, 32u);
}

static bool pin_file(const char *path, const uint8_t expected[32])
{
    int fd = open_trusted(path, 0, false);
    if (fd < 0) return false;
    bool ok = pin_fd(fd, 0, expected);
    return close(fd) == 0 && ok;
}

static bool pin_self(const uint8_t expected[32])
{
    if (os_proc_self_exe_identity() != OS_PROC_IMAGE_IDENTITY_RUNNING_IMAGE)
        return false;
    FILE *image = os_proc_open_self_exe();
    if (!image) return false;
    bool ok = pin_fd(fileno(image), 0, expected);
    return fclose(image) == 0 && ok;
}

static bool read_fixed_bytes(int fd, char *out, size_t length)
{
    size_t at = 0;
    while (at < length) {
        ssize_t n = read(fd, out + at, length - at);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        at += (size_t)n;
    }
    return true;
}

/* A refused read leaves the caller nothing: `*length` 0 and `out` zeroed,
 * whatever pointers were given. */
static void clear_out(uint8_t *out, size_t cap, size_t *length)
{
    if (length) *length = 0;
    if (out && cap) memset(out, 0, cap);
}

/* The whole file at `fd`, at most cap - 1 bytes, into `out`. Every refusal,
 * an invalid argument or a file that shrank or grew while it was read,
 * leaves `out` all zero and `*length` 0. */
static bool read_exact_fd(int fd, uid_t owner, uint8_t *out, size_t cap,
                          size_t *length)
{
    clear_out(out, cap, length);
    if (!out || !length || cap == 0) return false;
    struct stat before, after;
    bool ok = fstat(fd, &before) == 0 &&
              safe_file(&before, owner, (off_t)cap - 1) && before.st_size > 0;
    if (ok) ok = read_fixed_bytes(fd, (char *)out, (size_t)before.st_size);
    bool after_ok = fstat(fd, &after) == 0;
    if (!ok || !after_ok || !stable_file(&before, &after) ||
        !safe_file(&after, owner, (off_t)cap - 1)) {
        clear_out(out, cap, length);
        return false;
    }
    *length = (size_t)before.st_size;
    return true;
}

static bool read_exact_root_file(const char *path, uint8_t *out, size_t cap,
                                 size_t *length)
{
    int fd = open_trusted(path, 0, false);
    if (fd < 0) {
        clear_out(out, cap, length);
        return false;
    }
    bool ok = read_exact_fd(fd, 0, out, cap, length);
    if (close(fd) != 0) ok = false;
    if (!ok) clear_out(out, cap, length);
    return ok;
}

static void exec_tree_child(int write_fd, const char *path)
{
    if (dup2(write_fd, STDOUT_FILENO) < 0) _exit(127);
    if (close_range(3, ~0u, 0) != 0) _exit(127);
    char *const args[] = {(char *)TREE, "hash", (char *)path, "0", NULL};
    char *const env[] = {"LC_ALL=C", "PATH=/usr/bin:/bin", NULL};
    execve(TREE, args, env);
    _exit(127);
}

static bool capture_tree(int fd, char output[512], size_t *used)
{
    *used = 0;
    for (;;) {
        struct pollfd ready = {.fd = fd, .events = POLLIN};
        if (poll(&ready, 1, 120000) <= 0) return false;
        ssize_t n = read(fd, output + *used, 511 - *used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return false;
        if (n == 0) return true;
        *used += (size_t)n;
        if (*used == 511) return false;
    }
}

static bool wait_tree(pid_t pid, bool captured)
{
    if (!captured) (void)kill(pid, SIGKILL);
    int status = 0;
    pid_t done;
    do { done = waitpid(pid, &status, 0); }
    while (done < 0 && errno == EINTR);
    return captured && done == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

/* The tree checker prints "tree_sha3=<64> content_sha3=<64> ...". Its tree
 * root is the image pin. The source_content pin is not its content root:
 * it is the source content root v2 over the fixed chain, measured below by
 * the same reader and definition the proof receiver uses. */
static bool tree_line_matches(const char *output, size_t used,
                               const uint8_t tree[32])
{
    static const char t[] = "tree_sha3=", c[] = " content_sha3=";
    const size_t t_len = sizeof(t) - 1u, c_len = sizeof(c) - 1u;
    char want[65];
    if (used < t_len + 64u + c_len + 64u + 1u ||
        strncmp(output, t, t_len) != 0 ||
        strncmp(output + t_len + 64u, c, c_len) != 0 ||
        output[t_len + 64u + c_len + 64u] != ' ')
        return false;
    zcl_hex_encode(tree, 32u, want);
    return bytes_equal((const uint8_t *)output + t_len,
                       (const uint8_t *)want, 64u);
}

static bool tree_root_matches(const char *path, const uint8_t tree[32])
{
    int dir = open_trusted(path, 0, true);
    if (dir < 0) return false;
    (void)close(dir);
    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) != 0) return false;
    pid_t pid = fork();
    if (pid < 0) { close(pipefd[0]); close(pipefd[1]); return false; }
    if (pid == 0) exec_tree_child(pipefd[1], path);
    close(pipefd[1]);
    char output[512];
    size_t used = 0;
    bool ok = capture_tree(pipefd[0], output, &used);
    close(pipefd[0]);
    if (!wait_tree(pid, ok)) return false;
    output[used] = '\0';
    return tree_line_matches(output, used, tree);
}

/* The source content root v2 of the fixed chain beneath the directory at
 * `fd`; a refusal leaves `out` zeroed. */
static const char *source_root_fd(int fd, uint8_t out[32])
{
    memset(out, 0, 32u);
    const char *why = zcl_fr_source_chain_root(fd, out);
    if (why) memset(out, 0, 32u);
    return why;
}

static const char *source_content_of(const char *dir, uint8_t out[32])
{
    memset(out, 0, 32u);
    int fd = open(dir, DIR_OPEN);
    if (fd < 0) return "source_content_unreadable";
    const char *why = source_root_fd(fd, out);
    if (close(fd) != 0 && !why) why = "source_content_unreadable";
    if (why) memset(out, 0, 32u);
    return why;
}

/* The source image directory's content root equals its pin, read through
 * the verified descriptor of that directory. */
static bool source_content_matches(const char *dir,
                                   const uint8_t expected[32])
{
    uint8_t content[32];
    int fd = open_trusted(dir, 0, true);
    if (fd < 0) return false;
    bool ok = source_root_fd(fd, content) == NULL;
    if (close(fd) != 0) ok = false;
    return ok && bytes_equal(content, expected, 32u);
}

/* The two roots pins v2 fixes by contract, the fast profile's digest and
 * the fixed environment root, compared here with the launcher's own
 * constant-time check: its decision does not rest on how the codec
 * compared them. NULL, or the contract's token. */
static const char *fixed_roots_match(
    const struct zcl_fixed_result_v2_roots *pins)
{
    uint8_t fast[32], env[32];
    if (!zcl_hex_decode_lower(ZCL_FR_PROFILE_SHA3, fast, 32u))
        return ZCL_FR_WHY_PROFILE;
    zcl_fr_env_fixed_root(env);
    if (!bytes_equal(pins->profile_args, fast, 32u))
        return ZCL_FR_WHY_PROFILE;
    return bytes_equal(pins->environment, env, 32u) ? NULL : ZCL_FR_WHY_ENV;
}

/* Pins v2 (fixed_result_contract.h): a v1 text pins file, a strict
 * profile digest or any framing fault refuses by its contract token, and
 * a refusal leaves `*pins` zeroed. */
static const char *check_policy_and_pins(struct zcl_fixed_result_v2_roots *pins)
{
    uint8_t pins_bytes[2048], policy_bytes[2048];
    size_t pins_length = 0, policy_length = 0;
    const char *why = NULL;
    memset(pins, 0, sizeof(*pins));
    if (!read_exact_root_file(PINS, pins_bytes, sizeof(pins_bytes),
                              &pins_length)) return "pins_unsafe";
    if (!zcl_fr_pins_parse(pins_bytes, pins_length, pins, &why)) return why;
    why = fixed_roots_match(pins);
    if (why) {
        memset(pins, 0, sizeof(*pins));
        return why;
    }
    if (!read_exact_root_file(POLICY, policy_bytes, sizeof(policy_bytes),
                              &policy_length) ||
        policy_length != strlen(policy_text) ||
        memcmp(policy_bytes, policy_text, policy_length) != 0 ||
        !pin_file(POLICY, pins->policy)) {
        memset(pins, 0, sizeof(*pins));
        return "policy_mismatch";
    }
    return NULL;
}

/* zcl_fr_pins_parse refused any environment root but the fixed v2
 * environment and any profile digest but the fast profile, and the
 * launcher compared both again itself (fixed_roots_match). */
static const char *check_files(const struct zcl_fixed_result_v2_roots *pins)
{
    if (!pin_file(ARGS, pins->profile_args)) return "fast_args_mismatch";
    if (!pin_file(WORKER, pins->worker)) return "worker_mismatch";
    if (!pin_self(pins->launcher)) return "launcher_mismatch";
    if (!pin_file(FILTER, pins->seccomp_filter)) return "filter_mismatch";
    if (!pin_file(BWRAP, pins->bwrap)) return "bwrap_mismatch";
    if (!pin_file(TREE, pins->tree_checker)) return "tree_checker_mismatch";
    return NULL;
}

static const char *check_images(const struct zcl_fixed_result_v2_roots *pins)
{
    if (!tree_root_matches(SOURCE_IMAGE, pins->source_image))
        return "source_image_mismatch";
    if (!source_content_matches(SOURCE_IMAGE, pins->source_content))
        return "source_content_mismatch";
    if (!tree_root_matches(TOOL_IMAGE, pins->tool_image))
        return "tool_image_mismatch";
    if (!tree_root_matches(CHECK_IMAGE, pins->check_image))
        return "check_image_mismatch";
    return NULL;
}

/* source-content DIR : the source_content pin value (the first root given
 * to pins-encode) for the source image at DIR, as 64 lowercase hex. Needs
 * no privilege; preflight measures the installed image the same way. */
static int source_content(int count, char **dir)
{
    uint8_t root[32];
    char hex[65];
    if (count != 1) return refuse("request_shape_unsupported");
    const char *why = source_content_of(dir[0], root);
    if (why) return refuse(why);
    zcl_hex_encode(root, 32u, hex);
    return printf("%s\n", hex) == 65 && fflush(stdout) == 0
               ? 0 : refuse("source_content_write_failed");
}

/* pins-encode HEX... : the twelve roots in pins v2 order, written to
 * stdout as a pins v2 file for root to stage. The first, source_content,
 * is what `source-content <source image>` prints. Needs no privilege and
 * trusts nothing; preflight re-checks every root against the files. */
static int pins_encode(int count, char **hex)
{
    struct zcl_fixed_result_v2_roots pins;
    uint8_t out[2048];
    size_t len = 0;
    const char *why = NULL;
    if (count != (int)ZCL_FR_ROOT_COUNT)
        return refuse("request_shape_unsupported");
    for (size_t i = 0; i < ZCL_FR_ROOT_COUNT; i++)
        if (strlen(hex[i]) != 64u ||
            !zcl_hex_decode_lower(hex[i], zcl_fr_root_slot(&pins, i), 32u))
            return refuse(ZCL_FR_WHY_FIELD_MALFORMED);
    if (!zcl_fr_pins_encode(&pins, out, sizeof(out), &len, &why))
        return refuse(why);
    return fwrite(out, 1, len, stdout) == len && fflush(stdout) == 0
               ? 0 : refuse("pins_write_failed");
}

static int frl_main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "source-content") == 0)
        return source_content(argc - 2, argv + 2);
    if (argc >= 2 && strcmp(argv[1], "pins-encode") == 0)
        return pins_encode(argc - 2, argv + 2);
    if (argc != 2 || strcmp(argv[1], "preflight") != 0)
        return refuse("request_shape_unsupported");
    if (getuid() != 0 || geteuid() != 0) return refuse("root_required");
    struct zcl_fixed_result_v2_roots pins;
    memset(&pins, 0, sizeof(pins));
    const char *reason = check_policy_and_pins(&pins);
    if (reason == NULL) reason = check_files(&pins);
    if (reason == NULL) reason = check_images(&pins);
    if (reason != NULL) return refuse(reason);
    puts("pinned_material_ok=1 attest_eligible=0");
    return refuse("isolation_unqualified");
}
#endif

int main(int argc, char **argv)
{
#if defined(_WIN32)
    (void)argc;
    (void)argv;
    frl_win_refuse();
    return 2;
#else
    return frl_main(argc, argv);
#endif
}
