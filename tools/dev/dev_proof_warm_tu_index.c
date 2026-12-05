/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Publish and resolve untrusted warm translation-unit hints. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "dev_proof_warm_tu_index.h"
#include <string.h>

#if defined(__linux__)
#include "base/hex.h"
#include "sha3/sha3.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#define HINT_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define HINT_NAME_SIZE 70

static bool hint_name(const uint8_t build[32], const char *output,
                      char name[HINT_NAME_SIZE])
{
    char absolute[PATH_MAX];
    if (!build || !output || !*output || output[0] == '/') return false;
    size_t len = strnlen(output, sizeof(absolute) - 1);
    if (len >= sizeof(absolute) - 1) return false;
    absolute[0] = '/';
    memcpy(absolute + 1, output, len + 1);
    if (!zcl_action_root_builtin_dir_canonical(absolute)) return false;

    uint8_t digest[32];
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, build, 32);
    sha3_256_write(&hash, (const uint8_t *)output, len);
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), name);
    memcpy(name + 64, ".hint", sizeof(".hint"));
    return true;
}

static int hint_store(const char *store)
{
    if (!zcl_action_root_builtin_dir_canonical(store) || !store[1]) return -1;
    char path[PATH_MAX];
    memcpy(path, store + 1, strlen(store));
    int dir = open("/", HINT_DIR_FLAGS);
    char *save;
    for (char *part = strtok_r(path, "/", &save); dir >= 0 && part;
         part = strtok_r(NULL, "/", &save)) {
        int next = openat(dir, part, HINT_DIR_FLAGS);
        (void)close(dir);
        dir = next;
    }
    return dir;
}

static int hint_private_dir(int parent, const char *name, bool create)
{
    if (create && mkdirat(parent, name, 0700) != 0 && errno != EEXIST)
        return -1;
    int dir = openat(parent, name, HINT_DIR_FLAGS);
    if (dir < 0) return -1;
    struct stat st;
    if (fstat(dir, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0700 && (!create || fsync(parent) == 0))
        return dir;
    (void)close(dir);
    return -1;
}

static int hint_namespace(const char *store, const uint8_t build[32], bool create)
{
    int dir = hint_store(store);
    if (dir < 0) return -1;
    int hints = hint_private_dir(dir, "tu-hints", create);
    (void)close(dir);
    if (hints < 0) return -1;
    char hex[65];
    zcl_hex_encode(build, 32, hex);
    int result = hint_private_dir(hints, hex, create);
    (void)close(hints);
    return result;
}

static bool hint_private_file(int fd, off_t size)
{
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        st.st_nlink == 1 && (st.st_mode & 07777) == 0600 && st.st_size == size;
}

static bool hint_read_root(int dir, const char *name, uint8_t root[32])
{
    int fd = openat(dir, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t bytes[33];
    ssize_t n = -1;
    if (hint_private_file(fd, 32)) {
        do {
            n = read(fd, bytes, sizeof(bytes));
        } while (n < 0 && errno == EINTR);
    }
    (void)close(fd);
    if (n != 32) return false;
    memcpy(root, bytes, 32);
    return true;
}

static bool hint_write_root(int dir, const char *name, const uint8_t root[32])
{
    static atomic_uint sequence;
    unsigned serial = atomic_fetch_add_explicit(&sequence, 1, memory_order_relaxed);
    char staging[64];
    (void)snprintf(staging, sizeof(staging), ".pending-%ld-%u", (long)getpid(), serial);
    int fd = openat(dir, staging, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0600);
    if (fd < 0) return false;
    ssize_t n = -1;
    if (hint_private_file(fd, 0)) {
        do {
            n = write(fd, root, 32);
        } while (n < 0 && errno == EINTR);
    }
    bool ok = n == 32 && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    if (ok && renameat(dir, staging, dir, name) == 0)
        return fsync(dir) == 0;
    (void)unlinkat(dir, staging, 0);
    return false;
}
#endif

bool zcl_dev_warm_tu_hint_read(const char *store, const uint8_t build_system_id[32],
    const char *output_rel, uint8_t action_root_out[32])
{
#if defined(__linux__)
    char name[HINT_NAME_SIZE];
    if (!action_root_out || !hint_name(build_system_id, output_rel, name)) return false;
    int dir = hint_namespace(store, build_system_id, false);
    if (dir < 0) return false;
    bool ok = hint_read_root(dir, name, action_root_out);
    (void)close(dir);
    return ok;
#else
    (void)store; (void)build_system_id; (void)output_rel; (void)action_root_out;
    return false;
#endif
}

bool zcl_dev_warm_tu_hint_write(const char *store, const uint8_t build_system_id[32],
    const char *output_rel, const uint8_t action_root[32])
{
#if defined(__linux__)
    char name[HINT_NAME_SIZE];
    if (!action_root || !hint_name(build_system_id, output_rel, name)) return false;
    int dir = hint_namespace(store, build_system_id, true);
    if (dir < 0) return false;
    bool ok = hint_write_root(dir, name, action_root);
    (void)close(dir);
    return ok;
#else
    (void)store; (void)build_system_id; (void)output_rel; (void)action_root;
    return false;
#endif
}

/* The action request carries its output in argv, as in the warm TU verifier. */
static const char *hint_output(const struct zcl_action_root_request *action)
{
    if (!action || !action->argv) return NULL;
    const char *output = NULL;
    for (size_t i = 1; i < action->argc; ++i) {
        const char *arg = action->argv[i];
        if (!arg) return NULL;
        if (strcmp(arg, "-o") != 0) continue;
        if (output || ++i == action->argc || !action->argv[i]) return NULL;
        output = action->argv[i];
    }
    return output;
}

enum zcl_dev_warm_tu_status zcl_dev_warm_tu_seal_indexed(const char *store,
    const uint8_t build_system_id[32], const struct zcl_compile_observation *observation,
    const struct zcl_action_root_result *compiled)
{
    enum zcl_dev_warm_tu_status status =
        zcl_dev_warm_tu_seal(store, build_system_id, observation, compiled);
    if (status == ZCL_DEV_WARM_TU_HIT)
        (void)zcl_dev_warm_tu_hint_write(store, build_system_id,
            hint_output(zcl_compile_observation_request(observation)), compiled->root);
    return status;
}

enum zcl_dev_warm_tu_status zcl_dev_warm_tu_restore_indexed(const char *store,
    const uint8_t build_system_id[32], const struct zcl_action_root_request *action,
    bool install_depfile)
{
    uint8_t prior[32];
    if (!zcl_dev_warm_tu_hint_read(store, build_system_id, hint_output(action), prior))
        return ZCL_DEV_WARM_TU_MISS;
    const struct zcl_dev_warm_tu unit = {action, prior, install_depfile};
    return zcl_dev_warm_tu_restore(store, build_system_id, &unit);
}

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_restore_indexed_dir(const char *store,
    const uint8_t build_system_id[32], const struct zcl_action_root_request *actions,
    size_t count, bool install_depfile)
{
    struct zcl_dev_warm_tu_stats stats = {0};
    if (!actions) return (struct zcl_dev_warm_tu_stats){.refused = count};
    for (size_t i = 0; i < count; ++i) {
        switch (zcl_dev_warm_tu_restore_indexed(store, build_system_id, &actions[i],
                                                install_depfile)) {
        case ZCL_DEV_WARM_TU_HIT: ++stats.hits; break;
        case ZCL_DEV_WARM_TU_MISS: ++stats.misses; break;
        case ZCL_DEV_WARM_TU_REFUSED: ++stats.refused; break;
        }
    }
    return stats;
}
