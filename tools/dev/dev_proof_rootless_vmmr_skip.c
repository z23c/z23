/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Parent-only signed PASS history and opt-in cold test selection. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "dev_proof_rootless_vmmr_skip.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool refuse(char *why, size_t cap, const char *reason)
{
    if (why && cap) (void)snprintf(why, cap, "%s", reason);
    return false;
}

static size_t clear_skips(struct zcl_dev_rootless_vmmr_group *groups, size_t count)
{
    for (size_t i = 0; groups && i < count; ++i) groups[i].skipped = false;
    return 0;
}

#if !defined(_WIN32)
#include "dev_proof_rootless_engine.h"
#include "dev_proof_signer.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/directory_compat.h"
#include "platform/process_compat.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "vcs/vcs_object.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define PRIVATE_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define AUDIT_STRIDE 32u
#define SUBSYSTEM_MANIFEST_MAX_BYTES (1024u * 1024u)
#define SUBSYSTEM_RUN_GROUP "subsystem_runner_v1"

static bool nonzero_digest(const uint8_t digest[32])
{
    return digest && memcmp(digest, (const uint8_t[32]){0}, 32) != 0;
}

static bool closure_path(const char *path)
{
    if (!path || strlen(path) >= PATH_MAX) return false;
    for (const char *part = path; ; ) {
        size_t len = strcspn(part, "/");
        if (!len || (len == 1 && part[0] == '.') ||
            (len == 2 && !memcmp(part, "..", 2))) return false;
        for (size_t i = 0; i < len; ++i) {
            unsigned char c = (unsigned char)part[i];
            if (c < 32 || c == 127 || c == '\\' || c == ':') return false;
        }
        if (!part[len]) return true;
        part += len + 1;
    }
}

/* Relative paths have already passed closure_path. Own only intermediate fds. */
static int closure_open(int root, const char *path, int flags)
{
    char component[PATH_MAX];
    int dir = root;
    const char *slash;
    while ((slash = strchr(path, '/')) != NULL) {
        size_t len = (size_t)(slash - path);
        memcpy(component, path, len);
        component[len] = 0;
        int next = openat(dir, component, PRIVATE_DIR_FLAGS);
        if (dir != root) (void)close(dir);
        if (next < 0) return -1;
        dir = next;
        path = slash + 1;
    }
    int fd = openat(dir, path, flags);
    if (dir != root) (void)close(dir);
    return fd;
}

static int closure_root(const char *path)
{
    if (!path || !*path) return -1;
    bool absolute = path[0] == '/';
    int fd = open(absolute ? "/" : ".", PRIVATE_DIR_FLAGS);
    if (fd < 0 || !strcmp(path, "/") || !strcmp(path, ".")) return fd;
    const char *relative = path + absolute;
    int pinned = closure_path(relative) ? closure_open(fd, relative, PRIVATE_DIR_FLAGS) : -1;
    (void)close(fd);
    return pinned;
}

static int closure_file(int root, const char *path, struct stat *st, bool nonempty)
{
    int fd = closure_open(root, path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
    if (fstat(fd, st) == 0 && S_ISREG(st->st_mode) && st->st_size >= (nonempty ? 1 : 0))
        return fd;
    (void)close(fd);
    return -1;
}

static bool closure_unchanged(int fd, const struct stat *before, uint64_t length)
{
    struct stat after;
    if (length != (uint64_t)before->st_size || fstat(fd, &after) != 0) return false;
#if defined(__APPLE__)
    return after.st_size == before->st_size &&
           after.st_mtimespec.tv_sec == before->st_mtimespec.tv_sec &&
           after.st_mtimespec.tv_nsec == before->st_mtimespec.tv_nsec &&
           after.st_ctimespec.tv_sec == before->st_ctimespec.tv_sec &&
           after.st_ctimespec.tv_nsec == before->st_ctimespec.tv_nsec;
#else
    return after.st_size == before->st_size &&
           after.st_mtim.tv_sec == before->st_mtim.tv_sec &&
           after.st_mtim.tv_nsec == before->st_mtim.tv_nsec &&
           after.st_ctim.tv_sec == before->st_ctim.tv_sec &&
           after.st_ctim.tv_nsec == before->st_ctim.tv_nsec;
#endif
}

static void closure_length(struct sha3_256_ctx *sha, uint64_t length)
{
    uint8_t encoded[8];
    for (size_t i = 0; i < sizeof(encoded); ++i) {
        encoded[i] = (uint8_t)length;
        length >>= 8;
    }
    sha3_256_write(sha, encoded, sizeof(encoded));
}

static bool closure_hash_fd(struct sha3_256_ctx *closure, int fd, const char *path,
    const struct stat *st)
{
    struct sha3_256_ctx file;
    sha3_256_init(&file);
    uint8_t bytes[8192], digest[32];
    uint64_t length = 0;
    ssize_t got;
    while ((got = read(fd, bytes, sizeof(bytes))) > 0) {
        length += (uint64_t)got;
        if (length > (uint64_t)st->st_size) break;
        sha3_256_write(&file, bytes, (size_t)got);
    }
    if (got != 0 || !closure_unchanged(fd, st, length)) return false;
    sha3_256_finalize(&file, digest);
    closure_length(closure, strlen(path));
    sha3_256_write(closure, (const uint8_t *)path, strlen(path));
    closure_length(closure, length);
    sha3_256_write(closure, digest, sizeof(digest));
    return true;
}

static bool closure_hash_file(struct sha3_256_ctx *sha, int root, const char *path)
{
    struct stat st;
    int fd = closure_file(root, path, &st, false);
    if (fd < 0) return false;
    bool ok = closure_hash_fd(sha, fd, path, &st);
    return close(fd) == 0 && ok;
}

/* An object line also hashes its sibling depfile. Any other relative regular
 * file is one runtime input. A listed depfile stays refused so it is not hashed
 * both as an entry and as an object's sibling. */
static const char *closure_manifest_entry(struct sha3_256_ctx *sha, int root,
    char path[PATH_MAX], size_t len, char previous[PATH_MAX], size_t *inputs_hashed)
{
    path[len] = 0;
    bool object = len > 2 && !strcmp(path + len - 2, ".o");
    if (!closure_path(path) || (len > 2 && !strcmp(path + len - 2, ".d")))
        return "subsystem_manifest_path";
    int order = strcmp(previous, path);
    if (!order) return "subsystem_manifest_duplicate";
    if (order > 0) return "subsystem_manifest_unsorted";
    if (!closure_hash_file(sha, root, path)) return "subsystem_object_file";
    memcpy(previous, path, len + 1);
    if (!object) {
        *inputs_hashed += 1;
        return NULL;
    }
    path[len - 1] = 'd';
    if (!closure_hash_file(sha, root, path)) return "subsystem_depfile";
    *inputs_hashed += 2;
    return NULL;
}

static const char *closure_manifest_read(struct sha3_256_ctx *sha, int root,
    FILE *file, const struct stat *st, size_t *inputs_hashed)
{
    char entry[PATH_MAX], previous[PATH_MAX] = {0};
    size_t len = 0;
    uint64_t length = 0;
    const char *reason = NULL;
    int c;
    while (!reason && (c = fgetc(file)) != EOF) {
        if (++length > (uint64_t)st->st_size) {
            reason = "subsystem_manifest_file";
        } else if (c == '\n') {
            reason = closure_manifest_entry(sha, root, entry, len, previous, inputs_hashed);
            len = 0;
        } else if (!c || len == sizeof(entry) - 1) {
            reason = "subsystem_manifest_path";
        } else {
            entry[len++] = (char)c;
        }
    }
    if (!reason && (ferror(file) || !closure_unchanged(fileno(file), st, length)))
        reason = "subsystem_manifest_file";
    if (reason) return reason;
    if (!length) return "subsystem_manifest_empty";
    return len ? closure_manifest_entry(sha, root, entry, len, previous, inputs_hashed) : NULL;
}

static const char *closure_manifest(struct sha3_256_ctx *sha, int root, const char *path,
    size_t *inputs_hashed)
{
    struct stat st;
    int fd = closure_file(root, path, &st, false);
    if (fd < 0) return "subsystem_manifest_file";
    if ((uint64_t)st.st_size > SUBSYSTEM_MANIFEST_MAX_BYTES) {
        (void)close(fd);
        return "subsystem_manifest_file";
    }
    FILE *file = fdopen(fd, "r");
    if (!file) {
        (void)close(fd);
        return "subsystem_manifest_file";
    }
    const char *reason = closure_manifest_read(sha, root, file, &st, inputs_hashed);
    if (fclose(file) != 0 && !reason) reason = "subsystem_manifest_file";
    return reason;
}

static const char *subsystem_closure_at(int root, int binary, const struct stat *st,
    const char *binary_path, const char *manifest_path, const uint8_t build[32],
    const uint8_t policy[32], uint8_t digest[32], size_t *inputs_hashed)
{
    static const uint8_t domain[] = "z23.vmmr.subsystem_closure.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, domain, sizeof(domain));
    sha3_256_write(&sha, build, 32);
    sha3_256_write(&sha, policy, 32);
    if (!closure_hash_fd(&sha, binary, binary_path, st)) return "subsystem_binary_file";
    *inputs_hashed = 1;
    const char *reason = closure_manifest(&sha, root, manifest_path, inputs_hashed);
    if (!reason) sha3_256_finalize(&sha, digest);
    return reason;
}

struct parent_store {
    char dir[PATH_MAX];
    char objects[PATH_MAX];
    int lock;
};

static bool enabled(const char *name)
{
    const char *value = getenv(name);
    return value && !strcmp(value, "1");
}

static bool private_dir(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
           st.st_uid == geteuid() && (st.st_mode & 0777) == 0700;
}

/* The outer lock covers both the append and the independently locked pin update. */
static bool store_layout(struct parent_store *store, bool writing)
{
    if (writing && mkdirat(store->lock, ZCL_DEV_VMMR_PARENT_DIR, 0700) != 0 &&
        errno != EEXIST) return false;
    int fd = openat(store->lock, ZCL_DEV_VMMR_PARENT_DIR, PRIVATE_DIR_FLAGS);
    if (fd < 0) return false;
    bool ok = private_dir(fd);
    if (ok && writing)
        ok = mkdirat(fd, "objects", 0700) == 0 || errno == EEXIST;
    int objects = ok ? openat(fd, "objects", PRIVATE_DIR_FLAGS) : -1;
    (void)close(fd);
    if (objects < 0) return false;
    ok = private_dir(objects);
    (void)close(objects);
    return ok;
}

static bool store_open(struct parent_store *store, const char *base, bool writing,
    char *why, size_t cap)
{
    char canonical[PATH_MAX];
    if (!base || (writing && !platform_directory_ensure(base, 0700)) ||
        !realpath(base, canonical) || strcmp(base, canonical) ||
        snprintf(store->dir, sizeof(store->dir), "%s/%s", base, ZCL_DEV_VMMR_PARENT_DIR) >=
            (int)sizeof(store->dir) ||
        snprintf(store->objects, sizeof(store->objects), "%s/objects", store->dir) >=
            (int)sizeof(store->objects))
        return refuse(why, cap, "verdict_parent_directory");
    store->lock = open(base, PRIVATE_DIR_FLAGS);
    if (store->lock < 0) return refuse(why, cap, "verdict_parent_directory");
    if (private_dir(store->lock) && flock(store->lock, writing ? LOCK_EX : LOCK_SH) == 0 &&
        store_layout(store, writing)) return true;
    (void)close(store->lock);
    return refuse(why, cap, "verdict_parent_directory");
}

static bool pin_current(const struct parent_store *store,
    const struct zcl_dev_vmmr_chain *chain, bool writing,
    struct zcl_dev_rootless_vmmr_pin *pin, char *why, size_t cap)
{
    if (writing && chain->leaf_count == 0) {
        char path[PATH_MAX];
        struct stat st;
        int n = snprintf(path, sizeof(path), "%s/%s", store->dir, ZCL_DEV_ROOTLESS_VMMR_PIN);
        if (n > 0 && (size_t)n < sizeof(path) && lstat(path, &st) != 0 && errno == ENOENT)
            return true;
    }
    if (!zcl_dev_rootless_vmmr_pin_read(store->dir, pin, why, cap)) return false;
    return (pin->leaf_count == chain->leaf_count && !memcmp(pin->root, chain->head_root, 32)) ||
           refuse(why, cap, "verdict_pin_chain_mismatch");
}

/* Verify the entire protected snapshot once. The audit-mode index deliberately
 * cannot admit PASS and the single-group reader would replay the MMR for every
 * test. Only this parent's key may sign any leaf in this history. */
static bool parent_leaf(const char *objects, const uint8_t root[32],
    const uint8_t issuer[32], struct zcl_dev_verdict_leaf_v1 *leaf)
{
    uint8_t *wire = NULL, derived[32];
    size_t len = 0;
    bool ok = vcs_object_load_raw_readonly_bounded(objects, root, ZCL_DEV_VERDICT_LEAF_WIRE_BYTES,
                  &wire, &len) == 0 &&
              zcl_dev_verdict_leaf_parse(wire, len, leaf, NULL, 0) &&
              zcl_dev_verdict_leaf_root(leaf, derived, NULL, 0) &&
              zcl_dev_proof_ct_equal(root, derived, 32) &&
              zcl_dev_proof_ct_equal(issuer, leaf->producer_pubkey, 32) &&
              zcl_dev_verdict_leaf_verify(leaf, leaf->key, leaf->group, NULL, 0) &&
              (leaf->verdict == ZCL_DEV_VERDICT_LEAF_PASS ||
               !strcmp(leaf->group, SUBSYSTEM_RUN_GROUP));
    free(wire);
    return ok;
}

static void mark_matches(struct zcl_dev_rootless_vmmr_group *groups, size_t count, bool *failed,
    const struct zcl_dev_verdict_leaf_v1 *leaf)
{
    for (size_t i = 0; i < count; ++i) {
        struct zcl_dev_rootless_vmmr_group *group = &groups[i];
        if (group->cold_only || memcmp(group->key, leaf->key, 32) ||
            strcmp(group->name, leaf->group)) continue;
        /* A successful rerun cannot erase an authenticated disagreement. */
        if (leaf->verdict == ZCL_DEV_VERDICT_LEAF_FAIL) {
            failed[i] = true;
            group->skipped = false;
        } else if (leaf->verdict == ZCL_DEV_VERDICT_LEAF_PASS && !failed[i]) {
            group->skipped = true;
        }
    }
}

static bool verify_history(const struct parent_store *store,
    const struct zcl_dev_vmmr_chain *chain, struct zcl_dev_rootless_vmmr_group *groups,
    size_t count, char *why, size_t cap)
{
    uint8_t issuer[32];
    bool present;
    if (!chain->leaf_count) return true;
    if (!zcl_dev_proof_signer_public(issuer, &present, NULL) || !present)
        return refuse(why, cap, "verdict_parent_signer");
    if (count > ZCL_DEV_VMMR_MAX_LEAVES || (count && !groups))
        return refuse(why, cap, "verdict_parent_arguments");
    bool *failed = count ? zcl_calloc(count, sizeof(*failed), "parent verdict failures") : NULL;
    if (count && !failed) return refuse(why, cap, "verdict_parent_alloc");
    bool ok = true;
    for (size_t i = 0; i < chain->leaf_count; ++i) {
        struct zcl_dev_verdict_leaf_v1 leaf;
        if (!parent_leaf(store->objects, chain->roots + i * 32u, issuer, &leaf)) {
            ok = refuse(why, cap, "verdict_parent_leaf_invalid");
            break;
        }
        mark_matches(groups, count, failed, &leaf);
    }
    free(failed);
    return ok;
}

static size_t keep_cold_sample_tracked(const char *source_id,
    struct zcl_dev_rootless_vmmr_group *groups, size_t count, bool *cold_audit)
{
    uint8_t sample[32];
    sha3_256((const uint8_t *)source_id, strlen(source_id), sample);
    size_t indices[AUDIT_STRIDE], used = 0, block = 0, reused = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!groups[i].skipped) continue;
        indices[used++] = i;
        ++reused;
        if (used == AUDIT_STRIDE) {
            size_t pick = indices[sample[block++ % sizeof(sample)] % used];
            groups[pick].skipped = false;
            if (cold_audit) cold_audit[pick] = true;
            used = 0;
            --reused;
        }
    }
    if (used) {
        size_t pick = indices[sample[block % sizeof(sample)] % used];
        groups[pick].skipped = false;
        if (cold_audit) cold_audit[pick] = true;
        --reused;
    }
    return reused;
}

static bool vmmr_skip_opted_in(void)
{
    return enabled(ZCL_DEV_VMMR_SKIP_ENV) && enabled("ZCL_DEV_PROOF_ROOTLESS") &&
           zcl_dev_vmmr_dir() != NULL;
}

static bool select_skips_core(const char *source_id,
    struct zcl_dev_rootless_vmmr_group *groups, size_t count, bool *cold_audit,
    size_t *out_reused, struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap)
{
    *out_reused = 0;
    if (!vmmr_skip_opted_in()) return refuse(why, cap, "opt_in_disabled");
    struct parent_store store;
    if (!store_open(&store, zcl_dev_vmmr_dir(), false, why, cap)) return false;
    struct zcl_dev_vmmr_chain chain = {0};
    struct zcl_dev_rootless_vmmr_pin pin = {0};
    bool ok = zcl_dev_vmmr_load(store.dir, &chain, why, cap) &&
              pin_current(&store, &chain, false, &pin, why, cap) &&
              verify_history(&store, &chain, groups, count, why, cap);
    zcl_dev_vmmr_release(&chain);
    (void)close(store.lock);
    if (!ok) {
        (void)clear_skips(groups, count);
        return false;
    }
    *head = pin;
    if (why && cap) why[0] = 0;
    *out_reused = keep_cold_sample_tracked(source_id, groups, count, cold_audit);
    return true;
}

static bool sync_chain(const char *dir)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/chain.log", dir) >= (int)sizeof(path)) return false;
    int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    return close(fd) == 0 && ok;
}

static const uint8_t *verdict_prev_head(const struct zcl_dev_rootless_vmmr_pin *head,
    const uint8_t (*roots)[32], size_t written)
{
    if (written) return roots[written - 1];
    return head->leaf_count ? head->root : NULL;
}

static bool append_verdicts(const struct parent_store *store,
    const struct zcl_dev_rootless_vmmr_group *groups, size_t count,
    struct zcl_dev_rootless_vmmr_pin *head, enum zcl_dev_verdict_leaf_verdict verdict,
    char *why, size_t cap)
{
    if (head->leaf_count > UINT64_MAX - count)
        return refuse(why, cap, "verdict_parent_seq_overflow");
    uint8_t (*roots)[32] = zcl_calloc(count, sizeof(*roots), "parent verdict roots");
    if (!roots) return refuse(why, cap, "verdict_parent_alloc");
    size_t written = 0;
    bool ok = true;
    for (size_t i = 0; i < count && ok; ++i) {
        if (groups[i].skipped || groups[i].cold_only) continue;
        uint64_t seq = head->leaf_count + (uint64_t)written + 1u;
        const uint8_t *prev = verdict_prev_head(head, (const uint8_t (*)[32])roots, written);
        /* The observation signer owns and cleanses the seed. */
        ok = zcl_dev_observation_record_chained(store->objects, groups[i].key,
                groups[i].name, verdict, 0, seq, prev, roots[written++], why, cap);
    }
    struct zcl_dev_vmmr_chain after = {0};
    if (ok && written)
        ok = zcl_dev_vmmr_append(store->dir, (const uint8_t (*)[32])roots, written,
                                platform_time_wall_unix(), &after, why, cap);
    free(roots);
    if (ok && written) {
        struct zcl_dev_rootless_vmmr_pin next = {.leaf_count = after.leaf_count};
        memcpy(next.root, after.head_root, 32);
        /* The atomic pin writer leaves a cold miss if publication is interrupted. */
        ok = (sync_chain(store->dir) || refuse(why, cap, "verdict_parent_chain_sync")) &&
             zcl_dev_rootless_vmmr_pin_write(store->dir, &next, why, cap);
        if (ok) *head = next;
    }
    zcl_dev_vmmr_release(&after);
    return ok;
}
#endif

bool zcl_dev_rootless_vmmr_issue_parent_leaves(
    const struct zcl_dev_rootless_vmmr_group *groups, size_t count, bool accepted,
    bool confined, struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap)
{
    if (head) *head = (struct zcl_dev_rootless_vmmr_pin){0};
#if !defined(_WIN32)
    if (!accepted || !confined || !zcl_dev_rootless_confinement_armed())
        return refuse(why, cap, "verdict_parent_requires_confined_acceptance");
    if (!groups || !head || !count || count > ZCL_DEV_VMMR_MAX_LEAVES)
        return refuse(why, cap, "verdict_parent_arguments");
    struct parent_store store;
    if (!store_open(&store, zcl_dev_vmmr_dir(), true, why, cap)) return false;
    struct zcl_dev_vmmr_chain chain = {0};
    struct zcl_dev_rootless_vmmr_pin pin = {0};
    bool ok = zcl_dev_vmmr_load(store.dir, &chain, why, cap) &&
              pin_current(&store, &chain, true, &pin, why, cap) &&
              verify_history(&store, &chain, NULL, 0, why, cap) &&
              append_verdicts(&store, groups, count, &pin, ZCL_DEV_VERDICT_LEAF_PASS, why, cap);
    if (ok) *head = pin;
    zcl_dev_vmmr_release(&chain);
    (void)close(store.lock);
    return ok;
#else
    (void)groups; (void)count; (void)accepted; (void)confined;
    return refuse(why, cap, "verdict_parent_unsupported_win32");
#endif
}

size_t zcl_dev_rootless_vmmr_select_skips(
    const char *source_id, struct zcl_dev_rootless_vmmr_group *groups,
    size_t count, struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap)
{
    if (head) *head = (struct zcl_dev_rootless_vmmr_pin){0};
    (void)clear_skips(groups, count);
#if !defined(_WIN32)
    if (!vmmr_skip_opted_in()) {
        (void)refuse(why, cap, "opt_in_disabled");
        return 0;
    }
    if (!source_id || !groups || !count || !head) return 0;
    size_t reused = 0;
    (void)select_skips_core(source_id, groups, count, NULL, &reused, head, why, cap);
    return reused;
#else
    (void)source_id;
    (void)refuse(why, cap, "verdict_parent_unsupported_win32");
    return 0;
#endif
}

bool zcl_dev_vmmr_subsystem_closure(const char *root_dir, const char *binary_rel_path,
    const char *inputs_manifest_rel_path, const uint8_t build_system_id[32],
    const uint8_t impact_policy_root[32], uint8_t out_closure_sha3[32],
    char *why, size_t why_cap)
{
#if !defined(_WIN32)
    if (!out_closure_sha3) return refuse(why, why_cap, "subsystem_closure_output");
    if (!nonzero_digest(build_system_id)) return refuse(why, why_cap, "subsystem_build_system_id");
    if (!nonzero_digest(impact_policy_root)) return refuse(why, why_cap, "subsystem_impact_policy_root");
    if (!closure_path(binary_rel_path)) return refuse(why, why_cap, "subsystem_binary_path");
    if (!closure_path(inputs_manifest_rel_path)) return refuse(why, why_cap, "subsystem_manifest_path");
    int root = closure_root(root_dir);
    if (root < 0) return refuse(why, why_cap, "subsystem_root_directory");
    struct stat st;
    int binary = closure_file(root, binary_rel_path, &st, true);
    size_t inputs_hashed;
    const char *reason = binary < 0 ? "subsystem_binary_file" :
        subsystem_closure_at(root, binary, &st, binary_rel_path, inputs_manifest_rel_path,
            build_system_id, impact_policy_root, out_closure_sha3, &inputs_hashed);
    if (binary >= 0) (void)close(binary);
    (void)close(root);
    if (reason) return refuse(why, why_cap, reason);
    if (why && why_cap) why[0] = 0;
    return true;
#else
    (void)root_dir; (void)binary_rel_path; (void)inputs_manifest_rel_path;
    (void)build_system_id; (void)impact_policy_root; (void)out_closure_sha3;
    return refuse(why, why_cap, "subsystem_closure_unsupported_win32");
#endif
}

bool zcl_dev_vmmr_subsystem_key(const char *subsystem_name, const char *group_name,
    const uint8_t subsystem_closure_sha3[32], const uint8_t impact_policy_root[32],
    uint8_t out_key[32])
{
#if !defined(_WIN32)
    if (!subsystem_name || !*subsystem_name || !group_name || !*group_name || !out_key ||
        !nonzero_digest(subsystem_closure_sha3) || !nonzero_digest(impact_policy_root))
        return false;
    size_t group_len = strnlen(group_name, ZCL_DEV_VERDICT_LEAF_GROUP_BYTES);
    if (group_len == ZCL_DEV_VERDICT_LEAF_GROUP_BYTES) return false;
    static const uint8_t domain[] = "z23.vmmr.subsystem_leaf.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, domain, sizeof(domain));
    sha3_256_write(&sha, (const uint8_t *)subsystem_name, strlen(subsystem_name) + 1);
    sha3_256_write(&sha, (const uint8_t *)group_name, group_len + 1);
    sha3_256_write(&sha, subsystem_closure_sha3, 32);
    sha3_256_write(&sha, impact_policy_root, 32);
    sha3_256_finalize(&sha, out_key);
    return true;
#else
    (void)subsystem_name; (void)group_name; (void)subsystem_closure_sha3;
    (void)impact_policy_root; (void)out_key;
    return false;
#endif
}

size_t zcl_dev_vmmr_subsystem_can_skip(const char *source_id, const char *subsystem_name,
    const uint8_t subsystem_closure_sha3[32], const uint8_t impact_policy_root[32],
    struct zcl_dev_rootless_vmmr_group *groups, size_t count,
    struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap)
{
    if (head) *head = (struct zcl_dev_rootless_vmmr_pin){0};
    for (size_t i = 0; groups && i < count; ++i) {
        groups[i].skipped = false;
        groups[i].cold_only = true;
    }
    if (!source_id || !groups || !count || count > ZCL_DEV_VMMR_MAX_LEAVES || !head) {
        (void)refuse(why, cap, "subsystem_skip_arguments");
        return 0;
    }
    for (size_t i = 0; i < count; ++i) {
        if (!zcl_dev_vmmr_subsystem_key(subsystem_name, groups[i].name,
                                      subsystem_closure_sha3, impact_policy_root, groups[i].key)) {
            (void)refuse(why, cap, "subsystem_leaf_key");
            return 0;
        }
    }
    for (size_t i = 0; i < count; ++i) groups[i].cold_only = false;
    return zcl_dev_rootless_vmmr_select_skips(source_id, groups, count, head, why, cap);
}

#if !defined(_WIN32) && !defined(__APPLE__)
static int subsystem_execute(int root, int binary, const char *path)
{
    pid_t child = fork();
    if (child == 0) {
        char *const argv[] = {(char *)path, NULL};
        char *const envp[] = {NULL};
        if (fchdir(root) == 0) (void)platform_execve_fd(binary, argv, envp);
        _exit(127);
    }
    if (child < 0) return -1;
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) :
           WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1;
}

/* Suspend reuse before rerunning an admitted PASS. If the run or the
 * subsequent append is interrupted, the unpinned history refuses reuse. */
static bool subsystem_suspend_pin(const struct parent_store *store)
{
    int dir = openat(store->lock, ZCL_DEV_VMMR_PARENT_DIR, PRIVATE_DIR_FLAGS);
    if (dir < 0) return false;
    bool ok = flock(dir, LOCK_EX) == 0 &&
        unlinkat(dir, ZCL_DEV_ROOTLESS_VMMR_PIN, 0) == 0 && fsync(dir) == 0;
    return close(dir) == 0 && ok;
}

static bool subsystem_recheck(int root, int binary, const struct stat *before,
    const char *binary_path, const char *manifest_path, const uint8_t build[32],
    const uint8_t policy[32], const uint8_t expected[32])
{
    uint8_t after[32];
    size_t count;
    struct stat current;
    int fd = closure_file(root, binary_path, &current, true);
    if (fd < 0) return false;
    bool unchanged = current.st_dev == before->st_dev && current.st_ino == before->st_ino &&
        closure_unchanged(binary, before, (uint64_t)before->st_size) &&
        !subsystem_closure_at(root, fd, &current, binary_path, manifest_path,
                              build, policy, after, &count) &&
        !memcmp(expected, after, sizeof(after));
    return close(fd) == 0 && unchanged;
}

static void subsystem_run_cold(const struct parent_store *store, int root, int binary,
    const struct stat *binary_stat, const char *binary_path, const char *manifest_path,
    const uint8_t build[32], const uint8_t policy[32], bool verified, bool hit, bool audit,
    struct zcl_dev_rootless_vmmr_pin pin,
    struct zcl_dev_rootless_vmmr_group *group, struct zcl_dev_vmmr_sub_run_result *out)
{
    if (hit && !subsystem_suspend_pin(store)) return;
    out->child_exit_code = subsystem_execute(root, binary, binary_path);
    group->skipped = false;
    if (out->child_exit_code != 0) {
        out->outcome = SUB_RAN_FAILED;
        if (hit) (void)append_verdicts(store, group, 1, &pin, ZCL_DEV_VERDICT_LEAF_FAIL, NULL, 0);
        return;
    }

    bool unchanged = subsystem_recheck(root, binary, binary_stat, binary_path, manifest_path,
                                       build, policy, out->closure_root);
    if (hit && !unchanged)
        (void)append_verdicts(store, group, 1, &pin, ZCL_DEV_VERDICT_LEAF_FAIL, NULL, 0);
    if (verified && unchanged &&
        append_verdicts(store, group, 1, &pin, ZCL_DEV_VERDICT_LEAF_PASS, NULL, 0))
        out->outcome = audit ? SUB_RAN_PASSED_AUDIT : SUB_RAN_PASSED_RECORDED;
}
static void subsystem_run_locked(const struct parent_store *store, int root, int binary,
    const struct stat *binary_stat, const char *binary_path, const char *manifest_path,
    const uint8_t build[32], const uint8_t policy[32], uint64_t nonce, bool force_cold,
    struct zcl_dev_rootless_vmmr_group *group, struct zcl_dev_vmmr_sub_run_result *out)
{
    struct zcl_dev_vmmr_chain chain = {0};
    struct zcl_dev_rootless_vmmr_pin pin = {0};
    bool verified = zcl_dev_vmmr_load(store->dir, &chain, NULL, 0) &&
        pin_current(store, &chain, true, &pin, NULL, 0) &&
        verify_history(store, &chain, group, 1, NULL, 0);
    zcl_dev_vmmr_release(&chain);

    bool hit = verified && group->skipped;
    bool audit = hit && !force_cold && nonce % AUDIT_STRIDE == group->key[0] % AUDIT_STRIDE;
    if (hit && !force_cold && !audit) {
        out->outcome = SUB_SKIPPED_VERIFIED;
        return;
    }

    subsystem_run_cold(store, root, binary, binary_stat, binary_path, manifest_path,
                       build, policy, verified, hit, audit, pin, group, out);
}

static void subsystem_run(const char *store_dir, const char *root_dir,
    const char *name, const char *binary_path, const char *manifest_path,
    const uint8_t build[32], const uint8_t policy[32], uint64_t nonce, bool force_cold,
    struct zcl_dev_vmmr_sub_run_result *out)
{
    if (!nonzero_digest(build) || !nonzero_digest(policy) ||
        !closure_path(binary_path) || !closure_path(manifest_path)) return;
    int root = closure_root(root_dir);
    if (root < 0) return;

    struct stat st;
    int binary = closure_file(root, binary_path, &st, true);
    struct parent_store store;
    struct zcl_dev_rootless_vmmr_group group = {.name = SUBSYSTEM_RUN_GROUP};
    if (binary >= 0 &&
        !subsystem_closure_at(root, binary, &st, binary_path, manifest_path,
                              build, policy, out->closure_root, &out->inputs_hashed) &&
        zcl_dev_vmmr_subsystem_key(name, group.name, out->closure_root, policy, group.key) &&
        store_open(&store, store_dir, true, NULL, 0)) {
        memcpy(out->key, group.key, sizeof(out->key));
        subsystem_run_locked(&store, root, binary, &st, binary_path, manifest_path,
                             build, policy, nonce, force_cold, &group, out);
        (void)close(store.lock);
    }
    if (binary >= 0) (void)close(binary);
    (void)close(root);
}
#endif

enum zcl_dev_vmmr_sub_outcome zcl_dev_vmmr_run_subsystem(const char *store_dir,
    const char *root_dir, const char *name, const char *binary_path, const char *manifest_path,
    const uint8_t build[32], const uint8_t policy[32], uint64_t nonce, bool force_cold,
    struct zcl_dev_vmmr_sub_run_result *out)
{
    if (!out) return SUB_REFUSED_INVALID;
    *out = (struct zcl_dev_vmmr_sub_run_result){
        .outcome = SUB_REFUSED_INVALID, .child_exit_code = -1,
    };
#if !defined(_WIN32) && !defined(__APPLE__)
    int64_t start = platform_time_monotonic_us();
    subsystem_run(store_dir, root_dir, name, binary_path, manifest_path, build, policy,
                  nonce, force_cold, out);
    int64_t elapsed = platform_time_monotonic_us() - start;
    if (elapsed > 0) out->elapsed_us = (uint64_t)elapsed;
#else
    (void)store_dir; (void)root_dir; (void)name; (void)binary_path; (void)manifest_path;
    (void)build; (void)policy; (void)nonce; (void)force_cold;
#endif
    return out->outcome;
}

#if !defined(_WIN32)
/* Only these in-memory codecs are eligible for full-snapshot reuse. The
 * common runner and its depfiles do not prove per-group runtime closure. */
static bool snapshot_reuse_group(const char *name)
{
    return !strcmp(name, "test_hex_codec") || !strcmp(name, "test_varint_codec") ||
           !strcmp(name, "test_bech32m");
}

static void snapshot_key_prefix(const struct zcl_dev_acceptance_receipt_v1 *receipt,
    const uint8_t helper_root[32], const char *source_id, struct sha3_256_ctx *sha)
{
    static const uint8_t domain[] = "zcl.dev_proof.rootless_parent_snapshot_group.v2";
    const uint8_t *const inputs[] = {
        receipt->source_cas_root,
        receipt->compiler_root, receipt->flags_root, receipt->environment_root,
        receipt->build_graph_root, receipt->impact_policy_root, helper_root,
    };
    sha3_256_init(sha);
    sha3_256_write(sha, domain, sizeof(domain));
    sha3_256_write(sha, (const uint8_t *)source_id, strlen(source_id) + 1);
    for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i)
        sha3_256_write(sha, inputs[i], 32);
}

static bool group_keys(struct zcl_dev_rootless_vmmr_group *groups, size_t count,
    const char *names, const struct sha3_256_ctx *snapshot)
{
    for (size_t i = 0; i < count; ++i) {
        size_t len = strcspn(names, ",");
        if (!len || len >= sizeof(groups[i].name) || (names[len] != (i + 1 < count ? ',' : 0)))
            return false;
        memcpy(groups[i].name, names, len);
        names += len + 1;
        groups[i].cold_only = !snapshot_reuse_group(groups[i].name);
        if (groups[i].cold_only) continue;
        struct sha3_256_ctx key = *snapshot;
        sha3_256_write(&key, (const uint8_t *)groups[i].name, len + 1);
        sha3_256_finalize(&key, groups[i].key);
    }
    return true;
}

static void filter_selector(const struct zcl_dev_rootless_vmmr_run *run, char *selector)
{
    char *out = selector + sizeof("--exact=") - 1;
    for (size_t i = 0; i < run->count; ++i) {
        if (run->groups[i].skipped) continue;
        size_t len = strlen(run->groups[i].name);
        memcpy(out, run->groups[i].name, len);
        out += len;
        *out++ = ',';
    }
    out[-1] = 0; /* At least one hit is sampled and every miss stays cold. */
}

static bool cold_stable(const char *path)
{
    FILE *log = fopen(path, "r");
    if (!log) return false;
    char line[4096];
    bool stable = false;
    while (fgets(line, sizeof(line), log))
        if (!strncmp(line, "SUITE VERDICT ", 14))
            stable = strstr(line, " load_flaky=0 ") != NULL;
    bool read_ok = !ferror(log);
    return fclose(log) == 0 && read_ok && stable;
}

static void bind_skips(const struct zcl_dev_rootless_vmmr_run *run,
    struct zcl_dev_proof_dimension *test)
{
    static const uint8_t domain[] = "zcl.dev_proof.rootless_parent_test.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, domain, sizeof(domain));
    sha3_256_write(&sha, test->receipt_root, 32);
    sha3_256_write(&sha, run->head.root, 32);
    for (size_t i = 0; i < run->count; ++i)
        if (run->groups[i].skipped)
            sha3_256_write(&sha, run->groups[i].key, 32);
    sha3_256_finalize(&sha, test->receipt_root);
    test->selected = (uint32_t)run->count;
    test->reused = (uint32_t)run->reused;
}
#endif

void zcl_dev_rootless_vmmr_prepare(struct zcl_dev_rootless_vmmr_run *run,
    const char *source_id, const struct zcl_dev_acceptance_receipt_v1 *receipt,
    const uint8_t helper_root[32], char *selector, struct zcl_dev_proof_dimension *test,
    const char *phases)
{
#if !defined(_WIN32)
    if (!zcl_dev_vmmr_dir() || !test->selected || strncmp(selector, "--exact=", 8)) return;
    run->groups = zcl_calloc(test->selected, sizeof(*run->groups), "parent verdict groups");
    if (!run->groups) return;
    struct sha3_256_ctx snapshot;
    snapshot_key_prefix(receipt, helper_root, source_id, &snapshot);
    if (!group_keys(run->groups, test->selected, selector + 8, &snapshot)) return;
    run->count = test->selected;
    char why[96] = {0}, note[192];
    run->reused = zcl_dev_rootless_vmmr_select_skips(source_id, run->groups,
        run->count, &run->head, why, sizeof(why));
    if (run->reused) filter_selector(run, selector);
    test->selected -= (uint32_t)run->reused;
    (void)snprintf(note, sizeof(note), "admitted=%zu cold=%u why=%s", run->reused,
                   test->selected, why[0] ? why : "verified_parent_history");
    (void)zcl_dev_proof_phase_note(phases, "verdict_mmr_skip", note);
#else
    (void)run; (void)source_id; (void)receipt; (void)helper_root;
    (void)selector; (void)test; (void)phases;
#endif
}

bool zcl_dev_rootless_vmmr_account(struct zcl_dev_rootless_vmmr_run *run,
    struct zcl_dev_proof_dimension *test, const char *log, char *why, size_t cap)
{
#if !defined(_WIN32)
    if (!run || !run->count) return true;
    run->cold_passed = zcl_dev_rootless_confinement_armed() &&
        test->ran == run->count - run->reused && cold_stable(log);
    if (run->reused && !run->cold_passed)
        return refuse(why, cap, "verdict_mmr_cold_audit_inconclusive");
    if (run->reused) bind_skips(run, test);
#else
    (void)run; (void)test; (void)log; (void)why; (void)cap;
#endif
    return true;
}

#if !defined(_WIN32)
static size_t fresh_key_count(const struct zcl_dev_rootless_vmmr_run *run)
{
    size_t count = 0;
    for (size_t i = 0; i < run->count; ++i)
        count += !run->groups[i].skipped && !run->groups[i].cold_only;
    return count;
}
#endif

void zcl_dev_rootless_vmmr_finish(struct zcl_dev_rootless_vmmr_run *run,
    bool accepted, const char *phases)
{
#if !defined(_WIN32)
    size_t fresh = fresh_key_count(run);
    if (accepted && run->cold_passed && fresh) {
        struct zcl_dev_rootless_vmmr_pin pin;
        char hex[65], why[96] = {0}, note[192];
        if (zcl_dev_rootless_vmmr_issue_parent_leaves(run->groups, run->count,
                                                    true, true, &pin, why, sizeof(why))) {
            zcl_hex_encode(pin.root, sizeof(pin.root), hex);
            (void)snprintf(note, sizeof(note), "issued=%zu mmr_leaf_count=%u mmr_root=%s",
                           fresh, pin.leaf_count, hex);
        } else {
            (void)snprintf(note, sizeof(note), "unavailable why=%s", why);
        }
        (void)zcl_dev_proof_phase_note(phases, "verdict_mmr_parent", note);
    }
#else
    (void)accepted; (void)phases;
#endif
    free(run->groups);
}

static void pkg_cone_zero(struct zcl_dev_vmmr_pkg_result *results, size_t count,
    struct zcl_dev_vmmr_pkg_cone_summary *summary, struct zcl_dev_rootless_vmmr_pin *head)
{
    if (results && count && count <= ZCL_DEV_VMMR_PKG_CONE_MAX)
        memset(results, 0, count * sizeof(*results));
    if (summary) *summary = (struct zcl_dev_vmmr_pkg_cone_summary){0};
    if (head) *head = (struct zcl_dev_rootless_vmmr_pin){0};
}

#if !defined(_WIN32)
#define PKG_CLOSURE_MAX_FILES 4096u

struct pkg_path_item {
    char *rel;
    dev_t dev;
    ino_t ino;
};

struct pkg_path_list {
    struct pkg_path_item *items;
    size_t count;
    size_t cap;
};

static void pkg_write_u32_le(struct sha3_256_ctx *sha, uint32_t value)
{
    uint8_t encoded[4] = {
        (uint8_t)value, (uint8_t)(value >> 8),
        (uint8_t)(value >> 16), (uint8_t)(value >> 24),
    };
    sha3_256_write(sha, encoded, sizeof(encoded));
}

static bool pkg_name_char(unsigned char c, bool first)
{
    if (c >= 'a' && c <= 'z') return true;
    if (first) return false;
    return (c >= '0' && c <= '9') || c == '_';
}

static bool pkg_name_valid(const char *name)
{
    if (!name || !pkg_name_char((unsigned char)name[0], true)) return false;
    size_t len = 1;
    while (name[len]) {
        if (len >= 63u || !pkg_name_char((unsigned char)name[len], false)) return false;
        ++len;
    }
    return true;
}

static bool pkg_has_ext(const char *name, bool headers_only)
{
    size_t len = strlen(name);
    if (len < 3u || name[len - 2] != '.') return false;
    if (name[len - 1] == 'h') return true;
    return !headers_only && name[len - 1] == 'c';
}

static void pkg_paths_free(struct pkg_path_list *list)
{
    for (size_t i = 0; i < list->count; ++i) free(list->items[i].rel);
    free(list->items);
    *list = (struct pkg_path_list){0};
}

static const char *pkg_paths_push(struct pkg_path_list *list, const char *rel,
    const struct stat *st)
{
    if (!closure_path(rel)) return "pkg_closure_path";
    if (list->count >= PKG_CLOSURE_MAX_FILES) return "pkg_closure_too_many";
    if (list->count == list->cap) {
        size_t next = list->cap ? list->cap * 2u : 16u;
        struct pkg_path_item *grown = zcl_realloc(list->items,
            next * sizeof(*grown), "vmmr pkg paths");
        if (!grown) return "pkg_closure_alloc";
        list->items = grown;
        list->cap = next;
    }
    size_t len = strlen(rel);
    char *copy = zcl_malloc(len + 1u, "vmmr pkg path");
    if (!copy) return "pkg_closure_alloc";
    memcpy(copy, rel, len + 1u);
    list->items[list->count++] = (struct pkg_path_item){
        .rel = copy, .dev = st->st_dev, .ino = st->st_ino,
    };
    return NULL;
}

static int pkg_path_cmp(const void *a, const void *b)
{
    const struct pkg_path_item *lhs = a;
    const struct pkg_path_item *rhs = b;
    return strcmp(lhs->rel, rhs->rel);
}

static const char *pkg_open_dir_reason(int err)
{
    return (err == ELOOP || err == ENOTDIR) ? "pkg_closure_non_regular" : "pkg_closure_dir";
}

static const char *pkg_open_optional_dir(int parent_fd, const char *name, int *out_fd)
{
    *out_fd = openat(parent_fd, name, PRIVATE_DIR_FLAGS);
    if (*out_fd >= 0 || errno == ENOENT) return NULL;
    return pkg_open_dir_reason(errno);
}

static const char *pkg_collect_top_file(int pkg_fd, const char *name,
    bool required, struct pkg_path_list *list)
{
    struct stat st;
    if (fstatat(pkg_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) return required ? "pkg_closure_empty" : NULL;
        return "pkg_closure_stat";
    }
    if (!S_ISREG(st.st_mode)) return "pkg_closure_non_regular";
    return pkg_paths_push(list, name, &st);
}

static const char *pkg_scan_entry(int dir_fd, const char *prefix,
    const char *name, bool headers_only, struct pkg_path_list *list)
{
    if (!strcmp(name, ".") || !strcmp(name, "..")) return NULL;
    struct stat st;
    if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) return "pkg_closure_stat";
    if (!S_ISREG(st.st_mode)) return "pkg_closure_non_regular";
    if (!pkg_has_ext(name, headers_only)) return "pkg_closure_non_canonical";
    char rel[PATH_MAX];
    int n = snprintf(rel, sizeof(rel), "%s/%s", prefix, name);
    if (n <= 0 || (size_t)n >= sizeof(rel)) return "pkg_closure_path";
    return pkg_paths_push(list, rel, &st);
}

static const char *pkg_scan_dir_fd(int dir_fd, const char *prefix,
    bool headers_only, struct pkg_path_list *list)
{
    DIR *dir = fdopendir(dir_fd);
    if (!dir) {
        (void)close(dir_fd);
        return "pkg_closure_dir";
    }
    const char *reason = NULL;
    while (!reason) {
        errno = 0;
        struct dirent *ent = readdir(dir);
        if (!ent) {
            if (errno != 0) reason = "pkg_closure_readdir";
            break;
        }
        reason = pkg_scan_entry(dirfd(dir), prefix, ent->d_name, headers_only, list);
    }
    if (closedir(dir) != 0 && !reason) reason = "pkg_closure_dir";
    return reason;
}

static const char *pkg_collect_subdir(int pkg_fd, const char *sub,
    struct pkg_path_list *list)
{
    int fd = -1;
    const char *reason = pkg_open_optional_dir(pkg_fd, sub, &fd);
    if (reason || fd < 0) return reason;
    return pkg_scan_dir_fd(fd, sub, false, list);
}

static const char *pkg_check_include_entries(DIR *dir, const char *package_name, bool *seen)
{
    for (;;) {
        errno = 0;
        struct dirent *ent = readdir(dir);
        if (!ent) return errno ? "pkg_closure_readdir" : NULL;
        if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
        if (!strcmp(ent->d_name, package_name)) {
            *seen = true;
            continue;
        }
        return "pkg_closure_non_canonical";
    }
}

static const char *pkg_collect_include(int pkg_fd, const char *package_name,
    struct pkg_path_list *list)
{
    int inc_fd = -1;
    const char *reason = pkg_open_optional_dir(pkg_fd, "include", &inc_fd);
    if (reason || inc_fd < 0) return reason;
    DIR *dir = fdopendir(inc_fd);
    if (!dir) {
        (void)close(inc_fd);
        return "pkg_closure_dir";
    }
    bool seen = false;
    reason = pkg_check_include_entries(dir, package_name, &seen);
    int sub_fd = -1;
    if (!reason && seen) reason = pkg_open_optional_dir(dirfd(dir), package_name, &sub_fd);
    if (closedir(dir) != 0 && !reason) reason = "pkg_closure_dir";
    if (reason || sub_fd < 0) {
        if (sub_fd >= 0) (void)close(sub_fd);
        return reason;
    }
    char prefix[80];
    (void)snprintf(prefix, sizeof(prefix), "include/%s", package_name);
    return pkg_scan_dir_fd(sub_fd, prefix, true, list);
}

static const char *pkg_collect_all(int pkg_fd, const char *package_name,
    struct pkg_path_list *list)
{
    const char *reason = pkg_collect_top_file(pkg_fd, "zcode-package.json", true, list);
    if (!reason) reason = pkg_collect_top_file(pkg_fd, "Makefile", false, list);
    if (!reason) reason = pkg_collect_include(pkg_fd, package_name, list);
    if (!reason) reason = pkg_collect_subdir(pkg_fd, "src", list);
    if (!reason) reason = pkg_collect_subdir(pkg_fd, "tests", list);
    if (!reason) reason = pkg_collect_subdir(pkg_fd, "app", list);
    return reason;
}

static bool pkg_hash_fd(int fd, const struct stat *st, uint8_t digest[32], uint64_t *out_len)
{
    struct sha3_256_ctx file;
    sha3_256_init(&file);
    uint8_t bytes[8192];
    uint64_t length = 0;
    ssize_t got;
    while ((got = read(fd, bytes, sizeof(bytes))) != 0) {
        if (got < 0) {
            if (errno == EINTR) continue;
            break;
        }
        length += (uint64_t)got;
        if (length > (uint64_t)st->st_size) break;
        sha3_256_write(&file, bytes, (size_t)got);
    }
    if (got != 0 || !closure_unchanged(fd, st, length)) return false;
    sha3_256_finalize(&file, digest);
    *out_len = length;
    return true;
}

static const char *pkg_hash_file(struct sha3_256_ctx *closure, int pkg_fd,
    const struct pkg_path_item *item)
{
    struct stat st;
    int fd = closure_file(pkg_fd, item->rel, &st, false);
    if (fd < 0) return errno == ELOOP ? "pkg_closure_non_regular" : "pkg_closure_file";
    uint8_t digest[32];
    uint64_t length = 0;
    bool ok = st.st_dev == item->dev && st.st_ino == item->ino &&
              pkg_hash_fd(fd, &st, digest, &length);
    if (close(fd) != 0 || !ok) return "pkg_closure_file";
    size_t rel_len = strlen(item->rel);
    pkg_write_u32_le(closure, (uint32_t)rel_len);
    sha3_256_write(closure, (const uint8_t *)item->rel, rel_len);
    closure_length(closure, length);
    sha3_256_write(closure, digest, sizeof(digest));
    return NULL;
}

static const char *pkg_closure_at(int pkg_fd, const char *package_name,
    const uint8_t build[32], const uint8_t policy[32],
    uint8_t out_digest[32], uint32_t *out_count)
{
    struct pkg_path_list list = {0};
    const char *reason = pkg_collect_all(pkg_fd, package_name, &list);
    if (!reason && !list.count) reason = "pkg_closure_empty";
    if (!reason) {
        qsort(list.items, list.count, sizeof(list.items[0]), pkg_path_cmp);
        static const uint8_t domain[] = "z23.vmmr.pkg.closure.v1";
        struct sha3_256_ctx sha;
        size_t name_len = strlen(package_name);
        sha3_256_init(&sha);
        sha3_256_write(&sha, domain, sizeof(domain));
        pkg_write_u32_le(&sha, (uint32_t)name_len);
        sha3_256_write(&sha, (const uint8_t *)package_name, name_len);
        sha3_256_write(&sha, build, 32);
        sha3_256_write(&sha, policy, 32);
        pkg_write_u32_le(&sha, (uint32_t)list.count);
        for (size_t i = 0; !reason && i < list.count; ++i)
            reason = pkg_hash_file(&sha, pkg_fd, &list.items[i]);
        if (!reason) {
            sha3_256_finalize(&sha, out_digest);
            *out_count = (uint32_t)list.count;
        }
    }
    pkg_paths_free(&list);
    return reason;
}

static const char *pkg_closure_args_reason(const char *package_name,
    const char *package_rel_dir, const uint8_t build_system_id[32],
    const uint8_t impact_policy_root[32], const uint8_t out_closure_sha3[32])
{
    if (!out_closure_sha3) return "pkg_closure_output";
    if (!pkg_name_valid(package_name)) return "pkg_closure_name";
    if (!closure_path(package_rel_dir)) return "pkg_closure_path";
    if (!nonzero_digest(build_system_id)) return "pkg_closure_build_system_id";
    if (!nonzero_digest(impact_policy_root)) return "pkg_closure_impact_policy_root";
    return NULL;
}

static bool pkg_cone_args_ok(const char *source_id, const char *root_dir,
    const struct zcl_dev_vmmr_pkg_spec *pkgs, size_t count,
    const struct zcl_dev_vmmr_pkg_result *results,
    const struct zcl_dev_vmmr_pkg_cone_summary *summary,
    const struct zcl_dev_rootless_vmmr_pin *head)
{
    if (!source_id || !*source_id || !root_dir || !pkgs) return false;
    if (!results || !summary || !head) return false;
    return count >= 1u && count <= ZCL_DEV_VMMR_PKG_CONE_MAX;
}

static const char *pkg_cone_validate(const struct zcl_dev_vmmr_pkg_spec *pkgs, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!pkg_name_valid(pkgs[i].package_name)) return "pkg_closure_name";
        for (size_t j = i + 1; j < count; ++j)
            if (pkgs[j].package_name && !strcmp(pkgs[i].package_name, pkgs[j].package_name))
                return "pkg_cone_duplicate";
    }
    return NULL;
}

static bool pkg_cone_build_groups(const char *root_dir,
    const struct zcl_dev_vmmr_pkg_spec *pkgs, size_t count,
    const uint8_t build_system_id[32], const uint8_t impact_policy_root[32],
    struct zcl_dev_vmmr_pkg_result *results,
    struct zcl_dev_rootless_vmmr_group *groups, char *why, size_t why_cap)
{
    for (size_t i = 0; i < count; ++i) {
        if (!zcl_dev_vmmr_package_closure(root_dir, pkgs[i].package_name,
                pkgs[i].package_rel_dir, build_system_id, impact_policy_root,
                results[i].closure_sha3, &results[i].files_hashed, why, why_cap))
            return false;
        if (!zcl_dev_vmmr_package_key(pkgs[i].package_name, results[i].closure_sha3,
                impact_policy_root, results[i].key))
            return refuse(why, why_cap, "pkg_cone_key");
        int n = snprintf(groups[i].name, sizeof(groups[i].name),
                         ZCL_DEV_VMMR_PKG_GROUP_PREFIX "%s", pkgs[i].package_name);
        if (n <= 0 || (size_t)n >= sizeof(groups[i].name))
            return refuse(why, why_cap, "pkg_cone_group_name");
        memcpy(groups[i].key, results[i].key, sizeof(groups[i].key));
        groups[i].skipped = false;
        groups[i].cold_only = false;
    }
    return true;
}

static void pkg_cone_summarize(const struct zcl_dev_rootless_vmmr_group *groups,
    const bool *cold_audit, size_t count, struct zcl_dev_vmmr_pkg_result *results,
    struct zcl_dev_vmmr_pkg_cone_summary *summary)
{
    summary->total = count;
    for (size_t i = 0; i < count; ++i) {
        results[i].skipped = groups[i].skipped;
        results[i].cold_audit = !groups[i].skipped && cold_audit[i];
        if (results[i].skipped) ++summary->reused;
        else if (results[i].cold_audit) ++summary->cold_audit;
        else ++summary->cold_miss;
    }
}
#endif

static bool pkg_closure_fail(uint8_t out_closure_sha3[32], uint32_t *out_files_hashed,
    char *why, size_t why_cap, const char *reason)
{
    if (out_closure_sha3) memset(out_closure_sha3, 0, 32);
    if (out_files_hashed) *out_files_hashed = 0;
    return refuse(why, why_cap, reason);
}

bool zcl_dev_vmmr_package_closure(const char *root_dir, const char *package_name,
    const char *package_rel_dir, const uint8_t build_system_id[32],
    const uint8_t impact_policy_root[32], uint8_t out_closure_sha3[32],
    uint32_t *out_files_hashed, char *why, size_t why_cap)
{
#if !defined(_WIN32)
    const char *bad = pkg_closure_args_reason(package_name, package_rel_dir,
        build_system_id, impact_policy_root, out_closure_sha3);
    if (bad) return pkg_closure_fail(out_closure_sha3, out_files_hashed, why, why_cap, bad);
    int root = closure_root(root_dir);
    if (root < 0)
        return pkg_closure_fail(out_closure_sha3, out_files_hashed, why, why_cap,
            "pkg_closure_root_directory");
    int pkg_fd = closure_open(root, package_rel_dir, PRIVATE_DIR_FLAGS);
    int open_err = errno;
    (void)close(root);
    if (pkg_fd < 0)
        return pkg_closure_fail(out_closure_sha3, out_files_hashed, why, why_cap,
            pkg_open_dir_reason(open_err));
    uint8_t digest[32] = {0};
    uint32_t count = 0;
    const char *reason = pkg_closure_at(pkg_fd, package_name, build_system_id,
        impact_policy_root, digest, &count);
    (void)close(pkg_fd);
    if (reason) return pkg_closure_fail(out_closure_sha3, out_files_hashed, why, why_cap, reason);
    memcpy(out_closure_sha3, digest, sizeof(digest));
    if (out_files_hashed) *out_files_hashed = count;
    if (why && why_cap) why[0] = 0;
    return true;
#else
    (void)root_dir; (void)package_name; (void)package_rel_dir;
    (void)build_system_id; (void)impact_policy_root;
    return pkg_closure_fail(out_closure_sha3, out_files_hashed, why, why_cap, "unsupported_win32");
#endif
}

bool zcl_dev_vmmr_package_key(const char *package_name,
    const uint8_t package_closure_sha3[32], const uint8_t impact_policy_root[32],
    uint8_t out_key[32])
{
#if !defined(_WIN32)
    if (!out_key || !pkg_name_valid(package_name) ||
        !nonzero_digest(package_closure_sha3) || !nonzero_digest(impact_policy_root)) {
        if (out_key) memset(out_key, 0, 32);
        return false;
    }
    static const uint8_t domain[] = "z23.vmmr.pkg.key.v1";
    size_t name_len = strlen(package_name);
    struct sha3_256_ctx sha;
    uint8_t digest[32];
    sha3_256_init(&sha);
    sha3_256_write(&sha, domain, sizeof(domain));
    pkg_write_u32_le(&sha, (uint32_t)name_len);
    sha3_256_write(&sha, (const uint8_t *)package_name, name_len);
    sha3_256_write(&sha, package_closure_sha3, 32);
    sha3_256_write(&sha, impact_policy_root, 32);
    sha3_256_finalize(&sha, digest);
    memcpy(out_key, digest, sizeof(digest));
    return true;
#else
    (void)package_name; (void)package_closure_sha3; (void)impact_policy_root;
    if (out_key) memset(out_key, 0, 32);
    return false;
#endif
}

bool zcl_dev_vmmr_package_cone_admit(const char *source_id, const char *root_dir,
    const struct zcl_dev_vmmr_pkg_spec *pkgs, size_t count,
    const uint8_t build_system_id[32], const uint8_t impact_policy_root[32],
    struct zcl_dev_vmmr_pkg_result *results,
    struct zcl_dev_vmmr_pkg_cone_summary *summary,
    struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t why_cap)
{
    pkg_cone_zero(results, count, summary, head);
#if !defined(_WIN32)
    if (!pkg_cone_args_ok(source_id, root_dir, pkgs, count, results, summary, head))
        return refuse(why, why_cap, "pkg_cone_arguments");
    const char *dup = pkg_cone_validate(pkgs, count);
    if (dup) return refuse(why, why_cap, dup);
    struct zcl_dev_rootless_vmmr_group groups[ZCL_DEV_VMMR_PKG_CONE_MAX] = {0};
    if (!pkg_cone_build_groups(root_dir, pkgs, count, build_system_id, impact_policy_root,
                               results, groups, why, why_cap)) {
        pkg_cone_zero(results, count, summary, head);
        return false;
    }
    bool cold_audit[ZCL_DEV_VMMR_PKG_CONE_MAX] = {0};
    size_t reused = 0;
    (void)select_skips_core(source_id, groups, count, cold_audit, &reused, head, why, why_cap);
    pkg_cone_summarize(groups, cold_audit, count, results, summary);
    return true;
#else
    (void)source_id; (void)root_dir; (void)pkgs; (void)build_system_id;
    (void)impact_policy_root;
    return refuse(why, why_cap, "unsupported_win32");
#endif
}
