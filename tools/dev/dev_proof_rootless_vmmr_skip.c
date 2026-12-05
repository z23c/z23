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
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "vcs/vcs_object.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define PRIVATE_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define AUDIT_STRIDE 32u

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

static bool closure_hash_file(struct sha3_256_ctx *closure, int root, const char *path,
    bool nonempty)
{
    struct stat st;
    int fd = closure_file(root, path, &st, nonempty);
    if (fd < 0) return false;
    struct sha3_256_ctx file;
    sha3_256_init(&file);
    uint8_t bytes[8192], digest[32];
    uint64_t length = 0;
    ssize_t got;
    while ((got = read(fd, bytes, sizeof(bytes))) > 0) {
        length += (uint64_t)got;
        if (length > (uint64_t)st.st_size) break;
        sha3_256_write(&file, bytes, (size_t)got);
    }
    bool ok = got == 0 && closure_unchanged(fd, &st, length);
    if (close(fd) != 0 || !ok) return false;
    sha3_256_finalize(&file, digest);
    closure_length(closure, strlen(path));
    sha3_256_write(closure, (const uint8_t *)path, strlen(path));
    closure_length(closure, length);
    sha3_256_write(closure, digest, sizeof(digest));
    return true;
}

static const char *closure_manifest_entry(struct sha3_256_ctx *sha, int root,
    char path[PATH_MAX], size_t len, char previous[PATH_MAX])
{
    path[len] = 0;
    if (len <= 2 || strcmp(path + len - 2, ".o") || !closure_path(path))
        return "subsystem_manifest_path";
    int order = strcmp(previous, path);
    if (!order) return "subsystem_manifest_duplicate";
    if (order > 0) return "subsystem_manifest_unsorted";
    if (!closure_hash_file(sha, root, path, false)) return "subsystem_object_file";
    memcpy(previous, path, len + 1);
    path[len - 1] = 'd';
    if (!closure_hash_file(sha, root, path, false)) return "subsystem_depfile";
    return NULL;
}

static const char *closure_manifest_read(struct sha3_256_ctx *sha, int root,
    FILE *file, const struct stat *st)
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
            reason = closure_manifest_entry(sha, root, entry, len, previous);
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
    return len ? closure_manifest_entry(sha, root, entry, len, previous) : NULL;
}

static const char *closure_manifest(struct sha3_256_ctx *sha, int root, const char *path)
{
    struct stat st;
    int fd = closure_file(root, path, &st, false);
    if (fd < 0) return "subsystem_manifest_file";
    FILE *file = fdopen(fd, "r");
    if (!file) {
        (void)close(fd);
        return "subsystem_manifest_file";
    }
    const char *reason = closure_manifest_read(sha, root, file, &st);
    if (fclose(file) != 0 && !reason) reason = "subsystem_manifest_file";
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

static bool store_open(struct parent_store *store, bool writing, char *why, size_t cap)
{
    const char *base = zcl_dev_vmmr_dir();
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
              leaf->verdict == ZCL_DEV_VERDICT_LEAF_PASS;
    free(wire);
    return ok;
}

static void mark_matches(struct zcl_dev_rootless_vmmr_group *groups, size_t count,
    const struct zcl_dev_verdict_leaf_v1 *leaf)
{
    for (size_t i = 0; i < count; ++i)
        if (!groups[i].cold_only && !memcmp(groups[i].key, leaf->key, 32) && !strcmp(groups[i].name, leaf->group))
            groups[i].skipped = true;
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
    for (size_t i = 0; i < chain->leaf_count; ++i) {
        struct zcl_dev_verdict_leaf_v1 leaf;
        if (!parent_leaf(store->objects, chain->roots + i * 32u, issuer, &leaf))
            return refuse(why, cap, "verdict_parent_leaf_invalid");
        mark_matches(groups, count, &leaf);
    }
    return true;
}

static size_t keep_cold_sample(const char *source_id,
    struct zcl_dev_rootless_vmmr_group *groups, size_t count)
{
    uint8_t sample[32];
    sha3_256((const uint8_t *)source_id, strlen(source_id), sample);
    size_t indices[AUDIT_STRIDE], used = 0, block = 0, reused = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!groups[i].skipped) continue;
        indices[used++] = i;
        ++reused;
        if (used == AUDIT_STRIDE) {
            groups[indices[sample[block++ % sizeof(sample)] % used]].skipped = false;
            used = 0;
            --reused;
        }
    }
    if (used) {
        groups[indices[sample[block % sizeof(sample)] % used]].skipped = false;
        --reused;
    }
    return reused;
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

static bool append_passes(const struct parent_store *store,
    const struct zcl_dev_rootless_vmmr_group *groups, size_t count,
    struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap)
{
    uint8_t (*roots)[32] = zcl_calloc(count, sizeof(*roots), "parent verdict roots");
    if (!roots) return refuse(why, cap, "verdict_parent_alloc");
    size_t written = 0;
    bool ok = true;
    for (size_t i = 0; i < count && ok; ++i) {
        if (groups[i].skipped || groups[i].cold_only) continue;
        /* The observation signer owns and cleanses the seed. */
        ok = zcl_dev_observation_record(store->objects, groups[i].key, groups[i].name,
                ZCL_DEV_VERDICT_LEAF_PASS, 0, roots[written++], why, cap);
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
    if (!store_open(&store, true, why, cap)) return false;
    struct zcl_dev_vmmr_chain chain = {0};
    struct zcl_dev_rootless_vmmr_pin pin = {0};
    bool ok = zcl_dev_vmmr_load(store.dir, &chain, why, cap) &&
              pin_current(&store, &chain, true, &pin, why, cap) &&
              verify_history(&store, &chain, NULL, 0, why, cap) &&
              append_passes(&store, groups, count, &pin, why, cap);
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
    if (!enabled(ZCL_DEV_VMMR_SKIP_ENV) || !enabled("ZCL_DEV_PROOF_ROOTLESS") || !zcl_dev_vmmr_dir()) {
        (void)refuse(why, cap, "opt_in_disabled");
        return 0;
    }
    if (!source_id || !groups || !count || !head) return 0;
    struct parent_store store;
    if (!store_open(&store, false, why, cap)) return 0;
    struct zcl_dev_vmmr_chain chain = {0};
    struct zcl_dev_rootless_vmmr_pin pin = {0};
    bool ok = zcl_dev_vmmr_load(store.dir, &chain, why, cap) &&
              pin_current(&store, &chain, false, &pin, why, cap) &&
              verify_history(&store, &chain, groups, count, why, cap);
    zcl_dev_vmmr_release(&chain);
    (void)close(store.lock);
    if (!ok) return clear_skips(groups, count);
    *head = pin;
    if (why && cap) why[0] = 0;
    return keep_cold_sample(source_id, groups, count);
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
    static const uint8_t domain[] = "z23.vmmr.subsystem_closure.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, domain, sizeof(domain));
    sha3_256_write(&sha, build_system_id, 32);
    sha3_256_write(&sha, impact_policy_root, 32);
    const char *reason = closure_hash_file(&sha, root, binary_rel_path, true) ?
        closure_manifest(&sha, root, inputs_manifest_rel_path) : "subsystem_binary_file";
    (void)close(root);
    if (reason) return refuse(why, why_cap, reason);
    sha3_256_finalize(&sha, out_closure_sha3);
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
