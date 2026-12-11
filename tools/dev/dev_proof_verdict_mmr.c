/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Append-only signed MMR over accepted-proof verdict leaves, and
 *          the pure admission, sampling and divergence rules over it. */
#include "dev_proof_verdict_mmr.h"

#include "dev_proof_observation_walk.h"
#include "dev_proof_signer.h"
#include "verify_attest.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/directory_compat.h"
#include "platform/path_compat.h"
#include "platform/private_file.h"
#include "platform/process_lock.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "vcs/vcs_object.h"

#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef O_BINARY
#define O_BINARY 0
#endif

#define VM_WIRE VCS_ZCODE_OBSERVATION_MMR_WIRE_BYTES
#define VM_BATCH VCS_ZCODE_OBSERVATION_MMR_BATCH_MAX
#define VM_FILE_MAX (32u * 1024u * 1024u)
#define VM_SAMPLE_DOMAIN "zcl.dev_proof.verdict_reuse_sample.v1"

static bool vm_fail(char *why, size_t cap, const char *reason)
{
    if (why != NULL && cap > 0) {
        size_t n = strlen(reason);
        if (n >= cap) n = cap - 1;
        memcpy(why, reason, n);
        why[n] = '\0';
    }
    return false;
}

const char *zcl_dev_vmmr_dir(void)
{
    const char *s = getenv("ZCL_DEV_PROOF_VERDICT_MMR");
    return platform_path_is_absolute(s) && strlen(s) < PATH_MAX - 64 ? s : NULL;
}

static bool vm_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t different = 0;
    for (size_t i = 0; i < len; i++) different |= a[i] ^ b[i];
    return different == 0;
}

#if !defined(_WIN32)
static bool vm_nonzero(const uint8_t *bytes, size_t len)
{
    volatile uint8_t any = 0;
    for (size_t i = 0; i < len; i++) any |= bytes[i];
    return any != 0;
}
#endif

static bool vm_path(const char *dir, const char *leaf, char *out, size_t cap)
{
    int n;
    if (!dir || !dir[0]) return false;
    n = snprintf(out, cap, "%s/%s", dir, leaf);
    return n >= 0 && (size_t)n < cap;
}

#if defined(_WIN32)
/* Probe each directory through the platform's no-reparse handle check.
 * A UNC server alone is not a filesystem directory; start at its share. */
static bool vm_real_dir(const char *dir, bool allow_missing_leaf)
{
    char path[PATH_MAX];
    if (!platform_path_is_absolute(dir) || strlen(dir) >= sizeof(path))
        return false;
    memcpy(path, dir, strlen(dir) + 1);
    char *p = path + 3;
    if (platform_path_unc_absolute(path)) {
        p = path + 2;
        p += strcspn(p, "/\\") + 1;
    }
    for (;;) {
        p += strcspn(p, "/\\");
        char saved = *p;
        *p = '\0';
        enum platform_directory_probe_result result =
            platform_directory_probe_real(path);
        *p = saved;
        p += strspn(p, "/\\");
        if (!*p)
            return result == PLATFORM_DIRECTORY_PROBE_OK ||
                   (allow_missing_leaf && result == PLATFORM_DIRECTORY_PROBE_MISSING);
        if (result != PLATFORM_DIRECTORY_PROBE_OK) return false;
    }
}

static bool vm_read_handle(struct platform_private_file *file, size_t limit,
                           uint8_t **bytes, size_t *len)
{
    uint64_t size;
    *bytes = NULL;
    *len = 0;
    bool ok = platform_private_file_size(file, &size) && size <= limit;
    if (ok) {
        *bytes = zcl_malloc((size_t)size + 1, "vmmr_file_read");
        ok = *bytes && (!size || platform_private_file_read_at(
                                    file, *bytes, (size_t)size, 0));
    }
    if (ok) *len = (size_t)size;
    else {
        free(*bytes);
        *bytes = NULL;
    }
    return ok;
}

/* The observation handle rejects reparse points and holds a shared lock
 * through the size check and read. A busy file is never an empty chain. */
static bool vm_read_file(const char *path, size_t limit, uint8_t **bytes,
                         size_t *len, bool *present)
{
    struct platform_private_file file;
    *bytes = NULL;
    *len = 0;
    *present = !platform_private_path_absent(path);
    if (!*present) return true;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file)) return false;
    bool ok = vm_read_handle(&file, limit, bytes, len);
    platform_private_file_close(&file);
    return ok;
}
#else
static bool vm_read_exact(int fd, uint8_t *buf, size_t size)
{
    size_t off = 0;
    while (off < size) {
        ssize_t got = read(fd, buf + off, size - off);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;
        off += (size_t)got;
    }
    for (;;) {
        uint8_t extra;
        ssize_t got = read(fd, &extra, 1);
        if (got < 0 && errno == EINTR) continue;
        return got == 0;
    }
}

/* The whole regular file, bounded. *present is false only for ENOENT. */
static bool vm_read_file(const char *path, size_t limit, uint8_t **bytes,
                         size_t *len, bool *present)
{
    struct stat st;
    uint8_t *buf = NULL;
    size_t size;
    bool ok = false;
    int fd;
    *bytes = NULL;
    *len = 0;
    *present = false;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_BINARY);
    if (fd < 0) {
        *present = errno != ENOENT;
        return errno == ENOENT;
    }
    *present = true;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uintmax_t)st.st_size > limit) goto done;
    size = (size_t)st.st_size;
    buf = zcl_malloc(size + 1, "vmmr_file_read");
    if (!buf || !vm_read_exact(fd, buf, size)) goto done;
    *bytes = buf;
    *len = size;
    buf = NULL;
    ok = true;
done:
    free(buf);
    if (close(fd) != 0) {
        free(*bytes);
        *bytes = NULL;
        *len = 0;
        return false;
    }
    return ok;
}

static bool vm_read_file_at(int parent_fd, const char *name, size_t limit,
                            uint8_t **bytes, size_t *len, bool *present)
{
    struct stat st;
    uint8_t *buf = NULL;
    size_t size;
    bool ok = false;
    int fd;
    *bytes = NULL;
    *len = 0;
    *present = false;
    fd = openat(parent_fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        *present = errno != ENOENT;
        return errno == ENOENT;
    }
    *present = true;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uintmax_t)st.st_size > limit) goto done;
    size = (size_t)st.st_size;
    buf = zcl_malloc(size + 1, "vmmr_file_read_at");
    if (!buf || !vm_read_exact(fd, buf, size)) goto done;
    *bytes = buf;
    *len = size;
    buf = NULL;
    ok = true;
done:
    free(buf);
    if (close(fd) != 0) {
        free(*bytes);
        *bytes = NULL;
        *len = 0;
        return false;
    }
    return ok;
}
#endif

void zcl_dev_vmmr_release(struct zcl_dev_vmmr_chain *chain)
{
    if (!chain) return;
    free(chain->roots);
    memset(chain, 0, sizeof(*chain));
}

static bool vm_issuer(uint8_t issuer[32])
{
    bool present = false;
    const char *signer_why = NULL;
    return zcl_dev_proof_signer_public(issuer, &present, &signer_why) &&
           present;
}

/* Verify one record at p and fold it into the chain. Returns bytes used. */
static size_t vm_record_step(const uint8_t *p, size_t remain,
                             const uint8_t issuer[32],
                             struct zcl_dev_vmmr_chain *chain, uint8_t **cap)
{
    size_t count, need;
    struct vcs_zcode_observation_mmr_checkpoint cp;
    if (remain < 1) return 0;
    count = p[0];
    need = 1 + (size_t)VM_WIRE + count * 32u;
    if (count == 0 || count > VM_BATCH || remain < need ||
        chain->leaf_count > ZCL_DEV_VMMR_MAX_LEAVES - count ||
        !vcs_zcode_observation_mmr_parse(p + 1, VM_WIRE, issuer, &cp) ||
        !vcs_zcode_observation_mmr_verify_extension(
            chain->records ? &chain->head : NULL, &cp, p + 1 + VM_WIRE,
            count, issuer))
        return 0;
    {
        uint8_t *grown = zcl_realloc(*cap, ((size_t)chain->leaf_count + count) * 32u,
                                     "vmmr_chain_roots");
        if (!grown) return 0;
        *cap = grown;
        memcpy(grown + (size_t)chain->leaf_count * 32u, p + 1 + VM_WIRE,
               count * 32u);
    }
    chain->leaf_count += (uint32_t)count;
    chain->records++;
    chain->head = cp;
    return need;
}

static bool vm_parse_chain(uint8_t *bytes, size_t len,
                           struct zcl_dev_vmmr_chain *out, char *why,
                           size_t why_len)
{
    uint8_t *roots = NULL, issuer[32];
    size_t off = 0, used;
    struct zcl_dev_vmmr_chain chain = {0};
    memset(out, 0, sizeof(*out));
    if (len == 0) {
        free(bytes);
        return true;
    }
    if (!vm_issuer(issuer)) {
        free(bytes);
        return vm_fail(why, why_len, "verdict_mmr_no_signer");
    }
    while (off < len) {
        used = vm_record_step(bytes + off, len - off, issuer, &chain, &roots);
        if (used == 0) {
            free(bytes);
            free(roots);
            return vm_fail(why, why_len, "verdict_mmr_history_invalid");
        }
        off += used;
    }
    free(bytes);
    chain.roots = roots;
    if (!vcs_zcode_observation_mmr_root(&chain.head, chain.head_root)) {
        free(roots);
        return vm_fail(why, why_len, "verdict_mmr_history_invalid");
    }
    *out = chain;
    return true;
}

#if !defined(_WIN32)
static bool vm_load_key_at(int dir_fd, const uint8_t expected_pubkey[32],
                           struct zcl_dev_vmmr_chain *out, char *why,
                           size_t why_len)
{
    uint8_t *bytes = NULL, *roots = NULL;
    size_t len = 0, off = 0, used;
    bool present = false;
    struct zcl_dev_vmmr_chain chain = {0};
    memset(out, 0, sizeof(*out));
    if (!vm_read_file_at(dir_fd, "chain.log", VM_FILE_MAX, &bytes, &len,
                         &present))
        return vm_fail(why, why_len, "verdict_mmr_unreadable");
    if (!present || len == 0) {
        free(bytes);
        return true;
    }
    while (off < len) {
        used = vm_record_step(bytes + off, len - off, expected_pubkey, &chain,
                              &roots);
        if (used == 0) {
            free(bytes);
            free(roots);
            return vm_fail(why, why_len, "verdict_mmr_history_invalid");
        }
        off += used;
    }
    free(bytes);
    chain.roots = roots;
    if (!vcs_zcode_observation_mmr_root(&chain.head, chain.head_root)) {
        free(roots);
        return vm_fail(why, why_len, "verdict_mmr_history_invalid");
    }
    *out = chain;
    return true;
}
#endif

bool zcl_dev_vmmr_load(const char *dir, struct zcl_dev_vmmr_chain *out,
                       char *why, size_t why_len)
{
    char path[PATH_MAX];
    uint8_t *bytes;
    size_t len;
    bool present;
    if (!out) return vm_fail(why, why_len, "verdict_mmr_arguments");
    memset(out, 0, sizeof(*out));
    if (!vm_path(dir, "chain.log", path, sizeof(path)))
        return vm_fail(why, why_len, "verdict_mmr_path");
#if defined(_WIN32)
    if (!vm_real_dir(dir, true))
        return vm_fail(why, why_len, "verdict_mmr_dir");
#endif
    if (!vm_read_file(path, VM_FILE_MAX, &bytes, &len, &present))
        return vm_fail(why, why_len, "verdict_mmr_unreadable");
    return vm_parse_chain(bytes, len, out, why, why_len);
}

struct vm_extend {
    const struct vcs_zcode_observation_mmr_checkpoint *prev;
    const uint8_t *roots;
    size_t count;
    int64_t now;
    struct vcs_zcode_observation_mmr_checkpoint next;
};

static bool vm_extend_use(const uint8_t seed[32], const uint8_t pubkey[32],
                          void *ctx)
{
    struct vm_extend *e = ctx;
    return vcs_zcode_observation_mmr_extend(e->prev, e->roots, e->count,
                                            e->now, seed, pubkey, &e->next);
}

/* Build the record bytes for every chunk of `roots`, chained from head. */
static uint8_t *vm_build_records(const struct zcl_dev_vmmr_chain *chain,
                                 const uint8_t *roots, size_t count,
                                 int64_t now, const uint8_t issuer[32],
                                 size_t *out_len)
{
    size_t chunks = (count + VM_BATCH - 1) / VM_BATCH, off = 0, done = 0;
    uint8_t *buf = zcl_malloc(chunks + count * 32u + chunks * VM_WIRE,
                              "vmmr_records");
    struct vcs_zcode_observation_mmr_checkpoint prev = chain->head;
    bool have_prev = chain->records != 0;
    const char *signer_why = NULL;
    if (!buf) return NULL;
    while (done < count) {
        size_t n = count - done < VM_BATCH ? count - done : VM_BATCH;
        struct vm_extend e = { have_prev ? &prev : NULL, roots + done * 32u,
                               n, now, {0} };
        if (e.prev && e.prev->observed_unix > now) e.now = e.prev->observed_unix;
        if (!zcl_dev_proof_signer_lend_seed(vm_extend_use, &e, &signer_why) ||
            !vcs_zcode_observation_mmr_verify_extension(
                e.prev, &e.next, e.roots, n, issuer)) {
            free(buf);
            return NULL;
        }
        buf[off++] = (uint8_t)n;
        if (!vcs_zcode_observation_mmr_serialize(&e.next, buf + off)) {
            free(buf);
            return NULL;
        }
        off += VM_WIRE;
        memcpy(buf + off, e.roots, n * 32u);
        off += n * 32u;
        prev = e.next;
        have_prev = true;
        done += n;
    }
    *out_len = off;
    return buf;
}

#if defined(_WIN32)
static bool vm_load_locked(struct platform_private_file *file, size_t *end,
                           struct zcl_dev_vmmr_chain *out, char *why,
                           size_t why_len)
{
    uint8_t *bytes;
    if (!vm_read_handle(file, VM_FILE_MAX, &bytes, end))
        return vm_fail(why, why_len, "verdict_mmr_unreadable");
    return vm_parse_chain(bytes, *end, out, why, why_len);
}

static bool vm_write_records(struct platform_private_file *file, size_t end,
                             const uint8_t *records, size_t len)
{
    uint64_t current;
    return platform_private_file_size(file, &current) && current == end &&
           len <= VM_FILE_MAX - end &&
           platform_private_file_write_at(file, records, len, end) &&
           platform_private_file_flush(file);
}
#else
static bool vm_write_records(const char *path, const uint8_t *records,
                             size_t len)
{
    struct stat st;
    size_t off = 0;
    bool ok = true;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW |
                        O_NONBLOCK | O_CLOEXEC | O_BINARY, 0600);
    if (fd < 0) return false;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) ok = false;
    while (ok && off < len) {
        ssize_t put = write(fd, records + off, len - off);
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0) {
            ok = false;
            break;
        }
        off += (size_t)put;
    }
    if (close(fd) != 0) ok = false;
    return ok;
}
#endif

static uint8_t *vm_prepare_records(struct zcl_dev_vmmr_chain *chain,
                                   const uint8_t (*roots)[32], size_t count,
                                   int64_t now_unix, size_t *len,
                                   char *why, size_t why_len)
{
    uint8_t issuer[32], *records = NULL;
    if (count > ZCL_DEV_VMMR_MAX_LEAVES - chain->leaf_count ||
        !vm_issuer(issuer)) {
        vm_fail(why, why_len, "verdict_mmr_full_or_no_signer");
    } else {
        records = vm_build_records(chain, &roots[0][0], count, now_unix,
                                   issuer, len);
        if (!records) vm_fail(why, why_len, "verdict_mmr_extend_refused");
    }
    zcl_dev_vmmr_release(chain);
    return records;
}

static bool vm_begin_append(const char *dir, char path[PATH_MAX],
                            struct platform_process_lock *lock,
                            char *why, size_t why_len)
{
    char lock_path[PATH_MAX];
    if (!vm_path(dir, "chain.log", path, PATH_MAX) ||
        !vm_path(dir, "chain.lock", lock_path, sizeof(lock_path)))
        return vm_fail(why, why_len, "verdict_mmr_arguments");
#if defined(_WIN32)
    if (!vm_real_dir(dir, true))
        return vm_fail(why, why_len, "verdict_mmr_dir");
#endif
    if (!platform_directory_ensure(dir, 0700))
        return vm_fail(why, why_len, "verdict_mmr_dir");
    platform_process_lock_init(lock);
    if (!platform_process_lock_acquire(lock, lock_path, true))
        return vm_fail(why, why_len, "verdict_mmr_lock");
    return true;
}

bool zcl_dev_vmmr_append(const char *dir, const uint8_t (*roots)[32],
                         size_t count, int64_t now_unix,
                         struct zcl_dev_vmmr_chain *out,
                         char *why, size_t why_len)
{
    struct zcl_dev_vmmr_chain chain;
    char path[PATH_MAX];
    uint8_t *records;
    size_t len = 0;
    struct platform_process_lock lock;
    bool ok = false;
#if defined(_WIN32)
    struct platform_private_file file;
    size_t end;
    platform_private_file_init(&file);
#endif
    if (!roots || count == 0 || now_unix <= 0)
        return vm_fail(why, why_len, "verdict_mmr_arguments");
    if (!vm_begin_append(dir, path, &lock, why, why_len)) return false;
#if defined(_WIN32)
    /* Keep the same exclusive handle through verification, signing and reload. */
    if (!vm_real_dir(dir, false) ||
        !platform_private_file_open_locked_create(path, &file) ||
        !platform_private_file_validate_owner_private(&file)) {
        vm_fail(why, why_len, "verdict_mmr_unreadable");
        goto done;
    }
    if (!vm_load_locked(&file, &end, &chain, why, why_len)) goto done;
#else
    if (!zcl_dev_vmmr_load(dir, &chain, why, why_len)) goto done;
#endif
    records = vm_prepare_records(&chain, roots, count, now_unix, &len,
                                 why, why_len);
    if (!records) goto done;
#if defined(_WIN32)
    ok = vm_write_records(&file, end, records, len);
#else
    ok = vm_write_records(path, records, len);
#endif
    free(records);
    if (ok && out) {
#if defined(_WIN32)
        ok = vm_load_locked(&file, &end, out, why, why_len);
#else
        ok = zcl_dev_vmmr_load(dir, out, why, why_len);
#endif
    }
    if (!ok) vm_fail(why, why_len, "verdict_mmr_write_or_reload_failed");
done:
#if defined(_WIN32)
    platform_private_file_close(&file);
#endif
    platform_process_lock_release(&lock);
    return ok;
}

size_t zcl_dev_vmmr_test_argv(const char *binary, const char *only,
                              const char **argv, size_t argv_cap)
{
    if (!binary || !binary[0] || !only || !only[0] || !argv ||
        argv_cap < ZCL_DEV_VMMR_TEST_ARGC + 1)
        return 0;
    argv[0] = binary;
    argv[1] = only;
    argv[2] = "--cold-audit";
    argv[3] = "--collect-observations";
    argv[4] = "--activate-proof-contracts";
    argv[5] = NULL;
    return ZCL_DEV_VMMR_TEST_ARGC;
}

/* ── Adoption ───────────────────────────────────────────────────────────── */

struct vm_line {
    char group[ZCL_DEV_VERDICT_LEAF_GROUP_BYTES];
    uint8_t key[32];
    uint8_t root[32];
};

/* "OBSERVATION group=G verdict=PASS key=K root=R ..." on one line. */
static bool vm_parse_line(const char *line, size_t n, struct vm_line *out)
{
    char buf[512], group[ZCL_DEV_VERDICT_LEAF_GROUP_BYTES], key[72], root[72];
    if (n < 20 || n >= sizeof(buf) ||
        memcmp(line, "OBSERVATION group=", 18) != 0)
        return false;
    memcpy(buf, line, n);
    buf[n] = '\0';
    if (sscanf(buf, "OBSERVATION group=%127s verdict=PASS key=%71s root=%71s",
               group, key, root) != 3)
        return false;
    memcpy(out->group, group, sizeof(out->group));
    return zcl_hex_decode_lower(key, out->key, 32) &&
           zcl_hex_decode_lower(root, out->root, 32);
}

static bool vm_object_read(const char *store, const uint8_t root[32],
                           uint8_t **raw, size_t *len)
{
    char hex[65], suffix[80], path[PATH_MAX];
    bool present = false;
    int n;
    zcl_hex_encode(root, 32, hex);
    n = snprintf(suffix, sizeof(suffix), ".zvcs/objects/%c%c/%s", hex[0],
                 hex[1], hex + 2);
    bool ok = n >= 0 && (size_t)n < sizeof(suffix) &&
              vm_path(store, suffix, path, sizeof(path)) &&
              vm_read_file(path, ZCL_DEV_VERDICT_LEAF_WIRE_BYTES, raw, len,
                           &present) &&
              present && *len == ZCL_DEV_VERDICT_LEAF_WIRE_BYTES;
    if (!ok) {
        free(*raw);
        *raw = NULL;
        *len = 0;
    }
    return ok;
}

#if !defined(_WIN32)
static bool vm_object_read_at(int objects_fd, const uint8_t root[32],
                              uint8_t **raw, size_t *len)
{
    char hex[65], prefix[3];
    bool present = false, ok = false;
    int zvcs_fd = -1, objects_dir_fd = -1, prefix_fd = -1;
    zcl_hex_encode(root, 32, hex);
    prefix[0] = hex[0];
    prefix[1] = hex[1];
    prefix[2] = '\0';
    zvcs_fd = openat(objects_fd, ".zvcs",
                     O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (zvcs_fd < 0) goto done;
    objects_dir_fd = openat(zvcs_fd, "objects",
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (objects_dir_fd < 0) goto done;
    prefix_fd = openat(objects_dir_fd, prefix,
                       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (prefix_fd < 0) goto done;
    ok = vm_read_file_at(prefix_fd, hex + 2, ZCL_DEV_VERDICT_LEAF_WIRE_BYTES,
                         raw, len, &present) &&
         present && *len == ZCL_DEV_VERDICT_LEAF_WIRE_BYTES;
done:
    if (prefix_fd >= 0 && close(prefix_fd) != 0) ok = false;
    if (objects_dir_fd >= 0 && close(objects_dir_fd) != 0) ok = false;
    if (zvcs_fd >= 0 && close(zvcs_fd) != 0) ok = false;
    if (!ok) {
        free(*raw);
        *raw = NULL;
        *len = 0;
    }
    return ok;
}
#endif

/* Re-read the pair store's leaf and re-verify it for exactly this line. */
static bool vm_leaf_load(const char *store, const struct vm_line *l,
                         uint8_t wire[ZCL_DEV_VERDICT_LEAF_WIRE_BYTES])
{
    uint8_t *raw = NULL, derived[32];
    size_t len = 0;
    struct zcl_dev_verdict_leaf_v1 leaf;
    char why[80];
    bool ok;
    if (!vm_object_read(store, l->root, &raw, &len)) return false;
    ok = zcl_dev_verdict_leaf_parse(raw, len, &leaf, why, sizeof(why)) &&
         zcl_dev_verdict_leaf_root(&leaf, derived, why, sizeof(why)) &&
         vm_equal(derived, l->root, 32) &&
         leaf.verdict == ZCL_DEV_VERDICT_LEAF_PASS &&
         zcl_dev_verdict_leaf_verify(&leaf, l->key, l->group, why,
                                     sizeof(why));
    if (ok) memcpy(wire, raw, ZCL_DEV_VERDICT_LEAF_WIRE_BYTES);
    free(raw);
    return ok;
}

static bool vm_root_known(const struct zcl_dev_vmmr_chain *c,
                          const uint8_t *batch, size_t n,
                          const uint8_t root[32])
{
    for (size_t i = 0; i < c->leaf_count; i++)
        if (vm_equal(c->roots + i * 32u, root, 32)) return true;
    for (size_t i = 0; i < n; i++)
        if (vm_equal(batch + i * 32u, root, 32)) return true;
    return false;
}

struct vm_adopt_ctx {
    const char *objects;
    const char *pair_store;
    const struct zcl_dev_vmmr_chain *chain;
    uint8_t *batch;
    size_t n;
    struct zcl_dev_vmmr_adopt *res;
};

static void vm_adopt_line(struct vm_adopt_ctx *c, const struct vm_line *l)
{
    uint8_t wire[ZCL_DEV_VERDICT_LEAF_WIRE_BYTES];
    c->res->seen++;
    if (!vm_leaf_load(c->pair_store, l, wire) ||
        !vcs_object_put_addressed(c->objects, l->root, wire, sizeof(wire))) {
        c->res->refused++;
        return;
    }
    if (vm_root_known(c->chain, c->batch, c->n, l->root)) return;
    memcpy(c->batch + c->n * 32u, l->root, 32);
    c->n++;
}

/* Append the adopted batch (when any) and report the chain a reader sees. */
static bool vm_adopt_finish(const char *dir, struct vm_adopt_ctx *c,
                            struct zcl_dev_vmmr_adopt *out,
                            char *why, size_t why_len)
{
    struct zcl_dev_vmmr_chain after;
    bool ok;
    if (c->n == 0)
        ok = zcl_dev_vmmr_load(dir, &after, why, why_len);
    else
        ok = zcl_dev_vmmr_append(dir, (const uint8_t (*)[32])c->batch, c->n,
                                 platform_time_wall_unix(), &after, why,
                                 why_len);
    free(c->batch);
    c->batch = NULL;
    if (!ok) return false;
    out->leaf_count = after.leaf_count;
    memcpy(out->head_root, after.head_root, 32);
    zcl_dev_vmmr_release(&after);
    return true;
}

static void vm_adopt_scan(struct vm_adopt_ctx *c, const char *log,
                          size_t log_len)
{
    size_t i = 0;
    while (i < log_len && c->n < ZCL_DEV_VMMR_MAX_LEAVES) {
        const char *eol = memchr(log + i, '\n', log_len - i);
        size_t n = eol ? (size_t)(eol - (log + i)) : log_len - i;
        struct vm_line l;
        if (vm_parse_line(log + i, n, &l)) vm_adopt_line(c, &l);
        i += n + 1;
    }
}

bool zcl_dev_vmmr_adopt_log(const char *dir, const char *pair_store,
                            const char *log, size_t log_len,
                            struct zcl_dev_vmmr_adopt *out,
                            char *why, size_t why_len)
{
    struct zcl_dev_vmmr_chain chain;
    char objects[PATH_MAX];
    struct vm_adopt_ctx c = {0};

    if (!out || !log || !pair_store || !vm_path(dir, "objects", objects,
                                                sizeof(objects)))
        return vm_fail(why, why_len, "verdict_mmr_arguments");
    memset(out, 0, sizeof(*out));
    if (!platform_directory_ensure(dir, 0700) ||
        !platform_directory_ensure(objects, 0700) ||
        !vcs_object_store_init(objects))
        return vm_fail(why, why_len, "verdict_mmr_dir");
    if (!zcl_dev_vmmr_load(dir, &chain, why, why_len)) return false;
    c.batch = zcl_malloc(ZCL_DEV_VMMR_MAX_LEAVES * 32u, "vmmr_adopt_batch");
    if (!c.batch) {
        zcl_dev_vmmr_release(&chain);
        return vm_fail(why, why_len, "verdict_mmr_alloc");
    }
    c.objects = objects;
    c.pair_store = pair_store;
    c.chain = &chain;
    c.res = out;
    vm_adopt_scan(&c, log, log_len);
    out->adopted = (uint32_t)c.n;
    zcl_dev_vmmr_release(&chain);
    return vm_adopt_finish(dir, &c, out, why, why_len);
}

/* ── Trust root ─────────────────────────────────────────────────────────── */

bool zcl_dev_vmmr_trust_load(struct zcl_dev_vmmr_trust *out,
                             char *why, size_t why_len)
{
    struct zcl_verify_attest_box_key box = {0};
    struct zcl_verify_attest_trust_root root;
    const char *w = NULL;
    if (out) memset(out, 0, sizeof(*out));
    box.known = out && zcl_dev_proof_signer_public(box.pubkey, &box.present,
                                                   &w);
    if (!box.known ||
        !zcl_verify_attest_trust_root_load(NULL, &box, &root, &w))
        return vm_fail(why, why_len, ZCL_DEV_VMMR_UNQUALIFIED);
    memcpy(out->verifier, root.verifier_pubkey, 32);
    memcpy(out->box, box.pubkey, 32);
    out->box_present = box.present;
    return true;
}

/* ── Admission ──────────────────────────────────────────────────────────── */

struct vm_entry {
    uint8_t root[32];
    struct zcl_dev_verdict_leaf_v1 leaf;
    bool eligible;
};
struct zcl_dev_vmmr_index {
    char objects[PATH_MAX];
    struct zcl_dev_vmmr_trust trust;
    struct vm_entry *entries;
    size_t count;
};

static bool vm_entry_load(const char *objects, const uint8_t root[32],
                          struct vm_entry *e)
{
    uint8_t *raw = NULL, derived[32];
    size_t len = 0;
    char why[80];
    bool ok;
    if (!vm_object_read(objects, root, &raw, &len)) return false;
    ok = zcl_dev_verdict_leaf_parse(raw, len, &e->leaf, why, sizeof(why)) &&
         zcl_dev_verdict_leaf_root(&e->leaf, derived, why, sizeof(why)) &&
         vm_equal(derived, root, 32);
    free(raw);
    if (!ok) return false;
    memcpy(e->root, root, 32);
    e->eligible = zcl_dev_verdict_leaf_verify(&e->leaf, e->leaf.key,
                                              e->leaf.group, why,
                                              sizeof(why));
    return true;
}

struct zcl_dev_vmmr_index *zcl_dev_vmmr_index_open(
    const char *dir, const struct zcl_dev_vmmr_chain *chain,
    const struct zcl_dev_vmmr_trust *trust, char *why, size_t why_len)
{
    struct zcl_dev_vmmr_index *ix;
    char probe[PATH_MAX];
    if (!chain || !trust ||
        !vm_path(dir, "objects", probe, sizeof(probe))) {
        (void)vm_fail(why, why_len, "verdict_mmr_arguments");
        return NULL;
    }
    ix = zcl_calloc(1, sizeof(*ix), "vmmr_index");
    if (!ix) return NULL;
    (void)vm_path(dir, "objects", ix->objects, sizeof(ix->objects));
    ix->trust = *trust;
    ix->entries = zcl_calloc(chain->leaf_count ? chain->leaf_count : 1u,
                             sizeof(*ix->entries), "vmmr_index_entries");
    if (!ix->entries) {
        free(ix);
        return NULL;
    }
    for (size_t i = 0; i < chain->leaf_count; i++) {
        if (!vm_entry_load(ix->objects, chain->roots + i * 32u,
                           &ix->entries[i])) {
            (void)vm_fail(why, why_len, "verdict_mmr_leaf_unreadable");
            zcl_dev_vmmr_index_close(ix);
            return NULL;
        }
        ix->count++;
    }
    return ix;
}

void zcl_dev_vmmr_index_close(struct zcl_dev_vmmr_index *ix)
{
    if (!ix) return;
    free(ix->entries);
    free(ix);
}

enum zcl_dev_observation_verdict zcl_dev_vmmr_admit(
    const struct zcl_dev_vmmr_index *ix,
    const uint8_t key[ZCL_DEV_VERDICT_LEAF_KEY_BYTES], const char *group,
    uint64_t *elapsed_ms, char *why, size_t why_len)
{
    uint8_t (*roots)[32];
    size_t n = 0;
    enum zcl_dev_observation_verdict v;
    if (elapsed_ms) *elapsed_ms = 0;
    if (!ix || !key || !group) {
        (void)vm_fail(why, why_len, "verdict_mmr_arguments");
        return ZCL_DEV_OBSERVATION_MISSING;
    }
    roots = zcl_malloc((ix->count ? ix->count : 1u) * 32u, "vmmr_admit_roots");
    if (!roots) return ZCL_DEV_OBSERVATION_MISSING;
    for (size_t i = 0; i < ix->count; i++)
        if (vm_equal(ix->entries[i].leaf.key, key, 32))
            memcpy(roots[n++], ix->entries[i].root, 32);
    if (n == 0) {
        free(roots);
        (void)vm_fail(why, why_len, "proof_observation_missing");
        return ZCL_DEV_OBSERVATION_MISSING;
    }
    v = zcl_dev_observation_admit(ix->objects, key, group,
                                  (const uint8_t (*)[32])roots, n, NULL, why,
                                  why_len);
    free(roots);
    if (v == ZCL_DEV_OBSERVATION_PASS) {
        /* A valid local prefix cannot prove that a later FAIL was retained. */
        (void)vm_fail(why, why_len, ZCL_DEV_VMMR_UNQUALIFIED);
        return ZCL_DEV_OBSERVATION_MISSING;
    }
    return v;
}

#if !defined(_WIN32)
static bool vm_admit_scan(const struct zcl_dev_vmmr_chain *chain,
                          int objects_fd, const char *group,
                          const uint8_t closure[32], uint32_t *leaf_index,
                          char *why, size_t why_len)
{
    bool group_seen = false, matched = false;
    size_t group_len = strlen(group);
    for (uint32_t i = 0; i < chain->leaf_count; i++) {
        const uint8_t *root = chain->roots + (size_t)i * 32u;
        struct zcl_dev_verdict_leaf_v1 leaf;
        uint8_t *raw = NULL, derived[32];
        size_t len = 0;
        char token[80];
        bool group_match;
        if (!vm_object_read_at(objects_fd, root, &raw, &len))
            return vm_fail(why, why_len, "verdict_mmr_admit_leaf_unreadable");
        bool valid = zcl_dev_verdict_leaf_parse(raw, len, &leaf, token,
                                                sizeof(token)) &&
                     zcl_dev_verdict_leaf_root(&leaf, derived, token,
                                               sizeof(token)) &&
                     vm_equal(derived, root, 32);
        free(raw);
        if (!valid)
            return vm_fail(why, why_len, "verdict_mmr_admit_leaf_invalid");
        if (!zcl_dev_verdict_leaf_verify(&leaf, leaf.key, leaf.group, token,
                                         sizeof(token)))
            return vm_fail(why, why_len, "verdict_mmr_admit_leaf_signature");
        group_match = leaf.group_len == group_len &&
                      memcmp(leaf.group, group, group_len) == 0;
        group_seen |= group_match;
        if (!group_match || !vm_equal(leaf.key, closure, 32)) continue;
        if (leaf.verdict != ZCL_DEV_VERDICT_LEAF_PASS)
            return vm_fail(why, why_len, "verdict_mmr_admit_not_pass");
        if (!matched) *leaf_index = i;
        matched = true;
    }
    if (matched) return true;
    return vm_fail(why, why_len, group_seen ? "verdict_mmr_admit_closure_missing"
                                            : "verdict_mmr_admit_group_missing");
}

static const char *vm_admit_invalid(const char *dir,
                                    const uint8_t expected_pubkey[32],
                                    const uint8_t expected_head_root[32],
                                    const char *group_name,
                                    const uint8_t closure_sha3[32],
                                    const uint32_t *out_leaf_index,
                                    const uint8_t out_head_root[32])
{
    if (!dir || !expected_pubkey || !expected_head_root || !group_name ||
        !group_name[0] || !closure_sha3 || !out_leaf_index || !out_head_root ||
        strlen(group_name) >= ZCL_DEV_VERDICT_LEAF_GROUP_BYTES)
        return "verdict_mmr_admit_arguments";
    if (!vm_nonzero(expected_pubkey, 32))
        return "verdict_mmr_admit_zero_pubkey";
    if (!vm_nonzero(expected_head_root, 32))
        return "verdict_mmr_admit_zero_head_root";
    if (!vm_nonzero(closure_sha3, 32))
        return "verdict_mmr_admit_zero_closure";
    return NULL;
}

static bool vm_admit_refuse(uint32_t *index, uint8_t root[32], char *why,
                            size_t why_cap)
{
    *index = 0;
    memset(root, 0, 32);
    if (why && why_cap && !why[0])
        return vm_fail(why, why_cap, "verdict_mmr_admit_path");
    return false;
}

#endif

bool zcl_dev_vmmr_admit_pass(const char *dir,
                             const uint8_t expected_pubkey[32],
                             const uint8_t expected_head_root[32],
                             const char *group_name,
                             const uint8_t closure_sha3[32],
                             uint32_t *out_leaf_index,
                             uint8_t out_head_root[32], char *why,
                             size_t why_cap)
{
    if (out_leaf_index) *out_leaf_index = 0;
    if (out_head_root) memset(out_head_root, 0, 32);
#if !defined(_WIN32)
    struct zcl_dev_vmmr_chain chain;
    const char *invalid;
    int dir_fd, objects_fd;
    bool ok;
    if (why && why_cap) why[0] = '\0';
    invalid = vm_admit_invalid(dir, expected_pubkey, expected_head_root,
                               group_name, closure_sha3, out_leaf_index,
                               out_head_root);
    if (invalid) return vm_fail(why, why_cap, invalid);
    dir_fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) return vm_fail(why, why_cap, "verdict_mmr_admit_dir");
    if (!vm_load_key_at(dir_fd, expected_pubkey, &chain, why, why_cap)) {
        (void)close(dir_fd);
        return false;
    }
    if (chain.records == 0 || chain.leaf_count == 0) {
        (void)close(dir_fd);
        zcl_dev_vmmr_release(&chain);
        return vm_fail(why, why_cap, "verdict_mmr_admit_store_empty");
    }
    if (!vm_equal(chain.head_root, expected_head_root, 32)) {
        (void)close(dir_fd);
        zcl_dev_vmmr_release(&chain);
        return vm_fail(why, why_cap, "verdict_mmr_admit_head_root");
    }
    objects_fd = openat(dir_fd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
                                           O_CLOEXEC);
    (void)close(dir_fd);
    if (objects_fd < 0) {
        zcl_dev_vmmr_release(&chain);
        return vm_fail(why, why_cap, "verdict_mmr_admit_objects");
    }
    ok = vm_admit_scan(&chain, objects_fd, group_name, closure_sha3,
                       out_leaf_index, why, why_cap);
    if (close(objects_fd) != 0) ok = false;
    zcl_dev_vmmr_release(&chain);
    if (!ok)
        return vm_admit_refuse(out_leaf_index, out_head_root, why, why_cap);
    memcpy(out_head_root, expected_head_root, 32);
    return true;
#else
    (void)dir;
    (void)expected_pubkey;
    (void)expected_head_root;
    (void)group_name;
    (void)closure_sha3;
    return vm_fail(why, why_cap, "vmmr_admit_unsupported_win32");
#endif
}

/* ── Sampling and divergence ────────────────────────────────────────────── */

bool zcl_dev_vmmr_sampled(const uint8_t key[ZCL_DEV_VERDICT_LEAF_KEY_BYTES],
                          const char *pair)
{
    struct sha3_256_ctx sha;
    uint8_t digest[32];
    if (!key || !pair) return true; /* unknown pair: run it cold */
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)VM_SAMPLE_DOMAIN,
                   sizeof(VM_SAMPLE_DOMAIN) - 1u);
    sha3_256_write(&sha, key, ZCL_DEV_VERDICT_LEAF_KEY_BYTES);
    sha3_256_write(&sha, (const uint8_t *)pair, strlen(pair));
    sha3_256_finalize(&sha, digest);
    return (digest[0] & ZCL_DEV_VMMR_SAMPLE_MASK) == 0;
}

void zcl_dev_vmmr_resolve(const struct zcl_dev_vmmr_item *items, size_t count,
                          bool *skip, struct zcl_dev_vmmr_plan *plan)
{
    memset(plan, 0, sizeof(*plan));
    for (size_t i = 0; i < count; i++) {
        bool pass = items[i].admitted == ZCL_DEV_OBSERVATION_PASS;
        skip[i] = pass && !items[i].sampled;
        if (pass && items[i].sampled) {
            plan->sampled++;
            if (!items[i].cold_pass) plan->divergence = true;
        }
        if (skip[i]) {
            plan->reused++;
            plan->saved_ms += items[i].elapsed_ms;
        }
    }
    if (!plan->divergence) return;
    for (size_t i = 0; i < count; i++) skip[i] = false;
    plan->reused = 0;
    plan->saved_ms = 0;
}
