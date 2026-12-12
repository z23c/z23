/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Append-only signed MMR over accepted-proof verdict leaves, and
 *          the pure admission, sampling and divergence rules over it. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "dev_proof_verdict_mmr.h"

#include "dev_proof_observation_walk.h"
#include "dev_proof_signer.h"
#include "dev_proof_signer_pq.h"
#include "verify_attest.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/directory_compat.h"
#include "platform/path_compat.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#if !defined(__linux__) && !defined(_WIN32)
#include "platform/rename_compat.h"
#endif
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "vcs/vcs_object.h"

#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <sys/file.h>
#endif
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
    if (!dir || !*dir || strlen(dir) >= sizeof(path))
        return false;
    memcpy(path, dir, strlen(dir) + 1);
    if (!platform_path_is_absolute(dir)) return false;
    const char *separators = "/\\";
    char *p = path + 3;
    if (platform_path_unc_absolute(path)) {
        p = path + 2;
        p += strcspn(p, "/\\") + 1;
    }
    for (;;) {
        p += strcspn(p, separators);
        char saved = *p;
        *p = '\0';
        enum platform_directory_probe_result result =
            platform_directory_probe_real(path);
        *p = saved;
        p += strspn(p, separators);
        if (!*p)
            return result == PLATFORM_DIRECTORY_PROBE_OK ||
                   (allow_missing_leaf && result == PLATFORM_DIRECTORY_PROBE_MISSING);
        if (result != PLATFORM_DIRECTORY_PROBE_OK) return false;
    }
}

#else
/* Resolve only one component per open. A missing final directory is an
 * empty store for replay, but missing ancestors remain errors. */
static int vm_open_dir(const char *dir, bool create, bool *missing)
{
    char path[PATH_MAX], *save = NULL;
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    if (missing) *missing = false;
    if (!dir || !*dir || strlen(dir) >= sizeof(path)) return -1;
    memcpy(path, dir, strlen(dir) + 1);
    int fd = open(dir[0] == '/' ? "/" : ".", flags);
    char *part = strtok_r(path, "/", &save);
    while (fd >= 0 && part) {
        char *next = strtok_r(NULL, "/", &save);
        int child = openat(fd, part, flags);
        if (child < 0 && errno == ENOENT && !next) {
            if (create) {
                if (mkdirat(fd, part, 0700) == 0 || errno == EEXIST)
                    child = openat(fd, part, flags);
            } else if (missing) {
                *missing = true;
            }
        }
        (void)close(fd);
        fd = child;
        part = next;
    }
    return fd;
}

static bool vm_lock_fd(int fd, int operation)
{
    int rc;
    do {
        rc = flock(fd, operation);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
}
#endif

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

#if defined(_WIN32)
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

static bool vm_read_file_at(int parent_fd, const char *name, size_t limit,
                            bool lock_chain, uint8_t **bytes, size_t *len, bool *present)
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
    if (lock_chain && !vm_lock_fd(fd, LOCK_SH)) goto done;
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

static bool vm_read_file(const char *path, size_t limit, uint8_t **bytes,
                         size_t *len, bool *present)
{
    return vm_read_file_at(AT_FDCWD, path, limit, false, bytes, len, present);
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

static int vm_compare_root(const void *a, const void *b)
{
    return memcmp(a, b, 32);
}

/* Sort a bounded copy. The original order defines the signed history. */
static bool vm_unique(const struct zcl_dev_vmmr_chain *chain,
                      const uint8_t *extra, size_t count)
{
    size_t total = chain->leaf_count + count;
    if (total < 2) return true;
    uint8_t *sorted = zcl_malloc(total * 32u, "vmmr_unique");
    if (!sorted) return false;
    size_t old = (size_t)chain->leaf_count * 32u;
    if (old) memcpy(sorted, chain->roots, old);
    if (count) memcpy(sorted + old, extra, count * 32u);
    qsort(sorted, total, 32, vm_compare_root);
    bool ok = true;
    for (size_t i = 1; i < total; ++i)
        if (!memcmp(sorted + (i - 1) * 32u, sorted + i * 32u, 32)) {
            ok = false;
            break;
        }
    free(sorted);
    return ok;
}

static bool vm_parse_chain(uint8_t *bytes, size_t len, const uint8_t *pin,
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
    if (pin) memcpy(issuer, pin, sizeof(issuer));
    if (zcl_dev_proof_crypto_policy_get() != ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED ||
        (!pin && !vm_issuer(issuer)) || !zcl_dev_proof_signer_key_allowed(issuer)) {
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
    if (!vm_unique(&chain, NULL, 0) ||
        !vcs_zcode_observation_mmr_root(&chain.head, chain.head_root)) {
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
    uint8_t *bytes;
    size_t len;
    bool present;
    if (!vm_read_file_at(dir_fd, "chain.log", VM_FILE_MAX, true, &bytes, &len,
                         &present))
        return vm_fail(why, why_len, "verdict_mmr_unreadable");
    return vm_parse_chain(bytes, len, expected_pubkey, out, why, why_len);
}
#endif

bool zcl_dev_vmmr_load(const char *dir, struct zcl_dev_vmmr_chain *out,
                       char *why, size_t why_len)
{
    char path[PATH_MAX];
    if (!out) return vm_fail(why, why_len, "verdict_mmr_arguments");
    memset(out, 0, sizeof(*out));
    if (!vm_path(dir, "chain.log", path, sizeof(path)))
        return vm_fail(why, why_len, "verdict_mmr_path");
#if defined(_WIN32)
    uint8_t *bytes;
    size_t len;
    bool present;
    if (!vm_real_dir(dir, true))
        return vm_fail(why, why_len, "verdict_mmr_dir");
    if (!vm_read_file(path, VM_FILE_MAX, &bytes, &len, &present))
        return vm_fail(why, why_len, "verdict_mmr_unreadable");
    return vm_parse_chain(bytes, len, NULL, out, why, why_len);
#else
    bool missing;
    int fd = vm_open_dir(dir, false, &missing);
    if (fd < 0) return missing || vm_fail(why, why_len, "verdict_mmr_dir");
    bool ok = vm_load_key_at(fd, NULL, out, why, why_len);
    (void)close(fd);
    return ok;
#endif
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

static bool vm_load_locked(struct platform_private_file *file, size_t *end,
                           struct zcl_dev_vmmr_chain *out, char *why,
                           size_t why_len)
{
    uint8_t *bytes;
    if (!vm_read_handle(file, VM_FILE_MAX, &bytes, end))
        return vm_fail(why, why_len, "verdict_mmr_unreadable");
    return vm_parse_chain(bytes, *end, NULL, out, why, why_len);
}

#ifdef ZCL_TESTING
static _Thread_local enum zcl_dev_vmmr_fault vm_fault;

void zcl_dev_vmmr_test_fault(enum zcl_dev_vmmr_fault fault)
{
    vm_fault = fault;
}
#define VM_INJECT(fault) (vm_fault == (fault))
#else
#define VM_INJECT(fault) false
#endif

static bool vm_commit_records(struct platform_private_file *file, size_t end,
                              const uint8_t *records, size_t len)
{
    bool partial = VM_INJECT(VM_FAULT_SHORT_WRITE) ||
                   VM_INJECT(VM_FAULT_ROLLBACK_TRUNCATE) ||
                   VM_INJECT(VM_FAULT_ROLLBACK_FLUSH);
    return platform_private_file_write_at(file, records, partial ? len / 2 : len, end) &&
           !partial && !VM_INJECT(VM_FAULT_FLUSH) && platform_private_file_flush(file);
}

static bool vm_write_records(struct platform_private_file *file, size_t end,
                             const uint8_t *records, size_t len,
                             char *why, size_t why_len)
{
    uint64_t current;
    if (!platform_private_file_size(file, &current) || current != end ||
        len > VM_FILE_MAX - end)
        return vm_fail(why, why_len, "verdict_mmr_write_failed");
    if (vm_commit_records(file, end, records, len)) return true;
    if (VM_INJECT(VM_FAULT_ROLLBACK_TRUNCATE) ||
        !platform_private_file_truncate(file, end) ||
        VM_INJECT(VM_FAULT_ROLLBACK_FLUSH) || !platform_private_file_flush(file))
        return vm_fail(why, why_len, "verdict_mmr_rollback_failed");
    return vm_fail(why, why_len, "verdict_mmr_write_failed");
}
#undef VM_INJECT

/* Replay just the serialized extension before committing any bytes. */
static bool vm_prepare_result(struct zcl_dev_vmmr_chain *chain,
                              const uint8_t *records, size_t len,
                              const uint8_t issuer[32])
{
    if (!zcl_dev_proof_signer_key_allowed(issuer)) return false;
    size_t off = 0;
    while (off < len) {
        size_t used = vm_record_step(records + off, len - off, issuer, chain,
                                     &chain->roots);
        if (!used) return false;
        off += used;
    }
    return vcs_zcode_observation_mmr_root(&chain->head, chain->head_root);
}

static uint8_t *vm_prepare_records(struct zcl_dev_vmmr_chain *chain,
                                   const uint8_t (*roots)[32], size_t count,
                                   int64_t now_unix, size_t *len,
                                   char *why, size_t why_len)
{
    uint8_t issuer[32], *records = NULL;
    if (count > ZCL_DEV_VMMR_MAX_LEAVES - chain->leaf_count ||
        !vm_issuer(issuer)) {
        vm_fail(why, why_len, "verdict_mmr_full_or_no_signer");
    } else if (!vm_unique(chain, roots[0], count)) {
        vm_fail(why, why_len, "verdict_mmr_duplicate_or_alloc");
    } else {
        records = vm_build_records(chain, &roots[0][0], count, now_unix,
                                   issuer, len);
        if (records && !vm_prepare_result(chain, records, *len, issuer)) {
            free(records);
            records = NULL;
        }
        if (!records) vm_fail(why, why_len, "verdict_mmr_extend_refused");
    }
    return records;
}

#if defined(_WIN32)
typedef const char *vm_directory;
static bool vm_begin_append(vm_directory dir, struct platform_private_file *file,
                            struct platform_private_file *lock,
                            char *why, size_t why_len)
{
    char path[PATH_MAX], lock_path[PATH_MAX];
    if (!vm_path(dir, "chain.log", path, PATH_MAX) ||
        !vm_path(dir, "chain.lock", lock_path, sizeof(lock_path)))
        return vm_fail(why, why_len, "verdict_mmr_arguments");
    if (!vm_real_dir(dir, true))
        return vm_fail(why, why_len, "verdict_mmr_dir");
    if (!platform_directory_ensure(dir, 0700))
        return vm_fail(why, why_len, "verdict_mmr_dir");
    if (!platform_private_file_open_locked_create_wait(lock_path, lock))
        return vm_fail(why, why_len, "verdict_mmr_lock");
    if (!vm_real_dir(dir, false) ||
        !platform_private_file_open_locked_create(path, file))
        return vm_fail(why, why_len, "verdict_mmr_unreadable");
    return true;
}
#else
static bool vm_open_exclusive(int parent, const char *name,
                              struct platform_private_file *file)
{
    int fd = openat(parent, name, O_RDWR | O_CREAT | O_NOFOLLOW |
                                  O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0) return false;
    file->native = (uintptr_t)fd;
    struct stat st;
    /* Reject aliases before waiting on a second lock on the same inode. */
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1)
        return false;
    file->locked = vm_lock_fd(fd, LOCK_EX);
    return file->locked;
}

typedef int vm_directory;
static bool vm_begin_append(vm_directory fd, struct platform_private_file *file,
                            struct platform_private_file *lock,
                            char *why, size_t why_len)
{
    bool locked = vm_open_exclusive(fd, "chain.lock", lock);
    bool ok = locked && vm_open_exclusive(fd, "chain.log", file);
    if (!locked) return vm_fail(why, why_len, "verdict_mmr_lock");
    return ok || vm_fail(why, why_len, "verdict_mmr_unreadable");
}
#endif

static bool vm_append_at(vm_directory dir, const uint8_t (*roots)[32],
                         size_t count, int64_t now_unix,
                         struct zcl_dev_vmmr_chain *out,
                         char *why, size_t why_len)
{
    struct zcl_dev_vmmr_chain chain = {0};
    uint8_t *records;
    size_t len = 0;
    struct platform_private_file lock;
    platform_private_file_init(&lock);
    bool ok = false;
    struct platform_private_file file;
    size_t end;
    platform_private_file_init(&file);
    if (out) memset(out, 0, sizeof(*out));
    if (!roots || count == 0 || now_unix <= 0)
        return vm_fail(why, why_len, "verdict_mmr_arguments");
    if (!vm_begin_append(dir, &file, &lock, why, why_len)) goto done;
    if (!platform_private_file_validate_owner_private(&file)) {
        vm_fail(why, why_len, "verdict_mmr_unreadable");
        goto done;
    }
    if (!vm_load_locked(&file, &end, &chain, why, why_len)) goto done;
    records = vm_prepare_records(&chain, roots, count, now_unix, &len,
                                 why, why_len);
    if (!records) goto done;
    ok = vm_write_records(&file, end, records, len, why, why_len);
    free(records);
    if (ok && out) {
        *out = chain;
        chain.roots = NULL;
    }
done:
    zcl_dev_vmmr_release(&chain);
    platform_private_file_close(&file);
    platform_private_file_close(&lock);
    return ok;
}

bool zcl_dev_vmmr_append(const char *dir, const uint8_t (*roots)[32],
                         size_t count, int64_t now_unix,
                         struct zcl_dev_vmmr_chain *out,
                         char *why, size_t why_len)
{
#if defined(_WIN32)
    return vm_append_at(dir, roots, count, now_unix, out, why, why_len);
#else
    if (out) memset(out, 0, sizeof(*out));
    if (!dir || !*dir || strlen(dir) > PATH_MAX - sizeof("/chain.lock") ||
        !roots || !count || now_unix <= 0)
        return vm_fail(why, why_len, "verdict_mmr_arguments");
    int fd = vm_open_dir(dir, true, NULL);
    if (fd < 0) return vm_fail(why, why_len, "verdict_mmr_dir");
    bool ok = vm_append_at(fd, roots, count, now_unix, out, why, why_len);
    (void)close(fd);
    return ok;
#endif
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
    if (n < 20 || n >= sizeof(buf) || memchr(line, 0, n) ||
        memcmp(line, "OBSERVATION group=", 18) != 0)
        return false;
    memcpy(buf, line, n);
    buf[n] = '\0';
    if (sscanf(buf, "OBSERVATION group=%127s verdict=PASS key=%71s root=%71s",
               group, key, root) != 3)
        return false;
    memcpy(out->group, group, strlen(group) + 1);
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
                         false, raw, len, &present) &&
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

#if defined(_WIN32)
static bool vm_store_init(const char *objects)
{
    char path[PATH_MAX];
    static const char *const parts[] = {".zvcs", ".zvcs/objects", ".zvcs/objects/tmp"};
    if (!vm_real_dir(objects, true) || !platform_directory_ensure(objects, 0700))
        return false;
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); ++i)
        if (!vm_path(objects, parts[i], path, sizeof(path)) ||
            !vm_real_dir(path, true) || !platform_private_directory_ensure(path) ||
            !vm_real_dir(path, false)) return false;
    return vcs_object_store_init(objects);
}

#define vm_adopt_load zcl_dev_vmmr_load
#define vm_store_put vcs_object_put_addressed
#else
static bool vm_adopt_load(int fd, struct zcl_dev_vmmr_chain *chain,
                          char *why, size_t why_len)
{
    return vm_load_key_at(fd, NULL, chain, why, why_len);
}

static int vm_store_child(int parent, const char *name)
{
    struct stat st;
    if (mkdirat(parent, name, 0700) != 0 && errno != EEXIST) return -1;
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fstat(fd, &st) == 0 && st.st_uid == geteuid() &&
        !(st.st_mode & 0022) && fsync(parent) == 0) return fd;
    (void)close(fd);
    return -1;
}

/* Keep the canonical tmp directory for VCS readers, but stage in the shard. */
static int vm_store_init(int dir)
{
    int store = vm_store_child(dir, "objects");
    if (store < 0) return -1;
    int zvcs = vm_store_child(store, ".zvcs");
    int objects = zvcs < 0 ? -1 : vm_store_child(zvcs, "objects");
    int tmp = objects < 0 ? -1 : vm_store_child(objects, "tmp");
    bool ok = tmp >= 0 && close(tmp) == 0;
    if (zvcs >= 0 && close(zvcs) != 0) ok = false;
    if (close(store) != 0) ok = false;
    if (ok) return objects;
    if (objects >= 0) (void)close(objects);
    return -1;
}

static bool vm_store_matches(int shard, const char *name,
                             const uint8_t *wire, size_t len)
{
    uint8_t bytes[ZCL_DEV_VERDICT_LEAF_WIRE_BYTES];
    struct stat st;
    int fd = openat(shard, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
              st.st_uid == geteuid() && st.st_size == (off_t)sizeof(bytes) &&
              len == sizeof(bytes) && vm_read_exact(fd, bytes, len) &&
              vm_equal(bytes, wire, len);
    return close(fd) == 0 && ok;
}

#ifdef ZCL_TESTING
_Thread_local void (*zcl_dev_vmmr_before_publish)(int, const char *,
                                                const uint8_t *, size_t);

static void vm_store_before_publish(int shard, const char *name,
                                    const uint8_t *wire, size_t len)
{
    if (zcl_dev_vmmr_before_publish)
        zcl_dev_vmmr_before_publish(shard, name, wire, len);
}
#endif /* ZCL_TESTING */

/* Exclusive rename keeps the published link count at one even while a
 * competing writer verifies the winner. Never replace an existing entry. */
static bool vm_store_put(int objects, const uint8_t root[32],
                         const uint8_t *wire, size_t len)
{
    char hex[65], tmp[128];
    zcl_hex_encode(root, 32, hex);
    char prefix[] = {hex[0], hex[1], 0};
    int shard = vm_store_child(objects, prefix);
    if (shard < 0) return false;
    bool ok = false;
    struct stat st;
    if (fstatat(shard, hex + 2, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        ok = true;
        goto verify;
    }
    if (errno != ENOENT) goto done;
    int n = snprintf(tmp, sizeof(tmp), ".put.%ld.%d.%s", (long)getpid(), shard, hex);
    if (n < 0 || (size_t)n >= sizeof(tmp)) goto done;
    int fd = openat(shard, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) goto done;
    struct platform_private_file file = {.native = (uintptr_t)fd};
    ok = platform_private_file_write_at(&file, wire, len, 0) &&
         platform_private_file_flush(&file);
    if (close(fd) != 0) ok = false;
    if (ok) {
#ifdef ZCL_TESTING
        vm_store_before_publish(shard, hex + 2, wire, len);
#endif /* ZCL_TESTING */
#if defined(__linux__)
        int rc = renameat2(shard, tmp, shard, hex + 2, RENAME_NOREPLACE);
#else
        int rc = platform_renameat_noreplace(shard, tmp, shard, hex + 2);
#endif
        if (rc == 0) goto verify;
        ok = errno == EEXIST;
    }
    if (unlinkat(shard, tmp, 0) != 0) ok = false;
verify:
    ok = ok && vm_store_matches(shard, hex + 2, wire, len) && fsync(shard) == 0;
done:
    return close(shard) == 0 && ok;
}
#endif

struct vm_adopt_ctx {
    vm_directory objects;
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
        !vm_store_put(c->objects, l->root, wire, sizeof(wire))) {
        c->res->refused++;
        return;
    }
    if (vm_root_known(c->chain, c->batch, c->n, l->root)) return;
    memcpy(c->batch + c->n * 32u, l->root, 32);
    c->n++;
}

/* Append the adopted batch (when any) and report the chain a reader sees. */
static bool vm_adopt_finish(vm_directory dir, struct vm_adopt_ctx *c,
                            struct zcl_dev_vmmr_adopt *out,
                            char *why, size_t why_len)
{
    struct zcl_dev_vmmr_chain after;
    bool ok;
    if (c->n == 0)
        ok = vm_adopt_load(dir, &after, why, why_len);
    else
        ok = vm_append_at(dir, (const uint8_t (*)[32])c->batch, c->n,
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

#if !defined(_WIN32)
#ifdef ZCL_TESTING
_Thread_local bool (*zcl_dev_vmmr_after_open)(void);
#endif

static int vm_adopt_open(const char *dir, struct vm_adopt_ctx *c)
{
    int parent = vm_open_dir(dir, true, NULL);
    if (parent < 0) return -1;
#ifdef ZCL_TESTING
    if (zcl_dev_vmmr_after_open && !zcl_dev_vmmr_after_open()) {
        (void)close(parent);
        return -1;
    }
#endif
    c->objects = vm_store_init(parent);
    if (c->objects >= 0) return parent;
    (void)close(parent);
    return -1;
}
#endif

bool zcl_dev_vmmr_adopt_log(const char *dir, const char *pair_store,
                            const char *log, size_t log_len,
                            struct zcl_dev_vmmr_adopt *out,
                            char *why, size_t why_len)
{
    struct zcl_dev_vmmr_chain chain;
    char objects[PATH_MAX];
    struct vm_adopt_ctx c = {0};

    if (out) memset(out, 0, sizeof(*out));
    if (!out || !log || !pair_store || !vm_path(dir, "objects", objects,
                                                sizeof(objects)))
        return vm_fail(why, why_len, "verdict_mmr_arguments");
#if defined(_WIN32)
    vm_directory parent = dir;
    if (!vm_real_dir(dir, true) || !platform_directory_ensure(dir, 0700) ||
        !vm_store_init(objects))
        return vm_fail(why, why_len, "verdict_mmr_dir");
    c.objects = objects;
#else
    int parent = vm_adopt_open(dir, &c);
    if (parent < 0) return vm_fail(why, why_len, "verdict_mmr_dir");
#endif
    bool ok = false;
    if (!vm_adopt_load(parent, &chain, why, why_len)) goto done;
    c.batch = zcl_malloc(ZCL_DEV_VMMR_MAX_LEAVES * 32u, "vmmr_adopt_batch");
    if (!c.batch) {
        zcl_dev_vmmr_release(&chain);
        vm_fail(why, why_len, "verdict_mmr_alloc");
        goto done;
    }
    c.pair_store = pair_store;
    c.chain = &chain;
    c.res = out;
    vm_adopt_scan(&c, log, log_len);
    zcl_dev_vmmr_release(&chain);
    ok = vm_adopt_finish(parent, &c, out, why, why_len);
done:
#if !defined(_WIN32)
    if (close(c.objects) != 0) ok = vm_fail(why, why_len, "verdict_mmr_dir");
    if (close(parent) != 0) ok = vm_fail(why, why_len, "verdict_mmr_dir");
#endif
    if (ok) out->adopted = (uint32_t)c.n;
    return ok;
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
    dir_fd = vm_open_dir(dir, false, NULL);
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
