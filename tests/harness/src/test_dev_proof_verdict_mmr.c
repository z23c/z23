/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * test_dev_proof_verdict_mmr -- the append-only signed MMR over accepted-proof
 * verdict leaves and the pure admission, sampling and divergence rules over
 * it (tools/dev/dev_proof_verdict_mmr.c). Every case runs on an isolated
 * state root (its own signer key) and isolated fixture directories; nothing
 * reads or writes a live store. */

#include "test/test_core.h"
#include "test/verify_contract_fixture.h"

#include "dev_proof.h"
#include "dev_proof_verdict_mmr.h"
#include "dev_proof_observation.h"
#include "dev_proof_signer.h"
#include "dev_proof_signer_pq.h"
#include <sys/stat.h>
#include "base/hex.h"
#include "sha3/sha3.h"
#include "platform/directory_compat.h"
#include "platform/process_lock.h"
#include "platform/time_compat.h"
#include "vcs/vcs_object.h"

#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#ifdef ZCL_TESTING
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#endif /* ZCL_TESTING */
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(_WIN32)
#define VM_STATE_ENV "ZCL_STATE_ROOT"
#else
#define VM_STATE_ENV "XDG_STATE_HOME"
#endif

struct vm_rig {
    char base[3800];
    char state[4000], vstate[4000], pair[4000], mmr[4000], objects[4040];
};

static const struct vm_rig *vm_cur; /* the open rig, for signer-root swaps */
static bool vm_set_trust(const struct vm_rig *r);

static bool vm_rig_open(struct vm_rig *r, const char *tag)
{
    test_make_tmpdir(r->base, sizeof(r->base), "dev_proof_vmmr", tag);
    (void)snprintf(r->state, sizeof(r->state), "%s/state", r->base);
    (void)snprintf(r->vstate, sizeof(r->vstate), "%s/vstate", r->base);
    (void)snprintf(r->pair, sizeof(r->pair), "%s/pair", r->base);
    (void)snprintf(r->mmr, sizeof(r->mmr), "%s/mmr", r->base);
    (void)snprintf(r->objects, sizeof(r->objects), "%s/objects", r->mmr);
    vm_cur = r;
    if (!(platform_directory_ensure(r->state, 0700) &&
          setenv(VM_STATE_ENV, r->state, 1) == 0))
        return false;
    { /* mint this box's own signer key so recorders can extend the MMR */
        uint8_t pub[32], sig[64];
        const char *w = NULL;
        if (!zcl_dev_proof_signer_sign((const uint8_t *)"x", 1, pub, sig, &w))
            return false;
    }
    if (!(platform_directory_ensure(r->state, 0700) &&
          platform_directory_ensure(r->vstate, 0700) &&
           platform_directory_ensure(r->pair, 0700) &&
           platform_directory_ensure(r->mmr, 0700) &&
           setenv(VM_STATE_ENV, r->state, 1) == 0 &&
           platform_directory_ensure(r->objects, 0700) &&
           vcs_object_store_init(r->objects)))
        return false;
    return vm_set_trust(r); /* verifier key minted and allow-listed */
}

static void vm_key(uint8_t key[32], unsigned seed)
{
    for (unsigned i = 0; i < 32; i++) key[i] = (uint8_t)(seed * 31u + i);
}

/* Record a leaf signed by the signer root named by `state_dir`. */
static bool vm_leaf_as(const char *state_dir, const char *store,
                       unsigned seed, const char *group,
                       enum zcl_dev_verdict_leaf_verdict v, uint64_t ms,
                       uint8_t root[32])
{
    uint8_t key[32];
    char why[96];
    bool ok;
    vm_key(key, seed);
    if (setenv(VM_STATE_ENV, state_dir, 1) != 0) return false;
    ok = zcl_dev_observation_record(store, key, group, v, ms, root, why,
                                    sizeof(why));
    return setenv(VM_STATE_ENV, vm_cur->state, 1) == 0 && ok;
}

/* The ordinary fixture leaf: signed by the (fixture) verifier account. */
static bool vm_leaf(const char *store, unsigned seed, const char *group,
                    enum zcl_dev_verdict_leaf_verdict v, uint64_t ms,
                    uint8_t root[32])
{
    return vm_leaf_as(vm_cur->vstate, store, seed, group, v, ms, root);
}

static void vm_line(char *out, size_t cap, unsigned seed, const char *group,
                    const uint8_t root[32])
{
    uint8_t key[32];
    char kh[65], rh[65];
    vm_key(key, seed);
    zcl_hex_encode(key, 32, kh);
    zcl_hex_encode(root, 32, rh);
    (void)snprintf(out, cap,
                   "OBSERVATION group=%s verdict=PASS key=%s root=%s "
                   "source=independent_execution\n", group, kh, rh);
}

/* Leaf `seed` flipped in its signature, re-rooted so it is byte-consistent
 * and only its signature is wrong. Stored in `store`. */
static bool vm_forged_leaf(const char *store, unsigned seed,
                           const char *group, uint8_t root[32])
{
    uint8_t good[32], *wire = NULL;
    size_t len = 0;
    struct zcl_dev_verdict_leaf_v1 leaf;
    char why[96];
    bool ok = vm_leaf(store, seed, group, ZCL_DEV_VERDICT_LEAF_PASS, 7, good) &&
              vcs_object_load_raw_bounded(store, good, 328, &wire, &len) == 0;
    if (ok) wire[270] ^= 0x5a;
    ok = ok && zcl_dev_verdict_leaf_parse(wire, len, &leaf, why, sizeof(why)) &&
         zcl_dev_verdict_leaf_root(&leaf, root, why, sizeof(why)) &&
         vcs_object_put_addressed(store, root, wire, len);
    free(wire);
    return ok;
}

static bool vm_copy(const char *from, const char *to, const uint8_t root[32])
{
    uint8_t *wire = NULL;
    size_t len = 0;
    bool ok = vcs_object_load_raw_bounded(from, root, 328, &wire, &len) == 0 &&
              vcs_object_put_addressed(to, root, wire, len);
    free(wire);
    return ok;
}

/* Fixture trust: a second signer state root stands in for the separate
 * verifier account. Its public key is written to a fixture file and loaded
 * through the repo's single root-pinned loader (the ZCL_TESTING override,
 * which accepts a file this uid owns); this box's own key is the box key. */
static struct zcl_dev_vmmr_trust vm_trust;

/* The verifier key fixture lives in the shared system-temp key root the
 * verify tests use (test_vs_key_root_make): the loader accepts a test key
 * only under root-owned sticky parents, which test-tmp's ancestors may not
 * be. */
static char vm_keydir[PATH_MAX];

static bool vm_keydir_path(const char *leaf, char *out, size_t cap)
{
    if (!vm_keydir[0] && !test_vs_key_root_make(vm_keydir)) {
        vm_keydir[0] = '\0';
        return false;
    }
    return snprintf(out, cap, "%s/%s", vm_keydir, leaf) < (int)cap;
}

static bool vm_put_key_file(const char *path, const char text[65])
{
    FILE *f = fopen(path, "w");
    bool ok = f && fwrite(text, 1, 65, f) == 65;
    if (f && fclose(f) != 0) ok = false;
    return ok && chmod(path, 0600) == 0;
}

static bool vm_set_trust(const struct vm_rig *r)
{
    uint8_t pub[32], box_pub[32], sig[64];
    const char *w = NULL;
    char path[PATH_MAX], allow[4100], text[80], why[96];
    if (setenv(VM_STATE_ENV, r->vstate, 1) != 0 ||
        !zcl_dev_proof_signer_sign((const uint8_t *)"x", 1, pub, sig, &w) ||
        setenv(VM_STATE_ENV, r->state, 1) != 0 ||
        !zcl_dev_proof_signer_sign((const uint8_t *)"x", 1, box_pub, sig, &w))
        return false;
    zcl_hex_encode(pub, 32, text);
    text[64] = '\n';
    /* The box also lists the verifier in signers.allow, as an operator must
     * for leaf signatures to verify at all. */
    if (!vm_keydir_path("verifier.pub", path, sizeof(path))) return false;
    return zcl_dev_proof_signer_paths(NULL, 0, allow, sizeof(allow)) &&
           vm_put_key_file(allow, text) && vm_put_key_file(path, text) &&
           setenv("ZCL_TEST_VERIFY_ATTEST_PUBKEY", path, 1) == 0 &&
           zcl_dev_vmmr_trust_load(&vm_trust, why, sizeof(why));
}

static bool vm_open_admit(struct vm_rig *r, unsigned seed, const char *group,
                          enum zcl_dev_observation_verdict *v, uint64_t *ms)
{
    struct zcl_dev_vmmr_chain chain;
    struct zcl_dev_vmmr_index *ix;
    uint8_t key[32];
    char why[96];
    if (!vm_set_trust(r) ||
        !zcl_dev_vmmr_load(r->mmr, &chain, why, sizeof(why)))
        return false;
    ix = zcl_dev_vmmr_index_open(r->mmr, &chain, &vm_trust, why,
                                 sizeof(why));
    zcl_dev_vmmr_release(&chain);
    if (!ix) return false;
    vm_key(key, seed);
    *v = zcl_dev_vmmr_admit(ix, key, group, ms, why, sizeof(why));
    zcl_dev_vmmr_index_close(ix);
    return true;
}

static int vm_flag_off_checks(void)
{
    int failures = 0;
    TEST("verdict_mmr: flag off, the cold dimension argv is unchanged") {
        const char *armed[8] = {0};
        ASSERT(unsetenv(ZCL_DEV_VMMR_ENV) == 0);
        ASSERT(zcl_dev_vmmr_dir() == NULL);
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, "relative/dir", 1) == 0);
        ASSERT(zcl_dev_vmmr_dir() == NULL);
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, "/some/abs/dir", 1) == 0);
        ASSERT(zcl_dev_vmmr_dir() != NULL);
#ifdef ZCL_TESTING
        const char *argv[8] = {0};
        bool no_cache = false, cold_audit = false;
        ASSERT_EQ(zcl_dev_proof_test_dimension_argv("runner", "--exact=x", argv,
                                                    8), 4u);
        for (int i = 0; argv[i]; i++) {
            no_cache |= strcmp(argv[i], "--no-cache") == 0;
            cold_audit |= strcmp(argv[i], "--cold-audit") == 0;
        }
        ASSERT(no_cache && !cold_audit);
#endif /* ZCL_TESTING */
        ASSERT_EQ(zcl_dev_vmmr_test_argv("runner", "--exact=x", armed, 8), 5u);
        ASSERT(strcmp(armed[2], "--cold-audit") == 0);
        ASSERT(strcmp(armed[3], "--collect-observations") == 0);
        PASS();
    }
_test_next:;
    (void)unsetenv(ZCL_DEV_VMMR_ENV);
    return failures;
}

static int vm_chain_checks(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: accepted leaves chain but local PASS remains unqualified") {
        char *log = calloc(80, 400);
        struct zcl_dev_vmmr_adopt a;
        struct zcl_dev_vmmr_chain c;
        enum zcl_dev_observation_verdict v = ZCL_DEV_OBSERVATION_MISSING;
        uint64_t ms = 0;
        char why[96], name[32];
        size_t at = 0;
        ASSERT(log && vm_rig_open(&r, "chain"));
        for (unsigned i = 1; i <= 70; i++) {
            uint8_t root[32];
            (void)snprintf(name, sizeof(name), "test_vm_g%u", i);
            ASSERT(vm_leaf(r.pair, i, name, ZCL_DEV_VERDICT_LEAF_PASS, 100 + i,
                           root));
            vm_line(log + at, 400, i, name, root);
            at += strlen(log + at);
        }
        ASSERT(zcl_dev_vmmr_adopt_log(r.mmr, r.pair, log, at, &a, why,
                                      sizeof(why)));
        ASSERT(a.seen == 70 && a.adopted == 70 && a.refused == 0);
        ASSERT(a.leaf_count == 70);
        ASSERT(zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ASSERT(c.records == 2 && c.leaf_count == 70);
        zcl_dev_vmmr_release(&c);
        /* A second adoption of the same lines appends nothing. */
        ASSERT(zcl_dev_vmmr_adopt_log(r.mmr, r.pair, log, at, &a, why,
                                      sizeof(why)));
        ASSERT(a.adopted == 0 && a.leaf_count == 70);
        ASSERT(vm_open_admit(&r, 5, "test_vm_g5", &v, &ms));
        ASSERT(v == ZCL_DEV_OBSERVATION_MISSING && ms == 0);
        ASSERT(vm_open_admit(&r, 5, "test_vm_other", &v, &ms));
        ASSERT(v == ZCL_DEV_OBSERVATION_MISSING);
        free(log);
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_tamper_check(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: a tampered leaf signature is ineligible, never adopted") {
        uint8_t root[32];
        char line[400], why[96];
        struct zcl_dev_vmmr_adopt a;
        enum zcl_dev_observation_verdict v = ZCL_DEV_OBSERVATION_PASS;
        uint64_t ms = 0;
        ASSERT(vm_rig_open(&r, "tamper"));
        ASSERT(vm_forged_leaf(r.pair, 1, "test_vm_forged", root));
        vm_line(line, sizeof(line), 1, "test_vm_forged", root);
        ASSERT(zcl_dev_vmmr_adopt_log(r.mmr, r.pair, line, strlen(line), &a,
                                      why, sizeof(why)));
        ASSERT(a.seen == 1 && a.adopted == 0 && a.refused == 1);
        /* Force it into the chain anyway: admission still refuses it. */
        ASSERT(vm_copy(r.pair, r.objects, root));
        ASSERT(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])root, 1, 1000,
                                   NULL, why, sizeof(why)));
        ASSERT(vm_open_admit(&r, 1, "test_vm_forged", &v, &ms));
        ASSERT(v == ZCL_DEV_OBSERVATION_MISSING);
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_conflict_check(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: PASS and FAIL for one key is CONFLICT, not PASS") {
        uint8_t roots[2][32];
        char why[96];
        enum zcl_dev_observation_verdict v = ZCL_DEV_OBSERVATION_PASS;
        uint64_t ms = 0;
        ASSERT(vm_rig_open(&r, "conflict"));
        ASSERT(vm_leaf(r.pair, 2, "test_vm_c", ZCL_DEV_VERDICT_LEAF_PASS, 10,
                       roots[0]));
        ASSERT(vm_leaf(r.pair, 2, "test_vm_c", ZCL_DEV_VERDICT_LEAF_FAIL, 11,
                       roots[1]));
        ASSERT(vm_copy(r.pair, r.objects, roots[0]));
        ASSERT(vm_copy(r.pair, r.objects, roots[1]));
        ASSERT(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])roots, 2,
                                   1000, NULL, why, sizeof(why)));
        ASSERT(vm_open_admit(&r, 2, "test_vm_c", &v, &ms));
        ASSERT(v == ZCL_DEV_OBSERVATION_CONFLICT);
        PASS();
    }
_test_next:;
    return failures;
}

#if !defined(_WIN32)
static int vm_open_failure_check(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: a non-ENOENT open failure is not an empty chain") {
        char path[4100], why[96];
        struct zcl_dev_vmmr_chain c;
        ASSERT(vm_rig_open(&r, "open_error"));
        (void)snprintf(path, sizeof(path), "%s/chain.log", r.mmr);
        ASSERT(symlink("chain.log", path) == 0);
        ASSERT(!zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_unreadable");
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_rollback_check(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: rollback of a conflicting FAIL cannot admit PASS") {
        uint8_t roots[2][32];
        char path[4100], why[96];
        struct stat st;
        enum zcl_dev_observation_verdict v;
        uint64_t ms = 0;
        ASSERT(vm_rig_open(&r, "rollback"));
        ASSERT(vm_leaf(r.pair, 7, "test_vm_rollback", ZCL_DEV_VERDICT_LEAF_PASS, 10, roots[0]));
        ASSERT(vm_leaf(r.pair, 7, "test_vm_rollback", ZCL_DEV_VERDICT_LEAF_FAIL, 10, roots[1]));
        ASSERT(vm_copy(r.pair, r.objects, roots[0]) && vm_copy(r.pair, r.objects, roots[1]));
        ASSERT(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])roots, 1, 1000, NULL, why, sizeof(why)));
        (void)snprintf(path, sizeof(path), "%s/chain.log", r.mmr);
        ASSERT(stat(path, &st) == 0);
        ASSERT(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])(roots + 1), 1, 1001, NULL, why, sizeof(why)));
        ASSERT(vm_open_admit(&r, 7, "test_vm_rollback", &v, &ms));
        ASSERT(v == ZCL_DEV_OBSERVATION_CONFLICT);
        ASSERT(truncate(path, st.st_size) == 0);
        ASSERT(vm_open_admit(&r, 7, "test_vm_rollback", &v, &ms));
        ASSERT(v == ZCL_DEV_OBSERVATION_MISSING);
        PASS();
    }
_test_next:;
    return failures;
}

static bool vm_join_writers(pid_t child[2], int status[2])
{
    bool ok = true;
    for (int i = 0; i < 2; i++) {
        if (child[i] <= 0) continue;
        pid_t got = 0;
        for (int n = 0; n < 100 && got == 0; n++) {
            got = waitpid(child[i], &status[i], WNOHANG);
            if (got == 0) platform_sleep_ms(50); /* real-clock: bound a real child process wait and reap it on timeout */
        }
        if (got == 0) { (void)kill(child[i], SIGKILL); (void)waitpid(child[i], &status[i], 0); }
        if (got != child[i] || !WIFEXITED(status[i]) || WEXITSTATUS(status[i]) != 0)
            ok = false;
    }
    return ok;
}

static bool vm_wait_starts(int fd)
{
    for (int started = 0; started < 2; started++) {
        struct pollfd p = {fd, POLLIN, 0};
        char byte;
        if (poll(&p, 1, 5000) != 1 || read(fd, &byte, 1) != 1)
            return false;
    }
    return true;
}

static int vm_concurrent_check(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: concurrent appenders serialize against the shared lock") {
        char path[4100], why[96];
        struct platform_process_lock lock;
        struct zcl_dev_vmmr_chain c;
        int ready[2], status[2] = {0};
        pid_t child[2] = {-1, -1};
        bool ok = true;
        ASSERT(vm_rig_open(&r, "lock"));
        (void)snprintf(path, sizeof(path), "%s/chain.lock", r.mmr);
        platform_process_lock_init(&lock);
        ASSERT(pipe(ready) == 0);
        ASSERT(platform_process_lock_acquire(&lock, path, true));
        for (int i = 0; i < 2; i++) {
            child[i] = fork();
            if (child[i] < 0) { ok = false; break; }
            if (child[i] == 0) {
                uint8_t root[32] = {0};
                root[0] = (uint8_t)(i + 1);
                (void)close(ready[0]);
                /* Close, do not unlock, the inherited open file description. */
                (void)close((int)lock.file.native);
                if (write(ready[1], "x", 1) != 1) _exit(2);
                (void)close(ready[1]);
                _exit(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])root, 1,
                                          1000, NULL, why, sizeof(why)) ? 0 : 1);
            }
        }
        (void)close(ready[1]);
        if (ok && !vm_wait_starts(ready[0])) ok = false;
        (void)close(ready[0]);
        if (ok) {
            platform_sleep_ms(200);
            for (int i = 0; i < 2; i++)
                if (waitpid(child[i], &status[i], WNOHANG) != 0) {
                    child[i] = -1;
                    ok = false;
                }
        }
        platform_process_lock_release(&lock);
        if (!vm_join_writers(child, status)) ok = false;
        ASSERT(ok && zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ASSERT(c.records == 2 && c.leaf_count == 2);
        zcl_dev_vmmr_release(&c);
        PASS();
    }
_test_next:;
    return failures;
}
#endif

static int vm_rewrite_check(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: a rewritten MMR history is refused as a whole") {
        uint8_t roots[3][32];
        char path[4100], why[96];
        struct zcl_dev_vmmr_chain c;
        FILE *f;
        ASSERT(vm_rig_open(&r, "rewrite"));
        for (unsigned i = 0; i < 3; i++) {
            ASSERT(vm_leaf(r.pair, 10 + i, "test_vm_r",
                           ZCL_DEV_VERDICT_LEAF_PASS, 1, roots[i]));
            ASSERT(vm_copy(r.pair, r.objects, roots[i]));
            ASSERT(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])roots[i],
                                       1, 1000 + i, NULL, why, sizeof(why)));
        }
        ASSERT(zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ASSERT(c.records == 3 && c.leaf_count == 3);
        zcl_dev_vmmr_release(&c);
        (void)snprintf(path, sizeof(path), "%s/chain.log", r.mmr);
        f = fopen(path, "r+b");
        ASSERT(f != NULL);
        /* Record 0: count byte, checkpoint wire (1168), then its root. */
        ASSERT(fseek(f, 1 + 1168 + 3, SEEK_SET) == 0);
        ASSERT(fputc(0x77, f) != EOF);
        ASSERT(fclose(f) == 0);
        ASSERT(!zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_history_invalid");
        /* Appending onto a rewritten history is refused too. */
        ASSERT(!zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])roots[0], 1,
                                    2000, NULL, why, sizeof(why)));
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_divergence_check(void)
{
    int failures = 0;
    TEST("verdict_mmr: a sample divergence reruns every skipped group") {
        struct zcl_dev_vmmr_item items[5] = {
            {ZCL_DEV_OBSERVATION_PASS, 100, false, false},
            {ZCL_DEV_OBSERVATION_PASS, 200, false, false},
            {ZCL_DEV_OBSERVATION_PASS, 50, true, true},
            {ZCL_DEV_OBSERVATION_MISSING, 0, false, false},
            {ZCL_DEV_OBSERVATION_CONFLICT, 0, false, false},
        };
        bool skip[5];
        struct zcl_dev_vmmr_plan p;
        zcl_dev_vmmr_resolve(items, 5, skip, &p);
        ASSERT(!p.divergence && p.reused == 2 && p.sampled == 1);
        ASSERT(p.saved_ms == 300);
        ASSERT(skip[0] && skip[1] && !skip[2] && !skip[3] && !skip[4]);
        items[2].cold_pass = false;
        zcl_dev_vmmr_resolve(items, 5, skip, &p);
        ASSERT(p.divergence && p.reused == 0 && p.saved_ms == 0);
        for (int i = 0; i < 5; i++) ASSERT(!skip[i]);
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_sample_check(void)
{
    int failures = 0;
    TEST("verdict_mmr: the sample is deterministic, about 1/8, pair-bound") {
        uint8_t key[32];
        unsigned hits = 0, diff = 0;
        for (unsigned i = 0; i < 4096; i++) {
            bool a, b;
            vm_key(key, i);
            a = zcl_dev_vmmr_sampled(key, "pair-a");
            b = zcl_dev_vmmr_sampled(key, "pair-b");
            ASSERT(a == zcl_dev_vmmr_sampled(key, "pair-a"));
            hits += a;
            diff += a != b;
        }
        ASSERT(hits > 4096 / 16 && hits < 4096 / 4);
        ASSERT(diff > 0);
        PASS();
    }
_test_next:;
    return failures;
}

static void vm_closure_key(const char *bytes, uint8_t key[32])
{
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)"vm.closure", 10);
    sha3_256_write(&sha, (const uint8_t *)bytes, strlen(bytes));
    sha3_256_finalize(&sha, key);
}

/* testcache derives a key from the closure's file bytes (its own group pins
 * that); this case pins the consumer: the key an edited closure produces has
 * no leaf, so the group is not admitted and runs. */
static int vm_closure_checks(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: a changed closure file gets a new key and runs") {
        uint8_t k1[32], k2[32], root[32];
        struct zcl_dev_vmmr_chain c;
        struct zcl_dev_vmmr_index *ix;
        char why[96];
        uint64_t ms;
        ASSERT(vm_rig_open(&r, "closure"));
        ASSERT(vm_set_trust(&r));
        vm_closure_key("int f(void){return 1;}", k1);
        vm_closure_key("int f(void){return 2;}", k2);
        ASSERT(memcmp(k1, k2, 32) != 0);
        ASSERT(setenv(VM_STATE_ENV, r.vstate, 1) == 0);
        ASSERT(zcl_dev_observation_record(r.pair, k1, "test_vm_closure",
                   ZCL_DEV_VERDICT_LEAF_PASS, 9, root, why, sizeof(why)));
        ASSERT(setenv(VM_STATE_ENV, r.state, 1) == 0);
        ASSERT(vm_copy(r.pair, r.objects, root));
        ASSERT(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])root, 1, 1000,
                                   NULL, why, sizeof(why)));
        ASSERT(zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ix = zcl_dev_vmmr_index_open(r.mmr, &c, &vm_trust, why, sizeof(why));
        zcl_dev_vmmr_release(&c);
        ASSERT(ix != NULL);
        ASSERT(zcl_dev_vmmr_admit(ix, k1, "test_vm_closure", &ms, why,
                                  sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING);
        ASSERT(zcl_dev_vmmr_admit(ix, k2, "test_vm_closure", &ms, why,
                                  sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING);
        zcl_dev_vmmr_index_close(ix);
        PASS();
    }
_test_next:;
    return failures;
}

#ifndef _WIN32
static bool vm_admit_fixture(struct vm_rig *r, const char *tag,
                             uint8_t pubkey[32], uint8_t head_root[32],
                             uint8_t second_root[32])
{
    uint8_t roots[2][32];
    struct zcl_dev_vmmr_chain chain;
    const char *w = NULL;
    char why[96];
    bool present = false;
    if (!vm_rig_open(r, tag) ||
        !vm_leaf(r->pair, 41, "test_vm_admit_a", ZCL_DEV_VERDICT_LEAF_PASS,
                 10, roots[0]) ||
        !vm_leaf(r->pair, 42, "test_vm_admit_b", ZCL_DEV_VERDICT_LEAF_PASS,
                 11, roots[1]) ||
        !vm_copy(r->pair, r->objects, roots[0]) ||
        !vm_copy(r->pair, r->objects, roots[1]) ||
        !zcl_dev_vmmr_append(r->mmr, (const uint8_t (*)[32])roots, 2, 1000,
                             &chain, why, sizeof(why)) ||
        !zcl_dev_proof_signer_public(pubkey, &present, &w) || !present)
        return false;
    memcpy(head_root, chain.head_root, 32);
    memcpy(second_root, roots[1], 32);
    zcl_dev_vmmr_release(&chain);
    return true;
}

static bool vm_admit_outputs_cleared(uint32_t index, const uint8_t root[32])
{
    uint8_t zero[32] = {0};
    return index == 0 && memcmp(root, zero, 32) == 0;
}

static bool vm_flip_byte(const char *path, long offset)
{
    FILE *f = fopen(path, "r+b");
    int byte;
    bool ok;
    if (!f) return false;
    ok = fseek(f, offset, SEEK_SET) == 0 && (byte = fgetc(f)) != EOF &&
         fseek(f, offset, SEEK_SET) == 0 && fputc(byte ^ 1, f) != EOF;
    return fclose(f) == 0 && ok;
}

static bool vm_object_path(char *out, size_t cap, const struct vm_rig *r,
                           const uint8_t root[32])
{
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    int n = snprintf(out, cap, "%s/objects/.zvcs/objects/%c%c/%s", r->mmr,
                     hex[0], hex[1], hex + 2);
    return n >= 0 && (size_t)n < cap;
}

static int vm_admit_pass_checks(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: signed PASS admission verifies exact closure and head") {
        uint8_t pub[32], wrong_pub[32], head[32], root[32], key[32], zero[32] = {0};
        uint8_t out_root[32];
        uint32_t index;
        char why[96];
        ASSERT(vm_admit_fixture(&r, "admit_hit", pub, head, root));
        vm_key(key, 42);
        index = 99;
        memset(out_root, 0xa5, 32);
        ASSERT(zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_b", key,
                                       &index, out_root, why, sizeof(why)));
        ASSERT(index == 1 && memcmp(out_root, head, 32) == 0 && why[0] == 0);
        memcpy(wrong_pub, pub, 32);
        wrong_pub[0] ^= 1;
        index = 99;
        memset(out_root, 0xa5, 32);
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, wrong_pub, head,
                                        "test_vm_admit_b", key, &index,
                                        out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_history_invalid");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, zero, head, "test_vm_admit_b",
                                        key, &index, out_root, why,
                                        sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_zero_pubkey");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, zero, "test_vm_admit_b",
                                        key, &index, out_root, why,
                                        sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_zero_head_root");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_b", zero,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_zero_closure");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        key[0] ^= 1;
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_b", key,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_closure_missing");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_missing",
                                        key, &index, out_root, why,
                                        sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_group_missing");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_admit_tamper_checks(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: admission refuses leaf, head and truncation tampering") {
        uint8_t pub[32], head[32], root[32], key[32], out_root[32];
        uint32_t index = 99;
        char why[96], path[PATH_MAX];
        ASSERT(vm_admit_fixture(&r, "admit_tamper", pub, head, root));
        vm_key(key, 42);
        ASSERT(vm_object_path(path, sizeof(path), &r, root));
        ASSERT(chmod(path, 0600) == 0);
        ASSERT(vm_flip_byte(path, 200));
        memset(out_root, 0xa5, 32);
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_b", key,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_leaf_invalid");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        ASSERT(vm_flip_byte(path, 200));
        ASSERT(snprintf(path, sizeof(path), "%s/chain.log", r.mmr) > 0);
        ASSERT(vm_flip_byte(path, 1 + 1167));
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_b", key,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_history_invalid");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        ASSERT(vm_flip_byte(path, 1 + 1167));
        ASSERT(truncate(path, 20) == 0);
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_b", key,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_history_invalid");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_admit_rollback_checks(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: admission refuses rollback of a complete checkpoint") {
        uint8_t roots[2][32], pub[32], head[32], key[32], out_root[32];
        struct zcl_dev_vmmr_chain chain;
        struct stat st;
        const char *w = NULL;
        uint32_t index = 99;
        char why[96], path[PATH_MAX];
        bool present = false;
        ASSERT(vm_rig_open(&r, "admit_rollback"));
        ASSERT(vm_leaf(r.pair, 51, "test_vm_admit_a", ZCL_DEV_VERDICT_LEAF_PASS,
                       10, roots[0]));
        ASSERT(vm_leaf(r.pair, 52, "test_vm_admit_b", ZCL_DEV_VERDICT_LEAF_PASS,
                       11, roots[1]));
        ASSERT(vm_copy(r.pair, r.objects, roots[0]) &&
               vm_copy(r.pair, r.objects, roots[1]));
        ASSERT(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])roots, 1, 1000,
                                   NULL, why, sizeof(why)));
        ASSERT(snprintf(path, sizeof(path), "%s/chain.log", r.mmr) > 0 &&
               stat(path, &st) == 0);
        ASSERT(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])(roots + 1), 1,
                                   1001, &chain, why, sizeof(why)));
        memcpy(head, chain.head_root, 32);
        zcl_dev_vmmr_release(&chain);
        ASSERT(zcl_dev_proof_signer_public(pub, &present, &w) && present);
        ASSERT(truncate(path, st.st_size) == 0);
        vm_key(key, 52);
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_b", key,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_head_root");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_admit_full_scan_checks(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: a matching PASS does not hide a later damaged leaf") {
        uint8_t pub[32], head[32], root[32], key[32], out_root[32];
        uint32_t index = 99;
        char why[96], path[PATH_MAX];
        ASSERT(vm_admit_fixture(&r, "admit_full_scan", pub, head, root));
        vm_key(key, 41);
        ASSERT(vm_object_path(path, sizeof(path), &r, root));
        ASSERT(vm_flip_byte(path, 200));
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_a", key,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_leaf_invalid");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        ASSERT(vm_flip_byte(path, 200) && unlink(path) == 0);
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_a", key,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_leaf_unreadable");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_admit_symlink_checks(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: admission refuses symlinks to intact leaf and objects") {
        uint8_t pub[32], head[32], root[32], key[32], out_root[32];
        uint32_t index = 99;
        char why[96], path[PATH_MAX], target[PATH_MAX];
        ASSERT(vm_admit_fixture(&r, "admit_symlink", pub, head, root));
        vm_key(key, 42);
        ASSERT(vm_object_path(path, sizeof(path), &r, root));
        ASSERT(snprintf(target, sizeof(target), "%s.valid", path) > 0 &&
               rename(path, target) == 0 &&
               symlink(strrchr(target, '/') + 1, path) == 0);
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_b", key,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_leaf_unreadable");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        ASSERT(unlink(path) == 0 && rename(target, path) == 0);
        ASSERT(snprintf(target, sizeof(target), "%s.valid", r.objects) > 0 &&
               rename(r.objects, target) == 0 &&
               symlink("objects.valid", r.objects) == 0);
        ASSERT(!zcl_dev_vmmr_admit_pass(r.mmr, pub, head, "test_vm_admit_b", key,
                                        &index, out_root, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_admit_objects");
        ASSERT(vm_admit_outputs_cleared(index, out_root));
        ASSERT(unlink(r.objects) == 0 && rename(target, r.objects) == 0);
        PASS();
    }
_test_next:;
    return failures;
}
#endif /* !_WIN32: descriptor-based admission */

static int vm_producer_check(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: a box-signed leaf is audit only, never admitted") {
        uint8_t roots[2][32], key_box[32], key_ver[32], pub[32];
        struct zcl_dev_vmmr_chain c;
        struct zcl_dev_vmmr_index *ix;
        struct zcl_dev_vmmr_trust trust, none;
        char why[96], path[PATH_MAX], text[80];
        uint64_t ms = 0;
        bool present = false;
        FILE *f;
        ASSERT(vm_rig_open(&r, "producer"));
        ASSERT(vm_set_trust(&r));
        ASSERT(vm_leaf_as(r.state, r.pair, 3, "test_vm_p",
                          ZCL_DEV_VERDICT_LEAF_PASS, 4, roots[0]));
        ASSERT(vm_leaf(r.pair, 4, "test_vm_p", ZCL_DEV_VERDICT_LEAF_PASS, 4,
                       roots[1]));
        ASSERT(vm_copy(r.pair, r.objects, roots[0]));
        ASSERT(vm_copy(r.pair, r.objects, roots[1]));
        ASSERT(zcl_dev_vmmr_append(r.mmr, (const uint8_t (*)[32])roots, 2,
                                   1000, NULL, why, sizeof(why)));
        vm_key(key_box, 3);
        vm_key(key_ver, 4);
        ASSERT(zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        /* Neither a pinned verifier leaf nor a box leaf is admitted without
         * an independently protected history checkpoint. */
        ix = zcl_dev_vmmr_index_open(r.mmr, &c, &vm_trust, why, sizeof(why));
        ASSERT(ix != NULL);
        ASSERT(zcl_dev_vmmr_admit(ix, key_ver, "test_vm_p", &ms, why,
                                  sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING);
        ASSERT(zcl_dev_vmmr_admit(ix, key_box, "test_vm_p", &ms, why,
                                  sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING);
        zcl_dev_vmmr_index_close(ix);
        /* Even with the box key listed as the verifier, its leaf never
         * admits (structural refusal), and neither does anything else. */
        ASSERT(zcl_dev_proof_signer_public(pub, &present, NULL) && present);
        memset(&trust, 0, sizeof(trust));
        memcpy(trust.verifier, pub, 32);
        memcpy(trust.box, pub, 32);
        trust.box_present = true;
        ix = zcl_dev_vmmr_index_open(r.mmr, &c, &trust, why, sizeof(why));
        ASSERT(ix != NULL);
        ASSERT(zcl_dev_vmmr_admit(ix, key_box, "test_vm_p", &ms, why,
                                  sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING);
        ASSERT(zcl_dev_vmmr_admit(ix, key_ver, "test_vm_p", &ms, why,
                                  sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING);
        zcl_dev_vmmr_index_close(ix);
        /* No trust cannot even open an index. */
        ASSERT(zcl_dev_vmmr_index_open(r.mmr, &c, NULL, why, sizeof(why)) ==
               NULL);
        zcl_dev_vmmr_release(&c);
        /* The loader refuses a pinned key equal to this box's own key. */
        zcl_hex_encode(pub, 32, text);
        text[64] = '\n';
        ASSERT(vm_keydir_path("boxkey.pub", path, sizeof(path)));
        f = fopen(path, "w");
        ASSERT(f != NULL && fwrite(text, 1, 65, f) == 65);
        ASSERT(fclose(f) == 0 && chmod(path, 0600) == 0);
        ASSERT(setenv("ZCL_TEST_VERIFY_ATTEST_PUBKEY", path, 1) == 0);
        ASSERT(!zcl_dev_vmmr_trust_load(&none, why, sizeof(why)));
        ASSERT_STR_EQ(why, ZCL_DEV_VMMR_UNQUALIFIED);
        /* No pinned key file at all: unqualified, exactly as before. */
        ASSERT(vm_keydir_path("absent.pub", path, sizeof(path)));
        ASSERT(setenv("ZCL_TEST_VERIFY_ATTEST_PUBKEY", path, 1) == 0);
        ASSERT(!zcl_dev_vmmr_trust_load(&none, why, sizeof(why)));
        ASSERT_STR_EQ(why, ZCL_DEV_VMMR_UNQUALIFIED);
        PASS();
    }
_test_next:;
    (void)unsetenv("ZCL_TEST_VERIFY_ATTEST_PUBKEY");
    return failures;
}

static bool vm_sign_duplicate(const uint8_t seed[32], const uint8_t pk[32], void *ctx)
{
    uint8_t *record = ctx;
    struct vcs_zcode_observation_mmr_checkpoint cp;
    record[0] = 2;
    memset(record + 1 + VCS_ZCODE_OBSERVATION_MMR_WIRE_BYTES, 1, 64);
    return vcs_zcode_observation_mmr_extend(NULL,
        record + 1 + VCS_ZCODE_OBSERVATION_MMR_WIRE_BYTES, 2, 1000, seed, pk, &cp) &&
        vcs_zcode_observation_mmr_serialize(&cp, record + 1);
}

static int vm_signed_duplicate(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: signed duplicate history and NUL-suffixed observations refuse") {
        struct zcl_dev_vmmr_chain c;
        struct zcl_dev_vmmr_adopt a;
        char path[4100], why[96], log[400];
        uint8_t record[1 + VCS_ZCODE_OBSERVATION_MMR_WIRE_BYTES + 64], root[32];
        ASSERT(vm_rig_open(&r, "signed_duplicate"));
        ASSERT(vm_leaf(r.pair, 3, "test_vm_nul", ZCL_DEV_VERDICT_LEAF_PASS, 1, root));
        vm_line(log, sizeof(log), 3, "test_vm_nul", root);
        size_t n = strlen(log);
        log[n - 2] = 0;
        ASSERT(zcl_dev_vmmr_adopt_log(r.mmr, r.pair, log, n, &a, why, sizeof(why)));
        ASSERT(!a.adopted && !a.leaf_count);
        ASSERT(zcl_dev_proof_signer_lend_seed(vm_sign_duplicate, record, NULL));
        ASSERT(snprintf(path, sizeof(path), "%s/chain.log", r.mmr) > 0);
        FILE *f = fopen(path, "wb");
        ASSERT(f);
        bool written = fwrite(record, 1, sizeof(record), f) == sizeof(record);
        ASSERT(fclose(f) == 0 && written);
        ASSERT(!zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_history_invalid");
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_append_bounds(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: duplicate and stale appends preserve the verified prefix") {
        struct zcl_dev_vmmr_chain c;
        uint8_t roots[2][32] = {{1}, {1}};
        char why[96];
        ASSERT(vm_rig_open(&r, "append_bounds"));
        ASSERT(!zcl_dev_vmmr_append(r.mmr, roots, 2, 1000, NULL, why, sizeof(why)));
        ASSERT(zcl_dev_vmmr_append(r.mmr, roots, 1, 1000, NULL, why, sizeof(why)));
        memset(&c, 0xa5, sizeof(c));
        ASSERT(!zcl_dev_vmmr_append(r.mmr, roots, 1, 1001, &c, why, sizeof(why)));
        ASSERT(!c.roots && !c.leaf_count && !c.records);
        roots[0][0] = 2;
        ASSERT(!zcl_dev_vmmr_append(r.mmr, roots, 1, 999, &c, why, sizeof(why)));
        ASSERT(!zcl_dev_vmmr_append(r.mmr, roots, SIZE_MAX, 1002, &c, why, sizeof(why)));
        zcl_dev_proof_crypto_policy_set(ZCL_DEV_PROOF_CRYPTO_HASH_PQ_ONLY);
        bool loaded = zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why));
        zcl_dev_proof_crypto_policy_set(ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED);
        ASSERT(!loaded);
        ASSERT(zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ASSERT(c.records == 1 && c.leaf_count == 1 && c.roots[0] == 1);
        zcl_dev_vmmr_release(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_baseline(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: fixed eight-record append and replay baseline") {
        struct zcl_dev_vmmr_chain c;
        uint8_t roots[8][32];
        char why[96];
        ASSERT(vm_rig_open(&r, "baseline"));
        for (unsigned i = 0; i < 8; i++) vm_key(roots[i], i + 1);
        int64_t start = platform_time_monotonic_us();
        for (unsigned i = 0; i < 8; i++)
            ASSERT(zcl_dev_vmmr_append(r.mmr, roots + i, 1, 1000 + i, NULL, why, sizeof(why)));
        int64_t append = platform_time_monotonic_us() - start;
        start = platform_time_monotonic_us();
        for (unsigned i = 0; i < 8; i++) {
            ASSERT(zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
            ASSERT(c.leaf_count == 8 && !memcmp(c.roots, roots, sizeof(roots)));
            zcl_dev_vmmr_release(&c);
        }
        printf("F10 iterations=8 append_us/op=%.2f verify_8_records_us/op=%.2f\n",
               (double)append / 8, (double)(platform_time_monotonic_us() - start) / 8);
        PASS();
    }
_test_next:;
    return failures;
}

#ifdef ZCL_TESTING
static int vm_write_fault(enum zcl_dev_vmmr_fault fault, const char *tag,
                          const char *reason)
{
    int failures = 0;
    struct vm_rig r;
    TEST(tag) {
        struct zcl_dev_vmmr_chain c;
        uint8_t roots[2][32] = {{1}, {2}};
        char why[96];
        ASSERT(vm_rig_open(&r, tag));
        ASSERT(zcl_dev_vmmr_append(r.mmr, roots, 1, 1000, NULL, why, sizeof(why)));
        zcl_dev_vmmr_test_fault(fault);
        bool ok = zcl_dev_vmmr_append(r.mmr, roots + 1, 1, 1001, &c, why, sizeof(why));
        zcl_dev_vmmr_test_fault(VM_FAULT_NONE);
        ASSERT(!ok && !c.roots && !c.records);
        ASSERT_STR_EQ(why, reason);
        if (fault == VM_FAULT_ROLLBACK_TRUNCATE) {
            ASSERT(!zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
            ASSERT_STR_EQ(why, "verdict_mmr_history_invalid");
        } else {
            ASSERT(zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
            ASSERT(c.leaf_count == 1 && !memcmp(c.roots, roots, 32));
            zcl_dev_vmmr_release(&c);
            ASSERT(zcl_dev_vmmr_append(r.mmr, roots + 1, 1, 1001, &c, why, sizeof(why)));
            ASSERT(c.leaf_count == 2 && !memcmp(c.roots, roots, sizeof(roots)));
            zcl_dev_vmmr_release(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}
#endif /* ZCL_TESTING */

#ifndef _WIN32
#ifdef ZCL_TESTING
extern _Thread_local bool (*zcl_dev_vmmr_after_open)(void);

static bool vm_redirect_mmr(void)
{
    char saved[4100];
    return snprintf(saved, sizeof(saved), "%s/saved", vm_cur->base) > 0 &&
           rename(vm_cur->mmr, saved) == 0 &&
           symlink("redirect", vm_cur->mmr) == 0;
}

static int vm_adopt_redirect_check(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: adoption stays in the opened directory after a swap") {
        struct zcl_dev_vmmr_adopt a;
        uint8_t root[32];
        char line[400], why[96], path[4100], saved[4100];
        ASSERT(vm_rig_open(&r, "adopt_swap"));
        ASSERT(vm_leaf(r.pair, 7, "test_vm_swap", ZCL_DEV_VERDICT_LEAF_PASS, 107, root));
        vm_line(line, sizeof(line), 7, "test_vm_swap", root);
        ASSERT(snprintf(path, sizeof(path), "%s/redirect", r.base) > 0 &&
               mkdir(path, 0700) == 0);
        ASSERT(snprintf(saved, sizeof(saved), "%s/original", r.base) > 0 &&
               rename(r.objects, saved) == 0);
        zcl_dev_vmmr_after_open = vm_redirect_mmr;
        bool ok = zcl_dev_vmmr_adopt_log(r.mmr, r.pair, line, strlen(line),
                                         &a, why, sizeof(why));
        zcl_dev_vmmr_after_open = NULL;
        ASSERT(ok && a.adopted == 1 && !a.refused && a.leaf_count == 1);
        ASSERT(rmdir(path) == 0 && unlink(r.mmr) == 0);
        ASSERT(snprintf(saved, sizeof(saved), "%s/saved", r.base) > 0 &&
               rename(saved, r.mmr) == 0);
        ASSERT(vcs_object_store_initialized(r.objects) && vcs_object_has(r.objects, root));
        ASSERT(zcl_dev_vmmr_adopt_log(r.mmr, r.pair, line, strlen(line),
                                      &a, why, sizeof(why)));
        ASSERT(!a.adopted && !a.refused && a.leaf_count == 1);
        PASS();
    }
_test_next:;
    return failures;
}

extern _Thread_local void (*zcl_dev_vmmr_before_publish)(int, const char *,
                                                       const uint8_t *, size_t);

static _Thread_local struct {
    uint8_t bytes[ZCL_DEV_VERDICT_LEAF_WIRE_BYTES];
    struct stat st;
    bool corrupt, published;
} vm_winner;

static void vm_publish_winner(int shard, const char *name,
                              const uint8_t *wire, size_t len)
{
    if (len != sizeof(vm_winner.bytes)) return;
    int fd = openat(shard, name, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return;
    memcpy(vm_winner.bytes, wire, len);
    if (vm_winner.corrupt) vm_winner.bytes[200] ^= 1;
    bool ok = write(fd, vm_winner.bytes, len) == (ssize_t)len &&
              fstat(fd, &vm_winner.st) == 0;
    vm_winner.published = close(fd) == 0 && ok;
}

static bool vm_shard_clean(char *object_path)
{
    char *slash = strrchr(object_path, '/');
    if (!slash) return false;
    *slash = '\0';
    DIR *dir = opendir(object_path);
    if (!dir) return false;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir)) != NULL)
        if (strncmp(entry->d_name, ".put.", 5) == 0) break;
    bool clean = !entry && errno == 0;
    return closedir(dir) == 0 && clean;
}

static int vm_store_contention_check(const char *tag, bool corrupt)
{
    int failures = 0;
    struct vm_rig r;
    TEST(tag) {
        struct zcl_dev_vmmr_adopt a;
        struct stat st;
        uint8_t root[32], *wire = NULL;
        size_t len = 0;
        char line[400], why[96], path[PATH_MAX];
        ASSERT(vm_rig_open(&r, corrupt ? "store_corrupt_winner" : "store_valid_winner"));
        ASSERT(vm_leaf(r.pair, 9, "test_vm_race", ZCL_DEV_VERDICT_LEAF_PASS, 109, root));
        vm_line(line, sizeof(line), 9, "test_vm_race", root);
        ASSERT(vm_object_path(path, sizeof(path), &r, root));
        vm_winner.corrupt = corrupt;
        vm_winner.published = false;
        zcl_dev_vmmr_before_publish = vm_publish_winner;
        bool ok = zcl_dev_vmmr_adopt_log(r.mmr, r.pair, line, strlen(line),
                                         &a, why, sizeof(why));
        zcl_dev_vmmr_before_publish = NULL;
        ASSERT(ok && vm_winner.published);
        ASSERT(a.seen == 1 && a.adopted == !corrupt && a.refused == corrupt);
        ASSERT(a.leaf_count == !corrupt);
        ASSERT(lstat(path, &st) == 0 && st.st_dev == vm_winner.st.st_dev &&
               st.st_ino == vm_winner.st.st_ino && st.st_nlink == 1);
        bool same = vcs_object_load_raw_readonly_bounded(r.objects, root, sizeof(vm_winner.bytes),
                                                         &wire, &len) == 0 &&
                    len == sizeof(vm_winner.bytes) && !memcmp(wire, vm_winner.bytes, len);
        free(wire);
        ASSERT(same);
        ASSERT(vm_shard_clean(path));
        PASS();
    }
_test_next:;
    return failures;
}
#endif /* ZCL_TESTING */

static int vm_store_dedup_check(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: adoption verifies existing objects without replacement") {
        struct zcl_dev_vmmr_adopt a;
        struct stat original, st;
        uint8_t root[32];
        char line[400], why[96], path[PATH_MAX], alias[4100];
        ASSERT(vm_rig_open(&r, "store_dedup"));
        ASSERT(vm_leaf(r.pair, 8, "test_vm_store", ZCL_DEV_VERDICT_LEAF_PASS, 108, root));
        vm_line(line, sizeof(line), 8, "test_vm_store", root);
        ASSERT(vm_object_path(path, sizeof(path), &r, root));
        ASSERT(zcl_dev_vmmr_adopt_log(r.mmr, r.pair, line, strlen(line),
                                      &a, why, sizeof(why)));
        ASSERT(a.adopted == 1 && !a.refused);
        ASSERT(lstat(path, &original) == 0 && original.st_nlink == 1);
        ASSERT(snprintf(alias, sizeof(alias), "%s/alias", r.base) > 0);
        ASSERT(link(path, alias) == 0);
        ASSERT(zcl_dev_vmmr_adopt_log(r.mmr, r.pair, line, strlen(line),
                                      &a, why, sizeof(why)));
        ASSERT(!a.adopted && a.refused == 1);
        ASSERT(lstat(path, &st) == 0 && st.st_ino == original.st_ino && st.st_nlink == 2);
        ASSERT(unlink(alias) == 0 && vm_flip_byte(path, 200));
        ASSERT(zcl_dev_vmmr_adopt_log(r.mmr, r.pair, line, strlen(line),
                                      &a, why, sizeof(why)));
        ASSERT(!a.adopted && a.refused == 1);
        ASSERT(vm_flip_byte(path, 200));
        ASSERT(zcl_dev_vmmr_adopt_log(r.mmr, r.pair, line, strlen(line),
                                      &a, why, sizeof(why)));
        ASSERT(!a.adopted && !a.refused && a.leaf_count == 1);
        ASSERT(lstat(path, &st) == 0 && st.st_ino == original.st_ino && st.st_nlink == 1);
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_alias_checks(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: aliased directory components and lock refuse") {
        char path[4100], alias[4100], why[96];
        struct zcl_dev_vmmr_chain c;
        uint8_t roots[2][32] = {{1}, {2}};
        ASSERT(vm_rig_open(&r, "bad_files"));
        ASSERT(snprintf(alias, sizeof(alias), "%s/link", r.base) > 0);
        ASSERT(symlink("mmr", alias) == 0);
        ASSERT(!zcl_dev_vmmr_load(alias, &c, why, sizeof(why)));
        ASSERT(!zcl_dev_vmmr_append(alias, roots, 1, 1000, NULL, why, sizeof(why)));
        ASSERT(snprintf(path, sizeof(path), "%s/objects", alias) > 0);
        ASSERT(!zcl_dev_vmmr_load(path, &c, why, sizeof(why)));
        ASSERT(!zcl_dev_vmmr_append(path, roots, 1, 1000, NULL, why, sizeof(why)));
        struct zcl_dev_vmmr_adopt a;
        ASSERT(!zcl_dev_vmmr_adopt_log(alias, r.pair, "", 0, &a, why, sizeof(why)));
        ASSERT(snprintf(path, sizeof(path), "%s/store", r.base) > 0 &&
               rename(r.objects, path) == 0 && symlink("../store", r.objects) == 0);
        ASSERT(!zcl_dev_vmmr_adopt_log(r.mmr, r.pair, "", 0, &a, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_dir");
        ASSERT(unlink(r.objects) == 0 && rename(path, r.objects) == 0);
        ASSERT(snprintf(path, sizeof(path), "%s/chain.lock", r.mmr) > 0);
        ASSERT(symlink("other.lock", path) == 0);
        ASSERT(!zcl_dev_vmmr_append(r.mmr, roots, 1, 1000, NULL, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_mmr_lock");
        ASSERT(unlink(path) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int vm_bad_files(void)
{
    int failures = 0;
    struct vm_rig r;
    TEST("verdict_mmr: partial tail and oversized history refuse") {
        char path[4100], why[96];
        struct zcl_dev_vmmr_chain c;
        uint8_t roots[2][32] = {{1}, {2}};
        ASSERT(vm_rig_open(&r, "bad_tail"));
        ASSERT(zcl_dev_vmmr_append(r.mmr, roots, 1, 1000, NULL, why, sizeof(why)));
        ASSERT(snprintf(path, sizeof(path), "%s/chain.log", r.mmr) > 0);
        ASSERT(truncate(path, VCS_ZCODE_OBSERVATION_MMR_WIRE_BYTES + 32) == 0);
        ASSERT(!zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ASSERT(!zcl_dev_vmmr_append(r.mmr, roots + 1, 1, 1001, &c, why, sizeof(why)));
        ASSERT(truncate(path, 32 * 1024 * 1024 + 1) == 0);
        ASSERT(!zcl_dev_vmmr_load(r.mmr, &c, why, sizeof(why)));
        ASSERT(!zcl_dev_vmmr_append(r.mmr, roots + 1, 1, 1001, &c, why, sizeof(why)));
        PASS();
    }
_test_next:;
    return failures;
}
#endif /* !_WIN32 */

int test_dev_proof_verdict_mmr(void)
{
    int failures = 0;
#ifdef ZCL_TESTING
    failures += vm_write_fault(VM_FAULT_SHORT_WRITE, "mmr_short_write",
                               "verdict_mmr_write_failed");
    failures += vm_write_fault(VM_FAULT_FLUSH, "mmr_commit_flush",
                               "verdict_mmr_write_failed");
    failures += vm_write_fault(VM_FAULT_ROLLBACK_TRUNCATE, "mmr_rollback_truncate",
                               "verdict_mmr_rollback_failed");
    failures += vm_write_fault(VM_FAULT_ROLLBACK_FLUSH, "mmr_rollback_flush",
                               "verdict_mmr_rollback_failed");
#endif /* ZCL_TESTING */
    failures += vm_signed_duplicate();
    failures += vm_append_bounds();
    failures += vm_baseline();
    failures += vm_flag_off_checks();
    failures += vm_chain_checks();
    failures += vm_tamper_check();
    failures += vm_conflict_check();
#ifndef _WIN32
    failures += vm_alias_checks();
    failures += vm_store_dedup_check();
#ifdef ZCL_TESTING
    failures += vm_adopt_redirect_check();
    failures += vm_store_contention_check("verdict_mmr: adopts valid publication winner", false);
    failures += vm_store_contention_check("verdict_mmr: refuses corrupt publication winner", true);
#endif /* ZCL_TESTING */
    failures += vm_bad_files();
    failures += vm_open_failure_check();
    failures += vm_rollback_check();
    failures += vm_concurrent_check();
#endif /* !_WIN32 */
    failures += vm_rewrite_check();
    failures += vm_divergence_check();
    failures += vm_sample_check();
    failures += vm_closure_checks();
#ifndef _WIN32
    failures += vm_admit_pass_checks();
    failures += vm_admit_tamper_checks();
    failures += vm_admit_rollback_checks();
    failures += vm_admit_full_scan_checks();
    failures += vm_admit_symlink_checks();
#endif /* !_WIN32: descriptor-based admission */
    failures += vm_producer_check();
    if (vm_keydir[0]) (void)test_rm_rf_recursive(vm_keydir);
    return failures;
}
