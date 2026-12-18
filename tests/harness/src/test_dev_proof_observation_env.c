/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * test_dev_proof_observation_env — fixture-only regressions for explicit
 * observation store lifecycle: isolated verdict scratch, durable signed CAS,
 * cleanup and interrupted-run retry. Automatic worker collection is deferred
 * until all required input closures qualify. These ZCL_TESTING helpers do not
 * add stores or filesystem prerequisites to the default whole-cycle proof. */

#include "test/windows_compat.h"
#include "test/test_core.h"

#include "dev_proof.h"
#include "dev_proof_observation.h"
#include "dev_proof_observation_walk.h"
#include "dev_proof_observation_lookup.h"
#include "base/hex.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#define DPOE_KEY "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef01-cafe01"

/* Windows has no setenv/unsetenv. _putenv_s copies the pair; an empty
 * value drops the name. POSIX keeps setenv(k, v, 1) and unsetenv(k). */
static int dpoe_setenv(const char *k, const char *v)
{
#if defined(_WIN32)
    return _putenv_s(k, v);
#else
    return setenv(k, v, 1);
#endif
}

static int dpoe_unsetenv(const char *k)
{
#if defined(_WIN32)
    return _putenv_s(k, "");
#else
    return unsetenv(k);
#endif
}

static void dpoe_clear_env(void)
{
    (void)dpoe_unsetenv("ZCL_TESTCACHE_STORE_ROOT");
    (void)dpoe_unsetenv(ZCL_DEV_OBSERVATION_STORE_ENV);
}

static int test_dpoe_absent_becomes_private_pair(void)
{
    int failures = 0;
    char root[4096];
    test_make_tmpdir(root, sizeof(root), "proof_obs_env", "absent");
    TEST_CASE("dev_proof_obs_env: absent before, per-pair private stores after") {
        dpoe_clear_env();
        ASSERT(getenv("ZCL_TESTCACHE_STORE_ROOT") == NULL);
        ASSERT(getenv(ZCL_DEV_OBSERVATION_STORE_ENV) == NULL);

        char why[160] = {0};
        ASSERT(zcl_dev_proof_test_observation_env_prepare(
                   root, DPOE_KEY, why, sizeof(why)));
        ASSERT(why[0] == '\0');

        char expect[4096];
        ASSERT(snprintf(expect, sizeof(expect), "%s/testcache.%s",
                        root, DPOE_KEY) > 0);
        const char *verdict_store = getenv("ZCL_TESTCACHE_STORE_ROOT");
        ASSERT(verdict_store != NULL);
        ASSERT_STR_EQ(verdict_store, expect);
        ASSERT(snprintf(expect, sizeof(expect), "%s/observations.%s",
                        root, DPOE_KEY) > 0);
        const char *observation_store =
            getenv(ZCL_DEV_OBSERVATION_STORE_ENV);
        ASSERT(observation_store != NULL);
        ASSERT_STR_EQ(observation_store, expect);

        /* The two stores are distinct trees: durable signed observations
         * never share content-addressed space with unsigned verdict
         * records. */
        ASSERT(strcmp(verdict_store, observation_store) != 0);
    }
    TEST_END
    dpoe_clear_env();
    (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_dpoe_restore_removes_both(void)
{
    int failures = 0;
    char root[4096];
    test_make_tmpdir(root, sizeof(root), "proof_obs_env", "restore");
    TEST_CASE("dev_proof_obs_env: restore removes both knobs again") {
        dpoe_clear_env();
        ASSERT(zcl_dev_proof_test_observation_env_prepare(
                   root, DPOE_KEY, NULL, 0));
        ASSERT(getenv("ZCL_TESTCACHE_STORE_ROOT") != NULL);
        ASSERT(getenv(ZCL_DEV_OBSERVATION_STORE_ENV) != NULL);

        ASSERT(zcl_dev_proof_test_observation_env_restore(root, DPOE_KEY));
        ASSERT(getenv("ZCL_TESTCACHE_STORE_ROOT") == NULL);
        ASSERT(getenv(ZCL_DEV_OBSERVATION_STORE_ENV) == NULL);
    }
    TEST_END
    dpoe_clear_env();
    (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_dpoe_unconditional_overwrite(void)
{
    int failures = 0;
    char root[4096];
    test_make_tmpdir(root, sizeof(root), "proof_obs_env", "overwrite");
    TEST_CASE("dev_proof_obs_env: stale inherited values are overwritten") {
        /* A prior tool, or a resident daemon's very first environment, could
         * have exported a shared store here. The proof must not defer to it:
         * the whole point is that the test dimension no longer depends on
         * what invoked this binary. */
        ASSERT(dpoe_setenv("ZCL_TESTCACHE_STORE_ROOT",
                           "/shared/verdict-store") == 0);
        ASSERT(dpoe_setenv(ZCL_DEV_OBSERVATION_STORE_ENV,
                           "/shared/observations") == 0);

        char why[160] = {0};
        ASSERT(zcl_dev_proof_test_observation_env_prepare(
                   root, DPOE_KEY, why, sizeof(why)));
        char expect[4096];
        ASSERT(snprintf(expect, sizeof(expect), "%s/testcache.%s",
                        root, DPOE_KEY) > 0);
        ASSERT_STR_EQ(getenv("ZCL_TESTCACHE_STORE_ROOT"), expect);
        ASSERT(snprintf(expect, sizeof(expect), "%s/observations.%s",
                        root, DPOE_KEY) > 0);
        ASSERT_STR_EQ(getenv(ZCL_DEV_OBSERVATION_STORE_ENV), expect);
    }
    TEST_END
    dpoe_clear_env();
    (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_dpoe_refusal_leaves_env_untouched(void)
{
    int failures = 0;
    char root[4096];
    test_make_tmpdir(root, sizeof(root), "proof_obs_env", "refuse");
    TEST_CASE("dev_proof_obs_env: invalid pair refuses by name, env untouched") {
        ASSERT(dpoe_setenv("ZCL_TESTCACHE_STORE_ROOT",
                           "/sentinel/verdict") == 0);
        ASSERT(dpoe_setenv(ZCL_DEV_OBSERVATION_STORE_ENV,
                           "/sentinel/observations") == 0);

        char why[160] = {0};
        /* A key containing '/' would escape the per-pair directory. */
        ASSERT(!zcl_dev_proof_test_observation_env_prepare(
                   root, "bad/key", why, sizeof(why)));
        ASSERT(why[0] != '\0');
        ASSERT(!zcl_dev_proof_test_observation_env_prepare(
                   "", DPOE_KEY, why, sizeof(why)));
        ASSERT(!zcl_dev_proof_test_observation_env_prepare(
                   root, "", why, sizeof(why)));
        ASSERT(!zcl_dev_proof_test_observation_env_prepare(
                   NULL, DPOE_KEY, why, sizeof(why)));

        /* A refused prepare must not have partial-set the environment. */
        ASSERT_STR_EQ(getenv("ZCL_TESTCACHE_STORE_ROOT"), "/sentinel/verdict");
        ASSERT_STR_EQ(getenv(ZCL_DEV_OBSERVATION_STORE_ENV),
                      "/sentinel/observations");
    }
    TEST_END
    dpoe_clear_env();
    (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_dpoe_prepare_is_idempotent_across_runs(void)
{
    int failures = 0;
    char root[4096];
    test_make_tmpdir(root, sizeof(root), "proof_obs_env", "retry");
    TEST_CASE("dev_proof_obs_env: re-prepare tolerates the durable CAS") {
        /* A retried proof re-arms the same pair. The verdict store is
         * scratch and starts empty again; the observation CAS is durable
         * and already exists -- the second prepare must not refuse it. */
        dpoe_clear_env();
        ASSERT(zcl_dev_proof_test_observation_env_prepare(
                   root, DPOE_KEY, NULL, 0));
        char obs[4096];
        ASSERT(snprintf(obs, sizeof(obs), "%s/observations.%s",
                        root, DPOE_KEY) > 0);
        ASSERT(access(obs, F_OK) == 0);
        ASSERT(zcl_dev_proof_test_observation_env_restore(root, DPOE_KEY));
        ASSERT(!zcl_dev_proof_test_observation_env_prepare(
                    root, "bad/key", NULL, 0));

        ASSERT(zcl_dev_proof_test_observation_env_prepare(
                   root, DPOE_KEY, NULL, 0));
        ASSERT_STR_EQ(getenv(ZCL_DEV_OBSERVATION_STORE_ENV), obs);
        ASSERT(access(obs, F_OK) == 0);
    }
    TEST_END
    dpoe_clear_env();
    (void)test_rm_rf_recursive(root);
    return failures;
}

static bool dpoe_sentinel_matches(const char *path)
{
    static const char expected[] = "durable observation fixture";
    char bytes[sizeof(expected)] = {0};
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t got = fread(bytes, 1, sizeof(bytes), file);
    bool ok = got == sizeof(expected) - 1 &&
              memcmp(bytes, expected, sizeof(expected) - 1) == 0 &&
              !ferror(file);
    return fclose(file) == 0 && ok;
}

static int test_dpoe_scratch_cleanup_and_partial_open(void)
{
    int failures = 0;
    char root[4096], scratch[4096], observations[4096], sentinel[4096];
    test_make_tmpdir(root, sizeof(root), "proof_obs_env", "cleanup");
    TEST_CASE("dev_proof_obs_env: scratch removed, durable bytes retained, partial open cleaned") {
        ASSERT(snprintf(scratch, sizeof(scratch), "%s/testcache.%s", root, DPOE_KEY) > 0);
        ASSERT(snprintf(observations, sizeof(observations), "%s/observations.%s", root, DPOE_KEY) > 0);
        ASSERT(snprintf(sentinel, sizeof(sentinel), "%s/keep", observations) > 0);
        ASSERT(zcl_dev_proof_test_observation_env_prepare(root, DPOE_KEY, NULL, 0));
        FILE *file = fopen(sentinel, "wb");
        ASSERT(file != NULL);
        ASSERT(fputs("durable observation fixture", file) >= 0);
        ASSERT(fclose(file) == 0);
        char stale[4096];
        ASSERT(snprintf(stale, sizeof(stale), "%s/stale", scratch) > 0);
        file = fopen(stale, "wb");
        ASSERT(file != NULL);
        ASSERT(fclose(file) == 0);
        ASSERT(zcl_dev_proof_test_observation_env_prepare(root, DPOE_KEY, NULL, 0));
        ASSERT(access(stale, F_OK) != 0);
        ASSERT(dpoe_sentinel_matches(sentinel));
        ASSERT(zcl_dev_proof_test_observation_env_restore(root, DPOE_KEY));
        ASSERT(access(scratch, F_OK) != 0);
        ASSERT(dpoe_sentinel_matches(sentinel));
        ASSERT(zcl_dev_proof_test_observation_env_prepare(root, DPOE_KEY, NULL, 0));
        ASSERT(access(sentinel, F_OK) == 0);
        ASSERT(zcl_dev_proof_test_observation_env_restore(root, DPOE_KEY));
        ASSERT_EQ(test_rm_rf_recursive(observations), 0);
        file = fopen(observations, "wb");
        ASSERT(file != NULL);
        ASSERT(fclose(file) == 0);
        ASSERT(!zcl_dev_proof_test_observation_env_prepare(root, DPOE_KEY, NULL, 0));
        ASSERT(getenv("ZCL_TESTCACHE_STORE_ROOT") == NULL);
        ASSERT(getenv(ZCL_DEV_OBSERVATION_STORE_ENV) == NULL);
        ASSERT(access(scratch, F_OK) != 0);
        ASSERT(access(observations, F_OK) == 0);
    }
    TEST_END
    dpoe_clear_env();
    (void)test_rm_rf_recursive(root);
    return failures;
}


#if defined(_WIN32)
#define DPOE_STATE_ENV "ZCL_STATE_ROOT"
#else
#define DPOE_STATE_ENV "XDG_STATE_HOME"
#endif
#define DPOE_WALK_GROUP "test_obs_env_walk"

struct dpoe_cas_fixture {
    char root[4096];
    char store[4096];
    char object[4096];
    char state[4096];
    char saved_state[4096];
    uint8_t key[ZCL_DEV_VERDICT_LEAF_KEY_BYTES];
    uint8_t address[ZCL_DEV_PROOF_ROOT_BYTES];
    bool had_state;
    bool state_armed;
};

static bool dpoe_join(char *out, size_t cap, const char *left,
                      const char *right)
{
    int n = snprintf(out, cap, "%s/%s", left, right);
    return n >= 0 && (size_t)n < cap;
}

static bool dpoe_cas_object_path(const char *store, const uint8_t *address,
                                 char *out, size_t out_cap)
{
    char hex[ZCL_DEV_PROOF_ROOT_BYTES * 2u + 1u];
    char shard[3] = {0};
    char objects[4096], shard_path[4096];
    zcl_hex_encode(address, ZCL_DEV_PROOF_ROOT_BYTES, hex);
    shard[0] = hex[0];
    shard[1] = hex[1];
    return dpoe_join(objects, sizeof(objects), store, ".zvcs/objects") &&
           dpoe_join(shard_path, sizeof(shard_path), objects, shard) &&
           dpoe_join(out, out_cap, shard_path, hex + 2);
}

static bool dpoe_cas_shard_path(const char *store, const uint8_t *address,
                                char *out, size_t out_cap)
{
    char hex[ZCL_DEV_PROOF_ROOT_BYTES * 2u + 1u];
    char shard[3] = {0};
    char objects[4096];
    zcl_hex_encode(address, ZCL_DEV_PROOF_ROOT_BYTES, hex);
    shard[0] = hex[0];
    shard[1] = hex[1];
    return dpoe_join(objects, sizeof(objects), store, ".zvcs/objects") &&
           dpoe_join(out, out_cap, objects, shard);
}

static bool dpoe_walk_ok(const struct dpoe_cas_fixture *f)
{
    struct zcl_dev_observation_leaf *leaves = NULL;
    size_t count = 0;
    bool present = false;
    char why[128] = {0};
    bool ok = zcl_dev_observation_enumerate(f->store, &leaves, &count,
                                            &present, why, sizeof(why)) &&
              present && count == 1 && leaves != NULL;
    if (ok)
        ok = leaves[0].eligible && why[0] == '\0' &&
             memcmp(leaves[0].root, f->address, sizeof(f->address)) == 0;
    zcl_dev_observation_release(leaves);
    return ok;
}

static bool dpoe_walk_refused(const struct dpoe_cas_fixture *f)
{
    struct zcl_dev_observation_leaf *leaves = NULL;
    size_t count = 0;
    bool present = false;
    char why[128] = {0};
    bool ok = !zcl_dev_observation_enumerate(f->store, &leaves, &count,
                                             &present, why, sizeof(why)) &&
              leaves == NULL && count == 0 &&
              strcmp(why, "observation_store_incomplete") == 0;
    zcl_dev_observation_release(leaves);
    return ok;
}

static bool dpoe_admit_refused(const struct dpoe_cas_fixture *f)
{
    uint8_t roots[1][ZCL_DEV_PROOF_ROOT_BYTES];
    size_t ineligible = 0;
    char why[128] = {0};
    (void)memcpy(roots[0], f->address, sizeof(f->address));
    return zcl_dev_observation_admit(f->store, f->key, DPOE_WALK_GROUP,
                                     roots, 1, &ineligible, why,
                                     sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING &&
           ineligible == 1 && strcmp(why, "proof_observation_missing") == 0;
}

static bool dpoe_cas_fixture_init(struct dpoe_cas_fixture *f, const char *tag)
{
    (void)memset(f, 0, sizeof(*f));
    test_make_tmpdir(f->root, sizeof(f->root), "proof_obs_env", tag);
    if (!dpoe_join(f->store, sizeof(f->store), f->root, "store") ||
        !dpoe_join(f->state, sizeof(f->state), f->root, "state"))
        return false;
    const char *prior = getenv(DPOE_STATE_ENV);
    if (prior) {
        f->had_state = true;
        int n = snprintf(f->saved_state, sizeof(f->saved_state), "%s", prior);
        if (n < 0 || (size_t)n >= sizeof(f->saved_state)) return false;
    }
    if (mkdir(f->state, 0700) != 0 || mkdir(f->store, 0700) != 0 ||
        dpoe_setenv(DPOE_STATE_ENV, f->state) != 0)
        return false;
    f->state_armed = true;
    for (size_t i = 0; i < sizeof(f->key); i++)
        f->key[i] = (uint8_t)(0x41u + i);
    char why[128] = {0};
    if (!zcl_dev_observation_record(f->store, f->key, DPOE_WALK_GROUP,
                                    ZCL_DEV_VERDICT_LEAF_PASS, 1, f->address,
                                    why, sizeof(why)) || why[0] != '\0')
        return false;
    return dpoe_cas_object_path(f->store, f->address, f->object,
                                sizeof(f->object)) && dpoe_walk_ok(f);
}

static bool dpoe_cas_fixture_cleanup(struct dpoe_cas_fixture *f)
{
    bool ok = true;
    if (f->state_armed) {
        int rc = f->had_state
                     ? dpoe_setenv(DPOE_STATE_ENV, f->saved_state)
                     : dpoe_unsetenv(DPOE_STATE_ENV);
        if (rc != 0) ok = false;
    }
    if (f->root[0] && test_rm_rf_recursive(f->root) != 0) ok = false;
    return ok;
}

static bool dpoe_wire_tamper(const char *path)
{
    FILE *file = fopen(path, "r+b");
    if (!file) return false;
    long offset = (long)(ZCL_DEV_VERDICT_LEAF_WIRE_BYTES - 1u);
    bool ok = fseek(file, offset, SEEK_SET) == 0;
    int ch = ok ? fgetc(file) : EOF;
    if (ch == EOF || fseek(file, offset, SEEK_SET) != 0 ||
        fputc(ch ^ 1, file) == EOF)
        ok = false;
    if (fclose(file) != 0) ok = false;
    return ok;
}

enum dpoe_cas_mutation {
    DPOE_CAS_SYMLINK,
    DPOE_CAS_FIFO,
    DPOE_CAS_VCS_SYMLINK,
    DPOE_CAS_OBJECTS_SYMLINK,
    DPOE_CAS_SHARD_SYMLINK,
    DPOE_CAS_SHARD_FIFO,
    DPOE_CAS_OVERSIZED,
    DPOE_CAS_TRUNCATED,
    DPOE_CAS_ROOT_TAMPER,
    DPOE_CAS_WIRE_TAMPER,
};

/* UCRT has no mkfifo. Fail the call (ENOSYS), the same honest outcome as
 * the symlink shim in test/windows_compat.h. POSIX keeps mkfifo. */
static int dpoe_mkfifo(const char *path, int mode)
{
#if defined(_WIN32)
    (void)path;
    (void)mode;
    errno = ENOSYS;
    return -1;
#else
    return mkfifo(path, (mode_t)mode);
#endif
}

static bool dpoe_replace_with_symlink(const char *path,
                                                 const char *backing)
{
    return rename(path, backing) == 0 && symlink(backing, path) == 0;
}

static bool dpoe_cas_mutate_directory(struct dpoe_cas_fixture *f,
                                      enum dpoe_cas_mutation mutation)
{
    char other[4096], path[4096];
    if (!dpoe_join(other, sizeof(other), f->root, "backing")) return false;
    switch (mutation) {
        case DPOE_CAS_VCS_SYMLINK:
            return dpoe_join(path, sizeof(path), f->store, ".zvcs") &&
                   dpoe_replace_with_symlink(path, other);
        case DPOE_CAS_OBJECTS_SYMLINK:
            return dpoe_join(path, sizeof(path), f->store, ".zvcs/objects") &&
                   dpoe_replace_with_symlink(path, other);
        case DPOE_CAS_SHARD_SYMLINK:
            return dpoe_cas_shard_path(f->store, f->address, path,
                                       sizeof(path)) &&
                   dpoe_replace_with_symlink(path, other);
        case DPOE_CAS_SHARD_FIFO:
            return dpoe_cas_shard_path(f->store, f->address, path,
                                       sizeof(path)) &&
                   remove(f->object) == 0 && rmdir(path) == 0 &&
                   dpoe_mkfifo(path, 0600) == 0;
        default:
            return false;
    }
}

static bool dpoe_cas_mutate(struct dpoe_cas_fixture *f,
                            enum dpoe_cas_mutation mutation)
{
    char other[4096];
    switch (mutation) {
        case DPOE_CAS_SYMLINK:
            return dpoe_join(other, sizeof(other), f->root, "backing") &&
                   dpoe_replace_with_symlink(f->object, other);
        case DPOE_CAS_FIFO:
            return remove(f->object) == 0 && dpoe_mkfifo(f->object, 0600) == 0;
        case DPOE_CAS_VCS_SYMLINK:
        case DPOE_CAS_OBJECTS_SYMLINK:
        case DPOE_CAS_SHARD_SYMLINK:
        case DPOE_CAS_SHARD_FIFO:
            return dpoe_cas_mutate_directory(f, mutation);
        case DPOE_CAS_OVERSIZED:
            return truncate(f->object,
                            (off_t)(ZCL_DEV_VERDICT_LEAF_WIRE_BYTES + 1u)) == 0;
        case DPOE_CAS_TRUNCATED:
            return truncate(f->object,
                            (off_t)(ZCL_DEV_VERDICT_LEAF_WIRE_BYTES - 1u)) == 0;
        case DPOE_CAS_ROOT_TAMPER: {
            uint8_t tampered[ZCL_DEV_PROOF_ROOT_BYTES];
            (void)memcpy(tampered, f->address, sizeof(tampered));
            tampered[ZCL_DEV_PROOF_ROOT_BYTES - 1u] ^= 1u;
            if (!dpoe_cas_object_path(f->store, tampered, other,
                                      sizeof(other)) ||
                rename(f->object, other) != 0)
                return false;
            (void)memcpy(f->address, tampered, sizeof(f->address));
            return true;
        }
        case DPOE_CAS_WIRE_TAMPER:
            return dpoe_wire_tamper(f->object);
    }
    return false;
}

static bool dpoe_cas_refusal_case(const char *tag,
    enum dpoe_cas_mutation mutation, bool check_admission)
{
    struct dpoe_cas_fixture f;
    (void)memset(&f, 0, sizeof(f));
    bool ok = dpoe_cas_fixture_init(&f, tag);
    if (ok) ok = dpoe_cas_mutate(&f, mutation);
    if (ok) ok = dpoe_walk_refused(&f);
    if (ok && check_admission) ok = dpoe_admit_refused(&f);
    bool cleaned = dpoe_cas_fixture_cleanup(&f);
    return ok && cleaned;
}

static int test_dpoe_walk_refuses_symlink(void)
{
    int failures = 0;
    TEST_CASE("dev_proof_obs_env: symlinked CAS leaf is refused") {
        ASSERT(dpoe_cas_refusal_case("walk_symlink", DPOE_CAS_SYMLINK, false));
    }
    TEST_END
    return failures;
}

static int test_dpoe_walk_refuses_fifo(void)
{
    int failures = 0;
    TEST_CASE("dev_proof_obs_env: FIFO CAS leaf is refused") {
        ASSERT(dpoe_cas_refusal_case("walk_fifo", DPOE_CAS_FIFO, false));
    }
    TEST_END
    return failures;
}

static int test_dpoe_walk_refuses_unreal_directories(void)
{
    int failures = 0;
    TEST_CASE("dev_proof_obs_env: non-real CAS directories are refused") {
        ASSERT(dpoe_cas_refusal_case("walk_vcs_symlink",
                                     DPOE_CAS_VCS_SYMLINK, false));
        ASSERT(dpoe_cas_refusal_case("walk_objects_symlink",
                                     DPOE_CAS_OBJECTS_SYMLINK, false));
        ASSERT(dpoe_cas_refusal_case("walk_shard_symlink",
                                     DPOE_CAS_SHARD_SYMLINK, false));
        ASSERT(dpoe_cas_refusal_case("walk_shard_fifo",
                                     DPOE_CAS_SHARD_FIFO, false));
    }
    TEST_END
    return failures;
}

static int test_dpoe_walk_invalid_arguments_clear_outputs(void)
{
    int failures = 0;
    TEST_CASE("dev_proof_obs_env: invalid roots clear all outputs") {
        struct zcl_dev_observation_leaf *leaves =
            (struct zcl_dev_observation_leaf *)&failures;
        size_t count = 7;
        bool present = true;
        ASSERT(!zcl_dev_observation_enumerate("", &leaves, &count, &present,
                                              NULL, 0));
        ASSERT(leaves == NULL && count == 0 && !present);
        leaves = (struct zcl_dev_observation_leaf *)&failures;
        count = 7;
        present = true;
        ASSERT(!zcl_dev_observation_enumerate(NULL, &leaves, &count, &present,
                                              NULL, 0));
        ASSERT(leaves == NULL && count == 0 && !present);
    }
    TEST_END
    return failures;
}

static int test_dpoe_walk_refuses_oversized(void)
{
    int failures = 0;
    TEST_CASE("dev_proof_obs_env: oversized CAS leaf is refused") {
        ASSERT(dpoe_cas_refusal_case("walk_oversized",
                                     DPOE_CAS_OVERSIZED, false));
    }
    TEST_END
    return failures;
}

static int test_dpoe_walk_refuses_truncated(void)
{
    int failures = 0;
    TEST_CASE("dev_proof_obs_env: truncated CAS leaf is refused") {
        ASSERT(dpoe_cas_refusal_case("walk_truncated",
                                     DPOE_CAS_TRUNCATED, false));
    }
    TEST_END
    return failures;
}

static int test_dpoe_walk_refuses_root_tamper(void)
{
    int failures = 0;
    TEST_CASE("dev_proof_obs_env: single-bit root tamper is refused") {
        ASSERT(dpoe_cas_refusal_case("walk_root_tamper",
                                     DPOE_CAS_ROOT_TAMPER, true));
    }
    TEST_END
    return failures;
}

static int test_dpoe_walk_refuses_wire_tamper(void)
{
    int failures = 0;
    TEST_CASE("dev_proof_obs_env: single-bit wire tamper is refused") {
        ASSERT(dpoe_cas_refusal_case("walk_wire_tamper",
                                     DPOE_CAS_WIRE_TAMPER, true));
    }
    TEST_END
    return failures;
}

static bool dpoe_confined_reads(enum dpoe_cas_mutation mutation, const char *tag)
{
    struct dpoe_cas_fixture f;
    struct zcl_dev_observation_result_detail detail;
    struct zcl_dev_observation_query query = {
        .group = DPOE_WALK_GROUP, .now_unix = 1, .max_future_seconds = UINT64_MAX,
        .required_independent_domains = 1
    };
    uint8_t roots[1][32];
    char why[128];
    bool ok = dpoe_cas_fixture_init(&f, tag);
    if (ok) ok = dpoe_cas_mutate(&f, mutation);
    if (ok) {
        memcpy(query.key, f.key, sizeof(query.key));
        memcpy(roots[0], f.address, sizeof(f.address));
        zcl_dev_observation_lookup_local(f.store, &query, roots, 1, true, NULL, 0, &detail);
        ok = detail.result == ZCL_DEV_OBSERVATION_UNAVAILABLE &&
             zcl_dev_observation_admit(f.store, f.key, query.group, roots, 1,
                 NULL, why, sizeof(why)) == ZCL_DEV_OBSERVATION_MISSING;
    }
    return dpoe_cas_fixture_cleanup(&f) && ok;
}

static int test_dpoe_confined_reads(void)
{
    int failures = 0;
    struct dpoe_cas_fixture f = {0};
    char shard[4096];
    TEST_CASE("proof_obs_env: addressed reads reject redirected stores and walk rejects nonhex shards") {
#ifndef _WIN32
        ASSERT(dpoe_confined_reads(DPOE_CAS_VCS_SYMLINK, "read_vcs"));
        ASSERT(dpoe_confined_reads(DPOE_CAS_OBJECTS_SYMLINK, "read_objects"));
        ASSERT(dpoe_confined_reads(DPOE_CAS_SHARD_SYMLINK, "read_shard"));
        ASSERT(dpoe_confined_reads(DPOE_CAS_SYMLINK, "read_link"));
#endif
        ASSERT(dpoe_confined_reads(DPOE_CAS_OVERSIZED, "read_large"));
        ASSERT(dpoe_confined_reads(DPOE_CAS_TRUNCATED, "read_short"));
        ASSERT(dpoe_cas_fixture_init(&f, "bad_shard"));
        ASSERT(dpoe_join(shard, sizeof(shard), f.store, ".zvcs/objects/zz"));
        ASSERT(mkdir(shard, 0700) == 0);
        ASSERT(dpoe_walk_refused(&f));
    }
    TEST_END
    if (!dpoe_cas_fixture_cleanup(&f)) failures++;
    return failures;
}

int test_dev_proof_observation_env(void)
{
    int failures = 0;
    failures += test_dpoe_absent_becomes_private_pair();
    failures += test_dpoe_restore_removes_both();
    failures += test_dpoe_unconditional_overwrite();
    failures += test_dpoe_refusal_leaves_env_untouched();
    failures += test_dpoe_prepare_is_idempotent_across_runs();
    failures += test_dpoe_scratch_cleanup_and_partial_open();
    failures += test_dpoe_walk_refuses_symlink();
    failures += test_dpoe_walk_refuses_fifo();
    failures += test_dpoe_walk_refuses_unreal_directories();
    failures += test_dpoe_walk_invalid_arguments_clear_outputs();
    failures += test_dpoe_walk_refuses_oversized();
    failures += test_dpoe_walk_refuses_truncated();
    failures += test_dpoe_walk_refuses_root_tamper();
    failures += test_dpoe_walk_refuses_wire_tamper();
    failures += test_dpoe_confined_reads();
    return failures;
}
