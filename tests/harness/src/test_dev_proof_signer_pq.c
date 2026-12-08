/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: exercise S62 proof signer identity, trust and crypto policy. */
#include "test/windows_compat.h"
#include "test/test_core.h"
#include "base/hex.h"
#include "base/cleanse.h"
#include "dev_proof_signer.h"
#include "dev_proof_signer_pq.h"
#include "sha3/sha3.h"
#include "platform/private_file.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <dirent.h>
#include <unistd.h>
#endif

#if defined(_WIN32)
#define PQ_TEST_STATE_ENV "ZCL_STATE_ROOT"
#else
#define PQ_TEST_STATE_ENV "XDG_STATE_HOME"
#endif

static const uint8_t pq_message[] = "S62 proof identity";
static uint8_t pq_seed[ZCL_DEV_PROOF_PQ_SEED_BYTES];
static uint8_t pq_pk[ZCL_DEV_PROOF_PQ_PK_BYTES];
static uint8_t pq_sk[ZCL_DEV_PROOF_PQ_SK_BYTES];
static uint8_t pq_sig[ZCL_DEV_PROOF_PQ_SIG_BYTES];
static uint8_t pq_again[ZCL_DEV_PROOF_PQ_SIG_BYTES];

static int pq_raw_roundtrip(void)
{
    int failures = 0;
    uint8_t random[ZCL_DEV_PROOF_PQ_RAND_BYTES] = {7};
    uint8_t repeat_pk[sizeof(pq_pk)], repeat_sk[sizeof(pq_sk)];
    TEST("S62: deterministic and hedged signatures authenticate exact bytes") {
        memset(pq_seed, 0x62, sizeof(pq_seed));
        ASSERT(zcl_dev_proof_pq_keygen(pq_seed, pq_pk, pq_sk));
        ASSERT(zcl_dev_proof_pq_keygen(pq_seed, repeat_pk, repeat_sk));
        ASSERT(memcmp(repeat_pk, pq_pk, sizeof(pq_pk)) == 0);
        ASSERT(memcmp(repeat_sk, pq_sk, sizeof(pq_sk)) == 0);
        ASSERT(zcl_dev_proof_pq_sign_deterministic(pq_message, sizeof(pq_message),
                                                   pq_sk, pq_pk, pq_sig));
        ASSERT(zcl_dev_proof_pq_sign_deterministic(pq_message, sizeof(pq_message),
                                                   pq_sk, pq_pk, pq_again));
        ASSERT(memcmp(pq_sig, pq_again, sizeof(pq_sig)) == 0);
        ASSERT(zcl_dev_proof_pq_verify(pq_message, sizeof(pq_message), pq_pk, pq_sig));
        ASSERT(!zcl_dev_proof_pq_verify(pq_message, sizeof(pq_message) - 1u,
                                        pq_pk, pq_sig));
        pq_sig[sizeof(pq_sig) / 2u] ^= 1u;
        ASSERT(!zcl_dev_proof_pq_verify(pq_message, sizeof(pq_message), pq_pk, pq_sig));
        ASSERT(zcl_dev_proof_pq_sign_hedged(pq_message, sizeof(pq_message), pq_sk,
                                            random, pq_pk, pq_sig));
        ASSERT(memcmp(pq_sig, pq_again, sizeof(pq_sig)) != 0);
        ASSERT(zcl_dev_proof_pq_verify(pq_message, sizeof(pq_message), pq_pk, pq_sig));
        pq_pk[0] ^= 1u;
        ASSERT(!zcl_dev_proof_pq_verify(pq_message, sizeof(pq_message), pq_pk, pq_sig));
        pq_pk[0] ^= 1u;
        PASS();
    } _test_next:;
    memory_cleanse(repeat_sk, sizeof(repeat_sk));
    return failures;
}

static int pq_identity_and_overlap(void)
{
    int failures = 0;
    uint8_t id[32], expected[32], other[32];
    uint8_t overlap_sk[ZCL_DEV_PROOF_PQ_SK_BYTES] = {0};
    uint8_t overlap_pk[ZCL_DEV_PROOF_PQ_PK_BYTES];
    static uint8_t overlap_sig[ZCL_DEV_PROOF_PQ_SIG_BYTES];
    const uint8_t algorithm = 1;
    const char domain[] = "zcl.dev_proof_key.pq.v1";
    struct sha3_256_ctx hash;
    TEST("S62: key IDs bind the terminated domain and algorithm; overlaps refuse") {
        sha3_256_init(&hash);
        sha3_256_write(&hash, (const uint8_t *)domain, sizeof(domain));
        sha3_256_write(&hash, &algorithm, 1);
        sha3_256_write(&hash, pq_pk, sizeof(pq_pk));
        sha3_256_finalize(&hash, expected);
        ASSERT(zcl_dev_proof_pq_key_id(ZCL_DEV_PROOF_PQ_ALG_SLHDSA_192S, pq_pk, id));
        ASSERT(memcmp(id, expected, sizeof(id)) == 0);
        ASSERT(!zcl_dev_proof_pq_key_id(0, pq_pk, other));
        memcpy(overlap_pk, pq_pk, sizeof(overlap_pk));
        ASSERT(!zcl_dev_proof_pq_key_id(1, overlap_pk, overlap_pk));
        ASSERT(memcmp(overlap_pk, pq_pk, sizeof(overlap_pk)) == 0);
        ASSERT(!zcl_dev_proof_pq_verify(NULL, 1, pq_pk, pq_sig));
        ASSERT(!zcl_dev_proof_pq_keygen(pq_seed, overlap_sk, overlap_sk));
        ASSERT(overlap_sk[0] == 0);
        memset(overlap_sig, 0xA6, sizeof(overlap_sig));
        ASSERT(!zcl_dev_proof_pq_sign_deterministic(pq_message, sizeof(pq_message),
                                                    pq_sk, overlap_sig, overlap_sig));
        ASSERT(overlap_sig[0] == 0xA6);
        ASSERT(!zcl_dev_proof_pq_sign_deterministic(overlap_sig, 1, pq_sk, overlap_pk, overlap_sig));
        ASSERT(overlap_sig[0] == 0xA6);
        ASSERT(!zcl_dev_proof_pq_sign_hedged(pq_message, sizeof(pq_message), pq_sk,
                                             overlap_sig, overlap_pk, overlap_sig));
        ASSERT(overlap_sig[0] == 0xA6);
        PASS();
    } _test_next:;
    return failures;
}

static bool pq_seed_used(const uint8_t seed[32], const uint8_t pk[32], void *ctx)
{
    (void)seed;
    (void)pk;
    *(bool *)ctx = true;
    return true;
}

static bool pq_allow(const char *path, const uint8_t *pk)
{
    char hex[ZCL_DEV_PROOF_PQ_PK_BYTES * 2u + 1u];
    zcl_hex_encode(pk, ZCL_DEV_PROOF_PQ_PK_BYTES, hex);
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file)) return false;
    bool ok = platform_private_file_write_at(&file, hex, strlen(hex), 0);
    platform_private_file_close(&file);
    return ok;
}

static int pq_file_policy(void)
{
    int failures = 0;
    char root[PATH_MAX], saved[PATH_MAX], key[PATH_MAX], allow[PATH_MAX];
    char legacy_key[PATH_MAX];
    struct stat legacy_stat;
    bool had_xdg = getenv(PQ_TEST_STATE_ENV) != NULL;
    if (had_xdg) (void)snprintf(saved, sizeof(saved), "%s", getenv(PQ_TEST_STATE_ENV));
    uint8_t own[ZCL_DEV_PROOF_PQ_PK_BYTES], public[ZCL_DEV_PROOF_PQ_PK_BYTES];
    uint8_t legacy_pk[32], legacy_sig[64], refused_pk[32], refused_sig[64];
    bool present = true, called = false;
    const char *why = NULL;
    TEST("S62: isolated file signer, allowlist and PQ-only policy fail closed") {
        test_make_tmpdir(root, sizeof(root), "dev_proof_signer", "pq_s62");
        ASSERT(setenv(PQ_TEST_STATE_ENV, root, 1) == 0);
        ASSERT(zcl_dev_proof_pq_paths(key, sizeof(key), allow, sizeof(allow)));
        ASSERT(strstr(key, "dev_proof_signer_pq.key") != NULL);
        ASSERT(strstr(allow, "dev_proof_signers_pq.allowlist") != NULL);
        ASSERT(zcl_dev_proof_pq_public(public, &present, &why));
        ASSERT(!present);
        ASSERT(zcl_dev_proof_signer_paths(legacy_key, sizeof(legacy_key), NULL, 0));
        zcl_dev_proof_crypto_policy_set(ZCL_DEV_PROOF_CRYPTO_HASH_PQ_ONLY);
        ASSERT(!zcl_dev_proof_signer_sign(pq_message, sizeof(pq_message),
                                          refused_pk, refused_sig, &why));
        ASSERT(stat(legacy_key, &legacy_stat) != 0);
        zcl_dev_proof_crypto_policy_set(ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED);
        ASSERT(zcl_dev_proof_signer_sign(pq_message, sizeof(pq_message),
                                         legacy_pk, legacy_sig, &why));
        zcl_dev_proof_crypto_policy_set(ZCL_DEV_PROOF_CRYPTO_HASH_PQ_ONLY);
        ASSERT(zcl_dev_proof_crypto_policy_get() == ZCL_DEV_PROOF_CRYPTO_HASH_PQ_ONLY);
        ASSERT(!zcl_dev_proof_signer_sign(pq_message, sizeof(pq_message),
                                          refused_pk, refused_sig, &why));
        ASSERT(strcmp(why, "legacy_ed25519_disabled") == 0);
        ASSERT(!zcl_dev_proof_signer_verify(pq_message, sizeof(pq_message),
                                            legacy_pk, legacy_sig, &why));
        ASSERT(!zcl_dev_proof_signer_lend_seed(pq_seed_used, &called, &why));
        ASSERT(!called);
        ASSERT(zcl_dev_proof_pq_sign(pq_message, sizeof(pq_message), own, pq_again, &why));
        ASSERT(zcl_dev_proof_pq_public(public, &present, &why));
        ASSERT(present && memcmp(public, own, sizeof(own)) == 0);
        ASSERT(zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message),
                                               own, pq_again, &why));
        ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message),
                                                pq_pk, pq_sig, &why));
        ASSERT(pq_allow(allow, pq_pk));
        ASSERT(zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message),
                                               pq_pk, pq_sig, &why));
        pq_again[0] ^= 1u;
        ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message),
                                                own, pq_again, &why));
        zcl_dev_proof_crypto_policy_set(ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED);
        ASSERT(zcl_dev_proof_signer_sign(pq_message, sizeof(pq_message),
                                         legacy_pk, legacy_sig, &why));
        ASSERT(zcl_dev_proof_signer_verify(pq_message, sizeof(pq_message),
                                           legacy_pk, legacy_sig, &why));
        PASS();
    } _test_next:;
    zcl_dev_proof_crypto_policy_set(ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED);
    if (had_xdg) setenv(PQ_TEST_STATE_ENV, saved, 1);
    else unsetenv(PQ_TEST_STATE_ENV);
    return failures;
}

static bool pq_fixture_write(const char *path, const void *bytes, size_t size)
{
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fwrite(bytes, 1, size, file) == size;
    return fclose(file) == 0 && ok;
}

static bool pq_fixture_equals(const char *path, const void *bytes, size_t size)
{
    unsigned char actual[ZCL_DEV_PROOF_PQ_SK_BYTES * 2u + 1u];
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t count = fread(actual, 1, sizeof(actual), file);
    bool ok = count == size && memcmp(actual, bytes, size) == 0;
    if (fclose(file) != 0) ok = false;
    memory_cleanse(actual, sizeof(actual));
    return ok;
}

static int pq_allowlist_records(void)
{
    int failures = 0;
    char root[PATH_MAX], saved[PATH_MAX], allow[PATH_MAX];
    char matching[ZCL_DEV_PROOF_PQ_PK_BYTES * 2u + 1u];
    char other[sizeof(matching)], records[512];
    bool had_state = getenv(PQ_TEST_STATE_ENV) != NULL;
    if (had_state) (void)snprintf(saved, sizeof(saved), "%s", getenv(PQ_TEST_STATE_ENV));
    const char *why = NULL;
    TEST("S62: every allowlist record must be valid even after a matching key") {
        test_make_tmpdir(root, sizeof(root), "dev_proof_signer", "pq_records");
        ASSERT(setenv(PQ_TEST_STATE_ENV, root, 1) == 0);
        ASSERT(zcl_dev_proof_pq_paths(NULL, 0, allow, sizeof(allow)));
        ASSERT(pq_allow(allow, pq_pk));
        zcl_hex_encode(pq_pk, sizeof(pq_pk), matching);
        memset(other, '0', sizeof(other) - 1u);
        other[sizeof(other) - 1u] = '\0';
        int count = snprintf(records, sizeof(records), "%s\n%s\n\n  # local fixture\n", matching, other);
        ASSERT(count > 0 && (size_t)count < sizeof(records));
        ASSERT(pq_fixture_write(allow, records, (size_t)count));
        ASSERT(zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), pq_pk, pq_sig, &why));
        count = snprintf(records, sizeof(records), "%s\n%s\n", matching, other);
        ASSERT(count > 0 && (size_t)count < sizeof(records));
        records[sizeof(matching)] = 'g';
        ASSERT(pq_fixture_write(allow, records, (size_t)count));
        ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), pq_pk, pq_sig, &why));
        records[sizeof(matching)] = '\0';
        ASSERT(pq_fixture_write(allow, records, (size_t)count));
        ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), pq_pk, pq_sig, &why));
        count = snprintf(records, sizeof(records), "%s\n0123", matching);
        ASSERT(count > 0 && (size_t)count < sizeof(records));
        ASSERT(pq_fixture_write(allow, records, (size_t)count));
        ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), pq_pk, pq_sig, &why));
        PASS();
    } _test_next:;
    if (had_state) setenv(PQ_TEST_STATE_ENV, saved, 1);
    else unsetenv(PQ_TEST_STATE_ENV);
    return failures;
}

static int pq_existing_key(void)
{
    int failures = 0;
    char root[PATH_MAX], saved[PATH_MAX], key[PATH_MAX];
    char encoded[ZCL_DEV_PROOF_PQ_SK_BYTES * 2u + 1u];
    uint8_t public[ZCL_DEV_PROOF_PQ_PK_BYTES];
    bool present = false, had_state = getenv(PQ_TEST_STATE_ENV) != NULL;
    const char *why = NULL;
    if (had_state) (void)snprintf(saved, sizeof(saved), "%s", getenv(PQ_TEST_STATE_ENV));
    TEST("S62: existing key bytes persist and corrupt keys refuse replacement") {
        test_make_tmpdir(root, sizeof(root), "dev_proof_signer", "pq_existing");
        ASSERT(setenv(PQ_TEST_STATE_ENV, root, 1) == 0);
        ASSERT(zcl_dev_proof_pq_paths(key, sizeof(key), NULL, 0));
        ASSERT(pq_allow(key, pq_pk));
        zcl_hex_encode(pq_sk, sizeof(pq_sk), encoded);
        ASSERT(pq_fixture_write(key, encoded, sizeof(encoded) - 1u));
        ASSERT(zcl_dev_proof_pq_sign(pq_message, sizeof(pq_message), public, pq_again, &why));
        ASSERT(memcmp(public, pq_pk, sizeof(public)) == 0);
        ASSERT(pq_fixture_equals(key, encoded, sizeof(encoded) - 1u));
        ASSERT(zcl_dev_proof_pq_public(public, &present, &why));
        ASSERT(present && memcmp(public, pq_pk, sizeof(public)) == 0);
        ASSERT(zcl_dev_proof_pq_verify(pq_message, sizeof(pq_message), public, pq_again));
        ASSERT(pq_fixture_equals(key, encoded, sizeof(encoded) - 1u));
        ASSERT(pq_fixture_write(key, encoded, 17u));
        ASSERT(!zcl_dev_proof_pq_sign(pq_message, sizeof(pq_message), public, pq_again, &why));
        ASSERT(!zcl_dev_proof_pq_public(public, &present, &why));
        ASSERT(pq_fixture_equals(key, encoded, 17u));
        encoded[0] = 'g';
        ASSERT(pq_fixture_write(key, encoded, sizeof(encoded) - 1u));
        ASSERT(!zcl_dev_proof_pq_sign(pq_message, sizeof(pq_message), public, pq_again, &why));
        ASSERT(!zcl_dev_proof_pq_public(public, &present, &why));
        ASSERT(pq_fixture_equals(key, encoded, sizeof(encoded) - 1u));
        PASS();
    } _test_next:;
    memory_cleanse(encoded, sizeof(encoded));
    if (had_state) setenv(PQ_TEST_STATE_ENV, saved, 1);
    else unsetenv(PQ_TEST_STATE_ENV);
    return failures;
}

#if !defined(_WIN32)
static int pq_restrictive_umask(void)
{
    int failures = 0;
    char root[PATH_MAX], saved[PATH_MAX], key[PATH_MAX];
    uint8_t public[ZCL_DEV_PROOF_PQ_PK_BYTES], own[sizeof(public)];
    struct stat status;
    bool present = false, had_state = getenv(PQ_TEST_STATE_ENV) != NULL;
    const char *why = NULL;
    if (had_state) (void)snprintf(saved, sizeof(saved), "%s", getenv(PQ_TEST_STATE_ENV));
    TEST("S62: restrictive umask still creates a usable exact-mode private key") {
        test_make_tmpdir(root, sizeof(root), "dev_proof_signer", "pq_umask");
        ASSERT(setenv(PQ_TEST_STATE_ENV, root, 1) == 0);
        ASSERT(zcl_dev_proof_pq_paths(key, sizeof(key), NULL, 0));
        mode_t previous = umask(0777);
        bool signed_ok = zcl_dev_proof_pq_sign(pq_message, sizeof(pq_message), own, pq_again, &why);
        (void)umask(previous);
        ASSERT(signed_ok);
        ASSERT(stat(key, &status) == 0);
        ASSERT(status.st_size == 193);
        ASSERT((status.st_mode & 07777) == 0600);
        ASSERT(zcl_dev_proof_pq_public(public, &present, &why));
        ASSERT(present && memcmp(public, own, sizeof(own)) == 0);
        ASSERT(zcl_dev_proof_pq_verify(pq_message, sizeof(pq_message), public, pq_again));
        PASS();
    } _test_next:;
    if (had_state) setenv(PQ_TEST_STATE_ENV, saved, 1);
    else unsetenv(PQ_TEST_STATE_ENV);
    return failures;
}
#endif

static bool pq_all_zero(const uint8_t *bytes, size_t size)
{
    for (size_t i = 0; i < size; ++i) {
        if (bytes[i] != 0) return false;
    }
    return true;
}

static bool pq_private_write(const char *path, const void *bytes, size_t size)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file)) return false;
    bool ok = platform_private_file_write_at(&file, bytes, size, 0);
    platform_private_file_close(&file);
    return ok;
}

/* Every public entry refuses an unusable key the same way: false, the reason
 * named, and the caller's pk, sig and present outputs left zeroed instead of
 * half-written. Callers prefill the outputs, so a skip is not a silent pass. */
static bool pq_refused_clean(const char *reason, uint8_t *public, uint8_t *sig)
{
    const size_t pk_bytes = ZCL_DEV_PROOF_PQ_PK_BYTES;
    const size_t sig_bytes = ZCL_DEV_PROOF_PQ_SIG_BYTES;
    const char *why = NULL;
    bool present = true;
    memset(public, 0xA6, pk_bytes);
    memset(sig, 0xA6, sig_bytes);
    if (zcl_dev_proof_pq_sign(pq_message, sizeof(pq_message), public, sig, &why) ||
        !why || strcmp(why, reason) != 0 || !pq_all_zero(public, pk_bytes) ||
        !pq_all_zero(sig, sig_bytes)) return false;
    memset(public, 0xA6, pk_bytes);
    why = NULL;
    if (zcl_dev_proof_pq_public(public, &present, &why) || present || !why ||
        strcmp(why, reason) != 0 || !pq_all_zero(public, pk_bytes)) return false;
    memset(public, 0xA6, pk_bytes);
    why = NULL;
    if (zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), public, sig,
                                        &why) ||
        !why || strcmp(why, reason) != 0) return false;
    return true;
}

#if !defined(_WIN32)
/* Entries under `dir` whose name begins with `prefix`; -1 when unlistable. */
static int pq_dir_prefixed(const char *dir, const char *prefix)
{
    DIR *handle = opendir(dir);
    if (!handle) return -1;
    int count = 0;
    const size_t n = strlen(prefix);
    for (struct dirent *entry; (entry = readdir(handle)) != NULL;) {
        if (strncmp(entry->d_name, prefix, n) == 0) count++;
    }
    closedir(handle);
    return count;
}

static int pq_key_object_refusal(void)
{
    int failures = 0;
    char root[PATH_MAX] = "", saved[PATH_MAX], key[PATH_MAX], real[PATH_MAX];
    char dir[PATH_MAX];
    char encoded[ZCL_DEV_PROOF_PQ_SK_BYTES * 2u + 3u];
    static uint8_t public[ZCL_DEV_PROOF_PQ_PK_BYTES];
    static uint8_t sig[ZCL_DEV_PROOF_PQ_SIG_BYTES];
    static const mode_t modes[] = {0644, 0660, 0601, 0700, 0400};
    struct stat status;
    bool present = false, had_state = getenv(PQ_TEST_STATE_ENV) != NULL;
    const char *why = NULL;
    if (had_state) (void)snprintf(saved, sizeof(saved), "%s", getenv(PQ_TEST_STATE_ENV));
    TEST("S62: symlinked, FIFO, wrong-mode, oversized and truncated PQ keys refuse cleanly") {
        test_make_tmpdir(root, sizeof(root), "dev_proof_signer", "pq_objects");
        ASSERT(setenv(PQ_TEST_STATE_ENV, root, 1) == 0);
        ASSERT(zcl_dev_proof_pq_paths(key, sizeof(key), NULL, 0));
        const char *slash = strrchr(key, '/');
        ASSERT(slash != NULL);
        int count = snprintf(dir, sizeof(dir), "%.*s", (int)(slash - key), key);
        ASSERT(count > 0 && (size_t)count < sizeof(dir));
        count = snprintf(real, sizeof(real), "%s/elsewhere.key", root);
        ASSERT(count > 0 && (size_t)count < sizeof(real));
        zcl_hex_encode(pq_sk, sizeof(pq_sk), encoded);
        encoded[ZCL_DEV_PROOF_PQ_SK_BYTES * 2u] = '\n';
        /* A valid private key elsewhere must not be reachable through a link. */
        ASSERT(pq_private_write(real, encoded, sizeof(encoded) - 2u));
        ASSERT(symlink(real, key) == 0);
        ASSERT(pq_refused_clean("signer_key_unreadable", public, sig));
        ASSERT(lstat(key, &status) == 0 && S_ISLNK(status.st_mode));
        ASSERT(unlink(key) == 0);
        /* A FIFO is refused by its type, without blocking a reader on it. */
        ASSERT(mkfifo(key, 0600) == 0);
        ASSERT(chmod(key, 0600) == 0);
        ASSERT(pq_refused_clean("signer_key_unreadable", public, sig));
        ASSERT(lstat(key, &status) == 0 && S_ISFIFO(status.st_mode));
        ASSERT(unlink(key) == 0);
        /* Valid bytes under any mode but exact owner read/write are refused
         * and never repaired in place. */
        ASSERT(pq_fixture_write(key, encoded, sizeof(encoded) - 2u));
        for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
            ASSERT(chmod(key, modes[i]) == 0);
            ASSERT(pq_refused_clean("signer_key_unreadable", public, sig));
            ASSERT(lstat(key, &status) == 0 && (status.st_mode & 07777) == modes[i]);
        }
        ASSERT(chmod(key, 0600) == 0);
        /* Exact mode, wrong length: one byte long and cut short. */
        encoded[ZCL_DEV_PROOF_PQ_SK_BYTES * 2u + 1u] = '\n';
        ASSERT(pq_fixture_write(key, encoded, sizeof(encoded) - 1u));
        ASSERT(pq_refused_clean("signer_key_unreadable", public, sig));
        const char seventeenth = encoded[17];
        encoded[17] = '\n';
        ASSERT(pq_fixture_write(key, encoded, 18u));
        ASSERT(pq_refused_clean("signer_key_unreadable", public, sig));
        encoded[17] = seventeenth;
        /* The same bytes under the exact private mode are the usable key, and
         * no refusal replaced it or left a staging file behind. */
        ASSERT(pq_fixture_write(key, encoded, sizeof(encoded) - 2u));
        ASSERT(stat(key, &status) == 0 && status.st_size == 193);
        ASSERT((status.st_mode & 07777) == 0600);
        ASSERT(zcl_dev_proof_pq_public(public, &present, &why));
        ASSERT(present && memcmp(public, pq_pk, sizeof(public)) == 0);
        ASSERT(pq_dir_prefixed(dir, ".pq-") == 0);
        ASSERT(stat(real, &status) == 0);
        PASS();
    } _test_next:;
    memory_cleanse(encoded, sizeof(encoded));
    if (had_state) setenv(PQ_TEST_STATE_ENV, saved, 1);
    else unsetenv(PQ_TEST_STATE_ENV);
    if (root[0]) (void)test_rm_rf_recursive(root);
    return failures;
}
#endif

static int pq_single_bit_tamper(void)
{
    int failures = 0;
    char root[PATH_MAX] = "", saved[PATH_MAX], allow[PATH_MAX];
    static uint8_t own[ZCL_DEV_PROOF_PQ_PK_BYTES], foreign[ZCL_DEV_PROOF_PQ_PK_BYTES];
    static const uint8_t masks[] = {0x01, 0x80};
    static const size_t offsets[] = {0u, ZCL_DEV_PROOF_PQ_SIG_BYTES / 2u,
                                     ZCL_DEV_PROOF_PQ_SIG_BYTES - 1u};
    const char *why = NULL;
    bool had_state = getenv(PQ_TEST_STATE_ENV) != NULL;
    if (had_state) (void)snprintf(saved, sizeof(saved), "%s", getenv(PQ_TEST_STATE_ENV));
    TEST("S62: one flipped bit in a trusted PQ public key or signature refuses by name") {
        test_make_tmpdir(root, sizeof(root), "dev_proof_signer", "pq_tamper");
        ASSERT(setenv(PQ_TEST_STATE_ENV, root, 1) == 0);
        ASSERT(zcl_dev_proof_pq_paths(NULL, 0, allow, sizeof(allow)));
        ASSERT(zcl_dev_proof_pq_sign(pq_message, sizeof(pq_message), own, pq_again, &why));
        for (size_t m = 0; m < sizeof(masks) / sizeof(masks[0]); ++m) {
            for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
                pq_again[offsets[i]] ^= masks[m];
                ASSERT(!zcl_dev_proof_pq_verify(pq_message, sizeof(pq_message), own, pq_again));
                ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message),
                                                        own, pq_again, &why));
                ASSERT(why && strcmp(why, "signature_invalid") == 0);
                pq_again[offsets[i]] ^= masks[m];
                ASSERT(zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message),
                                                       own, pq_again, &why));
            }
            for (size_t i = 0; i < 2u; ++i) {
                size_t at = i ? sizeof(own) - 1u : 0u;
                own[at] ^= masks[m];
                ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message),
                                                        own, pq_again, &why));
                ASSERT(why && strcmp(why, "signer_unknown") == 0);
                own[at] ^= masks[m];
            }
        }
        /* An allowlisted key is refused the same way, bit for bit. */
        ASSERT(pq_allow(allow, pq_pk));
        ASSERT(zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), pq_pk, pq_sig, &why));
        memcpy(foreign, pq_pk, sizeof(foreign));
        foreign[17] ^= 0x10;
        ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), foreign, pq_sig, &why));
        ASSERT(why && strcmp(why, "signer_unknown") == 0);
        pq_sig[7000] ^= 0x08;
        ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), pq_pk, pq_sig, &why));
        ASSERT(why && strcmp(why, "signature_invalid") == 0);
        pq_sig[7000] ^= 0x08;
        ASSERT(zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), pq_pk, pq_sig, &why));
        PASS();
    } _test_next:;
    if (had_state) setenv(PQ_TEST_STATE_ENV, saved, 1);
    else unsetenv(PQ_TEST_STATE_ENV);
    if (root[0]) (void)test_rm_rf_recursive(root);
    return failures;
}

static int pq_refusal_output_clearing(void)
{
    int failures = 0;
    char root[PATH_MAX] = "", saved[PATH_MAX];
    static uint8_t public[ZCL_DEV_PROOF_PQ_PK_BYTES];
    static uint8_t sig[ZCL_DEV_PROOF_PQ_SIG_BYTES];
    const char *why = NULL;
    bool present = true, had_state = getenv(PQ_TEST_STATE_ENV) != NULL;
    if (had_state) (void)snprintf(saved, sizeof(saved), "%s", getenv(PQ_TEST_STATE_ENV));
    TEST("S62: a refused PQ sign leaves pk and sig zeroed and names the reason") {
        test_make_tmpdir(root, sizeof(root), "dev_proof_signer", "pq_refusal");
        ASSERT(setenv(PQ_TEST_STATE_ENV, root, 1) == 0);
        memset(public, 0xA6, sizeof(public));
        memset(sig, 0xA6, sizeof(sig));
        ASSERT(!zcl_dev_proof_pq_sign(pq_message, sizeof(pq_message), public, NULL, &why));
        ASSERT(why && strcmp(why, "signer_arguments_invalid") == 0);
        ASSERT(pq_all_zero(public, sizeof(public)));
        /* An output that is also a supplied range is left alone; every output
         * disjoint from it is still cleared. */
        why = NULL;
        memset(public, 0xA6, sizeof(public));
        ASSERT(!zcl_dev_proof_pq_sign(sig, 1u, public, sig, &why));
        ASSERT(why && strcmp(why, "signer_arguments_invalid") == 0);
        ASSERT(pq_all_zero(public, sizeof(public)));
        ASSERT(!pq_all_zero(sig, sizeof(sig)));
        why = NULL;
        ASSERT(!zcl_dev_proof_pq_public(NULL, &present, &why));
        ASSERT(why && strcmp(why, "signer_arguments_invalid") == 0);
        ASSERT(!present);
        why = NULL;
        ASSERT(!zcl_dev_proof_pq_verify_trusted(pq_message, sizeof(pq_message), public, NULL, &why));
        ASSERT(why && strcmp(why, "signer_arguments_invalid") == 0);
        PASS();
    } _test_next:;
    if (had_state) setenv(PQ_TEST_STATE_ENV, saved, 1);
    else unsetenv(PQ_TEST_STATE_ENV);
    if (root[0]) (void)test_rm_rf_recursive(root);
    return failures;
}

int dev_proof_signer_pq_test_run(void);
int dev_proof_signer_pq_test_run(void)
{
    int failures = pq_raw_roundtrip();
    failures += pq_identity_and_overlap();
    failures += pq_file_policy();
    failures += pq_allowlist_records();
    failures += pq_existing_key();
#if !defined(_WIN32)
    failures += pq_restrictive_umask();
    failures += pq_key_object_refusal();
#endif
    failures += pq_single_bit_tamper();
    failures += pq_refusal_output_clearing();
    memory_cleanse(pq_sk, sizeof(pq_sk));
    memory_cleanse(pq_seed, sizeof(pq_seed));
    return failures;
}
