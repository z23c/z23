/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Restore signed build objects and persist a protected verdict checkpoint. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "dev_proof_rootless_cache.h"
#include "dev_proof_budget.h"
#include "devloop.h"
#include "dev_proof_rootless_engine.h"
#include "dev_proof_signer.h"
#include "dev_proof_signer_pq.h"
#include <stdio.h>
#include <string.h>

static bool result(char *why, size_t cap, const char *failure)
{
    if (!why || !cap) return failure == NULL;
    if (failure) (void)snprintf(why, cap, "%s", failure);
    else why[0] = 0;
    return failure == NULL;
}
#if !defined(_WIN32)
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "platform/private_file.h"
#include "sha3/sha3.h"
#include "vcs/vcs_object.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#define DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define WARM_STORE_ENV "ZCL_DEV_PROOF_WARM_STORE"
static int open_directory(const char *path, bool create)
{
    if (!path || path[0] != '/' || !path[1] || strlen(path) >= PATH_MAX)
        return -1;
    char parts[PATH_MAX];
    memcpy(parts, path + 1, strlen(path));
    int fd = open("/", DIR_FLAGS);
    for (char *part = parts, *slash; fd >= 0 && part; part = slash) {
        slash = strchr(part, '/');
        if (slash) *slash++ = 0;
        int next = -1;
        if (*part && strcmp(part, ".") && strcmp(part, "..")) {
            if (create && mkdirat(fd, part, 0700) != 0 && errno != EEXIST) {
                (void)close(fd);
                return -1;
            }
            next = openat(fd, part, DIR_FLAGS);
        }
        (void)close(fd);
        fd = next;
    }
    return fd;
}
static bool digest_root(const char *hex, uint8_t out[32])
{
    return hex && strlen(hex) == 64 && zcl_hex_decode(hex, out, 32);
}
static bool warm_closure(const struct zcl_dev_rootless_warm_epoch *epoch, uint8_t out[32])
{
    static const uint8_t domain[] = "z23.rootless.build-closure.v1";
    uint8_t source[32], tree[32];
    if (!epoch || !epoch->build || !epoch->id || !epoch->id[0] ||
        !digest_root(epoch->source_id, source) || !digest_root(epoch->source_tree, tree))
        return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain));
    sha3_256_write(&hash, source, sizeof(source));
    sha3_256_write(&hash, tree, sizeof(tree));
    static_assert(sizeof(*epoch->build) == 128);
    sha3_256_write(&hash, (const uint8_t *)epoch->build, sizeof(*epoch->build));
    sha3_256_write(&hash, (const uint8_t *)epoch->id, strlen(epoch->id));
    sha3_256_finalize(&hash, out);
    return true;
}

static const char *warm_store(void)
{
#if defined(__linux__)
    const char *store = getenv(WARM_STORE_ENV);
    return store && store[0] == '/' && zcl_dev_rootless_confinement_armed() ? store : NULL;
#else
    return NULL;
#endif
}

/* Borrow the existing PQ identity. Key creation and its publication stay
 * with the signer. Both the encoded and decoded secret are cleansed. */
static bool warm_secret(uint8_t sk[96])
{
    uint8_t pub[48], sig[ZCL_DEV_PROOF_PQ_SIG_BYTES];
    static const uint8_t domain[] = "z23.rootless.warm-key-init.v1";
    bool present;
    if ((!zcl_dev_proof_pq_public(pub, &present, NULL) || !present) &&
        !zcl_dev_proof_pq_sign(domain, sizeof(domain), pub, sig, NULL))
        return false;
    char path[PATH_MAX], hex[194] = {0};
    struct platform_private_file file;
    platform_private_file_init(&file);
    uint64_t size;
    bool ok = zcl_dev_proof_pq_paths(path, sizeof(path), NULL, 0) &&
        platform_private_file_open_observation(path, &file) &&
        platform_private_file_validate_owner_private(&file) &&
        platform_private_file_size(&file, &size) && (size == 192 || size == 193) &&
        platform_private_file_read_at(&file, hex, (size_t)size, 0) &&
        (size == 192 || hex[192] == '\n');
    platform_private_file_close(&file);
    hex[192] = 0;
    ok = ok && zcl_hex_decode(hex, sk, 96) && zcl_dev_proof_ct_equal(sk + 48, pub, 48);
    memory_cleanse(hex, sizeof(hex));
    return ok;
}
#endif
bool zcl_dev_rootless_warm_seed(const struct zcl_dev_rootless_warm_epoch *epoch,
    const char *const *objects, size_t count, struct zcl_dev_warm_tree_stats *stats,
    char *why, size_t cap)
{
#if !defined(_WIN32)
    uint8_t closure[32], pub[48];
    bool present;
    const char *store = warm_store();
    if (!stats || (count && !objects) || !store || !warm_closure(epoch, closure))
        return result(why, cap, "warm_build_closure_unavailable");
    *stats = (struct zcl_dev_warm_tree_stats){.missed = count};
    if (!zcl_dev_proof_pq_public(pub, &present, NULL))
        return result(why, cap, "warm_signer_unreadable");
    if (!present) return result(why, cap, NULL);
    return zcl_dev_warm_tree_seed(store, pub, epoch->tree, epoch->id, closure,
                                  objects, count, stats, why, cap);
#else
    (void)epoch; (void)objects; (void)count; (void)stats;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}
bool zcl_dev_rootless_warm_harvest(const struct zcl_dev_rootless_warm_epoch *epoch,
    bool accepted, struct zcl_dev_warm_tree_stats *stats, char *why, size_t cap)
{
#if !defined(_WIN32)
    const char *store = warm_store();
    uint8_t closure[32], sk[96] = {0};
    if (!stats || !accepted || !store || !warm_closure(epoch, closure))
        return result(why, cap, "warm_harvest_unqualified");
    int fd = open_directory(store, true);
    if (fd < 0) return result(why, cap, "warm_store_unavailable");
    (void)close(fd);
    bool ok = warm_secret(sk) ? zcl_dev_warm_tree_harvest(store, sk, epoch->tree,
        epoch->id, closure, stats, why, cap) : result(why, cap, "warm_signer_unreadable");
    memory_cleanse(sk, sizeof(sk));
    return ok;
#else
    (void)epoch; (void)accepted; (void)stats;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}
#if !defined(_WIN32)
static const char *const epoch_prefix[] = {
    "build/dev-obj/epochs", "build/test-obj/epochs",
};

static void warm_plan(struct zcl_dev_rootless_warm_proof *cache, const char *original)
{
    char path[PATH_MAX], line[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/" ZCL_DEV_PROOF_PLAN_REL, original);
    if (n < 0 || (size_t)n >= sizeof(path)) return;
    FILE *file = fopen(path, "r");
    if (!file) return;
    while (fgets(line, sizeof(line), file)) {
        char id[65], trailing;
        uint8_t root[32];
        line[strcspn(line, "\r\n")] = 0;
        if (sscanf(line, "DEV_OBJ_DIR=build/dev-obj/epochs/%64s%c", id, &trailing) == 1 &&
            digest_root(id, root)) memcpy(cache->epochs[0], id, 65);
        if (sscanf(line, "TEST_OBJ_DIR=build/test-obj/epochs/%64s%c", id, &trailing) == 1 &&
            digest_root(id, root)) memcpy(cache->epochs[1], id, 65);
    }
    (void)fclose(file);
}
static bool warm_seed_rsp(const char *original, const char *relative,
    const struct zcl_dev_rootless_warm_epoch *epoch, struct zcl_dev_warm_tree_stats *stats,
    char *why, size_t cap)
{
    char path[PATH_MAX], word[4096];
    int n = snprintf(path, sizeof(path), "%s/%s/link-inputs.rsp", original, relative);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    FILE *file = fopen(path, "r");
    if (!file) return result(why, cap, "warm_object_list_unavailable");
    size_t prefix = strlen(relative);
    bool ok = true;
    while (ok && fscanf(file, "%4095s", word) == 1) {
        if (strncmp(word, relative, prefix) || word[prefix] != '/') continue;
        const char *rel = word + prefix + 1;
        struct zcl_dev_warm_tree_stats one = {0};
        ok = zcl_dev_rootless_warm_seed(epoch, &rel, 1, &one, why, cap);
        stats->restored += one.restored;
        stats->missed += one.missed;
    }
    bool read_ok = !ferror(file);
    return fclose(file) == 0 && read_ok && ok;
}
static bool warm_epoch_apply(const char *original, const char *generation,
    const struct dev_source_record *source, const struct zcl_dev_rootless_warm_proof *cache,
    size_t i, bool harvest, struct zcl_dev_warm_tree_stats *stats, char *why, size_t cap)
{
    char relative[128], path[PATH_MAX];
    (void)snprintf(relative, sizeof(relative), "%s/%s", epoch_prefix[i], cache->epochs[i]);
    int n = snprintf(path, sizeof(path), "%s/%s", generation, relative);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    int fd = open_directory(path, !harvest);
    if (fd < 0) return result(why, cap, "warm_epoch_unavailable");
    (void)close(fd);
    const struct zcl_dev_rootless_warm_epoch epoch = {
        {path, relative}, cache->epochs[i], source->source_id, source->cas_root_sha3, &cache->build,
    };
    return harvest ? zcl_dev_rootless_warm_harvest(&epoch, true, stats, why, cap) :
        warm_seed_rsp(original, relative, &epoch, stats, why, cap);
}
#endif
void zcl_dev_rootless_warm_bundle(struct zcl_dev_rootless_warm_proof *cache,
    const char *original, const char *generation, const struct dev_source_record *source,
    const char *phases, bool harvest)
{
#if !defined(_WIN32)
    if (!warm_store()) return;
    char why[128] = {0}, note[180];
    bool ok = true;
    if (!harvest) {
        warm_plan(cache, original);
        ok = zcl_dev_proof_build_identity_v1_capture(original, &cache->build, why, sizeof(why));
    }
    struct zcl_dev_warm_tree_stats stats = {0};
    bool found = false;
    for (size_t i = 0; ok && i < 2; ++i) {
        if (!cache->epochs[i][0]) continue;
        found = true;
        struct zcl_dev_warm_tree_stats one = {0};
        ok = warm_epoch_apply(original, generation, source, cache, i, harvest,
                              &one, why, sizeof(why));
        stats.harvested += one.harvested;
        stats.skipped += one.skipped;
        stats.restored += one.restored;
        stats.missed += one.missed;
    }
    if (ok && found)
        (void)snprintf(note, sizeof(note), harvest ? "harvested=%zu skipped=%zu" : "restored=%zu missed=%zu",
                       harvest ? stats.harvested : stats.restored, harvest ? stats.skipped : stats.missed);
    else (void)snprintf(note, sizeof(note), "%s=%s", harvest ? "unavailable" : "tamper_refused",
                        why[0] ? why : "warm_epoch_unavailable");
    (void)zcl_dev_proof_phase_note(phases, harvest ? "rootless_warm_harvest" : "rootless_warm_seed", note);
#else
    (void)cache; (void)original; (void)generation; (void)source; (void)phases; (void)harvest;
#endif
}
#if !defined(_WIN32)
static int pin_dir(const char *dir, bool write)
{
    int fd = open_directory(dir, write);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_uid == geteuid() &&
        (st.st_mode & 0777) == 0700 && flock(fd, write ? LOCK_EX : LOCK_SH) == 0)
        return fd;
    (void)close(fd);
    return -1;
}
static bool pin_valid(const struct zcl_dev_rootless_vmmr_pin *pin)
{
    static const uint8_t zero[32];
    return pin && pin->leaf_count && pin->leaf_count <= ZCL_DEV_VMMR_MAX_LEAVES &&
        memcmp(pin->root, zero, sizeof(zero)) != 0;
}

/* -1 invalid, 0 absent, 1 complete. The lock spans the monotonic update. */
static int pin_read_at(int dir, struct zcl_dev_rootless_vmmr_pin *pin)
{
    int fd = openat(dir, ZCL_DEV_ROOTLESS_VMMR_PIN, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    uint8_t wire[37];
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
        st.st_uid == geteuid() && !(st.st_mode & 077) && read(fd, wire, sizeof(wire)) == 36;
    (void)close(fd);
    if (!ok) return -1;
    memcpy(pin->root, wire, 32);
    pin->leaf_count = zcl_read_u32_le(wire + 32);
    return pin_valid(pin) ? 1 : -1;
}
static bool pin_publish(int dir, const struct zcl_dev_rootless_vmmr_pin *pin)
{
    static const char temp[] = ".expected-head.pending";
    if (unlinkat(dir, temp, 0) != 0 && errno != ENOENT) return false;
    int fd = openat(dir, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    uint8_t wire[36];
    memcpy(wire, pin->root, 32);
    zcl_write_u32_le(wire + 32, pin->leaf_count);
    bool ok = write(fd, wire, sizeof(wire)) == (ssize_t)sizeof(wire) && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    if (ok) ok = renameat(dir, temp, dir, ZCL_DEV_ROOTLESS_VMMR_PIN) == 0 && fsync(dir) == 0;
    if (!ok) (void)unlinkat(dir, temp, 0);
    return ok;
}

#endif
bool zcl_dev_rootless_vmmr_pin_read(const char *dir, struct zcl_dev_rootless_vmmr_pin *pin,
    char *why, size_t cap)
{
#if !defined(_WIN32)
    if (!pin) return result(why, cap, "verdict_pin_arguments");
    struct zcl_dev_rootless_vmmr_pin readback;
    int fd = pin_dir(dir, false);
    int status = fd < 0 ? -1 : pin_read_at(fd, &readback);
    if (fd >= 0) (void)close(fd);
    *pin = status == 1 ? readback : (struct zcl_dev_rootless_vmmr_pin){0};
    return result(why, cap, status == 1 ? NULL : "verdict_pin_unavailable");
#else
    (void)dir;
    if (pin) *pin = (struct zcl_dev_rootless_vmmr_pin){0};
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}

bool zcl_dev_rootless_vmmr_pin_write(const char *dir,
    const struct zcl_dev_rootless_vmmr_pin *pin, char *why, size_t cap)
{
#if !defined(_WIN32)
    if (!pin_valid(pin)) return result(why, cap, "verdict_pin_arguments");
    int fd = pin_dir(dir, true);
    if (fd < 0) return result(why, cap, "verdict_pin_directory");
    struct zcl_dev_rootless_vmmr_pin old;
    int status = pin_read_at(fd, &old);
    const char *failure = NULL;
    if (status < 0) failure = "verdict_pin_invalid";
    else if (status == 1 && (old.leaf_count > pin->leaf_count ||
             (old.leaf_count == pin->leaf_count && memcmp(old.root, pin->root, 32))))
        failure = "verdict_pin_rollback";
    else if ((status == 0 || old.leaf_count < pin->leaf_count) && !pin_publish(fd, pin))
        failure = "verdict_pin_publish";
    (void)close(fd);
    return result(why, cap, failure);
#else
    (void)dir; (void)pin;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}
#if !defined(_WIN32)
static bool verifier_leaf(const char *store, const uint8_t root[32],
    const struct zcl_dev_vmmr_trust *trust)
{
    uint8_t *wire = NULL, derived[32];
    size_t len = 0;
    struct zcl_dev_verdict_leaf_v1 leaf;
    bool ok = vcs_object_load_raw_bounded(store, root, ZCL_DEV_VERDICT_LEAF_WIRE_BYTES,
                  &wire, &len) == 0 &&
              zcl_dev_verdict_leaf_parse(wire, len, &leaf, NULL, 0) &&
              zcl_dev_verdict_leaf_root(&leaf, derived, NULL, 0) &&
              zcl_dev_proof_ct_equal(root, derived, 32) &&
              zcl_dev_proof_ct_equal(trust->verifier, leaf.producer_pubkey, 32);
    free(wire);
    return ok;
}
static bool pin_matches(const char *dir, int fd, const struct zcl_dev_vmmr_trust *trust,
    uint32_t index, char *why, size_t cap)
{
    struct zcl_dev_rootless_vmmr_pin pin = {0};
    int status = pin_read_at(fd, &pin);
    struct zcl_dev_vmmr_chain chain;
    if (status < 0) return result(why, cap, "verdict_pin_invalid");
    if (!zcl_dev_vmmr_load(dir, &chain, why, cap)) return false;
    bool ok = pin.leaf_count == chain.leaf_count && !memcmp(pin.root, chain.head_root, 32);
    if (ok && trust) {
        char objects[PATH_MAX];
        ok = index < chain.leaf_count &&
             snprintf(objects, sizeof(objects), "%s/objects", dir) < (int)sizeof(objects) &&
             verifier_leaf(objects, chain.roots + (size_t)index * 32, trust);
    }
    zcl_dev_vmmr_release(&chain);
    return result(why, cap, ok ? NULL : "verdict_pin_chain_mismatch");
}

/* Screen the same PASS records as the native adopter before its durable
 * append. The adopter still verifies the full key, group, root and signature. */
static bool verifier_log(const char *store, const char *log, size_t len,
    const struct zcl_dev_vmmr_trust *trust)
{
    while (len) {
        char line[512], hex[72];
        uint8_t root[32];
        const char *end = memchr(log, '\n', len);
        size_t n = end ? (size_t)(end - log) : len;
        if (n >= 20 && n < sizeof(line) && !memcmp(log, "OBSERVATION group=", 18)) {
            memcpy(line, log, n);
            line[n] = 0;
            if (sscanf(line, "OBSERVATION group=%*127s verdict=PASS key=%*71s root=%71s", hex) == 1 &&
                zcl_hex_decode_lower(hex, root, 32) && !verifier_leaf(store, root, trust))
                return false;
        }
        if (!end) break;
        log = end + 1;
        len -= n + 1;
    }
    return true;
}
#endif
bool zcl_dev_rootless_vmmr_record(const char *dir, const char *store, const char *log,
    size_t len, struct zcl_dev_vmmr_adopt *out, unsigned *admissible, char *why, size_t cap)
{
#if !defined(_WIN32)
    if (!admissible || !out || !store || !log) return result(why, cap, "verdict_record_arguments");
    *admissible = 0;
    if (!zcl_dev_rootless_confinement_armed())
        return zcl_dev_vmmr_adopt_log(dir, store, log, len, out, why, cap);
    struct zcl_dev_vmmr_trust trust;
    if (!zcl_dev_vmmr_trust_load(&trust, why, cap)) return false;
    if (!verifier_log(store, log, len, &trust))
        return result(why, cap, "verdict_extension_not_verifier_signed");
    int fd = pin_dir(dir, true);
    if (fd < 0) return result(why, cap, "verdict_pin_directory");
    bool ok = pin_matches(dir, fd, NULL, 0, why, cap) &&
              zcl_dev_vmmr_adopt_log(dir, store, log, len, out, why, cap);
    if (ok && out->adopted) {
        struct zcl_dev_rootless_vmmr_pin pin = {.leaf_count = out->leaf_count};
        memcpy(pin.root, out->head_root, 32);
        *admissible = pin_publish(fd, &pin);
        ok = result(why, cap, *admissible ? NULL : "verdict_pin_publish");
    }
    (void)close(fd);
    return ok;
#else
    (void)dir; (void)store; (void)log; (void)len; (void)out;
    if (admissible) *admissible = 0;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}
bool zcl_dev_rootless_vmmr_admit_group(const char *dir, const char *group,
    const uint8_t key[32], char *why, size_t cap)
{
#if !defined(_WIN32)
    struct zcl_dev_vmmr_trust trust;
    if (!zcl_dev_vmmr_trust_load(&trust, why, cap) || !trust.box_present) return false;
    int fd = pin_dir(dir, false);
    if (fd < 0) return result(why, cap, "verdict_pin_directory");
    struct zcl_dev_rootless_vmmr_pin pin;
    uint8_t root[32];
    uint32_t index;
    bool ok = pin_read_at(fd, &pin) == 1;
    if (ok) ok = zcl_dev_vmmr_admit_pass(dir, trust.box, pin.root, group, key, &index, root, why, cap) &&
                 pin_matches(dir, fd, &trust, index, why, cap);
    else (void)result(why, cap, "verdict_pin_unavailable");
    (void)close(fd);
    return ok;
#else
    (void)dir; (void)group; (void)key;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}
