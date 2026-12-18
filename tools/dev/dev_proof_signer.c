/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Per-box Ed25519 identity and signer allowlist for push-proof
 *          receipts. See dev_proof_signer.h for the contract. */

#include "dev_proof_signer.h"
#include "dev_proof_signer_pq.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "crypto/ed25519.h"
#include "platform/positioned_file.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "platform/state_root.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <errno.h>
#include <sys/stat.h>
#endif

#define SIGNER_DOMAIN "dev-proof-signer"
#define SIGNER_SEED_BYTES 32u
#define SIGNER_DIR_LEAF "proof-signer"
#define SIGNER_KEY_LEAF "signer.ed25519"
#define SIGNER_ALLOW_LEAF "signers.allow"
/* One trusted box is one 65-byte line, so 64 KiB is roughly a thousand of
 * them. The cap bounds the one allocation this module makes and refuses an
 * accidental multi-megabyte paste instead of swallowing it. */
#define SIGNER_ALLOW_MAX_BYTES 65536u
/* A new key is written beside the name it will take first, under this
 * prefix and a random nonce, and moved into place only once complete. */
#define SIGNER_STAGE_LEAF ".seed-"
#define SIGNER_STAGE_NONCE_BYTES 16u

#define WHY_UNREADABLE ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE
#define WHY_UNKNOWN ZCL_DEV_PROOF_SIGNER_WHY_SIGNER_UNKNOWN
#define WHY_SIGNATURE ZCL_DEV_PROOF_SIGNER_WHY_SIGNATURE_INVALID
#define WHY_ARGUMENTS ZCL_DEV_PROOF_SIGNER_WHY_ARGUMENTS_INVALID

enum signer_seed_state {
    SIGNER_SEED_OK = 0,
    SIGNER_SEED_ABSENT,
    SIGNER_SEED_UNREADABLE,
};

static void signer_why(const char **why, const char *token)
{
    if (why) *why = token;
}

/* Constant-time byte equality, for every value a comparison must not leak:
 * here the public keys that decide whether a signer is this box or one it
 * trusts. All `len` bytes are read and folded into one accumulator before
 * the answer is taken, so the time spent does not depend on where two
 * values first differ. The volatile accumulator keeps the optimizer from
 * rewriting the fold into an early-exit compare. dev_proof_receipt.c
 * carries the same fold for its digests and commit hashes. */

static _Atomic int crypto_policy = ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED;

void zcl_dev_proof_crypto_policy_set(enum zcl_dev_proof_crypto_policy policy)
{
    atomic_store(&crypto_policy, policy == ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED
                                 ? policy : ZCL_DEV_PROOF_CRYPTO_HASH_PQ_ONLY);
}

enum zcl_dev_proof_crypto_policy zcl_dev_proof_crypto_policy_get(void)
{
    return (enum zcl_dev_proof_crypto_policy)atomic_load(&crypto_policy);
}

bool zcl_dev_proof_crypto_policy_parse(const char *value,
                                       enum zcl_dev_proof_crypto_policy *out)
{
    if (!value || !out) return false;
    if (!strcmp(value, "HASH_PQ_ONLY") || !strcmp(value, "hash_pq_only"))
        *out = ZCL_DEV_PROOF_CRYPTO_HASH_PQ_ONLY;
    else if (!strcmp(value, "LEGACY_ALLOWED") || !strcmp(value, "legacy_allowed"))
        *out = ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED;
    else
        return false;
    return true;
}

static bool legacy_enabled(const char **why)
{
    if (zcl_dev_proof_crypto_policy_get() == ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED)
        return true;
    signer_why(why, "legacy_ed25519_disabled");
    return false;
}

/* The hook links the signer without verify_attest. As in its small-order
 * table, ignore the sign bit and exclude both order-eight y coordinates.
 * y = 0, 1 and y >= p-1 cover the remaining torsion and all aliases. */
bool zcl_dev_proof_signer_key_allowed(const uint8_t key[32])
{
    static const uint8_t order8[2][32] = {
        {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4,
         0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6,
         0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
        {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
         0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
         0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
    };
    uint8_t y[32], zero[32] = {0}, high[32];
    if (!key) return false;
    memcpy(y, key, sizeof(y));
    y[31] &= 0x7f;
    memset(high, 0xff, sizeof(high));
    high[31] = 0x7f;
    return !(y[0] <= 1 && !memcmp(y + 1, zero, 31)) &&
           !(y[0] >= 0xec && !memcmp(y + 1, high + 1, 31)) &&
           memcmp(y, order8[0], 32) && memcmp(y, order8[1], 32);
}

static bool signer_seed_nonzero(const uint8_t seed[32])
{
    static const uint8_t zero[32] = {0};
    return !zcl_dev_proof_ct_equal(seed, zero, sizeof(zero));
}

static bool signer_overlap(const void *left, size_t left_len,
                           const void *right, size_t right_len)
{
    uintptr_t a = (uintptr_t)left, b = (uintptr_t)right;
    if (!left || !right || !left_len || !right_len) return false;
    return a <= b ? b - a < left_len : a - b < right_len;
}

static bool signer_range_valid(const void *ptr, size_t len)
{
    return !len || (ptr && len <= UINTPTR_MAX - (uintptr_t)ptr);
}

static bool signer_can_clear(uint8_t *out, size_t size,
                             const uint8_t *message, size_t len, const char **why)
{
    return signer_range_valid(out, size) &&
           !signer_overlap(message, len, out, size) &&
           !signer_overlap(why, sizeof(*why), out, size);
}

static bool signer_prepare_outputs(const uint8_t *message, size_t len,
                                   uint8_t *pubkey, uint8_t *signature,
                                   const char **why)
{
    const size_t pk_size = ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES;
    const size_t sig_size = ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES;
    bool shared = signer_overlap(pubkey, pk_size, signature, sig_size);
    bool clear_pk = !shared && signer_can_clear(pubkey, pk_size, message, len, why);
    bool clear_sig = !shared && signer_can_clear(signature, sig_size, message, len, why);
    if (clear_pk) memset(pubkey, 0, pk_size);
    if (clear_sig) memset(signature, 0, sig_size);
    if (signer_overlap(why, sizeof(*why), message, len) ||
        signer_overlap(why, sizeof(*why), pubkey, pk_size) ||
        signer_overlap(why, sizeof(*why), signature, sig_size))
        return false;
    bool valid = clear_pk && clear_sig && signer_range_valid(message, len);
    signer_why(why, valid ? NULL : WHY_ARGUMENTS);
    return valid;
}

static bool signer_dir(char *out, size_t cap, bool create)
{
    char root[ZCL_DEV_PROOF_SIGNER_PATH_MAX];
    if (!out || !(create ? platform_state_root(root, sizeof(root))
                         : platform_state_root_existing(root, sizeof(root))))
        return false;
    int n = snprintf(out, cap, "%s/%s", root, SIGNER_DIR_LEAF);
    if (n <= 0 || (size_t)n >= cap) return false;
    if (create) return platform_private_directory_ensure(out);
    uintptr_t retained = 0;
    if (!platform_private_directory_open_validated_traverse(out, &retained))
        return platform_private_path_absent(out);
    platform_private_directory_close(retained);
    return true;
}

static bool signer_paths(char *key_path, size_t key_cap,
                          char *allow_path, size_t allow_cap, bool create)
{
    char dir[ZCL_DEV_PROOF_SIGNER_PATH_MAX];
    if (!signer_dir(dir, sizeof(dir), create))
        return false;
    if (key_path) {
        int n = snprintf(key_path, key_cap, "%s/%s", dir, SIGNER_KEY_LEAF);
        if (n <= 0 || (size_t)n >= key_cap)
            return false;
    }
    if (allow_path) {
        int n = snprintf(allow_path, allow_cap, "%s/%s", dir,
                         SIGNER_ALLOW_LEAF);
        if (n <= 0 || (size_t)n >= allow_cap)
            return false;
    }
    return true;
}

bool zcl_dev_proof_signer_paths(char *key_path, size_t key_cap,
                                char *allow_path, size_t allow_cap)
{
    if (!signer_range_valid(key_path, key_path ? key_cap : 0) ||
        !signer_range_valid(allow_path, allow_path ? allow_cap : 0) ||
        signer_overlap(key_path, key_cap, allow_path, allow_cap))
        return false;
    return signer_paths(key_path, key_cap, allow_path, allow_cap, true);
}

/* The file behind the handle is this user's own private data file of
 * exactly one seed: owned by the effective user, with no permission bit
 * for group or other and no execute bit for anyone. A read-only key (0400)
 * is as private as 0600 and stays usable; a key anyone else can read or
 * write, or one marked executable, is a misconfiguration this module
 * refuses rather than repairs. */
static bool signer_seed_shape_ok(const struct platform_positioned_file *file)
{
    uint64_t size = 0;
    return platform_positioned_file_is_current_user_only(file) &&
           !platform_positioned_file_is_executable(file) &&
           platform_positioned_file_size(file, &size) &&
           size == SIGNER_SEED_BYTES;
}

/* Read the 32-byte seed and judge it on the one handle it is read from.
 * The open does not follow a symlink and refuses anything but a regular
 * file, so a link planted at the key path is never dereferenced.
 *
 * A path that does not exist is ABSENT: the caller that wants a key then
 * creates one, while the caller that only verifies correctly concludes this
 * box has no key yet. Everything else that is not a usable key -- a wrong
 * size, a wrong mode, another user's file, a link, a directory, a FIFO --
 * is UNREADABLE. That is deliberately not "absent": a box whose key path
 * holds something it cannot trust has a problem to name, not a virgin
 * state to initialize over.
 *
 * A name that is taken between the failed open and the look at it is a
 * sibling's key arriving, not an unreadable one: it is opened once more and
 * judged like any other, so a lost create race is never named as a broken
 * key. Whatever refuses the second open, or is not a key there, is
 * UNREADABLE as before. */
static enum signer_seed_state signer_seed_read(const char *path,
                                               uint8_t seed[SIGNER_SEED_BYTES])
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    memset(seed, 0, SIGNER_SEED_BYTES);
    if (!platform_positioned_file_open(&file, path)) {
        if (platform_private_path_absent(path))
            return SIGNER_SEED_ABSENT;
        if (!platform_positioned_file_open(&file, path))
            return SIGNER_SEED_UNREADABLE;
    }
    bool ok = signer_seed_shape_ok(&file) &&
              platform_positioned_file_read(&file, seed, SIGNER_SEED_BYTES,
                                            0) == (int64_t)SIGNER_SEED_BYTES &&
              signer_seed_shape_ok(&file) && signer_seed_nonzero(seed);
    platform_positioned_file_close(&file);
    if (ok)
        return SIGNER_SEED_OK;
    memory_cleanse(seed, SIGNER_SEED_BYTES);
    return SIGNER_SEED_UNREADABLE;
}

/* Where a new key is prepared: a staging file beside the name it will
 * take, in the resolved real parent, so the move into place is one rename
 * within one directory. */
struct signer_stage {
    char parent[ZCL_DEV_PROOF_SIGNER_PATH_MAX];
    char destination[ZCL_DEV_PROOF_SIGNER_PATH_MAX];
    char path[ZCL_DEV_PROOF_SIGNER_PATH_MAX];
    struct platform_private_file file;
};

/* Create the staging file exclusively under a random nonce, so two
 * processes racing to create one key never share a staging name. */
static bool signer_stage_open(struct signer_stage *stage, const char *path)
{
    char suffix[SIGNER_STAGE_NONCE_BYTES * 2u + 1u];
    uint8_t nonce[SIGNER_STAGE_NONCE_BYTES];
    platform_private_file_init(&stage->file);
    bool located = platform_private_path_resolve(
                       path, stage->destination, sizeof(stage->destination),
                       stage->parent, sizeof(stage->parent)) &&
                   rng_fill(nonce, sizeof(nonce));
    if (!located) {
        memory_cleanse(nonce, sizeof(nonce));
        return false;
    }
    zcl_hex_encode(nonce, sizeof(nonce), suffix);
    memory_cleanse(nonce, sizeof(nonce));
    int n = snprintf(stage->path, sizeof(stage->path), "%s/%s%s",
                     stage->parent, SIGNER_STAGE_LEAF, suffix);
    return n > 0 && (size_t)n < sizeof(stage->path) &&
           platform_private_file_create(stage->path, &stage->file);
}

/* A new key is exactly mode 0600 whatever the umask was, and is held to
 * that while the handle is still open, before any secret reaches it. */
static bool signer_stage_private(struct signer_stage *stage)
{
#if !defined(_WIN32)
    if (fchmod((int)stage->file.native, 0600) != 0)
        return false;
#endif
    return platform_private_file_validate_owner_private(&stage->file);
}

/* Remove the staging file and release its handle: the one exit for every
 * path that would otherwise leave a staging file behind. */
static void signer_stage_discard(struct signer_stage *stage)
{
    if (!platform_private_file_retire(&stage->file, stage->path))
        LOG_WARN(SIGNER_DOMAIN,
                 "cannot remove the staging signing key: path=%s",
                 stage->path);
    platform_private_file_close(&stage->file);
}

/* Write the seed, make it durable, then move it into place without
 * replacing anything that is already there. A publish that finds the key
 * taken reports true with `exists` set: that is a lost create race, never
 * a key of this process's own. The loser's staging file holds a seed no
 * key will ever use, so it is removed like any other failure, and this
 * returns false for the caller to cleanse its seed and read the winner's. */
static bool signer_stage_fill(struct signer_stage *stage,
                              const uint8_t seed[SIGNER_SEED_BYTES],
                              bool *exists)
{
    *exists = false;
    bool ok = signer_stage_private(stage) &&
              platform_private_file_write_at(&stage->file, seed,
                                             SIGNER_SEED_BYTES, 0) &&
              platform_private_file_authority_flush(&stage->file) &&
              platform_private_file_publish_no_clobber(
                  &stage->file, stage->path, stage->destination, exists);
    if (!ok || *exists)
        signer_stage_discard(stage);
    return ok && !*exists;
}

/* Create this box's key so that the named path is never partial: the seed
 * lands in the staging file, is flushed, and only then takes the key's
 * name. A crash can leave a complete key, no key, or an unreferenced
 * staging file -- never a truncated file that later reads as a broken key.
 * Every failure removes the staging file and cleanses the seed it was
 * given. True only when this call created the key and the key in place
 * is the one it holds; a lost create race is false like any other. */
static bool signer_seed_create(const char *path,
                               uint8_t seed[SIGNER_SEED_BYTES])
{
    struct signer_stage stage;
    bool exists = false;
    if (!rng_fill(seed, SIGNER_SEED_BYTES) || !signer_seed_nonzero(seed)) {
        memory_cleanse(seed, SIGNER_SEED_BYTES);
        LOG_FAIL(SIGNER_DOMAIN,
                 "host CSPRNG refused a %u-byte signing seed; refusing to "
                 "invent one", SIGNER_SEED_BYTES);
    }
    bool ok = signer_stage_open(&stage, path) &&
              signer_stage_fill(&stage, seed, &exists);
    if (!ok) {
        /* The seed on disk, if any, is a sibling's: never this one's. */
        memory_cleanse(seed, SIGNER_SEED_BYTES);
        if (!exists)
            LOG_WARN(SIGNER_DOMAIN, "cannot write a durable signing key: path=%s",
                     path);
        return false; /* unwritable, or a sibling won: the caller re-reads */
    }
    /* The key is complete and in place. Only its directory entry may still
     * be in flight, which costs a later proof its reuse, never admission. */
    if (!platform_private_parent_flush(stage.parent))
        LOG_WARN(SIGNER_DOMAIN,
                 "the signing key is written but its directory entry is not "
                 "proven durable: path=%s", path);
    return true;
}

/* Load this box's seed, creating it on first use when `create` is set. Key
 * creation is announced with a typed line so a new identity never appears
 * silently. Losing the create race to a sibling process is normal and is
 * resolved by reading the winner's key, which its own creator announced.
 *
 * On every return the seed is either zero or this box's key: a caller that
 * sees false must still cleanse it, and none of them keeps it. */
static bool signer_seed_load(uint8_t seed[SIGNER_SEED_BYTES], bool create,
                             bool *present, const char **why)
{
    char path[ZCL_DEV_PROOF_SIGNER_PATH_MAX];
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t secret[SIGNER_SEED_BYTES];
    char hex[ZCL_DEV_PROOF_SIGNER_PUBKEY_HEX];
    if (present) *present = false;
    memset(seed, 0, SIGNER_SEED_BYTES);
    if (!signer_paths(path, sizeof(path), NULL, 0, create)) {
        signer_why(why, WHY_UNREADABLE);
        LOG_FAIL(SIGNER_DOMAIN,
                 "cannot resolve the owner-private state root that holds "
                 "%s; set HOME or XDG_STATE_HOME", SIGNER_KEY_LEAF);
    }
    enum signer_seed_state state = signer_seed_read(path, seed);
    if (state == SIGNER_SEED_UNREADABLE) {
        signer_why(why, WHY_UNREADABLE);
        LOG_FAIL(SIGNER_DOMAIN,
                 "signing key must be this user's private, non-executable "
                 "%u-byte regular file: path=%s", SIGNER_SEED_BYTES, path);
    }
    if (state == SIGNER_SEED_OK) {
        if (present) *present = true;
        return true;
    }
    if (!create)
        return true; /* absent, and nobody asked for one */
    if (!signer_seed_create(path, seed)) {
        state = signer_seed_read(path, seed);
        if (state != SIGNER_SEED_OK) {
            signer_why(why, WHY_UNREADABLE);
            LOG_FAIL(SIGNER_DOMAIN,
                     "cannot create or read this box's signing key: path=%s",
                     path);
        }
        if (present) *present = true;
        return true; /* a sibling created it, and said so */
    }
    ed25519_keypair(pubkey, secret, seed);
    memory_cleanse(secret, sizeof(secret));
    zcl_hex_encode(pubkey, sizeof(pubkey), hex);
    LOG_INFO(SIGNER_DOMAIN,
             "signer_key_created pubkey=%s path=%s — copy this key into "
             "%s on any box that must trust this one's push proofs",
             hex, path, SIGNER_ALLOW_LEAF);
    if (present) *present = true;
    return true;
}

static void signer_pubkey_from_seed(
    const uint8_t seed[SIGNER_SEED_BYTES],
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES])
{
    uint8_t secret[SIGNER_SEED_BYTES];
    ed25519_keypair(pubkey, secret, seed);
    memory_cleanse(secret, sizeof(secret));
}

/* The seed lives in one frame, is zeroed where it is declared, is cleansed
 * on the single exit whatever happened, and reaches no output. */
bool zcl_dev_proof_signer_public(
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES], bool *present,
    const char **why)
{
    uint8_t seed[SIGNER_SEED_BYTES] = {0};
    bool have = false, ok;
    if (signer_overlap(pubkey, 32, present, sizeof(*present)) ||
        signer_overlap(why, sizeof(*why), pubkey, 32) ||
        signer_overlap(why, sizeof(*why), present, sizeof(*present)))
        return false;
    signer_why(why, NULL);
    if (pubkey) memset(pubkey, 0, ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES);
    if (present) *present = false;
    if (!pubkey || !present) {
        signer_why(why, WHY_ARGUMENTS);
        LOG_FAIL(SIGNER_DOMAIN, "public key read needs both outputs");
    }
    ok = signer_seed_load(seed, false, &have, why);
    if (ok && have)
        signer_pubkey_from_seed(seed, pubkey);
    memory_cleanse(seed, sizeof(seed));
    *present = ok && have;
    return ok;
}

bool zcl_dev_proof_signer_sign(
    const uint8_t *message, size_t message_len,
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES],
    uint8_t signature[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES],
    const char **why)
{
    uint8_t seed[SIGNER_SEED_BYTES] = {0};
    bool have = false, ok = false;
    if (!signer_prepare_outputs(message, message_len, pubkey, signature, why))
        return false;
    if (!legacy_enabled(why)) return false;
    if (!signer_seed_load(seed, true, &have, why)) {
        memory_cleanse(seed, sizeof(seed));
        return false;
    }
    if (have) {
        signer_pubkey_from_seed(seed, pubkey);
        ed25519_sign(signature, message, message_len, seed, pubkey);
        ok = true;
    } else {
        signer_why(why, WHY_UNREADABLE);
        LOG_ERROR(SIGNER_DOMAIN,
                  "no signing key after create; refusing to seal an "
                  "unsigned receipt");
    }
    memory_cleanse(seed, sizeof(seed));
    return ok; /* the outputs stay zero unless a real key signed */
}

bool zcl_dev_proof_signer_lend_seed(
    zcl_dev_proof_signer_seed_user use, void *ctx, const char **why)
{
    uint8_t seed[SIGNER_SEED_BYTES] = {0};
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES] = {0};
    bool have = false, ok = false;
    signer_why(why, NULL);
    if (!use) {
        signer_why(why, WHY_ARGUMENTS);
        return false;
    }
    if (!legacy_enabled(why)) return false;
    if (!signer_seed_load(seed, true, &have, why)) {
        memory_cleanse(seed, sizeof(seed));
        return false;
    }
    if (have) {
        signer_pubkey_from_seed(seed, pubkey);
        ok = use(seed, pubkey, ctx);
    } else {
        signer_why(why, WHY_UNREADABLE);
    }
    memory_cleanse(seed, sizeof(seed));
    return ok;
}

/* Match all requested producers in one pass over signers.allow. */
struct signer_allow_scan {
    void (*after_read)(void *);
    void *context;
    struct zcl_dev_proof_allowlist_snapshot *snapshot;
    bool present;
    uint32_t trusted;
    uint32_t malformed;
    bool self_listed;
    struct zcl_dev_proof_signer_check *checks;
    size_t count;
};

static size_t signer_allow_end(const char *line, size_t start, size_t end)
{
    while (end > start && (line[end - 1] == ' ' || line[end - 1] == '\t' ||
                           line[end - 1] == '\r'))
        end--;
    return end;
}

static void signer_allow_line(const char *line, size_t end,
                               const uint8_t *own, bool own_present,
                               struct signer_allow_scan *scan)
{
    uint8_t key[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    size_t start = 0;
    char text[ZCL_DEV_PROOF_SIGNER_PUBKEY_HEX];
    if (memchr(line, 0, end)) {
        scan->malformed++;
        return;
    }
    while (start < end && (line[start] == ' ' || line[start] == '\t'))
        start++;
    end = signer_allow_end(line, start, end);
    if (start == end || line[start] == '#')
        return; /* blank and comment lines are neither trusted nor malformed */
    size_t len = end - start;
    if (len != sizeof(text) - 1u) {
        scan->malformed++;
        return;
    }
    memcpy(text, line + start, len);
    text[len] = 0;
    if (!zcl_hex_decode(text, key, sizeof(key)) || !zcl_dev_proof_signer_key_allowed(key)) {
        scan->malformed++;
        return;
    }
    scan->trusted++;
    for (size_t i = 0; i < scan->count; i++)
        if (zcl_dev_proof_ct_equal(key, scan->checks[i].pubkey, sizeof(key)))
            scan->checks[i].trusted = true;
    if (own_present && own && zcl_dev_proof_ct_equal(key, own, sizeof(key)))
        scan->self_listed = true;
}

/* Never use a partial read as a trust snapshot. */
static bool signer_allow_slurp(struct platform_positioned_file *file,
                                const char *path, size_t size, char **text)
{
    char *buffer = zcl_malloc(size + 1u, "dev-proof-signers-allow");
    if (!buffer) {
        LOG_WARN(SIGNER_DOMAIN, "cannot read %s: out of memory", path);
        return false;
    }
    int64_t got = size ? platform_positioned_file_read(file, buffer, size, 0)
                       : 0;
    if (got < 0 || (uint64_t)got != size) {
        free(buffer);
        LOG_WARN(SIGNER_DOMAIN, "cannot read %s: short read", path);
        return false;
    }
    buffer[size] = 0;
    *text = buffer;
    return true;
}

/* Keep the original handle pinned while checking the current directory entry. */
static bool signer_allow_current(const struct platform_positioned_file *file,
    const struct platform_positioned_file_snapshot *before,
    const char *path, const char *text)
{
    struct platform_positioned_file current;
    struct platform_positioned_file_snapshot after;
    uint64_t bytes_after;
    char block[4096];
    if (platform_positioned_file_read(file, block, 1, before->size) != 0 ||
        !platform_positioned_file_size(file, &bytes_after) ||
        bytes_after != before->size)
        return false;
    platform_positioned_file_init(&current);
    if (!platform_positioned_file_open(&current, path))
        return false;
    bool ok = platform_positioned_file_snapshot(&current, &after) &&
              platform_positioned_file_snapshot_equal(before, &after);
    for (size_t off = 0; ok && off < before->size; ) {
        size_t n = (size_t)before->size - off;
        if (n > sizeof(block)) n = sizeof(block);
        ok = platform_positioned_file_read(&current, block, n, off) == (int64_t)n &&
             memcmp(block, text + off, n) == 0;
        off += n;
    }
    ok = ok && platform_positioned_file_snapshot(file, &after) &&
         platform_positioned_file_snapshot_equal(before, &after);
    platform_positioned_file_close(&current);
    return ok;
}

/* Only absence permits an empty foreign trust set. Once present, a failed
 * open (even if the file disappeared meanwhile) invalidates this read. */
static bool signer_allow_read(char **text, size_t *size,
                              const struct signer_allow_scan *scan)
{
    char path[ZCL_DEV_PROOF_SIGNER_PATH_MAX];
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before;
    *text = NULL;
    *size = 0;
    if (!signer_paths(NULL, 0, path, sizeof(path), false))
        return false;
    if (platform_private_path_absent(path)) {
#if defined(_WIN32)
        return true;
#else
        /* The POSIX helper also reports ENOTDIR as absent. A broken
         * path component must not silently retire foreign signers. */
        return errno == ENOENT;
#endif
    }
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path)) {
        LOG_WARN(SIGNER_DOMAIN, "cannot open %s as a regular file", path);
        return false;
    }
    bool sized = platform_positioned_file_snapshot(&file, &before) &&
                 before.size <= SIGNER_ALLOW_MAX_BYTES;
    bool loaded = sized && signer_allow_slurp(&file, path, (size_t)before.size,
                                              text);
    if (loaded && scan->after_read) scan->after_read(scan->context);
    if (loaded && !signer_allow_current(&file, &before, path, *text)) {
        LOG_WARN(SIGNER_DOMAIN, "cannot confirm stable allowlist at %s", path);
        free(*text);
        *text = NULL;
        loaded = false;
    }
    platform_positioned_file_close(&file);
    if (loaded)
        *size = (size_t)before.size;
    if (!sized)
        LOG_WARN(SIGNER_DOMAIN,
                 "cannot size %s: it must be readable and at most %u bytes",
                 path, SIGNER_ALLOW_MAX_BYTES);
    return loaded;
}

static bool signer_allow_scan(const uint8_t *own,
                               bool own_present,
                               struct signer_allow_scan *scan)
{
    char *text = NULL;
    size_t size = 0, begin = 0;
    if (!signer_allow_read(&text, &size, scan))
        return false;
    if (!text)
        return true;
    scan->present = true;
    if (scan->snapshot) {
        scan->snapshot->present = true;
        sha3_256((const uint8_t *)text, size, scan->snapshot->sha3);
    }
    /* Walk to the terminator, not to the last newline: a file whose final
     * line has no newline still has a key on it, and dropping that line
     * would silently un-trust the last box an operator added. */
    for (size_t i = 0; i <= size; i++) {
        if (i != size && text[i] != '\n')
            continue;
        signer_allow_line(text + begin, i - begin, own, own_present,
                          scan);
        begin = i + 1u;
    }
    free(text);
    return true;
}

bool zcl_dev_proof_signer_allowlist_state(
    struct zcl_dev_proof_allowlist_state *out, const char **why)
{
    struct signer_allow_scan scan = {0};
    uint8_t own[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    bool own_present = false;
    signer_why(why, NULL);
    if (!out) {
        signer_why(why, WHY_ARGUMENTS);
        LOG_FAIL(SIGNER_DOMAIN, "allowlist state needs an output");
    }
    memset(out, 0, sizeof(*out));
    if (!zcl_dev_proof_signer_public(own, &own_present, why))
        return false;
    if (!signer_allow_scan(own, own_present, &scan)) {
        signer_why(why, WHY_UNREADABLE);
        LOG_FAIL(SIGNER_DOMAIN, "cannot read signer allowlist");
    }
    out->present = scan.present;
    out->trusted = scan.trusted;
    out->malformed = scan.malformed;
    out->self_listed = scan.self_listed;
    return true;
}

bool zcl_dev_proof_signer_recheck(struct zcl_dev_proof_signer_check *checks,
                                  size_t count, const char **why)
{
    return zcl_dev_proof_signer_snapshot(checks, count, NULL, why);
}

bool zcl_dev_proof_signer_snapshot(struct zcl_dev_proof_signer_check *checks,
                                   size_t count,
                                   struct zcl_dev_proof_allowlist_snapshot *snapshot,
                                   const char **why)
{
    return zcl_dev_proof_signer_snapshot_with_hook(checks, count, snapshot,
                                                    why, NULL, NULL);
}

bool zcl_dev_proof_signer_snapshot_with_hook(
    struct zcl_dev_proof_signer_check *checks, size_t count,
    struct zcl_dev_proof_allowlist_snapshot *snapshot, const char **why,
    void (*after_read)(void *), void *context)
{
    if (snapshot) memset(snapshot, 0, sizeof(*snapshot));
    uint8_t own[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    bool present = false, foreign = false;
    signer_why(why, NULL);
    if (!checks || !count || count > ZCL_DEV_PROOF_SIGNER_MAX_CHECKS) {
        signer_why(why, WHY_ARGUMENTS);
        return false;
    }
    for (size_t i = 0; i < count; i++) checks[i].trusted = false;
    if (!legacy_enabled(why) || !zcl_dev_proof_signer_public(own, &present, why))
        return false;
    for (size_t i = 0; i < count; i++) {
        checks[i].trusted = present &&
            zcl_dev_proof_ct_equal(own, checks[i].pubkey, sizeof(own));
        if (!checks[i].trusted) foreign = true;
    }
    struct signer_allow_scan scan = {
        .checks = checks, .count = count, .snapshot = snapshot,
        .after_read = after_read, .context = context
    };
    if (foreign && (!signer_allow_scan(own, present, &scan) || scan.malformed)) {
        for (size_t i = 0; i < count; i++) checks[i].trusted = false;
        signer_why(why, WHY_UNREADABLE);
        LOG_FAIL(SIGNER_DOMAIN, "cannot read or parse signer allowlist");
    }
    return true;
}

bool zcl_dev_proof_signer_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES],
    const uint8_t signature[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES],
    const char **why)
{
    if (signer_overlap(why, sizeof(*why), message, message_len) ||
        signer_overlap(why, sizeof(*why), pubkey, 32) ||
        signer_overlap(why, sizeof(*why), signature, 64))
        return false;
    signer_why(why, NULL);
    if (!signer_range_valid(pubkey, 32) || !signer_range_valid(signature, 64) ||
        !signer_range_valid(message, message_len)) {
        signer_why(why, WHY_ARGUMENTS);
        LOG_FAIL(SIGNER_DOMAIN, "verify needs a message, a key and a signature");
    }
    struct zcl_dev_proof_signer_check check = {0};
    memcpy(check.pubkey, pubkey, sizeof(check.pubkey));
    if (!zcl_dev_proof_signer_recheck(&check, 1, why)) return false;
    if (!check.trusted) {
        char hex[ZCL_DEV_PROOF_SIGNER_PUBKEY_HEX];
        zcl_hex_encode(pubkey, ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES, hex);
        signer_why(why, WHY_UNKNOWN);
        LOG_FAIL(SIGNER_DOMAIN,
                 "signer %s is not this box and is not listed in %s; add "
                 "that line to trust it", hex, SIGNER_ALLOW_LEAF);
    }
    if (!zcl_dev_proof_signer_key_allowed(signature) ||
        !ed25519_verify(signature, message, message_len, pubkey)) {
        signer_why(why, WHY_SIGNATURE);
        return false;
    }
    return true;
}
