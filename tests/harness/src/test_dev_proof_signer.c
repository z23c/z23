/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_dev_proof_signer: adversarial proof that a push-proof receipt carries
 * an identity and that admission trusts it, not a digest anyone with write
 * access could recompute. Each negative is a case a keyless SHA3-256 seal
 * would admit: fields edited with the seal recomputed, a receipt written by
 * another process, or a receipt from another host that could not be
 * attributed or refused by name.
 *
 * Fixtures live under test-tmp/ with XDG_STATE_HOME redirected into it, so
 * the operator's real signing key is never touched. */

#include "test/test_core.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "crypto/ed25519.h"
#include "dev_proof.h"
#include "dev_proof_coverage.h"
#include "dev_proof_observation.h"
#include "dev_proof_remote.h"
#include "dev_proof_observation_lookup.h"
#include "dev_proof_receipt.h"
#include "dev_proof_signer.h"
#include "dev_proof_signer_pq.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "platform/state_root.h"
#include "vcs/vcs_object.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#if !defined(_WIN32)
#include <dirent.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define DPS_LOCAL "1111111111111111111111111111111111111111"
#define DPS_BASE "2222222222222222222222222222222222222222"
/* Repeated verbatim from dev_proof_receipt.c on purpose: a test that asks
 * the subject for its own domain string cannot notice the string changing. */
#define DPS_SIGN_DOMAIN "zcl.dev_proof_receipt.v2"
#define DPS_SIGN_DOMAIN_BYTES (sizeof(DPS_SIGN_DOMAIN) - 1u)
#define DPS_SIGN_MESSAGE_BYTES \
    (DPS_SIGN_DOMAIN_BYTES + ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES)
/* Offset of the u32 format version inside the record: 8 magic bytes. */
#define DPS_VERSION_OFFSET 8u
/* Wire offsets of the v2 record, spelled out from the codec's documented
 * layout (magic, version, two lengths, two reserved bytes, two 32-byte
 * commits, ten roots, four dimensions, timestamps, policy, seal) so that a
 * layout change has to edit this file to keep passing. */
#define DPS_SEAL_DOMAIN "zcl.dev_acceptance_receipt.v1"
#define DPS_SEAL_OFFSET \
    (ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES - ZCL_DEV_PROOF_ROOT_BYTES)
/* Fixed roots begin after magic(8) version(4) lens(4) commit(32) base(32);
 * child_set_root is the tenth and last of them. */
#define DPS_CHILD_SET_OFFSET (80u + 9u * ZCL_DEV_PROOF_ROOT_BYTES)
#define DPS_PUBKEY_OFFSET ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES
#define DPS_SIGNATURE_OFFSET \
    (ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES + ZCL_DEV_PROOF_PUBKEY_BYTES)
/* Processes that sign at once on a virgin box in the create-race case. */
#define DPS_RACE_CHILDREN 6u
/* Virgin boxes the create race is staged on: the race is likely to be lost
 * on some of them, and must leave the same single key on every one. */
#define DPS_RACE_ROUNDS 12u
/* The signer's private staging leaf for a key that is not in place yet. */
#define DPS_STAGING_LEAF ".seed-"
/* Test messages are text; the signer's message parameter is bytes. */
#define DPS_BYTES(text) ((const uint8_t *)(text))

static char g_dps_state[PATH_MAX];
static char g_dps_saved_xdg[PATH_MAX];
static bool g_dps_had_xdg;

/* Point the state-root resolver at this group's own tree. Called per TEST so
 * that a case which wants a virgin box (no key, no allowlist) can have one. */
static void dps_isolate(const char *tag)
{
    char base[PATH_MAX - 64];
    test_make_tmpdir(base, sizeof(base), "dev_proof_signer", tag);
    (void)snprintf(g_dps_state, sizeof(g_dps_state), "%s/state", base);
    if (!g_dps_had_xdg && getenv("XDG_STATE_HOME")) {
        g_dps_had_xdg = true;
        (void)snprintf(g_dps_saved_xdg, sizeof(g_dps_saved_xdg), "%s",
                       getenv("XDG_STATE_HOME"));
    }
    setenv("XDG_STATE_HOME", g_dps_state, 1);
}

static void dps_restore(void)
{
    if (g_dps_had_xdg)
        setenv("XDG_STATE_HOME", g_dps_saved_xdg, 1);
    else
        unsetenv("XDG_STATE_HOME");
}

/* A structurally complete policy-4 receipt: mandatory lint is complete and
 * every fixed root is non-zero, so signature tests reach signer admission. */
static struct zcl_dev_acceptance_receipt_v1 dps_receipt(void)
{
    struct zcl_dev_acceptance_receipt_v1 receipt = {0};
    (void)zcl_dev_proof_oid_decode(DPS_LOCAL, receipt.local_commit,
                                   &receipt.local_commit_len);
    (void)zcl_dev_proof_oid_decode(DPS_BASE, receipt.remote_base,
                                   &receipt.remote_base_len);
    uint8_t *roots[] = {
        receipt.source_root, receipt.source_cas_root, receipt.mutation_root,
        receipt.changed_set_root, receipt.impact_policy_root,
        receipt.compiler_root, receipt.flags_root, receipt.environment_root,
        receipt.build_graph_root, receipt.child_set_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
        memset(roots[i], (int)i + 1, ZCL_DEV_PROOF_ROOT_BYTES);
    struct zcl_dev_proof_dimension *lint =
        &receipt.dimensions[ZCL_DEV_PROOF_LINT];
    memset(lint->receipt_root, 0x31, sizeof(lint->receipt_root));
    lint->selected = 1;
    lint->ran = 1;
    receipt.policy_version = ZCL_DEV_PROOF_POLICY_VERSION;
    receipt.complete = 1;
    receipt.created_unix = 1757030400u;
    receipt.elapsed_ms = 1234u;
    (void)zcl_dev_proof_receipt_child_set_root(&receipt,
                                               receipt.child_set_root);
    return receipt;
}

static bool dps_sealed(struct zcl_dev_acceptance_receipt_v1 *out)
{
    *out = dps_receipt();
    return zcl_dev_proof_receipt_seal(out);
}

static bool dps_validate(const struct zcl_dev_acceptance_receipt_v1 *receipt,
                         char *why, size_t why_len)
{
    return zcl_dev_proof_receipt_validate(receipt, DPS_LOCAL, DPS_BASE, why,
                                          why_len);
}

/* Re-sign an already-serialized record with a caller-supplied key, exactly
 * the way a hostile producer on another box would. */
static void dps_resign(uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES],
                       const uint8_t seed[32])
{
    uint8_t message[DPS_SIGN_MESSAGE_BYTES];
    uint8_t pubkey[32], secret[32], signature[64];
    ed25519_keypair(pubkey, secret, seed);
    memcpy(message, DPS_SIGN_DOMAIN, DPS_SIGN_DOMAIN_BYTES);
    memcpy(message + DPS_SIGN_DOMAIN_BYTES, wire,
           ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES);
    ed25519_sign(signature, message, sizeof(message), seed, pubkey);
    memcpy(wire + ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES, pubkey, sizeof(pubkey));
    memcpy(wire + ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES + sizeof(pubkey),
           signature, sizeof(signature));
}

static bool dps_write(const char *path, const void *data, size_t len,
                      unsigned mode)
{
    FILE *f = fopen(path, "wb");
    bool ok = f && (len == 0 || fwrite(data, 1, len, f) == len);
    if (f) ok = fclose(f) == 0 && ok;
#if !defined(_WIN32)
    if (ok) ok = chmod(path, (mode_t)mode) == 0;
#else
    (void)mode;
#endif
    return ok;
}

static bool dps_allow_path(char *out, size_t cap)
{
    return zcl_dev_proof_signer_paths(NULL, 0, out, cap);
}

static bool dps_key_path(char *out, size_t cap)
{
    return zcl_dev_proof_signer_paths(out, cap, NULL, 0);
}

/* ── 1. round trip ──────────────────────────────────────────────────────── */

static int test_dps_round_trip(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 receipt, parsed;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    uint8_t own[32];
    bool present = false;
    const char *why_token = NULL;
    char why[128];
    TEST("dev proof signer: a receipt this box signed round trips and is "
         "admitted without being listed anywhere") {
        dps_isolate("round_trip");
        ASSERT(dps_sealed(&receipt));
        ASSERT(receipt.has_signature);
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        /* The v1 body is byte-identical to what v1 wrote; only the trailer
         * and the version stamp are new. */
        ASSERT(sizeof(wire) == ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES + 96u);
        ASSERT(wire[DPS_VERSION_OFFSET] == 2u);
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        ASSERT(parsed.has_signature);
        ASSERT(memcmp(parsed.signer_pubkey, receipt.signer_pubkey, 32) == 0);
        ASSERT(memcmp(parsed.signature, receipt.signature, 64) == 0);
        ASSERT(dps_validate(&parsed, why, sizeof(why)));
        ASSERT(why[0] == 0);
        /* Own key is trusted with no allowlist on disk at all. */
        struct zcl_dev_proof_allowlist_state state;
        ASSERT(zcl_dev_proof_signer_allowlist_state(&state, &why_token));
        ASSERT(!state.present);
        ASSERT(state.trusted == 0 && state.malformed == 0);
        ASSERT(!state.self_listed);
        ASSERT(zcl_dev_proof_signer_public(own, &present, &why_token));
        ASSERT(present);
        ASSERT(memcmp(own, receipt.signer_pubkey, 32) == 0);
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

/* ── 2. one flipped byte ────────────────────────────────────────────────── */

static int test_dps_flipped_byte(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 receipt, parsed;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    char why[128];
    /* One byte in each field an editor could rewrite: a root, a dimension
     * count, the timestamp, the completeness flag, and the stored seal. */
    static const size_t offsets[] = {80u, 300u, 560u, 620u, 640u};
    TEST("dev proof signer: any edited byte in a signed record is refused "
         "as signature_invalid, recomputed seal or not") {
        dps_isolate("flipped_byte");
        ASSERT(dps_sealed(&receipt));
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
            ASSERT(offsets[i] < ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES);
            wire[offsets[i]] ^= 1u;
            ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
            ASSERT(!dps_validate(&parsed, why, sizeof(why)));
            ASSERT(strcmp(why, "signature_invalid") == 0);
        }
        /* And a flipped signature byte is the same verdict. */
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        wire[ZCL_DEV_PROOF_WIRE_BYTES - 1u] ^= 1u;
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        ASSERT(!dps_validate(&parsed, why, sizeof(why)));
        ASSERT(strcmp(why, "signature_invalid") == 0);
        /* An edit to the commit identity is named as the mismatch it is,
         * because that check is more useful to the operator than "forged". */
        parsed = receipt;
        parsed.local_commit[0] ^= 1u;
        ASSERT(!dps_validate(&parsed, why, sizeof(why)));
        ASSERT(strcmp(why, "receipt_commit_or_base_mismatch") == 0);
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

/* ── 3. an unsigned (v1) record ─────────────────────────────────────────── */

static int test_dps_unsigned_record(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 receipt, parsed;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    char why[128];
    TEST("dev proof signer: the v1 record every cache still holds is parsed "
         "and refused as receipt_unsigned") {
        dps_isolate("unsigned_record");
        ASSERT(dps_sealed(&receipt));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        /* Exactly what a pre-change cache file is: the same 664 bytes with
         * the version stamped 1 and no trailer. */
        wire[DPS_VERSION_OFFSET] = 1u;
        ASSERT(zcl_dev_proof_receipt_parse(
            wire, ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES, &parsed));
        ASSERT(!parsed.has_signature);
        ASSERT(!dps_validate(&parsed, why, sizeof(why)));
        ASSERT(strcmp(why, "receipt_unsigned") == 0);
        /* An unsigned receipt cannot even be written back out, so nothing
         * downstream can re-publish one by accident. */
        ASSERT(!zcl_dev_proof_receipt_serialize(&parsed, wire));
        /* A v1 body wearing the v2 length, or the reverse, is not a record. */
        ASSERT(!zcl_dev_proof_receipt_parse(
            wire, ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES - 1u, &parsed));
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

/* ── 4 & 5. unknown signer, then the same key trusted ───────────────────── */

static int test_dps_allowlist(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 receipt, parsed;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    uint8_t seed[32], pubkey[32], secret[32];
    char allow[PATH_MAX], line[160], hex[65], why[128];
    const char *why_token = NULL;
    TEST("dev proof signer: another box's receipt is signer_unknown until "
         "its key is in signers.allow, then it is admitted") {
        dps_isolate("allowlist");
        memset(seed, 0xA5, sizeof(seed));
        ed25519_keypair(pubkey, secret, seed);
        zcl_hex_encode(pubkey, sizeof(pubkey), hex);
        ASSERT(dps_sealed(&receipt));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        dps_resign(wire, seed);
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        ASSERT(memcmp(parsed.signer_pubkey, pubkey, sizeof(pubkey)) == 0);
        ASSERT(!dps_validate(&parsed, why, sizeof(why)));
        ASSERT(strcmp(why, "signer_unknown") == 0);

        ASSERT(dps_allow_path(allow, sizeof(allow)));
        /* The full physical record, including bytes after NUL, decides trust. */
        for (unsigned lf = 0; lf < 2; lf++) {
            int bad_len = snprintf(line, sizeof(line), "%s%cgarbage%s",
                                   hex, 0, lf ? "\n" : "");
            ASSERT(bad_len > 0 && (size_t)bad_len < sizeof(line));
            ASSERT(dps_write(allow, line, (size_t)bad_len, 0600));
            ASSERT(!dps_validate(&parsed, why, sizeof(why)));
            ASSERT_STR_EQ(why, ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE);
            struct zcl_dev_proof_allowlist_state bad;
            ASSERT(zcl_dev_proof_signer_allowlist_state(&bad, &why_token));
            ASSERT(bad.present && bad.trusted == 0 && bad.malformed == 1);
            ASSERT(!bad.self_listed);
        }
        /* Diagnostics count valid records, but a broken record invalidates
         * the whole list for admission. */
        int n = snprintf(line, sizeof(line),
                         "# boxes that may push here\n"
                         "\n"
                         "   not-a-key\n"
                         "%s", hex);
        ASSERT(n > 0 && (size_t)n < sizeof(line));
        ASSERT(dps_write(allow, line, (size_t)n, 0600));
        ASSERT(!dps_validate(&parsed, why, sizeof(why)));
        ASSERT_STR_EQ(why, ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE);

        struct zcl_dev_proof_allowlist_state state;
        ASSERT(zcl_dev_proof_signer_allowlist_state(&state, &why_token));
        ASSERT(state.present);
        ASSERT(state.trusted == 1);
        ASSERT(state.malformed == 1);
        ASSERT(!state.self_listed);
        n = snprintf(line, sizeof(line), "# trusted boxes\n\n%s", hex);
        ASSERT(n > 0 && (size_t)n < sizeof(line));
        ASSERT(dps_write(allow, line, (size_t)n, 0600));
        ASSERT(dps_validate(&parsed, why, sizeof(why)));

        /* Trust is per key, not per file: a different foreign key is still
         * unknown while that file is on disk. */
        memset(seed, 0x5A, sizeof(seed));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        dps_resign(wire, seed);
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        ASSERT(!dps_validate(&parsed, why, sizeof(why)));
        ASSERT(strcmp(why, "signer_unknown") == 0);
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

/* Host roots equal to dps_receipt()'s compiler/flags/environment/build_graph
 * fill bytes (indices 5..8 plus one). */
static void dps_host_roots(uint8_t r[4][ZCL_DEV_PROOF_ROOT_BYTES])
{
    for (int i = 0; i < 4; i++) memset(r[i], 6 + i, ZCL_DEV_PROOF_ROOT_BYTES);
}

static bool dps_revoke_capture(void *ctx, uint8_t roots[4][32], char *why, size_t cap)
{
    (void)why; (void)cap;
    dps_host_roots(roots);
    return dps_write(ctx, "", 0, 0600);
}

static bool dps_toolchain(const struct zcl_dev_acceptance_receipt_v1 *r,
                          uint8_t h[4][ZCL_DEV_PROOF_ROOT_BYTES], char *why,
                          size_t cap)
{
    return zcl_dev_proof_receipt_toolchain_check(r, h[0], h[1], h[2], h[3],
                                                 why, cap);
}

/* S572 focused helpers: also runnable in a standalone sanitizer fixture. */
static bool dps_unterminated_capture(void *ctx, uint8_t roots[4][32],
                                      char *why, size_t cap)
{
    (void)ctx;
    (void)roots;
    memset(why, 'x', cap);
    return false;
}

static bool dps_capture_bounds(const struct zcl_dev_acceptance_receipt_v1 *r)
{
    char why[160], tiny[2] = {'a', 'b'};
    const char prefix[] = "remote_toolchain_unverifiable:";
    if (zcl_dev_proof_receipt_admit(r, DPS_LOCAL, DPS_BASE,
            dps_unterminated_capture, NULL, why, sizeof(why))) return false;
    if (strlen(why) != sizeof(prefix) - 1u + 96u ||
        memcmp(why, prefix, sizeof(prefix) - 1u) != 0) return false;
    for (size_t i = sizeof(prefix) - 1u; i < strlen(why); i++)
        if (why[i] != 'x') return false;
    if (zcl_dev_proof_receipt_admit(r, DPS_LOCAL, DPS_BASE,
            dps_unterminated_capture, NULL, tiny, 1u)) return false;
    if (tiny[0] != 0 || tiny[1] != 'b') return false;
    return !zcl_dev_proof_receipt_admit(r, DPS_LOCAL, DPS_BASE,
            dps_unterminated_capture, NULL, NULL, 0);
}

static bool dps_path_alias_bounds(void)
{
    char paths[256], before[256];
    memset(paths, 'q', sizeof(paths));
    memcpy(before, paths, sizeof(paths));
    if (zcl_dev_proof_signer_paths(paths, 128, paths, 128) ||
        zcl_dev_proof_signer_paths(paths, 128, paths + 64, 128) ||
        zcl_dev_proof_signer_paths(paths + 64, 128, paths, 128)) return false;
    return memcmp(paths, before, sizeof(paths)) == 0;
}
/* End S572 focused helpers. */

static int test_dps_remote_toolchain(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 local, foreign;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    uint8_t seed[32], host[4][ZCL_DEV_PROOF_ROOT_BYTES];
    uint8_t pubkey[32], secret[32];
    char allow[PATH_MAX], hex[66], why[128];
    TEST("dev proof signer: a foreign allowed signer is admitted only on "
         "this box's toolchain roots; the local signer is unchanged") {
        dps_isolate("remote_toolchain");
        dps_host_roots(host);
        ASSERT(dps_sealed(&local));
        ASSERT(zcl_dev_proof_receipt_serialize(&local, wire));
        memset(seed, 0xA5, sizeof(seed));
        dps_resign(wire, seed);
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &foreign));
        ed25519_keypair(pubkey, secret, seed);
        zcl_hex_encode(pubkey, sizeof(pubkey), hex);
        hex[64] = '\n';
        ASSERT(dps_allow_path(allow, sizeof(allow)));
        ASSERT(dps_write(allow, hex, 65, 0600));
        ASSERT(dps_validate(&foreign, why, sizeof(why)));
        ASSERT(!zcl_dev_proof_receipt_signer_is_local(&foreign));
        ASSERT(zcl_dev_proof_receipt_signer_is_local(&local));
        ASSERT(dps_capture_bounds(&foreign));
        ASSERT(!zcl_dev_proof_receipt_admit(&foreign, DPS_LOCAL, DPS_BASE,
            dps_revoke_capture, allow, why, sizeof(why)));
        ASSERT(strcmp(why, "signer_unknown") == 0);
        ASSERT(dps_write(allow, hex, 65, 0600));
        ASSERT(dps_path_alias_bounds());
        /* (a) matching roots */
        ASSERT(dps_toolchain(&foreign, host, why, sizeof(why)));
        /* (b) each differing root is refused and named */
        static const char *const names[4] = {
            "compiler_root", "flags_root", "environment_root",
            "build_graph_root"};
        for (int i = 0; i < 4; i++) {
            uint8_t other[4][ZCL_DEV_PROOF_ROOT_BYTES];
            dps_host_roots(other);
            other[i][0] ^= 1u;
            char want[96];
            (void)snprintf(want, sizeof(want), "%s:%s",
                           ZCL_DEV_PROOF_WHY_REMOTE_TOOLCHAIN_MISMATCH,
                           names[i]);
            ASSERT(!dps_toolchain(&foreign, other, why, sizeof(why)));
            ASSERT(strcmp(why, want) == 0);
            /* (c) the same differing root never matters for our own key */
            ASSERT(dps_toolchain(&local, other, why, sizeof(why)));
            ASSERT(why[0] == 0);
        }
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static bool dps_receipt_drop(const char *root,
                             const struct zcl_dev_acceptance_receipt_v1 *r,
                             const uint8_t *foreign_seed)
{
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    char dir[PATH_MAX], path[PATH_MAX];
    const char *parts[] = {".cache", "zcl-dev-proof", "receipts"};
    (void)snprintf(dir, sizeof(dir), "%s", root);
    for (int i = 0; i < 3; i++) {
        size_t n = strlen(dir);
        (void)snprintf(dir + n, sizeof(dir) - n, "/%s", parts[i]);
        if (mkdir(dir, 0700) != 0 && access(dir, F_OK) != 0) return false;
    }
    (void)snprintf(path, sizeof(path), "%s/%s-%s.receipt", dir, DPS_LOCAL,
                   DPS_BASE);
    if (!zcl_dev_proof_receipt_serialize(r, wire)) return false;
    if (foreign_seed) dps_resign(wire, foreign_seed);
    return dps_write(path, wire, sizeof(wire), 0600);
}

static bool dps_capture_replay(void *ctx, uint8_t roots[4][32], char *why, size_t cap)
{
    (void)why; (void)cap;
    dps_host_roots(roots);
    if (ctx) roots[0][0] ^= 1;
    return true;
}

static bool dps_manifest(const char *store, const char *log, const char *path,
    const struct zcl_dev_acceptance_receipt_v1 *r, const uint8_t key[32])
{
    struct zcl_dev_coverage_binding binding = {.policy_version = ZCL_DEV_PROOF_POLICY_VERSION};
    uint8_t root[32], envelope[ZCL_DEV_COVERAGE_WIRE_BYTES], *blob = NULL;
    char kh[65], rh[65], line[320], why[128];
    size_t size = 0;
    if (!zcl_dev_proof_oid_decode(DPS_LOCAL, binding.local_commit, &binding.local_commit_len) ||
        !zcl_dev_proof_oid_decode(DPS_BASE, binding.remote_base, &binding.remote_base_len) ||
        !zcl_dev_observation_record(store, key, "test_alpha", ZCL_DEV_VERDICT_LEAF_PASS,
                                    1, root, why, sizeof(why))) return false;
    memcpy(binding.child_set_root, r->child_set_root, 32);
    memset(binding.impact_policy_root, 5, 32);
    zcl_hex_encode(key, 32, kh);
    zcl_hex_encode(root, 32, rh);
    int n = snprintf(line, sizeof(line), "OBSERVATION group=test_alpha verdict=PASS "
                     "key=%s root=%s source=independent_execution\n", kh, rh);
    if (n <= 0 || n >= (int)sizeof(line) || !dps_write(log, line, (size_t)n, 0600) ||
        !zcl_dev_coverage_manifest_derive(store, log, &binding, 1, envelope,
                                          &blob, &size, why, sizeof(why))) return false;
    FILE *f = fopen(path, "wb");
    bool ok = f && fwrite(envelope, 1, sizeof(envelope), f) == sizeof(envelope) &&
              fwrite(blob, 1, size, f) == size;
    if (f) ok = fclose(f) == 0 && ok;
    free(blob);
    return ok && chmod(path, 0600) == 0;
}

static bool dps_flip_file(const char *path, long offset)
{
    FILE *f = fopen(path, "r+b");
    if (!f) return false;
    int c = fseek(f, offset, SEEK_SET) == 0 ? fgetc(f) : EOF;
    bool ok = c != EOF && fseek(f, offset, SEEK_SET) == 0 && fputc(c ^ 1, f) != EOF;
    return fclose(f) == 0 && ok;
}

static int test_dps_replay(void)
{
    int failures = 0;
    TEST("proof replay requires receiver groups, exact inputs, trusted signatures and no conflict") {
        dps_isolate("replay");
        char root[PATH_MAX], dir[PATH_MAX], store[PATH_MAX], log[PATH_MAX], path[PATH_MAX], why[160];
        test_make_tmpdir(root, sizeof(root), "dev_proof_signer", "replay");
        struct zcl_dev_acceptance_receipt_v1 r = dps_receipt(), out = {0};
        struct zcl_dev_proof_dimension *test = &r.dimensions[ZCL_DEV_PROOF_TEST];
        test->ran = test->selected = 1;
        memset(test->receipt_root, 0x37, 32);
        ASSERT(zcl_dev_proof_receipt_child_set_root(&r, r.child_set_root));
        ASSERT(zcl_dev_proof_receipt_seal(&r));
        ASSERT(dps_receipt_drop(root, &r, NULL));
        struct zcl_dev_proof_remote_expectation expected = {
            .local_commit = DPS_LOCAL, .remote_base = DPS_BASE
        };
        memset(expected.source_root, 1, 32);
        memset(expected.source_cas_root, 2, 32);
        memset(expected.changed_set_root, 4, 32);
        memset(expected.impact_policy_root, 5, 32);
        memcpy(expected.signer_pubkey, r.signer_pubkey, 32);
        struct zcl_dev_observation_domain domain = {.domain_root = {1}};
        memcpy(domain.producer_pubkey, r.signer_pubkey, 32);
        struct zcl_dev_coverage_log_row rows[2] = {
            {.group = "test_alpha", .group_len = 10, .key = {42}},
            {.group = "test_gamma", .group_len = 10, .key = {43}}
        };
        struct zcl_dev_proof_replay_policy policy = {
            .expected = &expected, .required = rows, .required_count = 1,
            .domains = &domain, .domain_count = 1, .required_independent_domains = 1,
            .max_age_seconds = 3600
        };
        ASSERT(snprintf(dir, sizeof(dir), "%s/.cache/zcl-dev-proof/coverage", root) < PATH_MAX);
        ASSERT(mkdir(dir, 0700) == 0);
        ASSERT(snprintf(path, sizeof(path), "%s/%s-%s.coverage", dir, DPS_LOCAL, DPS_BASE) < PATH_MAX);
        ASSERT(snprintf(log, sizeof(log), "%s/test.log", root) < PATH_MAX);
        ASSERT(snprintf(store, sizeof(store), "%s/.cache/zcl-dev-proof/observations.%s-%s",
                        root, DPS_LOCAL, DPS_BASE) < PATH_MAX);
#define DPS_REPLAY(context) zcl_dev_proof_replay_required(root, &policy, dps_capture_replay, \
                                                          context, &out, why, sizeof(why))
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(!strcmp(why, "coverage_missing"));
        ASSERT(mkdir(store, 0700) == 0);
        ASSERT(dps_manifest(store, log, path, &r, rows[0].key));
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT_STR_EQ(why, "coverage_binding_missing");
        r.coverage_required = true;
        ASSERT(zcl_dev_proof_receipt_seal(&r));
        ASSERT(dps_receipt_drop(root, &r, NULL));
        ASSERT(DPS_REPLAY(NULL));
        ASSERT(out.has_signature && out.coverage_required);
        /* A foreign receipt can use independently recorded local evidence
         * only while its assigned producer remains trusted. */
        uint8_t seed[32] = {17}, wire[ZCL_DEV_PROOF_WIRE_BYTES];
        char allow[PATH_MAX], producer[65];
        ASSERT(zcl_dev_proof_receipt_serialize(&r, wire));
        dps_resign(wire, seed);
        memcpy(expected.signer_pubkey, wire + DPS_PUBKEY_OFFSET, 32);
        ASSERT(dps_receipt_drop(root, &r, seed));
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT_STR_EQ(why, "signer_unknown");
        ASSERT(dps_allow_path(allow, sizeof(allow)));
        zcl_hex_encode(expected.signer_pubkey, 32, producer);
        ASSERT(dps_write(allow, producer, 64, 0600));
        ASSERT(DPS_REPLAY(NULL));
        ASSERT(!zcl_dev_proof_replay_required(root, &policy, dps_revoke_capture,
                                              allow, &out, why, sizeof(why)));
        ASSERT_STR_EQ(why, "signer_unknown");
        memcpy(expected.signer_pubkey, r.signer_pubkey, 32);
        ASSERT(dps_receipt_drop(root, &r, NULL));
        out = (struct zcl_dev_acceptance_receipt_v1){0};
        struct zcl_dev_proof_status st;
        ASSERT(zcl_dev_proof_status_read(root, DPS_LOCAL, DPS_BASE, &st));
        ASSERT(st.state != ZCL_DEV_PROOF_STATE_PASSED &&
               !strcmp(st.detail, "coverage_receiver_policy_required"));
        policy.required = rows + 1;
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(strstr(why, "coverage_group_unexpected"));
        policy.required = rows;
        policy.required_count = 2;
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(strstr(why, "coverage_group_missing"));
        rows[1] = rows[0];
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(!strcmp(why, "coverage_group_duplicate"));
        policy.required_count = 1;
        rows[0].key[0] ^= 1;
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(strstr(why, "coverage_key_mismatch"));
        rows[0].key[0] ^= 1;
        domain.producer_pubkey[0] ^= 1;
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(!strcmp(why, "coverage_observation_refused"));
        domain.producer_pubkey[0] ^= 1;
        expected.impact_policy_root[0] ^= 1;
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(!strcmp(why, "remote_impact_policy_root_mismatch"));
        expected.impact_policy_root[0] ^= 1;
        ASSERT(!DPS_REPLAY(&policy));
        ASSERT(!strcmp(why, "remote_toolchain_mismatch:compiler_root"));
        ASSERT(dps_flip_file(path, ZCL_DEV_COVERAGE_WIRE_BYTES - 1));
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(!strcmp(why, "signature_invalid"));
        ASSERT(dps_flip_file(path, ZCL_DEV_COVERAGE_WIRE_BYTES - 1));
        ASSERT(dps_flip_file(path, ZCL_DEV_COVERAGE_WIRE_BYTES));
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(!strcmp(why, "coverage_blob_invalid"));
        ASSERT(dps_flip_file(path, ZCL_DEV_COVERAGE_WIRE_BYTES));
        r.compiler_root[0] ^= 1;
        ASSERT(dps_receipt_drop(root, &r, NULL));
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(!strcmp(why, "signature_invalid"));
        r.compiler_root[0] ^= 1;
        ASSERT(dps_receipt_drop(root, &r, NULL));
        ASSERT(!out.has_signature && DPS_REPLAY(NULL));
        uint8_t fail[32];
        ASSERT(zcl_dev_observation_record(store, rows[0].key, rows[0].group,
            ZCL_DEV_VERDICT_LEAF_FAIL, 2, fail, why, sizeof(why)));
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(strstr(why, "proof_observation_conflict"));
        char hex[65], object[PATH_MAX];
        zcl_hex_encode(fail, 32, hex);
        ASSERT(snprintf(object, sizeof(object), "%s/.zvcs/objects/%.2s/%s",
                        store, hex, hex + 2) < PATH_MAX);
        ASSERT(chmod(object, 0600) == 0 && dps_flip_file(object, 0));
        ASSERT(!DPS_REPLAY(NULL));
        ASSERT(!strcmp(why, "coverage_store_incomplete"));
        ASSERT(unlink(path) == 0);
        ASSERT(zcl_dev_proof_status_read(root, DPS_LOCAL, DPS_BASE, &st));
        ASSERT(st.state != ZCL_DEV_PROOF_STATE_PASSED && !strcmp(st.detail, "coverage_missing"));
        ASSERT(test_rm_rf_recursive(store) == 0);
        struct stat absent;
        ASSERT(lstat(store, &absent) != 0 && errno == ENOENT);
        ASSERT(lstat(path, &absent) != 0 && errno == ENOENT);
        out = (struct zcl_dev_acceptance_receipt_v1){0};
        ASSERT(!zcl_dev_proof_receipt_admit(&r, DPS_LOCAL, DPS_BASE, NULL, NULL, why, sizeof(why)));
        ASSERT_STR_EQ(why, "coverage_receiver_policy_required");
        ASSERT(!DPS_REPLAY(NULL) && !out.has_signature);
        ASSERT_STR_EQ(why, "coverage_missing");
        ASSERT(zcl_dev_proof_status_read(root, DPS_LOCAL, DPS_BASE, &st));
        ASSERT(st.state != ZCL_DEV_PROOF_STATE_PASSED && !strcmp(st.detail, "coverage_missing"));
        int fd = -1;
        uint8_t digest[32];
        ASSERT(!zcl_dev_proof_open_reused_executable(root, DPS_LOCAL, DPS_BASE, log,
                                                     &fd, digest, why, sizeof(why)));
        ASSERT(fd == -1 && !strcmp(why, "coverage_missing"));
        r.coverage_required = false;
        ASSERT(dps_receipt_drop(root, &r, NULL));
        ASSERT(zcl_dev_proof_status_read(root, DPS_LOCAL, DPS_BASE, &st));
        ASSERT(st.state != ZCL_DEV_PROOF_STATE_PASSED && !strcmp(st.detail, "signature_invalid"));
#undef DPS_REPLAY
        PASS();
    } _test_next:;
    dps_restore();
    return failures;
}

/* The wiring, not the pure compare: status_read -> receipt_load -> admit. */
static int test_dps_remote_toolchain_wiring(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 r;
    struct zcl_dev_proof_status st = {0};
    uint8_t seed[32], pubkey[32], secret[32];
    char allow[PATH_MAX], hex[66], root[PATH_MAX];
    TEST("dev proof signer: status read refuses an allow-listed foreign "
         "receipt whose host toolchain cannot be captured") {
        dps_isolate("remote_wiring");
        test_make_tmpdir(root, sizeof(root), "dev_proof_signer", "wiring");
        ASSERT(dps_sealed(&r));
        /* Own key: admitted with no capture at all (restart.env is absent). */
        ASSERT(dps_receipt_drop(root, &r, NULL));
        ASSERT(zcl_dev_proof_status_read(root, DPS_LOCAL, DPS_BASE, &st));
        ASSERT(st.state == ZCL_DEV_PROOF_STATE_PASSED);
        /* Foreign key, trusted by signers.allow: the host identity cannot be
         * captured here, so it must be refused, not admitted. */
        memset(seed, 0xA5, sizeof(seed));
        ed25519_keypair(pubkey, secret, seed);
        zcl_hex_encode(pubkey, sizeof(pubkey), hex);
        hex[64] = '\n';
        ASSERT(dps_allow_path(allow, sizeof(allow)));
        ASSERT(dps_write(allow, hex, 65, 0600));
        ASSERT(dps_receipt_drop(root, &r, seed));
        memset(&st, 0, sizeof(st));
        (void)zcl_dev_proof_status_read(root, DPS_LOCAL, DPS_BASE, &st);
        ASSERT(st.state != ZCL_DEV_PROOF_STATE_PASSED);
        ASSERT(strstr(st.detail, "remote_toolchain_unverifiable:") != NULL);
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}
#endif

/* ── 6. an unreadable key ───────────────────────────────────────────────── */

static int test_dps_key_unreadable(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 receipt;
    uint8_t junk[31] = {0};
    char key[PATH_MAX], why[128];
    TEST("dev proof signer: a key file that is not a private 32-byte seed "
         "fails sealing by name instead of producing an unsigned receipt") {
        dps_isolate("key_unreadable");
        ASSERT(dps_key_path(key, sizeof(key)));
        ASSERT(dps_write(key, junk, sizeof(junk), 0600));
        receipt = dps_receipt();
        ASSERT(!zcl_dev_proof_receipt_seal(&receipt));
        ASSERT(!receipt.has_signature);
        /* And the refusal is visible to a verifier too. */
        uint8_t pubkey[32], signature[64];
        const char *why_token = NULL;
        ASSERT(!zcl_dev_proof_signer_sign((const uint8_t *)"x", 1u, pubkey,
                                          signature, &why_token));
        ASSERT(why_token && strcmp(why_token, "signer_key_unreadable") == 0);
        bool present = true;
        why_token = NULL;
        ASSERT(!zcl_dev_proof_signer_public(pubkey, &present, &why_token));
        ASSERT(why_token && strcmp(why_token, "signer_key_unreadable") == 0);
        why_token = NULL;
        ASSERT(!zcl_dev_proof_signer_verify((const uint8_t *)"x", 1u, pubkey,
                                            signature, &why_token));
        ASSERT(why_token && strcmp(why_token, "signer_key_unreadable") == 0);
        (void)why;
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

/* ── 6a. what a key file may be ─────────────────────────────────────────── */

static bool dps_all_zero(const uint8_t *bytes, size_t len)
{
    uint8_t any = 0;
    for (size_t i = 0; i < len; i++) any |= bytes[i];
    return any == 0;
}

/* A refused parse leaves nothing behind: 0xA5 in every byte of the caller's
 * record first, whatever field the refusal reached, all zero afterwards. */
static bool dps_parse_refused(const uint8_t *wire, size_t len)
{
    struct zcl_dev_acceptance_receipt_v1 parsed;
    memset(&parsed, 0xA5, sizeof(parsed));
    return !zcl_dev_proof_receipt_parse(wire, len, &parsed) &&
           dps_all_zero((const uint8_t *)&parsed, sizeof(parsed));
}

/* The one verdict an unusable key file must produce from all three doors,
 * with nothing left behind in the outputs. */
static bool dps_key_refused(const char *message)
{
    const uint8_t *bytes = (const uint8_t *)message;
    size_t len = strlen(message);
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t signature[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES];
    bool present = true;
    const char *why = NULL;
    memset(pubkey, 0xA5, sizeof(pubkey));
    memset(signature, 0xA5, sizeof(signature));
    bool refused =
        !zcl_dev_proof_signer_sign(bytes, len, pubkey, signature, &why) &&
        why && strcmp(why, "signer_key_unreadable") == 0;
    refused = refused &&
              !zcl_dev_proof_signer_public(pubkey, &present, &why) &&
              !present && why && strcmp(why, "signer_key_unreadable") == 0;
    refused = refused &&
              !zcl_dev_proof_signer_verify(bytes, len, pubkey, signature,
                                           &why) &&
              why && strcmp(why, "signer_key_unreadable") == 0;
    return refused && dps_all_zero(pubkey, sizeof(pubkey)) &&
           dps_all_zero(signature, sizeof(signature));
}

struct dps_seed_copy {
    uint8_t seed[32];
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    bool seen;
};

static bool dps_keep_seed(const uint8_t seed[32], const uint8_t pubkey[32],
                          void *ctx)
{
    struct dps_seed_copy *copy = ctx;
    memcpy(copy->seed, seed, sizeof(copy->seed));
    memcpy(copy->pubkey, pubkey, sizeof(copy->pubkey));
    copy->seen = true;
    return true;
}

/* This box's exact seed and public key, through the lending API. The copy
 * belongs to the test, which cleanses it when done. */
static bool dps_own_seed(struct dps_seed_copy *copy)
{
    const char *why = NULL;
    copy->seen = false;
    return zcl_dev_proof_signer_lend_seed(dps_keep_seed, copy, &why) &&
           copy->seen;
}

/* Exactly `size` bytes, and not one more. */
static bool dps_file_equals(const char *path, const void *bytes, size_t size)
{
    uint8_t seen[192];
    if (size + 1u > sizeof(seen)) return false;
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t got = fread(seen, 1, size + 1u, file);
    bool same = got == size && memcmp(seen, bytes, size) == 0;
    if (fclose(file) != 0) same = false;
    return same;
}

#if !defined(_WIN32)
/* Entries in `dir` other than "." and ".."; -1 when it cannot be listed. */
static int dps_dir_entries(const char *dir)
{
    DIR *handle = opendir(dir);
    if (!handle) return -1;
    int count = 0;
    for (struct dirent *entry; (entry = readdir(handle)) != NULL;)
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
            count++;
    (void)closedir(handle);
    return count;
}

/* The private signer directory that holds the key. */
static bool dps_key_dir(char *dir, size_t cap)
{
    char key[PATH_MAX];
    if (!dps_key_path(key, sizeof(key))) return false;
    char *slash = strrchr(key, '/');
    size_t n = slash ? (size_t)(slash - key) : 0;
    if (!slash || n >= cap) return false;
    memcpy(dir, key, n);
    dir[n] = 0;
    return true;
}

/* A regular file of exactly `size` bytes with exactly `mode` permission bits. */
static bool dps_file_is(const char *path, size_t size, unsigned mode)
{
    struct stat info;
    return stat(path, &info) == 0 && S_ISREG(info.st_mode) &&
           (size_t)info.st_size == size && (info.st_mode & 07777u) == mode;
}

/* The create race starts for every child at one instant: shared memory each
 * child reports in on and then spins at until all of them have. */
struct dps_gate {
    atomic_uint arrived;
    atomic_bool release;
};

/* `count` children sign `message` at once and hand back their public key. */
static bool dps_race_spawn(const char *message, int fd, struct dps_gate *gate,
                           unsigned count)
{
    const uint8_t *bytes = (const uint8_t *)message;
    size_t len = strlen(message);
    for (unsigned i = 0; i < count; i++) {
        pid_t child = fork();
        if (child < 0) return false;
        if (child > 0) continue;
        uint8_t own[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
        uint8_t signature[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES];
        const char *why = NULL;
        atomic_fetch_add_explicit(&gate->arrived, 1u, memory_order_release);
        while (!atomic_load_explicit(&gate->release, memory_order_acquire)) {
        }
        bool ok = zcl_dev_proof_signer_sign(bytes, len, own, signature, &why);
        if (write(fd, own, sizeof(own)) != (ssize_t)sizeof(own)) ok = false;
        _exit(ok ? 0 : 1);
    }
    return true;
}

/* True when every child exited 0 and all reported one and the same key.
 * `pubkey` names ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES of caller storage. */
static bool dps_race_collect(int fd, unsigned count, uint8_t *pubkey)
{
    bool ok = true, reaped = true;
    for (unsigned i = 0; i < count; i++) {
        uint8_t seen[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES] = {0};
        int status = 0;
        bool got = read(fd, seen, sizeof(seen)) == (ssize_t)sizeof(seen);
        if (i == 0) memcpy(pubkey, seen, sizeof(seen));
        ok = ok && got && memcmp(seen, pubkey, sizeof(seen)) == 0;
        reaped = wait(&status) >= 0 && WIFEXITED(status) &&
                 WEXITSTATUS(status) == 0 && reaped;
    }
    return ok && reaped;
}

static bool dps_race_first_sign(const char *message, uint8_t *pubkey,
                                unsigned count)
{
    int channel[2];
    struct dps_gate *gate =
        mmap(NULL, sizeof(*gate), PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (gate == MAP_FAILED) return false;
    if (pipe(channel) != 0) {
        (void)munmap(gate, sizeof(*gate));
        return false;
    }
    bool spawned = dps_race_spawn(message, channel[1], gate, count);
    /* Nothing moves until every child is waiting. */
    while (spawned && atomic_load(&gate->arrived) < count) {
    }
    atomic_store(&gate->release, true);
    (void)munmap(gate, sizeof(*gate));
    (void)close(channel[1]);
    bool ok = spawned && dps_race_collect(channel[0], count, pubkey);
    (void)close(channel[0]);
    return ok;
}

/* Staging files left in `dir`, by their leaf: a create race that was lost
 * must remove its own, holding a seed no key will ever use. */
static int dps_staging_entries(const char *dir)
{
    DIR *handle = opendir(dir);
    if (!handle) return -1;
    int count = 0;
    for (struct dirent *entry; (entry = readdir(handle)) != NULL;)
        count += strncmp(entry->d_name, DPS_STAGING_LEAF,
                         sizeof(DPS_STAGING_LEAF) - 1u) == 0;
    (void)closedir(handle);
    return count;
}

static int test_dps_key_symlink(void)
{
    int failures = 0;
    char key[PATH_MAX], target[PATH_MAX], dir[PATH_MAX];
    uint8_t own[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t fresh[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t signature[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES];
    struct stat info;
    const char *why = NULL;
    TEST("dev proof signer: a symlink where the signing key belongs is "
         "refused by name from every door, never followed and never replaced") {
        dps_isolate("key_symlink");
        /* A real key first, so the link has a genuine seed to tempt a reader
         * that follows it. */
        ASSERT(zcl_dev_proof_signer_sign(DPS_BYTES("link"), 4u,own, signature, &why));
        ASSERT(dps_key_path(key, sizeof(key)));
        ASSERT(dps_key_dir(dir, sizeof(dir)));
        int n = snprintf(target, sizeof(target), "%s.real", key);
        ASSERT(n > 0 && (size_t)n < sizeof(target));
        ASSERT(rename(key, target) == 0);
        ASSERT(symlink(target, key) == 0);
        ASSERT(dps_key_refused("link"));
        ASSERT(lstat(key, &info) == 0);
        ASSERT(S_ISLNK(info.st_mode));
        /* The real key behind the link is untouched. */
        ASSERT(dps_file_is(target, 32u, 0600u));
        ASSERT(dps_dir_entries(dir) == 2);
        /* A dangling link is the same refusal, and is not replaced. */
        ASSERT(unlink(target) == 0);
        ASSERT(dps_key_refused("link"));
        ASSERT(lstat(key, &info) == 0);
        ASSERT(S_ISLNK(info.st_mode));
        ASSERT(dps_dir_entries(dir) == 1);
        /* Removing the link restores a virgin box: the next sign creates a
         * fresh key that verifies. */
        ASSERT(unlink(key) == 0);
        ASSERT(zcl_dev_proof_signer_sign(DPS_BYTES("link"), 4u,fresh, signature, &why));
        ASSERT(memcmp(fresh, own, sizeof(fresh)) != 0);
        ASSERT(dps_file_is(key, 32u, 0600u));
        ASSERT(dps_dir_entries(dir) == 1);
        ASSERT(zcl_dev_proof_signer_verify(DPS_BYTES("link"), 4u, fresh, signature, &why));
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

static int test_dps_key_shape(void)
{
    int failures = 0;
    char key[PATH_MAX], dir[PATH_MAX];
    uint8_t seed[32], junk[4096];
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t signature[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES];
    const char *why = NULL;
    /* Every length but the exact seed, then a well-formed seed carrying
     * the wrong permission bits: readable or writable by anyone else, or
     * executable at all. */
    static const size_t sizes[] = {0u, 1u, 16u, 31u, 33u, 64u, 4096u};
    static const unsigned modes[] = {0644u, 0660u, 0666u, 0160u, 0500u, 0700u};
    TEST("dev proof signer: an empty, truncated, oversized, wrong-mode or "
         "non-file key is refused by name and left exactly as planted") {
        dps_isolate("key_shape");
        memset(junk, 0x6D, sizeof(junk));
        memset(seed, 0x6D, sizeof(seed));
        ASSERT(dps_key_path(key, sizeof(key)));
        ASSERT(dps_key_dir(dir, sizeof(dir)));
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            ASSERT(dps_write(key, junk, sizes[i], 0600));
            ASSERT(dps_key_refused("shape"));
            ASSERT(dps_file_is(key, sizes[i], 0600u));
            ASSERT(dps_dir_entries(dir) == 1);
        }
        for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
            ASSERT(dps_write(key, seed, sizeof(seed), modes[i]));
            ASSERT(dps_key_refused("shape"));
            ASSERT(dps_file_is(key, sizeof(seed), modes[i]));
            ASSERT(dps_dir_entries(dir) == 1);
            /* Writable again, so the next fixture can replace it. */
            ASSERT(chmod(key, 0600) == 0);
        }
        /* A directory, then a FIFO, standing where the key belongs. */
        ASSERT(unlink(key) == 0);
        ASSERT(mkdir(key, 0700) == 0);
        ASSERT(dps_key_refused("shape"));
        ASSERT(dps_dir_entries(dir) == 1);
        ASSERT(rmdir(key) == 0);
        ASSERT(mkfifo(key, 0600) == 0);
        ASSERT(dps_key_refused("shape"));
        ASSERT(unlink(key) == 0);
        /* What the module itself writes is exactly what it accepts. */
        ASSERT(zcl_dev_proof_signer_sign(DPS_BYTES("shape"), 5u, pubkey, signature, &why));
        ASSERT(dps_file_is(key, 32u, 0600u));
        ASSERT(dps_dir_entries(dir) == 1);
        ASSERT(zcl_dev_proof_signer_verify(DPS_BYTES("shape"), 5u, pubkey, signature, &why));
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

static int test_dps_key_create(void)
{
    int failures = 0;
    char key[PATH_MAX], dir[PATH_MAX];
    struct dps_seed_copy copy;
    uint8_t own[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t public[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t signature[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES];
    bool present = false, signed_ok = false;
    mode_t previous = 0;
    const char *why = NULL;
    memset(&copy, 0, sizeof(copy));
    TEST("dev proof signer: a key that already exists is used and never "
         "replaced, a restrictive umask still yields a usable mode-0600 key, "
         "and concurrent first signs converge on one identity") {
        dps_isolate("key_create_source");
        ASSERT(dps_own_seed(&copy));
        /* A second box that starts from a planted copy of that key. */
        dps_isolate("key_create_planted");
        ASSERT(dps_key_path(key, sizeof(key)));
        ASSERT(dps_key_dir(dir, sizeof(dir)));
        ASSERT(dps_write(key, copy.seed, sizeof(copy.seed), 0600));
        ASSERT(zcl_dev_proof_signer_sign(DPS_BYTES("planted"), 7u, own, signature, &why));
        ASSERT(memcmp(own, copy.pubkey, sizeof(own)) == 0);
        ASSERT(zcl_dev_proof_signer_verify(DPS_BYTES("planted"), 7u, own, signature,
                                                  &why));
        /* Not rewritten, and no second file left beside it. */
        ASSERT(dps_file_equals(key, copy.seed, sizeof(copy.seed)));
        ASSERT(dps_file_is(key, 32u, 0600u));
        ASSERT(dps_dir_entries(dir) == 1);
        /* umask 0777 on a virgin box: the key is still exactly 0600 and the
         * next reader, in this process or any other, can use it. */
        dps_isolate("key_create_umask");
        ASSERT(dps_key_path(key, sizeof(key)));
        ASSERT(dps_key_dir(dir, sizeof(dir)));
        previous = umask(0777);
        signed_ok = zcl_dev_proof_signer_sign(DPS_BYTES("umask"), 5u, own,
                                            signature, &why);
        (void)umask(previous);
        ASSERT(signed_ok);
        ASSERT(dps_file_is(key, 32u, 0600u));
        ASSERT(dps_dir_entries(dir) == 1);
        ASSERT(zcl_dev_proof_signer_public(public, &present, &why));
        ASSERT(present);
        ASSERT(memcmp(public, own, sizeof(public)) == 0);
        ASSERT(zcl_dev_proof_signer_verify(DPS_BYTES("umask"), 5u, own, signature, &why));
        /* Six processes sign at once on a virgin box, released together and
         * across several boxes. On each: the key in place is the only file
         * (no staging file survives a lost race), and it is the key that
         * every child spoke for. */
        for (unsigned round = 0; round < DPS_RACE_ROUNDS; round++) {
            dps_isolate("key_create_race");
            ASSERT(dps_key_path(key, sizeof(key)));
            ASSERT(dps_key_dir(dir, sizeof(dir)));
            ASSERT(dps_race_first_sign("race", own, DPS_RACE_CHILDREN));
            present = false;
            ASSERT(zcl_dev_proof_signer_public(public, &present, &why));
            ASSERT(present);
            ASSERT(memcmp(public, own, sizeof(public)) == 0);
            ASSERT(dps_file_is(key, 32u, 0600u));
            ASSERT(dps_dir_entries(dir) == 1);
            ASSERT(dps_staging_entries(dir) == 0);
        }
        dps_restore();
        PASS();
    } _test_next:;
    memory_cleanse(&copy, sizeof(copy));
    return failures;
}

struct dps_replace_allow {
    const char *from;
    const char *to;
    bool replaced;
};

static void dps_replace_during_capture(void *context)
{
    struct dps_replace_allow *change = context;
    change->replaced = rename(change->from, change->to) == 0;
}

static int test_dps_allowlist_shape(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 receipt, foreign;
    struct dps_seed_copy foreign_key;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    char allow[PATH_MAX], real[PATH_MAX], line[160];
    char hex[ZCL_DEV_PROOF_SIGNER_PUBKEY_HEX];
    char why[128];
    struct stat info;
    /* One byte past the module's private 64 KiB cap on the trust list. */
    static char oversized[65536u + 16u];
    memset(&foreign_key, 0, sizeof(foreign_key));
    TEST("dev proof signer: a linked, non-file or oversized signers.allow "
         "grants no trust, and is never followed or replaced") {
        dps_isolate("allowlist_source");
        ASSERT(dps_own_seed(&foreign_key));
        dps_isolate("allowlist_shape");
        ASSERT(dps_sealed(&receipt));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        dps_resign(wire, foreign_key.seed);
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &foreign));
        zcl_hex_encode(foreign_key.pubkey, sizeof(foreign_key.pubkey), hex);
        size_t line_len = (size_t)snprintf(line, sizeof(line), "%s\n", hex);
        ASSERT(line_len > 0);
        ASSERT(line_len < sizeof(line));
        ASSERT(dps_allow_path(allow, sizeof(allow)));
        /* The trust line as an ordinary private file: trusted. */
        ASSERT(dps_write(allow, line, line_len, 0600));
        ASSERT(dps_validate(&foreign, why, sizeof(why)));
        /* The same bytes reached through a symlink: no trust, and the link
         * is left exactly where it was. */
        int n = snprintf(real, sizeof(real), "%s.real", allow);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(real));
        /* Even a byte-identical replacement invalidates the pinned file. */
        ASSERT(dps_write(real, line, line_len, 0600));
        struct dps_replace_allow change = {real, allow, false};
        struct zcl_dev_proof_signer_check check = {.trusted = true};
        memcpy(check.pubkey, foreign_key.pubkey, sizeof(check.pubkey));
        struct zcl_dev_proof_allowlist_snapshot snapshot;
        const char *reason = NULL;
        ASSERT(!zcl_dev_proof_signer_snapshot_with_hook(&check, 1, &snapshot,
            &reason, dps_replace_during_capture, &change));
        ASSERT(change.replaced && !check.trusted && !snapshot.present);
        ASSERT_STR_EQ(reason, ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE);
        ASSERT(rename(allow, real) == 0);
        ASSERT(symlink(real, allow) == 0);
        ASSERT(!dps_validate(&foreign, why, sizeof(why)));
        ASSERT_STR_EQ(why, ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE);
        ASSERT(lstat(allow, &info) == 0);
        ASSERT(S_ISLNK(info.st_mode));
        ASSERT(dps_file_equals(real, line, line_len));
        /* A directory where the list belongs is an error. */
        ASSERT(unlink(allow) == 0);
        ASSERT(mkdir(allow, 0700) == 0);
        ASSERT(!dps_validate(&foreign, why, sizeof(why)));
        ASSERT_STR_EQ(why, ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE);
        ASSERT(rmdir(allow) == 0);
        /* Too large: ignored as a whole, although the trusted key is its
         * very first line. */
        memset(oversized, '#', sizeof(oversized));
        memcpy(oversized, line, line_len);
        ASSERT(dps_write(allow, oversized, sizeof(oversized), 0600));
        ASSERT(!dps_validate(&foreign, why, sizeof(why)));
        ASSERT_STR_EQ(why, ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE);
        /* None of that touches this box's own key, which needs no list. */
        ASSERT(dps_validate(&receipt, why, sizeof(why)));
        ASSERT(unlink(allow) == 0);
        ASSERT(unlink(real) == 0);
        dps_restore();
        PASS();
    } _test_next:;
    memory_cleanse(&foreign_key, sizeof(foreign_key));
    return failures;
}
#endif

/* ── 6b. receipt bytes under a microscope ───────────────────────────────── */

/* The digest the codec seals a body with, recomputed here from the wire
 * layout and the domain string, never asked from the codec. */
static void dps_seal_digest(
    const uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES],
    uint8_t out[ZCL_DEV_PROOF_ROOT_BYTES])
{
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, (const uint8_t *)DPS_SEAL_DOMAIN,
                   sizeof(DPS_SEAL_DOMAIN) - 1u);
    sha3_256_write(&hash, wire, DPS_SEAL_OFFSET);
    sha3_256_finalize(&hash, out);
}

/* Serialize `from`, flip one bit of the record, parse the result back. */
static bool dps_flip(const struct zcl_dev_acceptance_receipt_v1 *from,
                     size_t offset, unsigned bit,
                     uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES],
                     struct zcl_dev_acceptance_receipt_v1 *parsed)
{
    if (!zcl_dev_proof_receipt_serialize(from, wire)) return false;
    wire[offset] ^= (uint8_t)(1u << bit);
    return zcl_dev_proof_receipt_parse(wire, ZCL_DEV_PROOF_WIRE_BYTES, parsed);
}

static int test_dps_receipt_tamper(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 receipt, parsed;
    struct zcl_dev_proof_dimension *test_dimension;
    struct dps_seed_copy own;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    uint8_t child[ZCL_DEV_PROOF_CHILD_WIRE_BYTES];
    uint8_t digest[ZCL_DEV_PROOF_ROOT_BYTES];
    char why[128];
    memset(&own, 0, sizeof(own));
    TEST("dev proof signer: every single-bit flip of a stored digest, signer "
         "key or signature is refused, and a tampered digest or root that "
         "this box's own trusted key re-signed is still refused") {
        dps_isolate("receipt_tamper");
        ASSERT(dps_sealed(&receipt));
        /* Behind a VALID signature from this box's own trusted key, only the
         * digest comparison itself stands between an edited seal and
         * admission. */
        ASSERT(dps_own_seed(&own));
        /* The stored SHA3-256 seal: all 256 bits. */
        for (size_t byte = 0; byte < ZCL_DEV_PROOF_ROOT_BYTES; byte++)
            for (unsigned bit = 0; bit < 8; bit++) {
                ASSERT(dps_flip(&receipt, DPS_SEAL_OFFSET + byte, bit, wire,
                                &parsed));
                ASSERT(!dps_validate(&parsed, why, sizeof(why)));
                ASSERT_STR_EQ(why, "signature_invalid");
            }
        /* The signer key in the trailer: a key one bit from this box's own
         * is a stranger's. */
        for (size_t byte = 0; byte < ZCL_DEV_PROOF_PUBKEY_BYTES; byte++)
            for (unsigned bit = 0; bit < 8; bit++) {
                ASSERT(dps_flip(&receipt, DPS_PUBKEY_OFFSET + byte, bit, wire,
                                &parsed));
                ASSERT(!dps_validate(&parsed, why, sizeof(why)));
                ASSERT_STR_EQ(why, "signer_unknown");
            }
        /* The signature: all 512 bits. */
        for (size_t byte = 0; byte < ZCL_DEV_PROOF_SIGNATURE_BYTES; byte++)
            for (unsigned bit = 0; bit < 8; bit++) {
                ASSERT(dps_flip(&receipt, DPS_SIGNATURE_OFFSET + byte, bit,
                                wire, &parsed));
                ASSERT(!dps_validate(&parsed, why, sizeof(why)));
                ASSERT_STR_EQ(why, "signature_invalid");
            }
        ASSERT(dps_flip(&receipt, DPS_SEAL_OFFSET + 3u, 5u, wire, &parsed));
        dps_resign(wire, own.seed);
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        ASSERT(zcl_dev_proof_receipt_signer_is_local(&parsed));
        ASSERT(!dps_validate(&parsed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "receipt_seal_mismatch");
        /* The same for a root edited with the seal recomputed over it. */
        ASSERT(dps_flip(&receipt, DPS_CHILD_SET_OFFSET, 0u, wire, &parsed));
        dps_seal_digest(wire, digest);
        memcpy(wire + DPS_SEAL_OFFSET, digest, sizeof(digest));
        dps_resign(wire, own.seed);
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        ASSERT(!dps_validate(&parsed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "receipt_child_set_mismatch");
        /* The keyless child receipt seals only with a digest, so every one
         * of its 800 bits must matter. */
        test_dimension = &receipt.dimensions[ZCL_DEV_PROOF_TEST];
        memset(test_dimension->receipt_root, 0x52, ZCL_DEV_PROOF_ROOT_BYTES);
        test_dimension->selected = 1;
        test_dimension->ran = 1;
        ASSERT(zcl_dev_proof_child_receipt_create(ZCL_DEV_PROOF_TEST,
                                                 test_dimension, child));
        ASSERT(zcl_dev_proof_child_receipt_validate(
            child, sizeof(child), ZCL_DEV_PROOF_TEST, test_dimension));
        for (size_t byte = 0; byte < ZCL_DEV_PROOF_CHILD_WIRE_BYTES; byte++)
            for (unsigned bit = 0; bit < 8; bit++) {
                child[byte] ^= (uint8_t)(1u << bit);
                ASSERT(!zcl_dev_proof_child_receipt_validate(
                    child, sizeof(child), ZCL_DEV_PROOF_TEST, test_dimension));
                child[byte] ^= (uint8_t)(1u << bit);
            }
        ASSERT(zcl_dev_proof_child_receipt_validate(
            child, sizeof(child), ZCL_DEV_PROOF_TEST, test_dimension));
        dps_restore();
        PASS();
    } _test_next:;
    memory_cleanse(&own, sizeof(own));
    return failures;
}

static int test_dps_receipt_malformed(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 receipt, parsed;
    struct dps_seed_copy own;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    char why[128];
    memset(&own, 0, sizeof(own));
    TEST("dev proof signer: a truncated, mis-framed or non-canonical record "
         "is refused, and a non-canonical record is never sealed, written "
         "or admitted") {
        dps_isolate("receipt_malformed");
        ASSERT(dps_sealed(&receipt));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        /* Any length but the two exact ones, including both truncated and
         * over-long; a refused parse leaves nothing behind in the caller's
         * record. */
        static const size_t lengths[] = {0u,  1u,  8u,  12u, 16u, 80u,
                                         663u, 665u, 700u, 759u, 761u};
        for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++)
            ASSERT(dps_parse_refused(wire, lengths[i]));
        memset(&parsed, 0, sizeof(parsed));
        ASSERT(!zcl_dev_proof_receipt_parse(NULL, ZCL_DEV_PROOF_WIRE_BYTES,
                                            &parsed));
        ASSERT(!zcl_dev_proof_receipt_parse(wire, ZCL_DEV_PROOF_WIRE_BYTES,
                                            NULL));
        /* Magic, version, reserved bytes and both commit lengths (bytes 12
         * and 13; the commits themselves begin at 16 and 48). A reserved
         * byte or a commit length is refused only after the record has
         * started to fill, and still comes back all zero. */
        static const size_t offsets[] = {0u, 7u, 8u, 11u, 14u, 15u, 12u, 13u};
        static const uint8_t values[] = {0u, 1u, 0u, 3u, 1u, 0x80u, 19u, 33u};
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
            wire[offsets[i]] = values[i];
            ASSERT(dps_parse_refused(wire, sizeof(wire)));
        }
        static const uint8_t bad_lengths[] = {0u, 21u, 255u};
        for (size_t i = 0; i < sizeof(bad_lengths) / sizeof(bad_lengths[0]);
             i++) {
            ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
            wire[12] = bad_lengths[i];
            ASSERT(dps_parse_refused(wire, sizeof(wire)));
        }
        /* The same byte set back to a legal length is a record again. */
        wire[12] = 20u;
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        /* One junk byte behind a 20-byte commit or base. The framing is
         * otherwise exact, so only a canonical-encoding rule can see it, a
         * rule that refuses after both identities are already in hand. */
        for (size_t byte = 36u; byte < 48u; byte++) {
            ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
            wire[byte] = 0xEE;
            ASSERT(dps_parse_refused(wire, sizeof(wire)));
        }
        for (size_t byte = 68u; byte < 80u; byte++) {
            ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
            wire[byte] = 0xEE;
            ASSERT(dps_parse_refused(wire, sizeof(wire)));
        }
        /* Signed by this box's own trusted key, the junk still makes it no
         * record at all; and the producer side never makes one. */
        ASSERT(dps_own_seed(&own));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        wire[16u + 31u] = 0xEE;
        dps_resign(wire, own.seed);
        ASSERT(dps_parse_refused(wire, sizeof(wire)));
        parsed = receipt;
        parsed.local_commit[31] = 0xEE;
        ASSERT(!dps_validate(&parsed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "receipt_identity_invalid");
        ASSERT(!zcl_dev_proof_receipt_serialize(&parsed, wire));
        ASSERT(!zcl_dev_proof_receipt_seal(&parsed));
        ASSERT(!parsed.has_signature);
        dps_restore();
        PASS();
    } _test_next:;
    memory_cleanse(&own, sizeof(own));
    return failures;
}

/* ── 7. the hook's own admit path ───────────────────────────────────────── */

#if !defined(_WIN32)
static int dps_run(const char *cwd, const char *const argv[],
                   const char *stdin_text, char *out, size_t out_size)
{
    int pipe_in[2], pipe_out[2];
    if (pipe(pipe_in) != 0) return -1;
    if (pipe(pipe_out) != 0) {
        (void)close(pipe_in[0]);
        (void)close(pipe_in[1]);
        return -1;
    }
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        (void)dup2(pipe_in[0], STDIN_FILENO);
        (void)dup2(pipe_out[1], STDOUT_FILENO);
        (void)dup2(pipe_out[1], STDERR_FILENO);
        (void)close(pipe_in[0]);
        (void)close(pipe_in[1]);
        (void)close(pipe_out[0]);
        (void)close(pipe_out[1]);
        if (cwd && chdir(cwd) != 0) _exit(127);
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    (void)close(pipe_in[0]);
    (void)close(pipe_out[1]);
    size_t len = stdin_text ? strlen(stdin_text) : 0;
    if (len) (void)!write(pipe_in[1], stdin_text, len);
    (void)close(pipe_in[1]);
    size_t used = 0;
    for (;;) {
        if (used + 1 >= out_size) break;
        ssize_t got = read(pipe_out[0], out + used, out_size - used - 1);
        if (got <= 0) break;
        used += (size_t)got;
    }
    out[used] = 0;
    (void)close(pipe_out[0]);
    int status = 0;
    while (waitpid(child, &status, 0) < 0)
        ;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Read one 40-character revision line from dir/name into out (65 bytes). */
static bool dps_read_rev_file(const char *dir, const char *name, char *out)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    FILE *f = fopen(path, "r");
    if (!f) return false;
    bool ok = fgets(out, 65, f) != NULL;
    (void)fclose(f);
    size_t len = ok ? strlen(out) : 0;
    while (len && (out[len - 1] == '\n' || out[len - 1] == '\r'))
        out[--len] = 0;
    return ok && len == 40;
}

/* Build a two-commit repository whose HEAD and HEAD~1 are the pair the hook
 * admits, so admit_pair() reaches its receipt read. */
static bool dps_git_rig(const char *dir, char *local, char *base)
{
    char cmd[PATH_MAX * 2];
    int n = snprintf(cmd, sizeof(cmd),
                     "cd '%s' && git init -q -b main . && "
                     "git config user.email z@z && git config user.name z && "
                     "git config commit.gpgsign false && "
                     "git config core.hooksPath '%s/nohooks' && "
                     "echo a > a.txt && git add a.txt && "
                     "git commit -q -m a && "
                     "echo b >> a.txt && git add a.txt && "
                     "git commit -q -m b && "
                     "git rev-parse HEAD > head.txt && "
                     "git rev-parse HEAD~1 > base.txt", dir, dir);
    if (n <= 0 || (size_t)n >= sizeof(cmd) || system(cmd) != 0)
        return false;
    for (int which = 0; which < 2; which++) {
        char *out = which ? base : local;
        if (!dps_read_rev_file(dir, which ? "base.txt" : "head.txt", out))
            return false;
    }
    return true;
}

/* The hook admits main pushes only from a checkout inside the land queue's
 * state directory (<state root>/land). Make that checkout under the fixture
 * state root dps_isolate() chose.
 *
 * The hook resolves that root with platform_state_root_existing(), which
 * accepts only owner-private (exactly 0700) z23 and z23/dev directories. A
 * `mkdir -p` here would create them with the process umask, so the fixture
 * passed under a 0077 umask and failed under the 0022 or 0002 that a service
 * driver runs with. Create the root through platform_state_root(), the same
 * authority the signer and the land queue use, and give every directory
 * below it an explicit 0700, so the result does not depend on the umask. */
static bool dps_mkdir_private(const char *path)
{
    return mkdir(path, 0700) == 0 || errno == EEXIST;
}

static bool dps_land_checkout(char *dir, size_t size)
{
    char root[PATH_MAX], land[PATH_MAX];
    if (!platform_state_root(root, sizeof(root))) return false;
    int n = snprintf(land, sizeof(land), "%s/land", root);
    if (n <= 0 || (size_t)n >= sizeof(land) || !dps_mkdir_private(land))
        return false;
    n = snprintf(dir, size, "%s/wt", land);
    return n > 0 && (size_t)n < size && dps_mkdir_private(dir);
}

static bool dps_put_receipt(const char *dir, const char *local,
                            const char *base, const void *wire, size_t len)
{
    char cmd[PATH_MAX], path[PATH_MAX];
    int n = snprintf(cmd, sizeof(cmd),
                     "mkdir -p '%s/.cache/zcl-dev-proof/receipts'", dir);
    if (n <= 0 || (size_t)n >= sizeof(cmd) || system(cmd) != 0)
        return false;
    n = snprintf(path, sizeof(path),
                 "%s/.cache/zcl-dev-proof/receipts/%s-%s.receipt", dir, local,
                 base);
    return n > 0 && (size_t)n < sizeof(path) &&
           dps_write(path, wire, len, 0600);
}

static bool dps_put_lint_child(const char *dir,
                               struct zcl_dev_acceptance_receipt_v1 *receipt)
{
    uint8_t child[ZCL_DEV_PROOF_CHILD_WIRE_BYTES];
    struct zcl_dev_proof_dimension *lint =
        &receipt->dimensions[ZCL_DEV_PROOF_LINT];
    if (!zcl_dev_proof_child_receipt_create(ZCL_DEV_PROOF_LINT, lint, child) ||
        !zcl_dev_proof_receipt_child_set_root(receipt, receipt->child_set_root))
        return false;
    char cmd[PATH_MAX], path[PATH_MAX], root[65];
    int n = snprintf(cmd, sizeof(cmd),
                     "mkdir -p '%s/.cache/zcl-dev-proof/children'", dir);
    if (n <= 0 || (size_t)n >= sizeof(cmd) || system(cmd) != 0)
        return false;
    zcl_hex_encode(lint->receipt_root, sizeof(lint->receipt_root), root);
    n = snprintf(path, sizeof(path),
                 "%s/.cache/zcl-dev-proof/children/%s.child", dir, root);
    return n > 0 && (size_t)n < sizeof(path) &&
           dps_write(path, child, sizeof(child), 0600);
}


static int test_dps_hook_admission(void)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 receipt;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    uint8_t seed[32];
    char dir[PATH_MAX - 64], hook[PATH_MAX], local[65], base[65];
    char out[4096], tuple[256];
    TEST("dev proof signer: the installed pre-push hook refuses a forged and "
         "an unsigned receipt, and admits only the one this box signed") {
        dps_isolate("hook_admission");
        ASSERT(dps_land_checkout(dir, sizeof(dir)));
        ASSERT(test_abs_path("build/bin/z23-git-hook", hook, sizeof(hook)));
        /* Not a skip: `make install-hooks` is mandatory in every worktree, so
         * a missing hook binary is a broken checkout, not an excused case. */
        ASSERT(access(hook, X_OK) == 0);
        ASSERT(dps_git_rig(dir, local, base));
        int n = snprintf(tuple, sizeof(tuple),
                         "refs/heads/main %s refs/heads/main %s\n", local,
                         base);
        ASSERT(n > 0 && (size_t)n < sizeof(tuple));
        const char *argv[] = {hook, "--hook=pre-push", "origin", "origin",
                              NULL};

        /* A receipt for this exact pair, signed by a key this box does not
         * trust — the forgery the old keyless seal could not tell from real. */
        receipt = dps_receipt();
        (void)zcl_dev_proof_oid_decode(local, receipt.local_commit,
                                       &receipt.local_commit_len);
        (void)zcl_dev_proof_oid_decode(base, receipt.remote_base,
                                       &receipt.remote_base_len);
        ASSERT(dps_put_lint_child(dir, &receipt));
        ASSERT(zcl_dev_proof_receipt_seal(&receipt));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        memset(seed, 0x33, sizeof(seed));
        dps_resign(wire, seed);
        ASSERT(dps_put_receipt(dir, local, base, wire, sizeof(wire)));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=signer_unknown") != NULL);

        char allow[PATH_MAX], foreign[65];
        ASSERT(dps_allow_path(allow, sizeof(allow)));
        zcl_hex_encode(wire + DPS_PUBKEY_OFFSET, 32, foreign);
        ASSERT(dps_write(allow, foreign, 64, 0600));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=remote_toolchain_unverifiable"));
        ASSERT(unlink(allow) == 0);
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=signer_unknown"));

        /* The same record with the version stamped back to 1 and the trailer
         * cut off: exactly a cache file written before this change. */
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        wire[DPS_VERSION_OFFSET] = 1u;
        ASSERT(dps_put_receipt(dir, local, base, wire,
                               ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=receipt_unsigned") != NULL);

        /* A trusted signature still cannot supply missing mandatory lint.
         * Recompute the child set and signature so only policy refuses it. */
        struct zcl_dev_acceptance_receipt_v1 no_lint = receipt;
        memset(&no_lint.dimensions[ZCL_DEV_PROOF_LINT], 0,
               sizeof(no_lint.dimensions[ZCL_DEV_PROOF_LINT]));
        ASSERT(zcl_dev_proof_receipt_child_set_root(
            &no_lint, no_lint.child_set_root));
        ASSERT(zcl_dev_proof_receipt_seal(&no_lint));
        ASSERT(zcl_dev_proof_receipt_serialize(&no_lint, wire));
        ASSERT(dps_put_receipt(dir, local, base, wire, sizeof(wire)));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=receipt_lint_required") != NULL);

        /* A trusted signer cannot invent a newer admission policy. The
         * coverage codec is optional until producer and verifier integrate. */
        ASSERT(ZCL_DEV_PROOF_POLICY_VERSION == 5u);
        ASSERT(receipt.policy_version == 5u);
        struct zcl_dev_acceptance_receipt_v1 newer = receipt;
        newer.policy_version = 6u;
        ASSERT(zcl_dev_proof_receipt_seal(&newer));
        ASSERT(zcl_dev_proof_receipt_serialize(&newer, wire));
        ASSERT(dps_put_receipt(dir, local, base, wire, sizeof(wire)));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=receipt_schema_newer_than_this_build") != NULL);

        /* The genuine policy-5 article passes without an optional coverage
         * sidecar; all signature, child and lint admission remains required. */
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        ASSERT(dps_put_receipt(dir, local, base, wire, sizeof(wire)));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) == 0);
        ASSERT(strstr(out, "PASS exact local receipt admitted") != NULL);

        struct zcl_dev_acceptance_receipt_v1 bound = receipt;
        bound.coverage_required = true;
        ASSERT(zcl_dev_proof_receipt_seal(&bound));
        char coverage[PATH_MAX], manifest[PATH_MAX], store[PATH_MAX];
        ASSERT(snprintf(coverage, sizeof(coverage), "%s/.cache/zcl-dev-proof/coverage", dir) < PATH_MAX);
        ASSERT(snprintf(manifest, sizeof(manifest), "%s/%s-%s.coverage", coverage, local, base) < PATH_MAX);
        ASSERT(snprintf(store, sizeof(store), "%s/.cache/zcl-dev-proof/observations.%s-%s",
                        dir, local, base) < PATH_MAX);
        ASSERT(mkdir(coverage, 0700) == 0 && mkdir(store, 0700) == 0);
        ASSERT(dps_write(manifest, "substituted", 11, 0600));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        ASSERT(dps_put_receipt(dir, local, base, wire, sizeof(wire)));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=coverage_receiver_policy_required"));
        ASSERT(zcl_dev_proof_receipt_serialize(&bound, wire));
        ASSERT(dps_put_receipt(dir, local, base, wire, sizeof(wire)));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=coverage_receiver_policy_required"));
        ASSERT(unlink(manifest) == 0 && rmdir(store) == 0);
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=coverage_receiver_policy_required"));

        /* One road to main: the same genuine, signed, exact receipt held by a
         * lane worktree outside <state root>/land is still refused, and the
         * refusal names the submit route. */
        char lane[PATH_MAX - 64], lane_local[65], lane_base[65];
        test_make_tmpdir(lane, sizeof(lane), "dev_proof_signer", "hook_lane");
        ASSERT(dps_git_rig(lane, lane_local, lane_base));
        n = snprintf(tuple, sizeof(tuple),
                     "refs/heads/main %s refs/heads/main %s\n", lane_local,
                     lane_base);
        ASSERT(n > 0 && (size_t)n < sizeof(tuple));
        ASSERT(zcl_dev_proof_oid_decode(lane_local, receipt.local_commit,
                                        &receipt.local_commit_len));
        ASSERT(zcl_dev_proof_oid_decode(lane_base, receipt.remote_base,
                                        &receipt.remote_base_len));
        ASSERT(dps_put_lint_child(lane, &receipt));
        ASSERT(zcl_dev_proof_receipt_seal(&receipt));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        ASSERT(dps_put_receipt(lane, lane_local, lane_base, wire,
                               sizeof(wire)));
        ASSERT(dps_run(lane, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=main-push-outside-land-queue") != NULL);
        ASSERT(strstr(out, "dev land submit --worktree=") != NULL);
        ASSERT(strstr(out, "PASS exact local receipt admitted") == NULL);
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

static int test_dps_hook_running_eta(void)
{
    int failures = 0;
    char dir[PATH_MAX - 64], hook[PATH_MAX], local[65], base[65];
    char out[4096], tuple[256];
    TEST("pre-push hook: a live lease reports status=running with an honest "
         "ETA, a lease whose holder died or which does not parse falls back "
         "to receipt-missing, and the legacy pre-lease marker still counts") {
        dps_isolate("hook_running_eta");
        ASSERT(dps_land_checkout(dir, sizeof(dir)));
        ASSERT(test_abs_path("build/bin/z23-git-hook", hook, sizeof(hook)));
        ASSERT(access(hook, X_OK) == 0);
        ASSERT(dps_git_rig(dir, local, base));
        int n = snprintf(tuple, sizeof(tuple),
                         "refs/heads/main %s refs/heads/main %s\n", local,
                         base);
        ASSERT(n > 0 && (size_t)n < sizeof(tuple));
        const char *argv[] = {hook, "--hook=pre-push", "origin", "origin",
                              NULL};

        char marker[PATH_MAX], body[128];
        n = snprintf(marker, sizeof(marker),
                     "%s/.cache/zcl-dev-proof/leases/%s-%s.lease",
                     dir, local, base);
        ASSERT(n > 0 && (size_t)n < sizeof(marker));
        char mk[PATH_MAX];
        n = snprintf(mk, sizeof(mk),
                     "mkdir -p '%s/.cache/zcl-dev-proof/leases'", dir);
        ASSERT(n > 0 && (size_t)n < sizeof(mk) && system(mk) == 0);
        n = snprintf(body, sizeof(body), "hooktest %ld %ld\n",
                     (long)getpid(), (long)time(NULL));
        ASSERT(n > 0 && (size_t)n < sizeof(body));
        ASSERT(dps_write(marker, body, strlen(body), 0600));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=running") != NULL);
        ASSERT(strstr(out, "eta_ms=0 local=") == NULL);

        /* The holder is gone: no authority, no running claim. */
        n = snprintf(body, sizeof(body), "hooktest 999999 %ld\n",
                     (long)time(NULL));
        ASSERT(n > 0 && (size_t)n < sizeof(body));
        ASSERT(dps_write(marker, body, strlen(body), 0600));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=receipt-missing") != NULL);

        /* A lease that does not parse cannot claim running either. */
        ASSERT(dps_write(marker, "garbage\n", 8, 0600));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=receipt-missing") != NULL);
        ASSERT(unlink(marker) == 0);

        /* The legacy pre-lease marker still reports as running. */
        n = snprintf(marker, sizeof(marker),
                     "%s/.cache/zcl-dev-proof/%s-%s.running",
                     dir, local, base);
        ASSERT(n > 0 && (size_t)n < sizeof(marker));
        n = snprintf(body, sizeof(body), "%ld %ld\n",
                     (long)getpid(), (long)time(NULL));
        ASSERT(n > 0 && (size_t)n < sizeof(body));
        ASSERT(dps_write(marker, body, strlen(body), 0600));
        ASSERT(dps_run(dir, argv, tuple, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "status=running") != NULL);
        ASSERT(unlink(marker) == 0);
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}
#endif

/* Independent wire/domain expectations: do not derive these from the codec. */
#define DPS_LEAF_DOMAIN "zcl.dev_verdict_leaf.v1"
#define DPS_LEAF_ROOT_DOMAIN "zcl.dev_verdict_leaf_root.v1"

static struct zcl_dev_verdict_leaf_v1 dps_leaf(void)
{
    struct zcl_dev_verdict_leaf_v1 leaf = {0};
    memset(leaf.key, 0x42, sizeof(leaf.key));
    memcpy(leaf.group, "test_fixture", sizeof("test_fixture"));
    leaf.group_len = 12;
    leaf.verdict = ZCL_DEV_VERDICT_LEAF_PASS;
    leaf.observed_unix = 0x0102030405060708ULL;
    leaf.elapsed_ms = 10001;
    leaf.log_seq = 1;
    return leaf;
}

static int test_dps_leaf_round_trip(void)
{
    int failures = 0;
    TEST("verdict leaf: canonical signed observations preserve PASS, FAIL and full durations without admitting a pair") {
        dps_isolate("leaf_round_trip");
        struct zcl_dev_verdict_leaf_v1 leaf = dps_leaf(), parsed;
        struct zcl_dev_acceptance_receipt_v1 pair;
        uint8_t wire[328], again[328], root[32], expected_root[32];
        uint8_t message[sizeof(DPS_LEAF_DOMAIN) - 1u + 232u];
        char why[128];
        ASSERT(ZCL_DEV_VERDICT_LEAF_WIRE_BYTES == sizeof(wire));
        const uint64_t durations[] = {0, 9999, 10000, 10001, UINT64_MAX};
        for (size_t i = 0; i < sizeof(durations) / sizeof(durations[0]); i++) {
            leaf.elapsed_ms = durations[i];
            leaf.verdict = i % 2 ? ZCL_DEV_VERDICT_LEAF_FAIL : ZCL_DEV_VERDICT_LEAF_PASS;
            ASSERT(zcl_dev_verdict_leaf_sign(&leaf, why, sizeof(why)));
            ASSERT(zcl_dev_verdict_leaf_serialize(&leaf, wire, why, sizeof(why)));
            ASSERT(memcmp(wire, "Z23VLF1\0", 8) == 0);
            ASSERT(wire[8] == 1 && wire[9] == 0 && wire[10] == 0 && wire[11] == 0);
            ASSERT(wire[12] == (i % 2 ? 2 : 1) && wire[13] == 12);
            ASSERT(wire[14] == 0 && wire[15] == 0);
            ASSERT(memcmp(wire + 16, leaf.key, 32) == 0);
            ASSERT(memcmp(wire + 48, "test_fixture", 12) == 0);
            for (size_t j = 60; j < 176; j++) ASSERT(wire[j] == 0);
            for (size_t j = 0; j < 8; j++) {
                ASSERT(wire[176 + j] == (uint8_t)(8 - j));
                ASSERT(wire[184 + j] == (uint8_t)(durations[i] >> (j * 8)));
            }
            ASSERT(wire[192] == 1);
            for (size_t j = 193; j < 232; j++) ASSERT(wire[j] == 0);
            memcpy(message, DPS_LEAF_DOMAIN, sizeof(DPS_LEAF_DOMAIN) - 1u);
            memcpy(message + sizeof(DPS_LEAF_DOMAIN) - 1u, wire, 232);
            ASSERT(ed25519_verify(wire + 264, message, sizeof(message), wire + 232));
            ASSERT(zcl_dev_verdict_leaf_parse(wire, sizeof(wire), &parsed, why, sizeof(why)));
            ASSERT(zcl_dev_verdict_leaf_verify(&parsed, leaf.key, "test_fixture", why, sizeof(why)));
            ASSERT(parsed.verdict == leaf.verdict && parsed.elapsed_ms == durations[i]);
            ASSERT(zcl_dev_verdict_leaf_serialize(&parsed, again, why, sizeof(why)));
            ASSERT(memcmp(wire, again, sizeof(wire)) == 0);
            ASSERT(zcl_dev_verdict_leaf_root(&parsed, root, why, sizeof(why)));
            struct sha3_256_ctx hash;
            sha3_256_init(&hash);
            sha3_256_write(&hash, (const uint8_t *)DPS_LEAF_ROOT_DOMAIN,
                           sizeof(DPS_LEAF_ROOT_DOMAIN) - 1u);
            sha3_256_write(&hash, wire, sizeof(wire));
            sha3_256_finalize(&hash, expected_root);
            ASSERT(memcmp(root, expected_root, sizeof(root)) == 0);
            ASSERT(!zcl_dev_proof_receipt_parse(wire, sizeof(wire), &pair));
        }
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

static int test_dps_leaf_tamper(void)
{
    int failures = 0;
    TEST("verdict leaf: exact key/group, signed bytes and receiver trust are independent requirements") {
        dps_isolate("leaf_tamper");
        struct zcl_dev_verdict_leaf_v1 leaf = dps_leaf(), parsed;
        uint8_t wire[328], other_key[32], seed[32], pubkey[32], secret[32];
        uint8_t message[sizeof(DPS_LEAF_DOMAIN) - 1u + 232u];
        char why[128], allow_path[PATH_MAX], allowed[66];
        ASSERT(zcl_dev_verdict_leaf_sign(&leaf, why, sizeof(why)));
        memcpy(other_key, leaf.key, sizeof(other_key)); other_key[0] ^= 1;
        ASSERT(!zcl_dev_verdict_leaf_verify(&leaf, other_key, leaf.group, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_leaf_key_mismatch");
        ASSERT(!zcl_dev_verdict_leaf_verify(&leaf, leaf.key, "other_group", why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_leaf_group_mismatch");
        const size_t offsets[] = {16, 48, 176, 184, 264, 327};
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            ASSERT(zcl_dev_verdict_leaf_serialize(&leaf, wire, why, sizeof(why)));
            wire[offsets[i]] ^= 1;
            ASSERT(zcl_dev_verdict_leaf_parse(wire, sizeof(wire), &parsed, why, sizeof(why)));
            ASSERT(!zcl_dev_verdict_leaf_verify(&parsed, parsed.key, parsed.group, why, sizeof(why)));
            ASSERT_STR_EQ(why, "signature_invalid");
        }
        ASSERT(zcl_dev_verdict_leaf_serialize(&leaf, wire, why, sizeof(why)));
        memset(seed, 0x71, sizeof(seed));
        ed25519_keypair(pubkey, secret, seed);
        memcpy(message, DPS_LEAF_DOMAIN, sizeof(DPS_LEAF_DOMAIN) - 1u);
        memcpy(message + sizeof(DPS_LEAF_DOMAIN) - 1u, wire, 232);
        memcpy(wire + 232, pubkey, 32);
        ed25519_sign(wire + 264, message, sizeof(message), seed, pubkey);
        ASSERT(ed25519_verify(wire + 264, message, sizeof(message), pubkey));
        ASSERT(zcl_dev_verdict_leaf_parse(wire, sizeof(wire), &parsed, why, sizeof(why)));
        ASSERT(!zcl_dev_verdict_leaf_verify(&parsed, leaf.key, leaf.group, why, sizeof(why)));
        ASSERT_STR_EQ(why, "signer_unknown");
        ASSERT(dps_allow_path(allow_path, sizeof(allow_path)));
        zcl_hex_encode(pubkey, 32, allowed); allowed[64] = '\n'; allowed[65] = 0;
        ASSERT(dps_write(allow_path, allowed, 65, 0600));
        ASSERT(zcl_dev_verdict_leaf_verify(&parsed, leaf.key, leaf.group, why, sizeof(why)));
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

static int test_dps_leaf_bounds(void)
{
    int failures = 0;
    TEST("verdict leaf: malformed framing, noncanonical bytes and impossible log links refuse") {
        dps_isolate("leaf_bounds");
        struct zcl_dev_verdict_leaf_v1 leaf = dps_leaf(), parsed;
        uint8_t wire[329] = {0}; char why[128];
        ASSERT(!zcl_dev_verdict_leaf_serialize(&leaf, wire, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_leaf_unsigned");
        ASSERT(zcl_dev_verdict_leaf_sign(&leaf, why, sizeof(why)));
        ASSERT(zcl_dev_verdict_leaf_serialize(&leaf, wire, why, sizeof(why)));
        const size_t lengths[] = {0, 1, 8, 12, 232, 327, 329};
        for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
            ASSERT(!zcl_dev_verdict_leaf_parse(wire, lengths[i], &parsed, why, sizeof(why)));
            ASSERT(why[0] != 0);
        }
        const size_t offsets[] = {0, 8, 12, 13, 14, 15, 48, 60, 175, 192, 200};
        const uint8_t values[] = {0, 99, 0, 128, 1, 1, ' ', 1, 1, 0, 1};
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            ASSERT(zcl_dev_verdict_leaf_serialize(&leaf, wire, why, sizeof(why)));
            wire[offsets[i]] = values[i];
            ASSERT(!zcl_dev_verdict_leaf_parse(wire, 328, &parsed, why, sizeof(why)));
            ASSERT(why[0] != 0);
        }
        parsed = dps_leaf(); memset(parsed.key, 0, 32);
        ASSERT(!zcl_dev_verdict_leaf_sign(&parsed, why, sizeof(why)));
        parsed = dps_leaf(); parsed.observed_unix = 0;
        ASSERT(!zcl_dev_verdict_leaf_sign(&parsed, why, sizeof(why)));
        parsed = dps_leaf(); parsed.log_seq = 2;
        ASSERT(!zcl_dev_verdict_leaf_sign(&parsed, why, sizeof(why)));
        memset(parsed.prev_log_head, 0x31, 32);
        memset(parsed.group, 'a', 127); parsed.group[127] = 0; parsed.group_len = 127;
        ASSERT(zcl_dev_verdict_leaf_sign(&parsed, why, sizeof(why)));
        ASSERT(zcl_dev_verdict_leaf_verify(&parsed, parsed.key, parsed.group, why, sizeof(why)));
        parsed.group[127] = 'a'; parsed.group_len = 128;
        ASSERT(!zcl_dev_verdict_leaf_sign(&parsed, why, sizeof(why)));
        ASSERT(!zcl_dev_verdict_leaf_parse(NULL, 328, &parsed, why, sizeof(why)));
        ASSERT(!zcl_dev_verdict_leaf_sign(NULL, why, sizeof(why)));
        ASSERT(!zcl_dev_verdict_leaf_verify(&leaf, NULL, leaf.group, why, sizeof(why)));
        ASSERT(!zcl_dev_verdict_leaf_verify(&leaf, leaf.key, NULL, why, sizeof(why)));
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

static bool dps_observation_object(struct zcl_dev_verdict_leaf_v1 *leaf,
    uint8_t wire[ZCL_DEV_VERDICT_LEAF_WIRE_BYTES],
    struct zcl_dev_observation_object *object)
{
    char why[128];
    if (!zcl_dev_verdict_leaf_sign(leaf, why, sizeof(why)) ||
        !zcl_dev_verdict_leaf_serialize(leaf, wire, why, sizeof(why)) ||
        !zcl_dev_verdict_leaf_root(leaf, object->root, why, sizeof(why)))
        return false;
    object->wire = wire;
    object->wire_len = ZCL_DEV_VERDICT_LEAF_WIRE_BYTES;
    return true;
}

static bool dps_measure_observation_lookup(
    const struct zcl_dev_observation_query *query,
    const struct zcl_dev_observation_object objects[2],
    const struct zcl_dev_observation_domain *domain)
{
    struct zcl_dev_observation_result_detail result;
    struct timespec wall_start, wall_end;
    if (clock_gettime(CLOCK_MONOTONIC, &wall_start) != 0) return false;
    clock_t cpu_start = clock();
    for (unsigned i = 0; i < 100; i++)
        zcl_dev_observation_lookup(query, objects, 2, true,
                                   domain, 1, &result);
    clock_t cpu_end = clock();
    if (clock_gettime(CLOCK_MONOTONIC, &wall_end) != 0 ||
        result.result != ZCL_DEV_OBSERVATION_CONFLICT_EVIDENCE) return false;
    uint64_t wall_ns = (uint64_t)(
        (int64_t)(wall_end.tv_sec - wall_start.tv_sec) * 1000000000 +
        (int64_t)(wall_end.tv_nsec - wall_start.tv_nsec));
    uint64_t cpu_ns = (uint64_t)(cpu_end - cpu_start) * 1000000000u /
                      CLOCKS_PER_SEC;
    printf("LOCAL_OBSERVATION_LOOKUP iterations=100 roots=2 wall_ns=%llu cpu_ns=%llu\n",
           (unsigned long long)wall_ns, (unsigned long long)cpu_ns);
    return true;
}

static bool dps_observation_pair(
    struct zcl_dev_verdict_leaf_v1 *pass,
    struct zcl_dev_verdict_leaf_v1 *fail,
    uint8_t wires[2][ZCL_DEV_VERDICT_LEAF_WIRE_BYTES],
    struct zcl_dev_observation_object objects[2],
    struct zcl_dev_observation_domain *domain,
    struct zcl_dev_observation_query *query)
{
    *pass = dps_leaf();
    *fail = dps_leaf();
    pass->observed_unix = 1000;
    fail->observed_unix = 1001;
    fail->verdict = ZCL_DEV_VERDICT_LEAF_FAIL;
    fail->log_seq = 2;
    memset(fail->prev_log_head, 0x39, sizeof(fail->prev_log_head));
    if (!dps_observation_object(pass, wires[0], &objects[0]) ||
        !dps_observation_object(fail, wires[1], &objects[1])) return false;
    memcpy(domain->producer_pubkey, pass->producer_pubkey, 32);
    memset(domain->domain_root, 0x71, 32);
    memcpy(query->key, pass->key, 32);
    query->group = pass->group;
    query->now_unix = 1002;
    query->max_age_seconds = 60;
    query->required_independent_domains = 1;
    return true;
}

static int test_dps_local_observation_lookup(void)
{
    int failures = 0;
    TEST("receiver-local lookup retains conflicting signed verdicts and refuses incomplete evidence") {
        dps_isolate("observation_lookup");
        struct zcl_dev_verdict_leaf_v1 pass, fail;
        uint8_t wires[2][ZCL_DEV_VERDICT_LEAF_WIRE_BYTES];
        struct zcl_dev_observation_object objects[2] = {0};
        struct zcl_dev_observation_domain domain = {0};
        struct zcl_dev_observation_query query = {0};
        struct zcl_dev_observation_result_detail result;
        ASSERT(dps_observation_pair(&pass, &fail, wires, objects,
                                    &domain, &query));
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_CONFLICT_EVIDENCE);
        ASSERT(result.pass_count == 1 && result.fail_count == 1);
        ASSERT(result.pass_root_indices[0] == 0 &&
               result.fail_root_indices[0] == 1);
        ASSERT(dps_measure_observation_lookup(&query, objects, &domain));
        zcl_dev_observation_lookup(&query, objects, 1, false,
                                   &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_UNAVAILABLE);
        zcl_dev_observation_lookup(&query, objects, 1, true,
                                   &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_PASS_EVIDENCE);
        objects[1].wire = NULL;
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_UNAVAILABLE);
        objects[1].wire = wires[1];
        wires[1][264] ^= 1;
        struct zcl_dev_verdict_leaf_v1 forged;
        char forged_why[96];
        ASSERT(zcl_dev_verdict_leaf_parse(wires[1], sizeof(wires[1]),
                                           &forged, forged_why,
                                           sizeof(forged_why)));
        ASSERT(zcl_dev_verdict_leaf_root(&forged, objects[1].root,
                                          forged_why, sizeof(forged_why)));
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_PASS_EVIDENCE);
        ASSERT(result.invalid_count == 1 && result.fail_count == 0);
        wires[1][264] ^= 1;
        ASSERT(zcl_dev_verdict_leaf_root(&fail, objects[1].root,
                                          forged_why, sizeof(forged_why)));
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

static bool dps_measure_observation_cas(
    const struct zcl_dev_observation_query *query,
    const uint8_t roots[2][32],
    const struct zcl_dev_observation_domain *domain)
{
    struct zcl_dev_observation_result_detail result;
    struct timespec wall_start, wall_end;
    if (clock_gettime(CLOCK_MONOTONIC, &wall_start) != 0) return false;
    clock_t cpu_start = clock();
    for (unsigned i = 0; i < 25; i++)
        zcl_dev_observation_lookup_local(g_dps_state, query, roots, 2,
                                          true, domain, 1, &result);
    clock_t cpu_end = clock();
    if (clock_gettime(CLOCK_MONOTONIC, &wall_end) != 0 ||
        result.result != ZCL_DEV_OBSERVATION_CONFLICT_EVIDENCE) return false;
    uint64_t wall_ns = (uint64_t)(
        (int64_t)(wall_end.tv_sec - wall_start.tv_sec) * 1000000000 +
        (int64_t)(wall_end.tv_nsec - wall_start.tv_nsec));
    uint64_t cpu_ns = (uint64_t)(cpu_end - cpu_start) * 1000000000u /
                      CLOCKS_PER_SEC;
    printf("LOCAL_OBSERVATION_CAS_LOOKUP iterations=25 roots=2 wall_ns=%llu cpu_ns=%llu\n",
           (unsigned long long)wall_ns, (unsigned long long)cpu_ns);
    return true;
}

static int test_dps_local_observation_cas(void)
{
    int failures = 0;
    TEST("receiver-local CAS lookup reads exact roots and refuses a missing object") {
        dps_isolate("observation_cas");
        struct zcl_dev_verdict_leaf_v1 pass, fail;
        uint8_t wires[2][ZCL_DEV_VERDICT_LEAF_WIRE_BYTES];
        uint8_t roots[2][32];
        struct zcl_dev_observation_object objects[2] = {0};
        struct zcl_dev_observation_domain domain = {0};
        struct zcl_dev_observation_query query = {0};
        struct zcl_dev_observation_result_detail result;
        ASSERT(dps_observation_pair(&pass, &fail, wires, objects,
                                    &domain, &query));
        memcpy(roots[0], objects[0].root, 32);
        memcpy(roots[1], objects[1].root, 32);
        ASSERT(vcs_object_store_init(g_dps_state));
        ASSERT(vcs_object_put_addressed(g_dps_state, roots[0],
                                         wires[0], sizeof(wires[0])));
        ASSERT(vcs_object_put_addressed(g_dps_state, roots[1],
                                         wires[1], sizeof(wires[1])));
        zcl_dev_observation_lookup_local(g_dps_state, &query,
                                          (const uint8_t (*)[32])roots,
                                          2, true, &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_CONFLICT_EVIDENCE);
        ASSERT(dps_measure_observation_cas(&query,
                                            (const uint8_t (*)[32])roots,
                                            &domain));
        roots[1][0] ^= 1;
        zcl_dev_observation_lookup_local(g_dps_state, &query,
                                          (const uint8_t (*)[32])roots,
                                          2, true, &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_UNAVAILABLE);
        roots[1][0] ^= 1;
        zcl_dev_observation_lookup_local(g_dps_state, &query,
                                          (const uint8_t (*)[32])roots,
                                          1, false, &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_UNAVAILABLE);
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

static int test_dps_local_observation_stale(void)
{
    int failures = 0;
    TEST("receiver-local lookup refuses stale, wrong-domain and corrupt evidence") {
        dps_isolate("observation_stale");
        struct zcl_dev_verdict_leaf_v1 pass, fail;
        uint8_t wires[2][ZCL_DEV_VERDICT_LEAF_WIRE_BYTES];
        struct zcl_dev_observation_object objects[2] = {0};
        struct zcl_dev_observation_domain domain = {0};
        struct zcl_dev_observation_query query = {0};
        struct zcl_dev_observation_result_detail result;
        ASSERT(dps_observation_pair(&pass, &fail, wires, objects,
                                    &domain, &query));
        query.now_unix = 2000;
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_MISS);
        ASSERT(result.stale_count == 2);
        query.now_unix = 0;
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_UNAVAILABLE);
        query.now_unix = 1002;
        memset(domain.producer_pubkey, 0x7a, 32);
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_MISS);
        ASSERT(result.invalid_count == 2);
        memcpy(domain.producer_pubkey, pass.producer_pubkey, 32);
        wires[1][176] ^= 1;
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   &domain, 1, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_UNAVAILABLE);
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

static bool dps_foreign_vote(struct zcl_dev_verdict_leaf_v1 *leaf,
    const uint8_t seed[32], const uint8_t pubkey[32],
    uint8_t wire[ZCL_DEV_VERDICT_LEAF_WIRE_BYTES],
    struct zcl_dev_observation_object *object)
{
    char why[128];
    uint8_t message[sizeof(DPS_LEAF_DOMAIN) - 1u +
                    ZCL_DEV_VERDICT_LEAF_UNSIGNED_WIRE_BYTES];
    if (!zcl_dev_verdict_leaf_serialize(leaf, wire, why, sizeof(why))) return false;
    memcpy(message, DPS_LEAF_DOMAIN, sizeof(DPS_LEAF_DOMAIN) - 1u);
    memcpy(message + sizeof(DPS_LEAF_DOMAIN) - 1u, wire,
           ZCL_DEV_VERDICT_LEAF_UNSIGNED_WIRE_BYTES);
    memcpy(wire + ZCL_DEV_VERDICT_LEAF_UNSIGNED_WIRE_BYTES, pubkey, 32);
    ed25519_sign(wire + ZCL_DEV_VERDICT_LEAF_UNSIGNED_WIRE_BYTES + 32,
                 message, sizeof(message), seed, pubkey);
    object->wire = wire;
    object->wire_len = ZCL_DEV_VERDICT_LEAF_WIRE_BYTES;
    return zcl_dev_verdict_leaf_parse(wire, object->wire_len, leaf, why, sizeof(why)) &&
           zcl_dev_verdict_leaf_root(leaf, object->root, why, sizeof(why));
}

static bool dps_cached_vote_intact(const struct zcl_dev_observation_object *object)
{
    uint8_t *wire = NULL;
    size_t len = 0;
    if (vcs_object_load_raw_bounded(g_dps_state, object->root, object->wire_len,
                                    &wire, &len) != 0) return false;
    bool intact = len == object->wire_len && memcmp(wire, object->wire, len) == 0;
    free(wire);
    return intact;
}

static bool dps_only_local_vote(const struct zcl_dev_observation_result_detail *result)
{
    return result->result == ZCL_DEV_OBSERVATION_INSUFFICIENT_DOMAINS &&
           result->independent_domains == 1 && result->invalid_count == 1 &&
           result->pass_count == 1 && result->pass_root_indices[0] == 0;
}

static bool dps_cached_quorum(const struct zcl_dev_observation_query *query,
    const struct zcl_dev_observation_object objects[2],
    const struct zcl_dev_observation_domain domains[2],
    const char *allow_path, const char *allowed)
{
    uint8_t roots[2][32];
    struct zcl_dev_observation_result_detail result;
    if (!vcs_object_store_init(g_dps_state)) return false;
    for (size_t i = 0; i < 2; i++) {
        memcpy(roots[i], objects[i].root, 32);
        if (!vcs_object_put_addressed(g_dps_state, roots[i],
                objects[i].wire, objects[i].wire_len)) return false;
    }
    const uint8_t (*stored)[32] = (const uint8_t (*)[32])roots;
    zcl_dev_observation_lookup_local(g_dps_state, query, stored, 2, true, domains, 2, &result);
    if (result.result != ZCL_DEV_OBSERVATION_PASS_EVIDENCE ||
        result.independent_domains != 2 || !dps_write(allow_path, "", 0, 0600)) return false;
    zcl_dev_observation_lookup_local(g_dps_state, query, stored, 2, true, domains, 2, &result);
    if (!dps_only_local_vote(&result) || !dps_cached_vote_intact(&objects[1]) ||
        !dps_write(allow_path, allowed, 65, 0600)) return false;
    /* Reinstated trust alone cannot replace a withdrawn domain mapping. */
    zcl_dev_observation_lookup_local(g_dps_state, query, stored, 2, true, domains, 1, &result);
    if (!dps_only_local_vote(&result)) return false;
    zcl_dev_observation_lookup_local(g_dps_state, query, stored, 2, true, domains, 2, &result);
    return result.result == ZCL_DEV_OBSERVATION_PASS_EVIDENCE &&
           result.independent_domains == 2 && result.pass_count == 2;
}

struct dps_allow_change {
    const char *path;
    const char *line;
    bool written;
};

static void dps_change_before_settlement(void *context)
{
    struct dps_allow_change *change = context;
    change->written = dps_write(change->path, change->line, 65, 0600);
}

/* Replace a comment with an equal-length grant after the foreign FAIL
 * has been scanned. Even a comment-only edit must invalidate the digest. */
static bool dps_settlement_refuses_change(
    const struct zcl_dev_observation_query *query,
    const struct zcl_dev_observation_object objects[2],
    const struct zcl_dev_observation_domain domains[2],
    const char *path, const char *allowed)
{
    char comment[65];
    memcpy(comment, allowed, sizeof(comment));
    comment[0] = '#';
    if (!dps_write(path, comment, sizeof(comment), 0600)) return false;
    comment[1] = '#';
    const char *updates[] = {comment, allowed};
    for (size_t i = 0; i < 2; i++) {
        struct dps_allow_change change = {.path = path, .line = updates[i]};
        struct zcl_dev_observation_result_detail result;
        zcl_dev_observation_lookup_with_hook(query, objects, 2, true, domains, 2,
            &result, dps_change_before_settlement, &change);
        if (!change.written || result.result != ZCL_DEV_OBSERVATION_UNAVAILABLE ||
            result.pass_count || result.fail_count || result.invalid_count ||
            result.independent_domains) return false;
    }
    return true;
}

static int test_dps_local_observation_domains(void)
{
    int failures = 0;
    TEST("receiver-local lookup requires independent receiver-mapped domains") {
        dps_isolate("observation_domains");
        struct zcl_dev_verdict_leaf_v1 local = dps_leaf(), remote;
        uint8_t wires[2][ZCL_DEV_VERDICT_LEAF_WIRE_BYTES];
        uint8_t seed[32], pubkey[32], secret[32];
        struct zcl_dev_observation_object objects[2] = {0};
        struct zcl_dev_observation_domain domains[2] = {0};
        struct zcl_dev_observation_query query = {0};
        struct zcl_dev_observation_result_detail result;
        char allow_path[PATH_MAX], allowed[66];
        local.observed_unix = 1000;
        ASSERT(dps_observation_object(&local, wires[0], &objects[0]));
        remote = local;
        remote.log_seq = 2;
        memset(remote.prev_log_head, 0x39, 32);
        memset(seed, 0x72, sizeof(seed));
        ed25519_keypair(pubkey, secret, seed);
        ASSERT(dps_foreign_vote(&remote, seed, pubkey, wires[1], &objects[1]));
        ASSERT(dps_allow_path(allow_path, sizeof(allow_path)));
        zcl_hex_encode(pubkey, 32, allowed);
        allowed[64] = '\n'; allowed[65] = 0;
        ASSERT(dps_write(allow_path, allowed, 65, 0600));
        memcpy(domains[0].producer_pubkey, local.producer_pubkey, 32);
        memset(domains[0].domain_root, 0x41, 32);
        memcpy(domains[1].producer_pubkey, pubkey, 32);
        memset(domains[1].domain_root, 0x42, 32);
        memcpy(query.key, local.key, 32);
        query.group = local.group;
        query.now_unix = 1001;
        query.max_age_seconds = 60;
        query.required_independent_domains = 2;
        zcl_dev_observation_lookup(&query, objects, 1, true,
                                   domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_INSUFFICIENT_DOMAINS);
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_PASS_EVIDENCE);
        ASSERT(result.independent_domains == 2 && result.pass_count == 2);
        ASSERT(dps_cached_quorum(&query, objects, domains, allow_path, allowed));
        memcpy(domains[1].domain_root, domains[0].domain_root, 32);
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_INSUFFICIENT_DOMAINS);
        ASSERT(result.independent_domains == 1 && result.pass_count == 2);
        query.required_independent_domains = 1;
        remote.verdict = ZCL_DEV_VERDICT_LEAF_FAIL;
        ASSERT(dps_foreign_vote(&remote, seed, pubkey, wires[1], &objects[1]));
        zcl_dev_observation_lookup(&query, objects, 2, true, domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_CONFLICT_EVIDENCE);
        ASSERT(unlink(allow_path) == 0);
        ASSERT(mkdir(allow_path, 0700) == 0);
        char why[96];
        ASSERT(!zcl_dev_verdict_leaf_verify(&remote, query.key, query.group, why, sizeof(why)));
        ASSERT_STR_EQ(why, ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE);
        zcl_dev_observation_lookup(&query, objects, 2, true, domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_UNAVAILABLE && result.pass_count == 0);
        ASSERT(rmdir(allow_path) == 0);
        zcl_dev_observation_lookup(&query, objects, 2, true, domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_PASS_EVIDENCE);
        ASSERT(dps_write(allow_path, "broken\n", 7, 0600));
        zcl_dev_observation_lookup(&query, objects, 2, true, domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_UNAVAILABLE && result.pass_count == 0);
        ASSERT(dps_write(allow_path, "", 0, 0600));
        zcl_dev_observation_lookup(&query, objects, 2, true, domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_PASS_EVIDENCE);
        ASSERT(result.invalid_count == 1 && result.fail_count == 0 && result.pass_count == 1);
        ASSERT(dps_settlement_refuses_change(&query, objects, domains, allow_path, allowed));
        zcl_dev_observation_lookup(&query, objects, 2, true, domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_CONFLICT_EVIDENCE);
        dps_restore();
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static int test_dps_observation(void)
{
    int failures = 0;
    uint8_t pubkey[32], signature[64];
    bool present = true;
    const char *why = NULL;
    char root[4096], dir[8192], key[8300];
    struct stat info;
    TEST("dev proof signer: observation never initializes or repairs state") {
        dps_isolate("observe_only");
        ASSERT(!zcl_dev_proof_signer_public(pubkey, &present, &why));
        ASSERT(!present);
        ASSERT(lstat(g_dps_state, &info) != 0);
        ASSERT(platform_state_root(root, sizeof(root)));
        ASSERT(snprintf(dir, sizeof(dir), "%s/proof-signer", root) > 0);
        ASSERT(snprintf(key, sizeof(key), "%s/signer.ed25519", dir) > 0);
        ASSERT(zcl_dev_proof_signer_public(pubkey, &present, &why));
        ASSERT(!present && lstat(dir, &info) != 0);
        struct zcl_dev_proof_allowlist_state list;
        ASSERT(zcl_dev_proof_signer_allowlist_state(&list, &why));
        ASSERT(!list.present && lstat(dir, &info) != 0);
        ASSERT(mkdir(dir, 0500) == 0);
        ASSERT(!zcl_dev_proof_signer_public(pubkey, &present, &why));
        ASSERT(stat(dir, &info) == 0 && (info.st_mode & 0777) == 0500);
        ASSERT(chmod(dir, 0755) == 0);
        ASSERT(!zcl_dev_proof_signer_public(pubkey, &present, &why));
        ASSERT(stat(dir, &info) == 0 && (info.st_mode & 0777) == 0755);
        ASSERT(lstat(key, &info) != 0);
        ASSERT(zcl_dev_proof_signer_sign((const uint8_t *)"x", 1u,
                                         pubkey, signature, &why));
        ASSERT(stat(dir, &info) == 0 && (info.st_mode & 0777) == 0700);
        ASSERT(zcl_dev_proof_signer_verify((const uint8_t *)"x", 1u,
                                           pubkey, signature, &why));
        ASSERT(chmod(root, 0755) == 0);
        ASSERT(!zcl_dev_proof_signer_public(pubkey, &present, &why));
        ASSERT(stat(root, &info) == 0 && (info.st_mode & 0777) == 0755);
        PASS();
    } _test_next:;
    dps_restore();
    return failures;
}
#endif

int dev_proof_signer_pq_test_run(void);

static int dps_weak_identity(void)
{
    int failures = 0;
    TEST("proof signer refuses identity points, stale outputs and zero seeds") {
        uint8_t pk[32] = {1}, sig[64] = {1}, zero[32] = {0};
        char path[PATH_MAX], line[65];
        const char *why = NULL;
        bool have = true;
        dps_isolate("weak_identity");
        ASSERT(dps_allow_path(path, sizeof(path)));
        zcl_hex_encode(pk, sizeof(pk), line);
        ASSERT(dps_write(path, line, 64, 0600));
        ASSERT(!zcl_dev_proof_signer_verify(DPS_BYTES("proof"), 5, pk, sig, &why));
        ASSERT_STR_EQ(why, ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE);
        pk[31] = 0x80;
        ASSERT(!zcl_dev_proof_signer_key_allowed(pk));
        memset(pk, 0xff, sizeof(pk));
        ASSERT(!zcl_dev_proof_signer_key_allowed(pk));
        ASSERT(!zcl_dev_proof_signer_public(NULL, &have, &why));
        ASSERT(!have);
        ASSERT(!zcl_dev_proof_signer_public(pk, NULL, &why));
        ASSERT(dps_all_zero(pk, sizeof(pk)));
        ASSERT(dps_key_path(path, sizeof(path)));
        ASSERT(dps_write(path, zero, sizeof(zero), 0600));
        ASSERT(dps_key_refused("proof"));
        PASS();
    } _test_next:;
    dps_restore();
    return failures;
}

static int dps_pq_material(void)
{
    int failures = 0;
    uint8_t sk[96], seed[72] = {0};
    char encoded[193];
    TEST("proof PQ signer rejects missing components and inconsistent local roots") {
        uint8_t pk[48], id[32], sig[ZCL_DEV_PROOF_PQ_SIG_BYTES];
        char path[PATH_MAX];
        const char *why = NULL;
        bool have = true;
        dps_isolate("pq_material");
        memset(sk, 0xa5, sizeof(sk));
        ASSERT(!zcl_dev_proof_pq_keygen(seed, pk, sk));
        ASSERT(dps_all_zero(sk, sizeof(sk)));
        memset(id, 0xa5, sizeof(id));
        ASSERT(!zcl_dev_proof_pq_key_id(1, pk, id));
        ASSERT(dps_all_zero(id, sizeof(id)));
        ASSERT(zcl_dev_proof_pq_paths(NULL, 0, path, sizeof(path)));
        memset(encoded, '0', 96);
        ASSERT(dps_write(path, encoded, 96, 0600));
        memset(sig, 0, sizeof(sig));
        ASSERT(!zcl_dev_proof_pq_verify_trusted(DPS_BYTES("proof"), 5, pk, sig, &why));
        ASSERT_STR_EQ(why, "signer_unknown");
        memset(sk, 0x72, sizeof(sk));
        ASSERT(zcl_dev_proof_pq_paths(path, sizeof(path), NULL, 0));
        zcl_hex_encode(sk, sizeof(sk), encoded);
        ASSERT(dps_write(path, encoded, sizeof(encoded) - 1, 0600));
        ASSERT(!zcl_dev_proof_pq_public(pk, &have, &why));
        ASSERT(!have && dps_all_zero(pk, sizeof(pk)));
        ASSERT_STR_EQ(why, "signer_key_unreadable");
        memset(sig, 0xa5, sizeof(sig));
        ASSERT(!zcl_dev_proof_pq_sign_deterministic(DPS_BYTES("proof"), 5, sk, pk, sig));
        ASSERT(dps_all_zero(sig, sizeof(sig)) && dps_all_zero(pk, sizeof(pk)));
        PASS();
    } _test_next:;
    memory_cleanse(sk, sizeof(sk));
    memory_cleanse(encoded, sizeof(encoded));
    dps_restore();
    return failures;
}

static int dps_verify_baseline(void)
{
    int failures = 0;
    uint8_t seed[72], sk[96];
    TEST("proof signer fixed message verify baseline and wrong purpose") {
        const uint8_t msg[] = "verdict:PASS";
        uint8_t pk[48];
        _Alignas(const char *) uint8_t sig[ZCL_DEV_PROOF_PQ_SIG_BYTES];
        char path[PATH_MAX];
        const char *why = NULL;
        dps_isolate("verify_baseline");
        memset(seed, 0x53, sizeof(seed));
        ASSERT(dps_key_path(path, sizeof(path)));
        ASSERT(dps_write(path, seed, 32, 0600));
        ASSERT(zcl_dev_proof_signer_sign(msg, sizeof(msg), pk, sig, &why));
        int64_t start = platform_time_monotonic_us();
        for (unsigned i = 0; i < 16; i++)
            ASSERT(zcl_dev_proof_signer_verify(msg, sizeof(msg), pk, sig, &why));
        int64_t ed = platform_time_monotonic_us() - start;
        ASSERT(!zcl_dev_proof_signer_verify(msg, sizeof(msg), pk, sig, (const char **)(void *)sig));
        ASSERT(zcl_dev_proof_pq_keygen(seed, pk, sk));
        ASSERT(zcl_dev_proof_pq_sign_deterministic(msg, sizeof(msg), sk, pk, sig));
        start = platform_time_monotonic_us();
        for (unsigned i = 0; i < 16; i++)
            ASSERT(zcl_dev_proof_pq_verify(msg, sizeof(msg), pk, sig));
        int64_t pq = platform_time_monotonic_us() - start;
        char line[97];
        zcl_hex_encode(pk, sizeof(pk), line);
        ASSERT(zcl_dev_proof_pq_paths(NULL, 0, path, sizeof(path)));
        ASSERT(dps_write(path, line, 96, 0600));
        start = platform_time_monotonic_us();
        for (unsigned i = 0; i < 16; i++)
            ASSERT(zcl_dev_proof_pq_verify_trusted(msg, sizeof(msg), pk, sig, &why));
        int64_t trusted = platform_time_monotonic_us() - start;
        ASSERT(dps_write(path, "# revoked", 9, 0600));
        ASSERT(!zcl_dev_proof_pq_verify_trusted(msg, sizeof(msg), pk, sig, &why));
        ASSERT_STR_EQ(why, "signer_unknown");
        printf("F10 iterations=16 ed25519_trusted_us/op=%.2f slh192s_raw_us/op=%.2f "
               "slh192s_allowlist_us/op=%.2f\n",
               (double)ed / 16, (double)pq / 16, (double)trusted / 16);
        ASSERT(!zcl_dev_proof_pq_verify(DPS_BYTES("receipt:PASS"), sizeof(msg), pk, sig));
        memset(sig + sizeof(sig) / 2, 0, sizeof(sig) / 2);
        ASSERT(!zcl_dev_proof_pq_verify(msg, sizeof(msg), pk, sig));
        PASS();
    } _test_next:;
    memory_cleanse(seed, sizeof(seed));
    memory_cleanse(sk, sizeof(sk));
    dps_restore();
    return failures;
}

int test_dev_proof_signer(void)
{
    int failures = 0;
    failures += dev_proof_signer_pq_test_run();
    failures += dps_weak_identity();
    failures += dps_pq_material();
    failures += dps_verify_baseline();
    failures += test_dps_round_trip();
#if !defined(_WIN32)
    failures += test_dps_observation();
#endif
    failures += test_dps_flipped_byte();
    failures += test_dps_unsigned_record();
    failures += test_dps_allowlist();
    failures += test_dps_remote_toolchain();
#if !defined(_WIN32)
    failures += test_dps_remote_toolchain_wiring();
    failures += test_dps_replay();
#endif
    failures += test_dps_key_unreadable();
#if !defined(_WIN32)
    failures += test_dps_key_symlink();
    failures += test_dps_key_shape();
    failures += test_dps_key_create();
    failures += test_dps_allowlist_shape();
#endif
    failures += test_dps_receipt_tamper();
    failures += test_dps_receipt_malformed();
    failures += test_dps_leaf_round_trip();
    failures += test_dps_leaf_tamper();
    failures += test_dps_leaf_bounds();
    failures += test_dps_local_observation_lookup();
    failures += test_dps_local_observation_cas();
    failures += test_dps_local_observation_stale();
    failures += test_dps_local_observation_domains();
#if !defined(_WIN32)
    failures += test_dps_hook_admission();
    failures += test_dps_hook_running_eta();
#endif
    dps_restore();
    return failures;
}
