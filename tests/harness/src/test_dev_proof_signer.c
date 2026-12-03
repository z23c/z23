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

#include "base/hex.h"
#include "crypto/ed25519.h"
#include "dev_proof.h"
#include "dev_proof_observation_lookup.h"
#include "dev_proof_receipt.h"
#include "dev_proof_signer.h"
#include "sha3/sha3.h"
#include "platform/state_root.h"
#include "vcs/vcs_object.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#if !defined(_WIN32)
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
            ASSERT(strcmp(why, "signer_unknown") == 0);
            struct zcl_dev_proof_allowlist_state bad;
            ASSERT(zcl_dev_proof_signer_allowlist_state(&bad, &why_token));
            ASSERT(bad.present && bad.trusted == 0 && bad.malformed == 1);
            ASSERT(!bad.self_listed);
        }
        /* Malformed and commented lines are counted and skipped; the trusted
         * key may be the last line with no trailing newline. */
        int n = snprintf(line, sizeof(line),
                         "# boxes that may push here\n"
                         "\n"
                         "   not-a-key\n"
                         "%s", hex);
        ASSERT(n > 0 && (size_t)n < sizeof(line));
        ASSERT(dps_write(allow, line, (size_t)n, 0600));
        ASSERT(dps_validate(&parsed, why, sizeof(why)));

        struct zcl_dev_proof_allowlist_state state;
        ASSERT(zcl_dev_proof_signer_allowlist_state(&state, &why_token));
        ASSERT(state.present);
        ASSERT(state.trusted == 1);
        ASSERT(state.malformed == 1);
        ASSERT(!state.self_listed);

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

static bool dps_toolchain(const struct zcl_dev_acceptance_receipt_v1 *r,
                          uint8_t h[4][ZCL_DEV_PROOF_ROOT_BYTES], char *why,
                          size_t cap)
{
    return zcl_dev_proof_receipt_toolchain_check(r, h[0], h[1], h[2], h[3],
                                                 why, cap);
}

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

static int test_dps_local_observation_domains(void)
{
    int failures = 0;
    TEST("receiver-local lookup requires independent receiver-mapped domains") {
        dps_isolate("observation_domains");
        struct zcl_dev_verdict_leaf_v1 local = dps_leaf(), remote;
        uint8_t wires[2][ZCL_DEV_VERDICT_LEAF_WIRE_BYTES];
        uint8_t seed[32], pubkey[32], secret[32];
        uint8_t message[sizeof(DPS_LEAF_DOMAIN) - 1u +
                        ZCL_DEV_VERDICT_LEAF_UNSIGNED_WIRE_BYTES];
        struct zcl_dev_observation_object objects[2] = {0};
        struct zcl_dev_observation_domain domains[2] = {0};
        struct zcl_dev_observation_query query = {0};
        struct zcl_dev_observation_result_detail result;
        char why[128], allow_path[PATH_MAX], allowed[66];
        local.observed_unix = 1000;
        ASSERT(dps_observation_object(&local, wires[0], &objects[0]));
        remote = local;
        remote.log_seq = 2;
        memset(remote.prev_log_head, 0x39, 32);
        memset(seed, 0x72, sizeof(seed));
        ed25519_keypair(pubkey, secret, seed);
        ASSERT(zcl_dev_verdict_leaf_serialize(&remote, wires[1], why, sizeof(why)));
        memcpy(message, DPS_LEAF_DOMAIN, sizeof(DPS_LEAF_DOMAIN) - 1u);
        memcpy(message + sizeof(DPS_LEAF_DOMAIN) - 1u, wires[1],
               ZCL_DEV_VERDICT_LEAF_UNSIGNED_WIRE_BYTES);
        memcpy(wires[1] + ZCL_DEV_VERDICT_LEAF_UNSIGNED_WIRE_BYTES,
               pubkey, 32);
        ed25519_sign(wires[1] + ZCL_DEV_VERDICT_LEAF_UNSIGNED_WIRE_BYTES + 32,
                     message, sizeof(message), seed, pubkey);
        ASSERT(zcl_dev_verdict_leaf_parse(wires[1], sizeof(wires[1]),
                                           &remote, why, sizeof(why)));
        ASSERT(zcl_dev_verdict_leaf_root(&remote, objects[1].root,
                                          why, sizeof(why)));
        objects[1].wire = wires[1];
        objects[1].wire_len = sizeof(wires[1]);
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
        memcpy(domains[1].domain_root, domains[0].domain_root, 32);
        zcl_dev_observation_lookup(&query, objects, 2, true,
                                   domains, 2, &result);
        ASSERT(result.result == ZCL_DEV_OBSERVATION_INSUFFICIENT_DOMAINS);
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

int test_dev_proof_signer(void)
{
    int failures = 0;
    failures += dev_proof_signer_pq_test_run();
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
#endif
    failures += test_dps_key_unreadable();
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
