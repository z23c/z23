/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: verify returned foreign proof receipts against independent pins.
 * Synthetic proof claims are signed by real isolated native signer keys.
 * Path cases stop before import and prove no proof execution or placement. */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#endif
#include "test/test_core.h"
#include "base/hex.h"
#include "dev_proof_remote.h"
#include "dev_proof_coverage.h"
#include "dev_proof_observation.h"
#include "dev_proof_observation_lookup.h"
#include "platform/time_compat.h"
#include "dev_proof_signer.h"
#include "util/safe_alloc.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if !defined(_WIN32)
#include "test/dev_proof_remote_fixture.h"
#include "vcs/vcs_object.h"
#include <dirent.h>
#include <unistd.h>

extern char **environ;

#define DPR_LOCAL "1111111111111111111111111111111111111111"
#define DPR_BASE "2222222222222222222222222222222222222222"

struct dpr_fixture {
    char root[4096], requester[4096], workers[3][4096];
    char *saved_xdg;
    bool had_xdg;
    struct zcl_dev_proof_remote_expectation expected;
    uint8_t keys[3][32], host[4][32];
    unsigned captures;
    bool capture_available;
    bool capture_missing;
    const char *retire_during_capture;
};

#define DPR_CHECK(label, condition) do { \
    bool dpr_ok = (condition); \
    printf("  dev_proof_remote: %s... %s\n", (label), dpr_ok ? "OK" : "FAIL"); \
    if (!dpr_ok) failures++; \
} while (0)

/* This supplies the fixture host's independently configured identity, never
 * roots taken from a returned receipt. Native admission still decides trust
 * and compares every toolchain root; mismatch/capture-failure cases exercise it. */
static bool dpr_capture(void *ctx, uint8_t roots[4][32], char *why, size_t cap)
{
    struct dpr_fixture *f = ctx;
    f->captures++;
    if (f->retire_during_capture && unlink(f->retire_during_capture) != 0)
        return false;
    if (!f->capture_available) {
        if (why && cap) (void)snprintf(why, cap, "fixture_capture_failed");
        return false;
    }
    memcpy(roots, f->host, sizeof(f->host));
    return true;
}

static struct zcl_dev_acceptance_receipt_v1 dpr_claim(const struct dpr_fixture *f)
{
    struct zcl_dev_acceptance_receipt_v1 r = {0};
    (void)zcl_dev_proof_oid_decode(DPR_LOCAL, r.local_commit, &r.local_commit_len);
    (void)zcl_dev_proof_oid_decode(DPR_BASE, r.remote_base, &r.remote_base_len);
    memcpy(r.source_root, f->expected.source_root, 32);
    memcpy(r.source_cas_root, f->expected.source_cas_root, 32);
    memcpy(r.changed_set_root, f->expected.changed_set_root, 32);
    memcpy(r.impact_policy_root, f->expected.impact_policy_root, 32);
    memset(r.mutation_root, 0x45, 32);
    memcpy(r.compiler_root, f->host[0], 32);
    memcpy(r.flags_root, f->host[1], 32);
    memcpy(r.environment_root, f->host[2], 32);
    memcpy(r.build_graph_root, f->host[3], 32);
    for (size_t i = 0; i < ZCL_DEV_PROOF_DIMENSIONS; i++) {
        memset(r.dimensions[i].receipt_root, (int)(0x61u + i), 32);
        r.dimensions[i].selected = 1;
        r.dimensions[i].ran = 1;
    }
    r.policy_version = ZCL_DEV_PROOF_POLICY_VERSION;
    r.complete = 1;
    r.created_unix = 1757030400u;
    r.elapsed_ms = 1234;
    return r;
}

static bool dpr_signed_in(struct dpr_fixture *f,
    struct zcl_dev_acceptance_receipt_v1 *r, const char *state,
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES])
{
    if (setenv("XDG_STATE_HOME", state, 1) != 0) return false;
    bool ok = zcl_dev_proof_receipt_child_set_root(r, r->child_set_root) &&
              zcl_dev_proof_receipt_seal(r) &&
              zcl_dev_proof_receipt_serialize(r, wire);
    if (setenv("XDG_STATE_HOME", f->requester, 1) != 0) ok = false;
    return ok;
}

static bool dpr_signed(struct dpr_fixture *f,
    struct zcl_dev_acceptance_receipt_v1 *r, unsigned worker,
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES])
{
    return worker < 3u && dpr_signed_in(f, r, f->workers[worker], wire);
}

static bool dpr_allow(struct dpr_fixture *f)
{
    char path[4096], hex[65];
    if (setenv("XDG_STATE_HOME", f->requester, 1) != 0 ||
        !zcl_dev_proof_signer_paths(NULL, 0, path, sizeof(path))) return false;
    FILE *out = fopen(path, "wb");
    if (!out) return false;
    bool ok = true;
    /* Workers A and B are BOTH trusted. C deliberately is not. */
    for (unsigned i = 0; i < 2u; i++) {
        zcl_hex_encode(f->keys[i], 32, hex);
        if (fprintf(out, "%s\n", hex) < 0) ok = false;
    }
    if (fclose(out) != 0) ok = false;
#if !defined(_WIN32)
    if (chmod(path, 0600) != 0) ok = false;
#endif
    return ok;
}

static bool dpr_setup(struct dpr_fixture *f)
{
    memset(f, 0, sizeof(*f));
    const char *prior = getenv("XDG_STATE_HOME");
    f->had_xdg = prior != NULL;
    if (prior) {
        f->saved_xdg = zcl_strdup(prior, "remote proof fixture state");
        if (!f->saved_xdg) return false;
    }
    test_make_tmpdir(f->root, sizeof(f->root), "dev_proof_remote", "receipt");
    int n = snprintf(f->requester, sizeof(f->requester), "%s/requester", f->root);
    if (n < 0 || (size_t)n >= sizeof(f->requester)) return false;
    f->expected.local_commit = DPR_LOCAL;
    f->expected.remote_base = DPR_BASE;
    /* Typed request fixture values are pinned BEFORE any returned wire.
     * They are not derived from that wire or asserted to prove a real tree. */
    memset(f->expected.source_root, 0x11, 32);
    memset(f->expected.source_cas_root, 0x22, 32);
    memset(f->expected.changed_set_root, 0x33, 32);
    memset(f->expected.impact_policy_root, 0x44, 32);
    for (unsigned i = 0; i < 4u; i++) memset(f->host[i], (int)(0x51u + i), 32);
    f->capture_available = true;
    for (unsigned i = 0; i < 3u; i++) {
        n = snprintf(f->workers[i], sizeof(f->workers[i]), "%s/worker-%u", f->root, i);
        if (n < 0 || (size_t)n >= sizeof(f->workers[i])) return false;
        struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
        uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
        if (!dpr_signed(f, &r, i, wire) ||
            setenv("XDG_STATE_HOME", f->workers[i], 1) != 0) return false;
        bool present = false;
        const char *why = NULL;
        if (!zcl_dev_proof_signer_public(f->keys[i], &present, &why) || !present)
            return false;
    }
    if (memcmp(f->keys[0], f->keys[1], 32) == 0) return false;
    memcpy(f->expected.signer_pubkey, f->keys[0], 32);
    return dpr_allow(f);
}

static bool dpr_cleanup(struct dpr_fixture *f)
{
    bool ok = f->had_xdg
        ? f->saved_xdg && setenv("XDG_STATE_HOME", f->saved_xdg, 1) == 0
        : unsetenv("XDG_STATE_HOME") == 0;
    free(f->saved_xdg);
    if (f->root[0] && test_rm_rf_recursive(f->root) != 0) ok = false;
    return ok;
}

static bool dpr_refused(struct dpr_fixture *f, const uint8_t *wire, size_t len,
    const struct zcl_dev_proof_remote_expectation *expected, const char *reason)
{
    struct zcl_dev_acceptance_receipt_v1 out;
    memset(&out, 0xa5, sizeof(out));
    unsigned char before[sizeof(out)];
    memcpy(before, &out, sizeof(out));
    char why[160] = "not set";
    bool accepted = zcl_dev_proof_remote_verify(wire, len, expected,
        f->capture_missing ? NULL : dpr_capture, f, &out, why, sizeof(why));
    bool ok = !accepted && strcmp(why, reason) == 0 &&
              memcmp(before, &out, sizeof(out)) == 0;
    if (!ok) printf("    accepted=%d why=%s expected=%s output_unchanged=%d\n",
        accepted, why, reason, memcmp(before, &out, sizeof(out)) == 0);
    return ok;
}

static int dpr_revocation(struct dpr_fixture *f)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f), out = {0};
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    char path[4096], why[160];
    bool ready = dpr_signed(f, &r, 0, wire) &&
        zcl_dev_proof_signer_paths(NULL, 0, path, sizeof(path)) &&
        zcl_dev_proof_remote_verify(wire, sizeof(wire), &f->expected,
            dpr_capture, f, &out, why, sizeof(why));
    DPR_CHECK("assigned signer initially eligible", ready);
    if (!ready) return failures;
    unsigned before = f->captures;
    f->retire_during_capture = path;
    bool refused = dpr_refused(f, wire, sizeof(wire), &f->expected, "signer_unknown");
    f->retire_during_capture = NULL;
    DPR_CHECK("revocation during host capture prevents settlement",
        refused && f->captures == before + 1u);
    DPR_CHECK("replayed receipt still refused after revocation",
        dpr_refused(f, wire, sizeof(wire), &f->expected, "signer_unknown"));
    DPR_CHECK("restored signer admits the same signed bytes", dpr_allow(f) &&
        zcl_dev_proof_remote_verify(wire, sizeof(wire), &f->expected,
            dpr_capture, f, &out, why, sizeof(why)));
    return failures;
}

static int dpr_positive(struct dpr_fixture *f)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f), out = {0};
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    char why[160] = "not cleared";
    bool made = dpr_signed(f, &r, 0, wire);
    unsigned before = f->captures;
    bool accepted = made && zcl_dev_proof_remote_verify(wire, sizeof(wire),
        &f->expected, dpr_capture, f, &out, why, sizeof(why));
    DPR_CHECK("trusted foreign receipt reaches native toolchain admission",
        accepted && why[0] == '\0' && f->captures == before + 1u &&
        !zcl_dev_proof_receipt_signer_is_local(&out) &&
        memcmp(out.signer_pubkey, f->expected.signer_pubkey, 32) == 0);
    /* Host-local mutation tokens and arbitrary new TTLs are NOT portable
     * return-receipt requirements. A genuinely signed old claim is reusable. */
    r.mutation_root[0] ^= 1u;
    r.created_unix = 1;
    made = dpr_signed(f, &r, 0, wire);
    DPR_CHECK("no cross-host mutation comparison or added TTL",
        made && zcl_dev_proof_remote_verify(wire, sizeof(wire), &f->expected,
            dpr_capture, f, &out, why, sizeof(why)));
    return failures;
}

static int dpr_pinned_roots(struct dpr_fixture *f)
{
    int failures = 0;
    const struct { size_t offset; const char *why; } fields[] = {
        {offsetof(struct zcl_dev_acceptance_receipt_v1, source_root), "remote_source_root_mismatch"},
        {offsetof(struct zcl_dev_acceptance_receipt_v1, source_cas_root), "remote_source_cas_root_mismatch"},
        {offsetof(struct zcl_dev_acceptance_receipt_v1, changed_set_root), "remote_changed_set_root_mismatch"},
        {offsetof(struct zcl_dev_acceptance_receipt_v1, impact_policy_root), "remote_impact_policy_root_mismatch"},
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
        ((uint8_t *)&r)[fields[i].offset] ^= 1u;
        uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
        bool made = dpr_signed(f, &r, 0, wire);
        DPR_CHECK(fields[i].why, made && dpr_refused(f, wire, sizeof(wire), &f->expected, fields[i].why));
    }
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
    memcpy(r.source_root, f->expected.source_cas_root, 32);
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    bool made = dpr_signed(f, &r, 0, wire);
    DPR_CHECK("CAS identity cannot substitute for Git-derived source identity",
        made && dpr_refused(f, wire, sizeof(wire), &f->expected, "remote_source_root_mismatch"));
    return failures;
}

static int dpr_pairs_and_signers(struct dpr_fixture *f)
{
    int failures = 0;
    for (unsigned which = 0; which < 2u; which++) {
        struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
        if (which == 0) r.local_commit[0] ^= 1u;
        else r.remote_base[19] ^= 0x80u;
        uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
        bool made = dpr_signed(f, &r, 0, wire);
        DPR_CHECK("single-bit signed candidate/base tamper refused",
            made && dpr_refused(f, wire, sizeof(wire), &f->expected, "receipt_commit_or_base_mismatch"));
    }
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    bool made = dpr_signed(f, &r, 1, wire);
    char why[160];
    DPR_CHECK("other trusted signer passes native admission first",
        made && zcl_dev_proof_receipt_admit(&r, DPR_LOCAL, DPR_BASE, dpr_capture, f, why, sizeof(why)));
    DPR_CHECK("other TRUSTED signer still differs from pinned expected signer",
        made && dpr_refused(f, wire, sizeof(wire), &f->expected, "remote_signer_mismatch"));
    r = dpr_claim(f);
    made = dpr_signed(f, &r, 2, wire);
    DPR_CHECK("untrusted signer refused by real native allowlist",
        made && dpr_refused(f, wire, sizeof(wire), &f->expected, "signer_unknown"));
    r = dpr_claim(f);
    made = dpr_signed(f, &r, 0, wire);
    struct zcl_dev_proof_remote_expectation expected = f->expected;
    expected.signer_pubkey[31] ^= 1u;
    DPR_CHECK("single-bit pinned signer hash tamper refused",
        made && dpr_refused(f, wire, sizeof(wire), &expected, "remote_signer_mismatch"));
    return failures;
}

static int dpr_toolchains(struct dpr_fixture *f,
    const struct zcl_dev_proof_remote_expectation *expected, const char *state)
{
    int failures = 0;
    const struct { size_t offset; const char *name; } fields[] = {
        {offsetof(struct zcl_dev_acceptance_receipt_v1, compiler_root), "compiler_root"},
        {offsetof(struct zcl_dev_acceptance_receipt_v1, flags_root), "flags_root"},
        {offsetof(struct zcl_dev_acceptance_receipt_v1, environment_root), "environment_root"},
        {offsetof(struct zcl_dev_acceptance_receipt_v1, build_graph_root), "build_graph_root"},
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
        ((uint8_t *)&r)[fields[i].offset] ^= 1u;
        uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
        char why[160];
        snprintf(why, sizeof(why), "remote_toolchain_mismatch:%s", fields[i].name);
        bool made = dpr_signed_in(f, &r, state, wire);
        unsigned before = f->captures;
        bool refused = made && dpr_refused(f, wire, sizeof(wire), expected, why);
        DPR_CHECK(why, refused && f->captures == before + 1u);
    }
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    bool made = dpr_signed_in(f, &r, state, wire);
    f->capture_available = false;
    unsigned before = f->captures;
    bool refused = made && dpr_refused(f, wire, sizeof(wire), expected,
                                      "remote_toolchain_unverifiable:fixture_capture_failed");
    f->capture_available = true;
    DPR_CHECK("unavailable native host capture fails closed", refused && f->captures == before + 1u);
    return failures;
}

static int dpr_local_signer(struct dpr_fixture *f)
{
    int failures = 0;
    struct zcl_dev_proof_remote_expectation expected = f->expected;
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f), out = {0};
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    bool made = dpr_signed_in(f, &r, f->requester, wire);
    /* Pin the actual requester's identity from its native key store, not from
     * returned receipt bytes. This key is trusted locally without allowlisting. */
    bool present = false;
    const char *key_why = NULL;
    bool pinned = zcl_dev_proof_signer_public(expected.signer_pubkey, &present, &key_why);
    char why[160] = "not cleared";
    unsigned before = f->captures;
    bool accepted = made && pinned && present && zcl_dev_proof_remote_verify(
        wire, sizeof(wire), &expected, dpr_capture, f, &out, why, sizeof(why));
    DPR_CHECK("requester-local signer still requires strict host identity capture",
        accepted && why[0] == '\0' && zcl_dev_proof_receipt_signer_is_local(&out) &&
        f->captures == before + 1u);
    if (!made || !pinned || !present) return failures + 1;
    failures += dpr_toolchains(f, &expected, f->requester);
    r = dpr_claim(f);
    made = dpr_signed_in(f, &r, f->requester, wire);
    before = f->captures;
    f->capture_missing = true;
    bool refused = made && dpr_refused(f, wire, sizeof(wire), &expected, "remote_arguments_invalid");
    f->capture_missing = false;
    DPR_CHECK("requester-local signer cannot omit host capture", refused && f->captures == before);
    char path[4096];
    bool located = zcl_dev_proof_signer_paths(path, sizeof(path), NULL, 0);
    f->retire_during_capture = located ? path : NULL;
    refused = made && located && dpr_refused(f, wire, sizeof(wire), &expected, "signer_unknown");
    f->retire_during_capture = NULL;
    DPR_CHECK("explicit retirement during capture ends automatic local trust", refused);
    return failures;
}

static int dpr_incomplete(struct dpr_fixture *f)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    r.complete = 0;
    bool made = dpr_signed(f, &r, 0, wire);
    DPR_CHECK("signed incomplete proof refused", made && dpr_refused(f, wire,
        sizeof(wire), &f->expected, "receipt_policy_incomplete"));
    r = dpr_claim(f);
    r.dimensions[ZCL_DEV_PROOF_TEST].selected = 2;
    made = dpr_signed(f, &r, 0, wire);
    DPR_CHECK("signed partially executed proof refused", made && dpr_refused(f, wire,
        sizeof(wire), &f->expected, "receipt_dimension_incomplete"));
    r = dpr_claim(f);
    r.policy_version--;
    made = dpr_signed(f, &r, 0, wire);
    DPR_CHECK("signed stale policy refused", made && dpr_refused(f, wire,
        sizeof(wire), &f->expected, "receipt_schema_old"));
    return failures;
}

static int dpr_frames(struct dpr_fixture *f)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES + 1u];
    bool made = dpr_signed(f, &r, 0, wire);
    const size_t lengths[] = {0, 1, ZCL_DEV_PROOF_WIRE_BYTES - 1u, sizeof(wire)};
    wire[ZCL_DEV_PROOF_WIRE_BYTES] = 0;
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++)
        DPR_CHECK("truncated or extended physical receipt refused", made && dpr_refused(
            f, wire, lengths[i], &f->expected, "remote_receipt_parse_failed"));
    uint8_t legacy[ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES];
    memcpy(legacy, wire, sizeof(legacy));
    memset(legacy + ZCL_DEV_PROOF_WIRE_VERSION_OFFSET, 0, 4);
    legacy[ZCL_DEV_PROOF_WIRE_VERSION_OFFSET] = 1;
    DPR_CHECK("valid unsigned remote frame refused at the signed-size boundary",
        made && dpr_refused(f, legacy, sizeof(legacy), &f->expected,
            "remote_receipt_parse_failed"));
    wire[14] ^= 1u;
    DPR_CHECK("malformed reserved receipt bits refused", made && dpr_refused(
        f, wire, ZCL_DEV_PROOF_WIRE_BYTES, &f->expected, "remote_receipt_parse_failed"));
    wire[14] ^= 1u;
    wire[ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES - 1u] ^= 1u;
    DPR_CHECK("single-bit sealed digest tamper refused", made && dpr_refused(f, wire,
        ZCL_DEV_PROOF_WIRE_BYTES, &f->expected, "signature_invalid"));
    wire[ZCL_DEV_PROOF_UNSIGNED_WIRE_BYTES - 1u] ^= 1u;
    wire[ZCL_DEV_PROOF_WIRE_BYTES - 1u] ^= 1u;
    DPR_CHECK("corrupted signature refused", made && dpr_refused(f, wire,
        ZCL_DEV_PROOF_WIRE_BYTES, &f->expected, "signature_invalid"));
    return failures;
}

static int dpr_missing_pins(struct dpr_fixture *f)
{
    int failures = 0;
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    bool made = dpr_signed(f, &r, 0, wire);
    const size_t fields[] = {
        offsetof(struct zcl_dev_proof_remote_expectation, signer_pubkey),
        offsetof(struct zcl_dev_proof_remote_expectation, source_root),
        offsetof(struct zcl_dev_proof_remote_expectation, source_cas_root),
        offsetof(struct zcl_dev_proof_remote_expectation, changed_set_root),
        offsetof(struct zcl_dev_proof_remote_expectation, impact_policy_root),
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        struct zcl_dev_proof_remote_expectation expected = f->expected;
        memset((uint8_t *)&expected + fields[i], 0, 32);
        DPR_CHECK("missing independent signer/root pin refuses", made &&
            dpr_refused(f, wire, sizeof(wire), &expected, "remote_arguments_invalid"));
    }
    DPR_CHECK("missing returned bytes refuses", made &&
        dpr_refused(f, NULL, sizeof(wire), &f->expected, "remote_arguments_invalid"));
    struct zcl_dev_proof_remote_expectation expected = f->expected;
    expected.remote_base = "not-an-oid";
    DPR_CHECK("invalid pinned base refuses", made &&
        dpr_refused(f, wire, sizeof(wire), &expected, "remote_arguments_invalid"));
    return failures;
}

static bool dpr_publish_timed(struct dpr_fixture *f, uint64_t created, uint32_t elapsed)
{
    struct zcl_dev_acceptance_receipt_v1 r = dpr_claim(f);
    r.created_unix = created;
    r.elapsed_ms = elapsed;
    r.coverage_required = true;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    return dpr_signed(f, &r, 0, wire) &&
        rpp_write(f->root, DPR_STATE "receipts/" DPR_PAIR ".receipt", wire, sizeof(wire), 0600);
}

static bool dpr_publish_fixture(struct dpr_fixture *f, uint64_t created)
{
    return dpr_publish_timed(f, created, 1234);
}

static bool dpr_secret(void *ctx, uint8_t roots[4][32], char *why, size_t cap)
{
    (void)ctx;
    (void)roots;
    (void)snprintf(why, cap, "%s", (const char *)ctx);
    return false;
}

static int dpr_prechecks(struct dpr_fixture *f, struct zcl_dev_proof_remote_run run)
{
    int failures = 0;
    char why[160];
    struct zcl_dev_acceptance_receipt_v1 out = {0};
#define DPR_SETTLE(gen) zcl_dev_proof_remote_settle(&run, gen, f->root, dpr_capture, f, \
                                                     &out, why, sizeof(why))
    DPR_CHECK("late callback fenced", !DPR_SETTLE(1) && !strcmp(why, "remote_generation_inactive"));
    DPR_CHECK("capture diagnostic redacted", !zcl_dev_proof_remote_settle(&run, 2,
        f->root, dpr_secret, "token=fixture-only", &out, why, sizeof(why)) &&
        !strcmp(why, "remote_toolchain_unverifiable:capture_failed"));
    DPR_CHECK("symbol-shaped secret redacted", !zcl_dev_proof_remote_settle(&run, 2,
        f->root, dpr_secret, "private_token_12345", &out, why, sizeof(why)) &&
        !strcmp(why, "remote_toolchain_unverifiable:capture_failed"));
    DPR_CHECK("signed pair alone insufficient", !DPR_SETTLE(2) && !strcmp(why, "coverage_missing"));
    return failures;
}

static int dpr_missing_store(struct dpr_fixture *f, struct zcl_dev_proof_remote_run run)
{
    int failures = 0;
    char why[160];
    struct zcl_dev_acceptance_receipt_v1 out = {0};
    int64_t now = clock_now_monotonic_ns() / 1000000;
    const char *roots[] = {NULL, ""};
    for (size_t i = 0; i < 2; i++) {
        struct zcl_dev_proof_remote_run fresh = run;
        fresh.store_root = roots[i];
        DPR_CHECK("missing store refuses fresh selection",
            !zcl_dev_proof_remote_select(&fresh, now, 60000) &&
            !fresh.generation && !fresh.attempted && !fresh.deadline_ms);
    }
    const struct zcl_dev_proof_replay_policy *policy = run.policy;
    run.policy = NULL;
    run.store_root = NULL;
    DPR_CHECK("scheduling alone needs no store", zcl_dev_proof_remote_select(&run, now, 60000));
    run.policy = policy;
    for (size_t i = 0; i < 2; i++) {
        run.store_root = roots[i];
        DPR_CHECK("missing store refuses live selection and settlement",
            !zcl_dev_proof_remote_select(&run, now, 60000) && !DPR_SETTLE(1) &&
            !strcmp(why, "coverage_receiver_policy_invalid") && !run.settled && !out.has_signature);
    }
    run.store_root = f->root;
    DPR_CHECK("late store cannot replace pre-selection snapshot",
        !zcl_dev_proof_remote_select(&run, now, 60000) && !DPR_SETTLE(1) &&
        !strcmp(why, "coverage_receiver_policy_invalid") && !run.settled && !out.has_signature);
    return failures;
}

static int dpr_replay_checks(struct dpr_fixture *f, struct zcl_dev_proof_remote_run run,
    struct zcl_dev_proof_replay_policy policy)
{
    int failures = 0;
    char why[160];
    struct zcl_dev_acceptance_receipt_v1 out = {0};
    run.policy = &policy;
    DPR_CHECK("stale signed pair refused", !DPR_SETTLE(2) && !strcmp(why, "remote_receipt_outside_window"));
    DPR_CHECK("selected signer cannot settle a prior receipt inside the age window",
        dpr_publish_fixture(f, run.selected_unix - 1) && !DPR_SETTLE(2) &&
        !strcmp(why, "remote_receipt_before_selection") && !out.has_signature && !run.settled);
    policy.required_count = 2;
    DPR_CHECK("omitted required group refused", dpr_publish_fixture(f, (uint64_t)platform_time_wall_unix()) &&
        !DPR_SETTLE(2) && strstr(why, "coverage_group_missing") && !out.has_signature);
    policy.required_count = 1;
    DPR_CHECK("replacement settles once", DPR_SETTLE(2) && out.has_signature && run.settled);
    DPR_CHECK("duplicate settlement fenced", !DPR_SETTLE(2) && !strcmp(why, "remote_generation_inactive"));
    return failures;
}

static int64_t dpr_fixed_wall_ms(void *ctx)
{
    (void)ctx;
    return INT64_C(1757030400000);
}

static int dpr_retained_pair(struct dpr_fixture *f, struct zcl_dev_proof_remote_run run,
    struct zcl_dev_proof_replay_policy policy, uint64_t offset, const char *label)
{
    int failures = 0;
    char why[160];
    struct zcl_dev_acceptance_receipt_v1 out = {0};
    int64_t now = clock_now_monotonic_ns() / 1000000;
    policy.max_future_seconds = 5;
    run.policy = &policy;
    uint64_t created = (uint64_t)platform_time_wall_unix() + offset;
    bool ready = dpr_publish_fixture(f, created) &&
        zcl_dev_proof_remote_select(&run, now, 60000) &&
        created == run.selected_unix + offset;
    DPR_CHECK(label,
        ready && !DPR_SETTLE(1) && !strcmp(why, "remote_receipt_before_selection") &&
        !out.has_signature && !run.settled);
    DPR_CHECK("new signed bytes at the same timestamp settle after live reselect",
        ready && dpr_publish_timed(f, created, 1235) &&
        zcl_dev_proof_remote_select(&run, now, 60000) &&
        DPR_SETTLE(1) && out.elapsed_ms == 1235 && run.settled);
    return failures;
}

static bool dpr_record_fail(struct dpr_fixture *f, const char *store,
    const struct zcl_dev_coverage_log_row *row, uint8_t root[32])
{
    char why[160];
    bool ready = setenv("XDG_STATE_HOME", f->workers[1], 1) == 0 &&
        zcl_dev_observation_record(store, row->key, row->group,
            ZCL_DEV_VERDICT_LEAF_FAIL, 4, root, why, sizeof(why));
    return setenv("XDG_STATE_HOME", f->requester, 1) == 0 && ready;
}

/* Derive a valid PASS manifest at the producer even when the receiver
 * already holds a FAIL. Transfer the exact signed observation last. */
static bool dpr_later_pass(struct dpr_fixture *f, const char *store,
    const struct zcl_dev_coverage_log_row *row, uint8_t pass[32])
{
    char producer[4096];
    bool ready = rpp_path(producer, sizeof(producer), f->root, "producer") &&
        !setenv("XDG_STATE_HOME", f->workers[0], 1) &&
        rpp_manifest(f->root, dpr_claim(f), producer, row, pass);
    if (setenv("XDG_STATE_HOME", f->requester, 1) || !ready) return false;
    uint8_t *wire = NULL;
    size_t len = 0;
    bool ok = !vcs_object_load_raw_bounded(producer, pass, ZCL_DEV_VERDICT_LEAF_WIRE_BYTES,
        &wire, &len) && len == ZCL_DEV_VERDICT_LEAF_WIRE_BYTES &&
        vcs_object_put_addressed(store, pass, wire, len);
    free(wire);
    return ok;
}

static int dpr_conflict(struct dpr_fixture *f, struct zcl_dev_proof_remote_run run,
    const char *store, uint8_t roots[2][32], bool fail_first)
{
    int failures = 0;
    char why[160];
    struct zcl_dev_acceptance_receipt_v1 out = {0};
    const struct zcl_dev_coverage_log_row *rows = run.policy->required;
    bool ready = dpr_record_fail(f, store, rows, roots[1]);
    DPR_CHECK("independent signed failure", ready);
    if (!ready) return failures;
    if (fail_first) {
        ready = dpr_later_pass(f, store, rows, roots[0]);
        DPR_CHECK("PASS arrives after retained FAIL", ready);
        if (!ready) return failures;
    }
    DPR_CHECK("conflict blocks subsequent reuse", zcl_dev_proof_remote_select(&run, clock_now_monotonic_ns() / 1000000, 60000) &&
        !DPR_SETTLE(1) && strstr(why, "proof_observation_conflict") && !out.has_signature && !run.settled);
    size_t ineligible = 0;
    DPR_CHECK("both signed observations retained", zcl_dev_observation_admit(store,
        rows[0].key, rows[0].group, roots, 2, &ineligible, why, sizeof(why)) ==
        ZCL_DEV_OBSERVATION_CONFLICT && !ineligible);
    return failures;
}
#undef DPR_SETTLE

static int dpr_settlement(struct dpr_fixture *f)
{
    int failures = 0;
    struct zcl_dev_coverage_log_row rows[] = {
        {.group = "test_alpha", .group_len = 10, .key = {42}},
        {.group = "test_gamma", .group_len = 10, .key = {43}}
    };
    struct zcl_dev_observation_domain domains[2] = {
        {.domain_root = {1}}, {.domain_root = {2}}
    };
    struct zcl_dev_proof_remote_peer peers[2] = {
        {.eligible = true, .execution_ms = 10}, {.eligible = true, .execution_ms = 5}
    };
    for (size_t i = 0; i < 2; i++) {
        memcpy(domains[i].producer_pubkey, f->keys[i], 32);
        memcpy(peers[i].signer_pubkey, f->keys[i], 32);
    }
    struct zcl_dev_proof_replay_policy policy = {
        .expected = &f->expected, .required = rows, .required_count = 1,
        .domains = domains, .domain_count = 2, .required_independent_domains = 1,
        .max_age_seconds = 3600
    };
    const struct zcl_dev_proof_remote_run initial = {
        .peers = peers, .count = 2, .policy = &policy, .store_root = f->root
    };
    struct zcl_dev_proof_remote_run run = initial;
    char store[4096];
    uint8_t roots[2][32];
    int64_t now = clock_now_monotonic_ns() / 1000000;
    bool ready = rpp_path(store, sizeof(store), f->root, DPR_STORE) &&
        dpr_publish_fixture(f, 1) && zcl_dev_proof_remote_select(&run, now, 60000);
    peers[1].eligible = false;
    DPR_CHECK("lost verifier replaced", ready && zcl_dev_proof_remote_select(&run, now, 60000) &&
        run.generation == 2 && run.selected == 0);
    if (failures) return failures;
    failures += dpr_prechecks(f, run);
    ready = setenv("XDG_STATE_HOME", f->workers[0], 1) == 0 &&
        rpp_manifest(f->root, dpr_claim(f), store, rows, roots[0]);
    DPR_CHECK("signed required group", setenv("XDG_STATE_HOME", f->requester, 1) == 0 && ready);
    if (!ready) return failures;
    failures += dpr_replay_checks(f, run, policy);
    run = initial;
    failures += dpr_missing_store(f, run);
    failures += dpr_retained_pair(f, run, policy, 0, "retained same-second receipt fenced");
    failures += dpr_retained_pair(f, run, policy, 5, "retained +5s receipt fenced");
    DPR_CHECK("restore current pair for conflict checks",
        dpr_publish_fixture(f, (uint64_t)platform_time_wall_unix()));
    /* The first PASS settled in dpr_replay_checks before this late FAIL. */
    failures += dpr_conflict(f, run, store, roots, false);
    rows[0].key[0]++;
    ready = !setenv("XDG_STATE_HOME", f->workers[0], 1) &&
        rpp_manifest(f->root, dpr_claim(f), store, rows, roots[0]);
    DPR_CHECK("PASS before FAIL without settlement", !setenv("XDG_STATE_HOME", f->requester, 1) && ready);
    if (ready) failures += dpr_conflict(f, run, store, roots, false);
    rows[0].key[0]++;
    return failures + dpr_conflict(f, run, store, roots, true);
}

static int dpr_cases(void)
{
    printf("\n=== dev_proof_remote: returned receipt verification only ===\n");
    int failures = 0;
    struct dpr_fixture *f = zcl_calloc(1, sizeof(*f), "remote proof fixture");
    if (!f) return 1;
    bool ready = dpr_setup(f);
    DPR_CHECK("isolated native foreign signer fixture", ready);
    if (ready) {
        failures += dpr_positive(f);
        failures += dpr_pinned_roots(f);
        failures += dpr_pairs_and_signers(f);
        failures += dpr_revocation(f);
        failures += dpr_toolchains(f, &f->expected, f->workers[0]);
        failures += dpr_local_signer(f);
        failures += dpr_incomplete(f);
        failures += dpr_frames(f);
        failures += dpr_missing_pins(f);
        /* Coverage observations and selection share the same wall second. */
        const clock_iface_t *saved = clock_default();
        clock_iface_t fixed = *saved;
        fixed.now_wall_ms = dpr_fixed_wall_ms;
        clock_set_default(&fixed);
        failures += dpr_settlement(f);
        clock_set_default(saved);
    }
    DPR_CHECK("restore environment and retire only isolated test state", dpr_cleanup(f));
    free(f);
    return failures;
}

static bool dpr_path_redirected(const char *entry)
{
    static const char *const prefixes[] = {
        "GIT_", "LD_", "DYLD_", "BASH_ENV=", "ENV=", "ZCL_BIN_DIR=",
        "ZCL_SOURCE_IDENTITY_", "ZCL_SOVEREIGN_SOURCE_ROOT=",
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++)
        if (strncmp(entry, prefixes[i], strlen(prefixes[i])) == 0) return true;
    return false;
}

static bool dpr_path_environment(const char *home)
{
    for (size_t i = 0; environ[i];) {
        const char *entry = environ[i];
        if (!dpr_path_redirected(entry)) {
            i++;
            continue;
        }
        char name[256];
        const char *eq = strchr(entry, '=');
        if (!eq || (size_t)(eq - entry) >= sizeof(name)) return false;
        memcpy(name, entry, (size_t)(eq - entry));
        name[eq - entry] = '\0';
        if (unsetenv(name) != 0) return false;
    }
    return setenv("PATH", "/usr/bin:/bin", 1) == 0 &&
        setenv("HOME", home, 1) == 0 && setenv("XDG_CONFIG_HOME", home, 1) == 0 &&
        setenv("XDG_STATE_HOME", home, 1) == 0 && setenv("XDG_CACHE_HOME", home, 1) == 0;
}

static bool dpr_path_assignment(struct rpp_fixture *f)
{
    struct zcl_dev_proof_remote_assignment *a = &f->assignment;
    a->repository = f->receiver;
    a->destination = f->receiver;
    a->bundle = f->bundle;
    a->offer = f->offer;
    a->expected.local_commit = f->tip;
    a->expected.remote_base = f->base;
    memset(a->expected.signer_pubkey, 0x11, 32);
    memset(a->expected.source_root, 0x22, 32);
    memset(a->expected.source_cas_root, 0x33, 32);
    memset(a->expected.changed_set_root, 0x44, 32);
    memset(a->expected.impact_policy_root, 0x55, 32);
    memset(a->source_id, '0', sizeof(a->source_id) - 1u);
    a->source_id[sizeof(a->source_id) - 1u] = '\0';
    return zcl_dlr_file_sha256(f->bundle, a->bundle_sha256);
}

static bool dpr_path_setup(struct rpp_fixture *f)
{
    memset(f, 0, sizeof(*f));
    test_make_tmpdir(f->root, sizeof(f->root), "dev_proof_remote", "paths");
    bool paths = rpp_path(f->receiver, sizeof(f->receiver), f->root, "repository") &&
        rpp_path(f->bundle, sizeof(f->bundle), f->root, "source.bundle") &&
        rpp_path(f->offer, sizeof(f->offer), f->root, "source.offer.json");
    if (!paths || mkdir(f->receiver, 0700) != 0) return false;
    if (!RPP_GIT(f->receiver, NULL, 0, "init", "--quiet", "-b", "main") ||
        !rpp_text(f->receiver, ".gitignore", "/.cache/\n") ||
        !rpp_text(f->receiver, "tracked.txt", "remote path fixture\n") ||
        !RPP_GIT(f->receiver, NULL, 0, "add", ".") ||
        !RPP_GIT(f->receiver, NULL, 0, "commit", "--quiet", "-m", "base") ||
        !RPP_GIT(f->receiver, f->base, sizeof(f->base), "rev-parse", "HEAD") ||
        !RPP_GIT(f->receiver, f->assignment.git_tree, sizeof(f->assignment.git_tree),
            "rev-parse", "HEAD^{tree}") ||
        !rpp_text(f->root, "source.bundle", "never imported path fixture\n") ||
        !rpp_text(f->root, "source.offer.json", "{}\n")) return false;
    memcpy(f->tip, f->base, sizeof(f->tip));
    return dpr_path_assignment(f);
}

static bool dpr_evidence_files(const char *path, unsigned expected)
{
    DIR *dir = opendir(path);
    if (!dir) return false;
    bool ok = true;
    unsigned count = 0;
    while (ok) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno) ok = false;
            break;
        }
        const char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        char child[1200];
        struct stat st;
        if (!rpp_path(child, sizeof(child), path, name) || lstat(child, &st) != 0 ||
            !S_ISREG(st.st_mode)) ok = false;
        else count++;
    }
    return closedir(dir) == 0 && ok && count == expected;
}

static bool dpr_path_guard_available(const struct rpp_fixture *f)
{
    int guard = -1;
    char why[256] = {0};
    int acquired = zcl_dev_proof_execution_acquire(f->receiver, &guard, why, sizeof(why));
    zcl_dev_proof_execution_release(guard);
    return acquired == 1;
}

static bool dpr_path_refusal(struct rpp_fixture *f,
    const struct zcl_dev_proof_remote_assignment *assignment,
    const char *reason, unsigned evidence_files)
{
    struct zcl_dev_proof_remote_placement observed = {0};
    char why[256] = {0};
    bool accepted = zcl_dev_proof_remote_prepare(assignment, rpp_owner, f->receiver,
        &observed, why, sizeof(why));
    bool ok = !accepted && !strcmp(why, reason) && !observed.objects_imported &&
        !observed.placed && dpr_evidence_files(observed.evidence_dir, evidence_files);
    if (!ok) printf("    path refusal: accepted=%d why=%s expected=%s evidence=%s\n",
        accepted, why, reason, observed.evidence_dir);
    bool released = dpr_path_guard_available(f);
    bool retired = observed.evidence_dir[0] && test_rm_rf_recursive(observed.evidence_dir) == 0;
    return ok && released && retired;
}

static bool dpr_path_bad_input(struct rpp_fixture *f, const char *leaf,
    bool offer, unsigned kind)
{
    char path[1024];
    if (!rpp_path(path, sizeof(path), f->root, leaf)) return false;
    const char *target = offer ? f->offer : f->bundle;
    if (kind == 1u && symlink(target, path) != 0) return false;
    if (kind == 2u && mkdir(path, 0700) != 0) return false;
    struct zcl_dev_proof_remote_assignment changed = f->assignment;
    if (offer) changed.offer = path;
    else changed.bundle = path;
    bool ok = dpr_path_refusal(f, &changed, "remote_transport_path_unsafe",
        offer ? 0u : 1u);
    if (kind == 1u && unlink(path) != 0) ok = false;
    return ok;
}

static bool dpr_hex_bit_flip(char *hex)
{
    if (!hex || !hex[0]) return false;
    for (unsigned char bit = 1; bit <= 8u; bit = (unsigned char)(bit << 1u)) {
        unsigned char c = (unsigned char)hex[0] ^ bit;
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
            hex[0] = (char)c;
            return true;
        }
    }
    return false;
}

static int dpr_path_refusals(struct rpp_fixture *f)
{
    int failures = 0;
    DPR_CHECK("symlinked bundle refused with exact evidence and clean guard",
        dpr_path_bad_input(f, "bundle-link", false, 1));
    DPR_CHECK("symlinked offer refused with empty evidence and clean guard",
        dpr_path_bad_input(f, "offer-link", true, 1));
    DPR_CHECK("missing bundle path refused with clean teardown",
        dpr_path_bad_input(f, "missing.bundle", false, 0));
    DPR_CHECK("non-regular bundle path refused with clean teardown",
        dpr_path_bad_input(f, "bundle-directory", false, 2));
    struct zcl_dev_proof_remote_assignment changed = f->assignment;
    bool flipped = dpr_hex_bit_flip(changed.bundle_sha256);
    DPR_CHECK("single-bit transferred bundle digest tamper refused",
        flipped && dpr_path_refusal(f, &changed, "remote_transport_bytes_mismatch", 2));
    return failures;
}

extern int zcl_dev_proof_remote_test_settle_pass(
    const struct zcl_dev_proof_remote_assignment *assignment,
    const struct zcl_dev_proof_remote_placement *observed,
    zcl_dev_proof_remote_owner_check owner_check, void *owner_ctx,
    struct zcl_dev_proof_status *out);

static bool dpr_placement_revocation(struct rpp_fixture *f)
{
    char path[4096], hex[65], why[256] = {0};
    struct zcl_dev_proof_remote_placement observed = {0};
    struct zcl_dev_proof_status status = {0};
    zcl_hex_encode(f->assignment.expected.signer_pubkey, 32, hex);
    if (!zcl_dev_proof_signer_paths(NULL, 0, path, sizeof(path))) return false;
    FILE *list = fopen(path, "wb");
    if (!list) return false;
    bool written = fprintf(list, "%s\n", hex) == 65;
    if (fclose(list) != 0 || !written ||
        !zcl_dev_proof_remote_prepare(&f->assignment, rpp_owner, f->receiver,
            &observed, why, sizeof(why)) || !observed.placed) {
        printf("    placement failed: %s\n", why);
        return false;
    }
    int rc = zcl_dev_proof_remote_test_settle_pass(&f->assignment, &observed,
        rpp_owner, f->receiver, &status);
    if (rc != 1 || status.state != ZCL_DEV_PROOF_STATE_PASSED || unlink(path) != 0)
        return false;
    rc = zcl_dev_proof_remote_test_settle_pass(&f->assignment, &observed,
        rpp_owner, f->receiver, &status);
    return rc == -1 && status.state == ZCL_DEV_PROOF_STATE_NO_VERDICT &&
        !strcmp(status.detail, ZCL_DEV_PROOF_SIGNER_WHY_SIGNER_UNKNOWN) &&
        dpr_path_guard_available(f);
}

static int dpr_path_child(void)
{
    int failures = 0;
    char home[512];
    test_make_tmpdir(home, sizeof(home), "dev_proof_remote", "path-home");
    struct rpp_fixture fixture = {0};
    bool ready = dpr_path_environment(home) && dpr_path_setup(&fixture);
    DPR_CHECK("isolated remote path fixture", ready);
    if (ready) failures += dpr_path_refusals(&fixture);
    struct rpp_fixture placed = {0};
    char source[4096];
    DPR_CHECK("revoked expected signer prevents PASS after real placement",
        ready && getcwd(source, sizeof(source)) &&
        setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0 && rpp_setup(&placed, source) &&
        dpr_placement_revocation(&placed));
    if (placed.root[0] && test_rm_rf_recursive(placed.root) != 0) failures++;
    bool cleaned = test_rm_rf_recursive(fixture.root) == 0 &&
        test_rm_rf_recursive(home) == 0;
    DPR_CHECK("remote path fixture teardown", cleaned);
    return failures;
}

static int dpr_path_cases(void)
{
    const char *admitted = getenv("DEVBUILD_ACTIVE");
    if (!admitted || strcmp(admitted, "z23") != 0) {
        printf("dev_proof_remote: path refusal cases require admitted registered runner\n");
        return 1;
    }
    fflush(NULL);
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        int rc = dpr_path_child();
        fflush(NULL);
        _exit(rc);
    }
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    bool ok = waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("dev_proof_remote: path and artifact transfer controls %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

#endif

int test_dev_proof_remote(void)
{
#if defined(_WIN32)
    /* Windows resolves a different state-root authority. Never let an XDG
     * override pretend to isolate this fixture's three development keys. */
    printf("dev_proof_remote: SKIP (Windows): foreign signer fixture requires "
           "POSIX XDG_STATE_HOME isolation\n");
    return 0;
#else
    return dpr_cases() + dpr_path_cases();
#endif
}
