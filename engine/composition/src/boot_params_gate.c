/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The zk-parameter boot gate: decide what a node can do when
 * ~/.zcash-params is absent or incomplete. Mainnet enforces it; other networks
 * apply it only to use a Sapling pair.
 *
 * A Zcash parameter file is a verifying key followed by a proving key.
 * Consensus validation reads only the verifying-key prefix — 6357 bytes
 * across all four files — and those are compiled into this binary
 * (core/modules/sapling/src/params_vk_embedded.c). The remaining ~777 MB is
 * proving-key material, reached only through sapling_get_spend_pk() /
 * sapling_get_output_pk(), whose sole callers build a shielded output the
 * operator is SENDING.
 *
 * So a missing parameter directory costs exactly one capability, not the
 * whole node (listener, RPC, peers, validation, serving).
 *
 * Install the compiled-in verifying keys, name the one capability that
 * really is gone (a capability-only blocker: listed, never an operator page or
 * a serving gate), and let the node sync, validate and
 * serve. Proving stays fail-closed on its own — with no proving keys loaded
 * the native prover remains NATIVE_PROVER_UNINITIALIZED, and both
 * shielded-send paths refuse on sapling_proving_available() rather
 * than emitting an unproven output.
 *
 * Parking remains correct in exactly one case: the compiled-in keys failing
 * their own integrity check. That means this binary cannot verify shielded
 * proofs at all, and a node that cannot do that must not pretend to validate
 * the chain.
 *
 * Operator-facing detail: docs/PARAMS.md.
 */

#include "config/boot_params_gate.h"
#include "config/boot_internal.h"

#include "config/boot.h"
#include "chain/chainparams.h"
#include "controllers/event_controller.h"
#include "event/event.h"
#include "sapling/params_init.h"
#include "sapling/params_vk_embedded.h"
#include "util/blocker.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The four files a proving-capable node needs. Their absence is what this
 * gate reasons about; their contents are checked by sapling_init_params. */
static const char *const kRequiredParams[] = {
    "sapling-spend.params", "sapling-output.params",
    "sprout-groth16.params", "sprout-verifying.key",
};

/* Names the first required parameter file that is absent or unreadable, or
 * the no-directory marker; the full path of a missing file goes to
 * missing_path. */
static const char *
boot_params_gate_find_missing(const struct app_context *ctx,
                              const char *params_dir, char *missing_path,
                              size_t missing_len)
{
    const char *missing = NULL;
    if (!ctx->params_dir) {
        missing = "(no -paramsdir configured)";
    } else {
        for (size_t i = 0; i < sizeof(kRequiredParams) / sizeof(kRequiredParams[0]); i++) {
            char p[1100];
            snprintf(p, sizeof(p), "%s/%s", params_dir, kRequiredParams[i]);
            if (access(p, R_OK) != 0) {
                missing = kRequiredParams[i];
                snprintf(missing_path, missing_len, "%s", p);
                break;
            }
        }
    }
    return missing;
}

/* The compiled-in keys failed their own integrity check: page the operator. */
static void boot_params_gate_report_bad_embedded_keys(void)
{
    struct blocker_record rec;
    if (blocker_init(&rec, "params_missing", "crypto.params",
                     BLOCKER_PERMANENT,
                     "compiled-in zk verifying keys failed their integrity "
                     "check — proof validation cannot run") &&
        blocker_set(&rec) == 0)
        event_emitf(EV_OPERATOR_NEEDED, 0,
                    "check=params_missing reason=embedded_vk_integrity");
    LOG_WARN("crypto.params",
             "[crypto.params] compiled-in verifying keys failed integrity "
             "verification — this binary cannot validate shielded proofs; "
             "NOT advancing CRYPTO_READY, parking alive-degraded after "
             "paging the operator");
}

enum boot_params_gate_result
boot_params_gate_evaluate(const struct app_context *ctx,
                          const struct chain_params *params,
                          const char *params_dir)
{
    /* Record the directory for Sapling-only proving on every network. Nothing
     * is read: the pair is pinned, self-tested and loaded at the first proof
     * of a send, so a node that never sends holds none of it. */
    sapling_note_proving_pair_dir(ctx && ctx->params_dir ? params_dir : NULL);

    /* -mint-anchor-fast passes the crypto stages through without running
     * (jobs/mint_skip_crypto.h), so offline self-mint legitimately needs no zk
     * params. */
    if (!params || !ctx || ctx->mint_anchor_fast)
        return BOOT_PARAMS_GATE_PRESENT;
    const bool mainnet = strcmp(params->strNetworkID, "main") == 0;

    const char *missing = NULL;
    char missing_path[1100] = {0};
    missing = boot_params_gate_find_missing(ctx, params_dir, missing_path,
                                            sizeof(missing_path));
    if (!missing)
        return BOOT_PARAMS_GATE_PRESENT;

    /* Outside mainnet an incomplete set was never enforced, and still is not,
     * except that a Sapling pair is used exactly as on mainnet: the full-set
     * loader runs for everything else. */
    if (!mainnet && sapling_proving_status() != SAPLING_PROVING_PAIR_PRESENT)
        return BOOT_PARAMS_GATE_PRESENT;

    /* Load-bearing step. A failure here is the original fatal condition on
     * mainnet; elsewhere the full-set loader is left to decide. */
    if (!sapling_install_embedded_vks()) {
        if (!mainnet)
            return BOOT_PARAMS_GATE_PRESENT;
        boot_params_gate_report_bad_embedded_keys();
        return BOOT_PARAMS_GATE_PARK;
    }

    /* The full set is incomplete but the Sapling pair is there: a device that
     * cannot carry the Sprout parameters can still prove Sapling spends, on
     * every network, since nothing in a Sapling spend reads a Sprout file. The
     * pair is checked and loaded at the first shielded send, and a refusal
     * there fails that send only. */
    if (sapling_proving_status() == SAPLING_PROVING_PAIR_PRESENT) {
        LOG_INFO("crypto.params",
                 "[crypto.params] full proving parameter set incomplete "
                 "(%s missing/unreadable); Sapling proving pair present — "
                 "shielded VALIDATION active; it is pinned, self-tested "
                 "and loaded at the first shielded send", missing);
        return BOOT_PARAMS_GATE_PAIR;
    }

    /* Validation is armed. Name the one capability that is not, so "cannot
     * send shielded" is a reported state and never a surprise at spend time.
     * A capability blocker, not a boot blocker: the caller carries on, and the
     * blocker neither hard-gates public serving nor pages the operator. */
    struct blocker_record rec;
    if (blocker_init(&rec, "shielded_spend_unavailable", "crypto.params",
                     BLOCKER_PERMANENT,
                     "zk PROVING parameters are not installed — this node "
                     "validates every shielded proof but cannot create "
                     "shielded transactions; see docs/PARAMS.md")) {
        rec.capability_only = true;
        (void)blocker_set(&rec);
    }
    LOG_WARN("crypto.params",
             "[crypto.params] proving parameter '%s' is missing/unreadable "
             "(dir=%s) — using compiled-in verifying keys: shielded proof "
             "VALIDATION is active and this node will sync and serve normally. "
             "Creating shielded transactions is unavailable until the proving "
             "parameters are installed (tools/scripts/zcash_params.sh, "
             "docs/PARAMS.md).",
             missing, ctx->params_dir ? ctx->params_dir : "(unset)");
    return BOOT_PARAMS_GATE_EMBEDDED;
}

bool boot_params_gate_on_load_refused(const char *params_dir)
{
    /* The files WERE present, so the gate above said PRESENT and the loader
     * ran; it then refused them for a pinned SHA-512 mismatch or a parse
     * failure. sapling_init_params has already dropped every refused byte —
     * nothing that failed its pin is parsed or installed — and that does not
     * change here.
     *
     * The conclusion is not a PERMANENT params_missing blocker ("proof
     * validation cannot proceed"): that would conflate the two capabilities
     * this file separates for the absent case. VALIDATION reads only the verifying-key
     * prefix, compiled in and SHA-256 pinned; it was never on disk, so a
     * corrupt download cannot touch it. PROVING needs the ~777 MB only the
     * file carries. A refused file therefore costs exactly what an absent one
     * costs and is named the same way — with a reason saying REFUSED rather
     * than absent, because an operator re-fetches for one and installs for the
     * other.
     *
     * Consensus-safe: the installed keys equal the verifying-key prefix a good
     * file would have yielded (pinned by test_params_vk_embedded), so no proof
     * is accepted that a fully-parameterised node would reject. */
    const char *dir = params_dir ? params_dir : "(unset)";
    const struct chain_params *cp = chain_params_get();
    bool mainnet = cp && strcmp(cp->strNetworkID, "main") == 0;

    if (sapling_install_embedded_vks()) {
        if (mainnet) {
            struct blocker_record rec;
            if (blocker_init(&rec, "shielded_spend_unavailable", "crypto.params",
                             BLOCKER_PERMANENT,
                             "zk proving parameters were REFUSED (failed their "
                             "pinned SHA-512, or did not parse) — this node "
                             "validates every shielded proof from its "
                             "compiled-in verifying keys but cannot create "
                             "shielded transactions; re-fetch the parameter "
                             "files, see docs/PARAMS.md")) {
                rec.capability_only = true;
                (void)blocker_set(&rec);
            }
        }
        LOG_WARN("crypto.params",
                 "[crypto.params] zk parameter files in %s were REFUSED "
                 "(pinned SHA-512 mismatch or parse failure); none of their "
                 "bytes were used. Falling back to the compiled-in verifying "
                 "keys: shielded proof VALIDATION is active and this node "
                 "syncs and serves normally. Creating shielded transactions "
                 "needs the files re-fetched (docs/PARAMS.md).", dir);
        return true;
    }

    /* Disk parameters refused AND the compiled-in keys failed their own
     * integrity check: no key material this process is willing to verify
     * against. Here "proof validation cannot proceed" is literally true. */
    if (mainnet) {
        struct blocker_record rec;
        if (blocker_init(&rec, "params_missing", "crypto.params",
                         BLOCKER_PERMANENT,
                         "mainnet zk parameters were refused AND the compiled-in "
                         "verifying keys failed their integrity check — proof "
                         "validation cannot proceed") &&
            blocker_set(&rec) == 0)
            event_emitf(EV_OPERATOR_NEEDED, 0,
                        "check=params_missing reason=disk_refused_and_embedded_bad dir=%s",
                        dir);
    }
    LOG_WARN("crypto.params",
             "[crypto.params] zk params refused from %s and the compiled-in "
             "verifying keys also failed integrity — proof validation BLOCKED "
             "(params_missing); operator paged once", dir);
    return false;
}
bool boot_params_join_owned(struct boot_svc_ctx *svc)
{
    if (!svc || !svc->params_thread_started) return true;
    int rc = pthread_join(svc->params_thread, NULL);
    if (rc != 0) LOG_FAIL("boot", "parameter loader join failed: %d", rc);
    svc->params_thread_started = false;
    return true;
}

bool boot_wait_params_boundary(struct boot_svc_ctx *svc,
                                      const struct app_context *ctx,
                                      bool verifier_ready, bool phgr_ready)
{
    if (!ctx->params_dir) return true;
    /* A worker that predates confinement must not survive its boundary: the
     * Landlock rules cannot be retrofitted onto this one-shot loader. */
    if (svc->params_thread_started && verifier_ready && phgr_ready &&
        !ctx->sandbox_steady && !ctx->confine)
        return true;
    if (!boot_params_join_owned(svc)) return false;
    if (!atomic_load(svc->params_loaded))
        fprintf(stderr, "Warning: cryptographic parameter files have not loaded. "
                "Check earlier messages for the cause and next steps.\n");
    return true;
}

#ifdef ZCL_TESTING
/* Inject published readiness while retaining the actual worker join path. */
void boot_test_params_boundary(struct boot_svc_ctx *svc, const struct app_context *ctx,
                               bool verifier_ready, bool phgr_ready)
{
    (void)boot_wait_params_boundary(svc, ctx, verifier_ready, phgr_ready);
}
#endif
bool boot_params_thread_failure_is_fatal(const struct app_context *ctx,
                                         const char *network_id)
{
    return ctx && ctx->params_dir && network_id &&
           strcmp(network_id, "main") == 0 && !ctx->mint_anchor_fast;
}
#ifdef ZCL_TESTING
bool boot_test_params_thread_failure_is_fatal(bool has_params_dir,
                                              bool is_mainnet,
                                              bool mint_anchor_fast)
{
    struct app_context ctx = {0};
    ctx.params_dir = has_params_dir ? "params" : NULL;
    ctx.mint_anchor_fast = mint_anchor_fast;
    return boot_params_thread_failure_is_fatal(&ctx,
                                               is_mainnet ? "main" : "test");
}
#endif
