/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "config/boot.h"

#include "base/compiler.h"
#include "platform/environment_compat.h"
#include "util/util.h"              /* GetArg/GetBoolArg: explicit-flag wins */
#include "wallet/wallet_keystore.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

void app_context_defaults(struct app_context *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->datadir = NULL;
    ctx->params_dir = NULL;
    ctx->rpc_port = 18232;
    ctx->p2p_port = 8033;
    ctx->https_port = 8443;
    ctx->fs_port = 18034;
    ctx->listen = true;   /* accept inbound by default — be a good peer */
    ctx->checkpoints_enabled = true;
    /* proof_validate owns ~77% of a profiled IBD fold (sprout PHGR13 pairings).
     * The pre-verification pool is verdict-identical (test_pv_lookahead parity
     * oracle) and fail-safe (a miss verifies inline), so it starts by default;
     * -pv-lookahead=0 restores the inline-only sweep. */
    ctx->pv_lookahead = true;
    /* The script pre-verification pool lands dark: it is enabled only after a
     * replay comparison against the inline sweep (-sv-lookahead). */
    ctx->sv_lookahead = false;
    ctx->runtime_profile = ZCL_RUNTIME_FULL;
    ctx->operator_lane = ZCL_OPERATOR_LANE_UNKNOWN;
    ctx->par_workers = 0;   /* 0 => automatic worker sizing (the default) */
    ctx->full_fold_target = -1;   /* no pin: -full-fold arms at the header tip */
    ctx->wallet_db_mode = WALLET_DB_MODE_SHARED; /* -walletdb absent: shared */
}

const char *app_runtime_profile_name(enum zcl_runtime_profile profile)
{
    switch (profile) {
    case ZCL_RUNTIME_FULL:
        return "full";
    case ZCL_RUNTIME_ZCLASSIC_ONLY:
        return "zclassic-only";
    case ZCL_RUNTIME_EXPLORER:
        return "explorer";
    case ZCL_RUNTIME_ONION_NODE:
        return "onion-node";
    case ZCL_RUNTIME_LEGACY_COMPAT:
        return "legacy-compat";
    case ZCL_RUNTIME_LIGHT:
        return "light";
    default:
        return "unknown";
    }
}

bool app_runtime_profile_parse(const char *name,
                               enum zcl_runtime_profile *out)
{
    if (!name || !out)
        return false;
    if (strcmp(name, "full") == 0) {
        *out = ZCL_RUNTIME_FULL;
        return true;
    }
    if (strcmp(name, "zclassic-only") == 0 ||
        strcmp(name, "zclassic") == 0) {
        *out = ZCL_RUNTIME_ZCLASSIC_ONLY;
        return true;
    }
    if (strcmp(name, "explorer") == 0) {
        *out = ZCL_RUNTIME_EXPLORER;
        return true;
    }
    if (strcmp(name, "onion-node") == 0 ||
        strcmp(name, "onion") == 0) {
        *out = ZCL_RUNTIME_ONION_NODE;
        return true;
    }
    if (strcmp(name, "legacy-compat") == 0 ||
        strcmp(name, "legacy") == 0) {
        *out = ZCL_RUNTIME_LEGACY_COMPAT;
        return true;
    }
    if (strcmp(name, "light") == 0) {
        *out = ZCL_RUNTIME_LIGHT;
        return true;
    }
    return false;
}

/* Kept adjacent to the parser above so the two cannot drift: a refusal that
 * only says "Unknown runtime profile: X" makes the reader go and find this
 * function, which is exactly the round trip a good error removes. */
const char *app_runtime_profile_accepted_csv(void)
{
    return "full, zclassic-only (alias: zclassic), explorer, "
           "onion-node (alias: onion), legacy-compat (alias: legacy), light";
}

/* ── Tor build identity (see config/boot.h) ─────────────────────────
 *
 * Re-declaring this weak reference READS the existing link-time fact; it
 * does not create a second one. The declaration is copied verbatim from
 * engine/services/src/network_telemetry_fill.c (whose comment records the
 * same reasoning) and is repeated at
 * contexts/market/controllers/src/shop_native_probes.c and
 * core/modules/net/src/tor_fetch.c. vendor/tor_stub.c supplies every symbol
 * tor_integration.c needs EXCEPT dynhost_client_fetch, so this one symbol is
 * the only runtime-observable difference between a stub build and a real
 * one. There is no shared header for it by design: each reader states what
 * it is reading, and a -D define would let the build claim a Tor the linker
 * never resolved. */
extern int dynhost_client_fetch(const char *, uint16_t, const char *,
    void (*)(int, const uint8_t *, size_t, void *), void *, int)
    ZCL_WEAK_IMPORT;

bool app_tor_real_build_linked(void)
{
    return dynhost_client_fetch != NULL;
}

/* ── Tor policy (see config/boot.h for the contract) ─────────────────── */

bool app_operator_lane_serves_network(enum zcl_operator_lane lane)
{
    switch (lane) {
    case ZCL_OPERATOR_LANE_CANONICAL:
    case ZCL_OPERATOR_LANE_SOAK:
    case ZCL_OPERATOR_LANE_STANDBY:
        return true;
    case ZCL_OPERATOR_LANE_DEV:
    case ZCL_OPERATOR_LANE_TEST:
    case ZCL_OPERATOR_LANE_COPY:
    case ZCL_OPERATOR_LANE_UNKNOWN:
    default:
        return false;
    }
}

bool app_tor_should_start(bool real_tor_linked, bool no_tor)
{
    /* -no-tor is the ONE off switch, and it is refused outright on a
     * network-serving lane (app_tor_policy_refusal_code) — so reaching here
     * with no_tor set means an operator turned Tor off somewhere it is
     * allowed to be off. */
    if (no_tor)
        return false;
    /* A stub-linked binary has no Tor to start. Any argv that ASKED for one
     * was already refused, so answering false here is not a silent downgrade;
     * it is the only truthful answer left. */
    if (!real_tor_linked)
        return false;
    /* Real Tor linked and nobody turned it off: start it, whatever the
     * runtime profile. -tor and -profile=onion-node still parse and still
     * mean the same thing; they are now redundant rather than required. */
    return true;
}

/* Did this argv ASK for an onion? Composed from the same profile predicate
 * the boot path has always used, plus the two identity flags that are
 * meaningless without a running Tor. Kept as one expression so a new -onion*
 * flag has exactly one place to be added. */
static bool app_tor_argv_asked_for_onion(const struct app_context *ctx)
{
    return app_runtime_profile_has_onion(ctx->runtime_profile, ctx->tor) ||
           ctx->onion_persist || ctx->onion_rotate;
}

const char *app_tor_policy_refusal_code(const struct app_context *ctx,
                                        bool real_tor_linked)
{
    if (!ctx)
        return NULL;

    /* A canonical / soak / standby datadir is on the network for other
     * people. Turning its onion off is an outage and a deanonymisation, not
     * a local convenience, so -no-tor is refused there rather than honoured
     * with a warning nobody reads in a unit's journal. */
    if (ctx->no_tor && app_operator_lane_serves_network(ctx->operator_lane))
        return APP_TOR_REFUSE_DISABLE_ON_SERVING_LANE;

    /* The dev escape is checked BEFORE the stub-build refusal it suppresses,
     * so it cannot buy a serving lane its way past that refusal: on
     * canonical / soak / standby the escape is itself the refusal. */
    if (ctx->allow_tor_stub_dev &&
        app_operator_lane_serves_network(ctx->operator_lane))
        return APP_TOR_REFUSE_STUB_ESCAPE_ON_SERVING_LANE;

    /* A stub-linked binary cannot open an onion or dial through Tor. Asking
     * it to is refused rather than downgraded to a warning: a node that
     * believes it is onion-only while speaking clearnet is worse than one
     * that would not start. -allow-tor-stub-dev is the narrow way out, for
     * offline unit tests, and it never makes Tor run. */
    if (!real_tor_linked && !ctx->allow_tor_stub_dev &&
        app_tor_argv_asked_for_onion(ctx))
        return APP_TOR_REFUSE_STUB_BUILD_ASKED_FOR_TOR;

    return NULL;
}

bool app_runtime_profile_has_explorer(enum zcl_runtime_profile profile)
{
    return profile == ZCL_RUNTIME_FULL ||
           profile == ZCL_RUNTIME_EXPLORER ||
           profile == ZCL_RUNTIME_ONION_NODE ||
           profile == ZCL_RUNTIME_LEGACY_COMPAT;
}

bool app_runtime_profile_has_store(enum zcl_runtime_profile profile)
{
    return profile == ZCL_RUNTIME_FULL ||
           profile == ZCL_RUNTIME_ONION_NODE ||
           profile == ZCL_RUNTIME_LEGACY_COMPAT;
}

bool app_runtime_profile_has_onion(enum zcl_runtime_profile profile,
                                   bool tor_flag)
{
    return tor_flag || profile == ZCL_RUNTIME_ONION_NODE;
}

bool app_runtime_profile_has_file_service(enum zcl_runtime_profile profile)
{
    return profile == ZCL_RUNTIME_FULL ||
           profile == ZCL_RUNTIME_ONION_NODE ||
           profile == ZCL_RUNTIME_LEGACY_COMPAT;
}

/* == -par=N worker-count helper (config/boot.h contract) ============= */

int app_verify_worker_count(int par_workers)
{
    if (par_workers <= 0)
        return 0;
    if (par_workers > APP_PAR_WORKERS_MAX)
        return APP_PAR_WORKERS_MAX;
    return par_workers;
}

/* == -profile=light / -par=N application (config/boot.h contract) ===== */

/* Default one env-mode knob for the light profile: only when the operator
 * named neither the CLI flag (args table) nor the env var itself, so an
 * explicit setting always wins over the profile default, whatever the
 * argv order. Helper for app_context_apply_profile_defaults(). */
static void app_profile_env_default(const struct app_context *ctx,
                                    const char *flag, const char *env,
                                    const char *value)
{
    if (ctx->runtime_profile != ZCL_RUNTIME_LIGHT)
        return;
    if (!GetArg(flag, NULL) && !getenv(env))
        platform_environment_set(env, value, 1);
}

void app_context_apply_profile_defaults(struct app_context *ctx)
{
    if (!ctx || ctx->runtime_profile != ZCL_RUNTIME_LIGHT)
        return;
    /* No on-spelling exists for either switch, so defaulting them on for
     * the personal-node profile cannot contradict an explicit flag. */
    ctx->no_bg_validation = true;
    ctx->no_portmap = true;
    app_profile_env_default(ctx, "-bodyhistorybackfill",
                            "ZCL_BODY_HISTORY_BACKFILL_MODE", "off");
    app_profile_env_default(ctx, "-utxomirror",
                            "ZCL_UTXO_MIRROR_MODE", "off");
    app_profile_env_default(ctx, "-legacyoracle",
                            "ZCL_LEGACY_ORACLE_MODE", "off");
    app_profile_env_default(ctx, "-netcrawl",
                            "ZCL_NETWORK_CRAWLER", "0");
    /* address_index_enabled and txindex_projection_enabled read
     * GetBoolArg with an omniscience default of true. The light boot
     * does not start those backfills unless the operator named the flag,
     * so record that effective off here. An explicit argv or z23.conf
     * value, including =1, is already in the table and is left alone.
     * A full boot never reaches this write. */
    (void)SetArgDefault("-addressindex", "0");
    (void)SetArgDefault("-txindex", "0");
}

void app_context_apply_verify_workers(const struct app_context *ctx)
{
    if (!ctx || ctx->par_workers <= 0)
        return;
    /* The proof pre-verification pool (engine/jobs/src/pv_lookahead.c)
     * sizes itself from ZCL_PV_WORKERS, clamped 1..16 there; par_workers
     * is already normalized to that range by app_verify_worker_count(). */
    if (!getenv("ZCL_PV_WORKERS")) {
        char n[8];
        snprintf(n, sizeof(n), "%d", ctx->par_workers);
        platform_environment_set("ZCL_PV_WORKERS", n, 1);
    }
    /* -par=1 is the serial spelling: push each per-block sweep's parallel
     * threshold past any real block (both readers clamp at 1000000), so
     * proof and script validation keep the serial reference path. */
    if (ctx->par_workers == 1) {
        if (!getenv("ZCL_PV_PARALLEL_MIN_SHIELDED"))
            platform_environment_set("ZCL_PV_PARALLEL_MIN_SHIELDED",
                                     "1000000", 1);
        if (!getenv("ZCL_SV_PARALLEL_MIN_INPUTS"))
            platform_environment_set("ZCL_SV_PARALLEL_MIN_INPUTS",
                                     "1000000", 1);
    }
}

const char *app_operator_lane_name(enum zcl_operator_lane lane)
{
    switch (lane) {
    case ZCL_OPERATOR_LANE_CANONICAL:
        return "canonical";
    case ZCL_OPERATOR_LANE_SOAK:
        return "soak";
    case ZCL_OPERATOR_LANE_DEV:
        return "dev";
    case ZCL_OPERATOR_LANE_TEST:
        return "test";
    case ZCL_OPERATOR_LANE_COPY:
        return "copy";
    case ZCL_OPERATOR_LANE_STANDBY:
        return "standby";
    case ZCL_OPERATOR_LANE_UNKNOWN:
    default:
        return "unknown";
    }
}

bool app_operator_lane_parse(const char *name,
                             enum zcl_operator_lane *out)
{
    if (!name || !out)
        return false;
    if (strcmp(name, "canonical") == 0 ||
        strcmp(name, "live") == 0 ||
        strcmp(name, "main") == 0) {
        *out = ZCL_OPERATOR_LANE_CANONICAL;
        return true;
    }
    if (strcmp(name, "soak") == 0) {
        *out = ZCL_OPERATOR_LANE_SOAK;
        return true;
    }
    if (strcmp(name, "dev") == 0 ||
        strcmp(name, "development") == 0) {
        *out = ZCL_OPERATOR_LANE_DEV;
        return true;
    }
    if (strcmp(name, "test") == 0 ||
        strcmp(name, "ci") == 0) {
        *out = ZCL_OPERATOR_LANE_TEST;
        return true;
    }
    if (strcmp(name, "copy") == 0 ||
        strcmp(name, "repro") == 0) {
        *out = ZCL_OPERATOR_LANE_COPY;
        return true;
    }
    if (strcmp(name, "standby") == 0) {
        *out = ZCL_OPERATOR_LANE_STANDBY;
        return true;
    }
    if (strcmp(name, "unknown") == 0) {
        *out = ZCL_OPERATOR_LANE_UNKNOWN;
        return true;
    }
    return false;
}

/* Adjacent to the parser above for the same reason as the profile list. */
const char *app_operator_lane_accepted_csv(void)
{
    return "canonical (aliases: live, main), soak, dev (alias: development), "
           "test (alias: ci), copy (alias: repro), standby, unknown";
}

/* A declared, non-canonical operator lane (dev/soak/test/copy) is an
 * automated development/soak/CI/copy-prove datadir that boots fresh and
 * unattended: it must NOT hard-refuse on the first-run wallet gate or
 * re-baselining such a datadir would wedge. CANONICAL and UNKNOWN (the
 * default / interactive node) are NOT in this set — they keep REFUSE. */
bool app_operator_lane_is_automated_noncanonical(enum zcl_operator_lane lane)
{
    switch (lane) {
    case ZCL_OPERATOR_LANE_DEV:
    case ZCL_OPERATOR_LANE_SOAK:
    case ZCL_OPERATOR_LANE_TEST:
    case ZCL_OPERATOR_LANE_COPY:
    case ZCL_OPERATOR_LANE_STANDBY:
        return true;
    case ZCL_OPERATOR_LANE_CANONICAL:
    case ZCL_OPERATOR_LANE_UNKNOWN:
    default:
        return false;
    }
}

enum wallet_boot_wallet_action
wallet_at_rest_boot_decision(enum wallet_at_rest_policy policy,
                             bool is_mint,
                             enum zcl_operator_lane lane)
{
    /* Operator intent wins in every context: a passphrase encrypts, an
     * explicit -allow-plaintext-wallet opt-in proceeds (loudly). */
    switch (policy) {
    case WALLET_AT_REST_ENCRYPTED:
        return WALLET_BOOT_CREATE_ENCRYPTED;
    case WALLET_AT_REST_PLAINTEXT_OPTIN:
        return WALLET_BOOT_CREATE_PLAINTEXT;
    case WALLET_AT_REST_REFUSE:
    default:
        break;
    }

    /* policy == REFUSE (no passphrase, no opt-in). Two contexts must not
     * be blocked by the funds-safety gate: */

    /* (1) The OFFLINE anchor-mint producer (-mint-anchor / -mint-anchor-
     *     fast). Its datadir is a transient, no-spend throwaway that folds
     *     bodies and exits after writing the snapshot — a REFUSE here would
     *     break the mint/refold cure producers. Exempt silently (quiet
     *     INFO at the call site — no funds are ever held here). */
    if (is_mint)
        return WALLET_BOOT_CREATE_MINT_EXEMPT;

    /* (2) A declared, non-canonical automated lane (dev/soak/test/copy)
     *     boots fresh datadirs unattended and must not wedge. Downgrade to
     *     the loud plaintext-opt-in behavior (proceed, warn every boot). */
    if (app_operator_lane_is_automated_noncanonical(lane))
        return WALLET_BOOT_CREATE_PLAINTEXT;

    /* Canonical, unknown, or the interactive default: keep REFUSE — the
     * security posture. No silent plaintext wallet mint on a real node. */
    return WALLET_BOOT_REFUSE;
}

void wallet_at_rest_boot_report(enum wallet_boot_wallet_action action,
                                enum zcl_operator_lane lane)
{
    switch (action) {
    case WALLET_BOOT_CREATE_ENCRYPTED:
        break; /* passphrase supplied — keys wrapped at rest, no notice */
    case WALLET_BOOT_CREATE_MINT_EXEMPT:
        fprintf(stderr, "INFO: offline mint-anchor producer — creating a "
            "transient plaintext wallet (throwaway datadir, no funds held).\n");
        break;
    case WALLET_BOOT_CREATE_PLAINTEXT:
        fprintf(stderr, "\n*** WARNING: creating a NEW wallet with private "
            "keys stored UNENCRYPTED at rest in node.db (anyone with datadir "
            "read access can drain every coin). Proceeding because "
            "-allow-plaintext-wallet was given or this is a non-canonical "
            "operator lane (%s); set ZCL_WALLET_PASSPHRASE to encrypt "
            "instead. ***\n\n", app_operator_lane_name(lane));
        break;
    case WALLET_BOOT_REFUSE:
    default:
        /* No passphrase, no opt-in: do NOT mint plaintext keys AND do NOT
         * refuse to boot. A full node's job is to sync consensus state; the
         * spendable wallet is an optional overlay. Boot keyless (no-spend)
         * and sync now — creating a spendable wallet is deferred until the
         * operator makes the at-rest decision. This keeps the security
         * posture (zero plaintext keys ever minted silently) without making
         * a wallet flag a precondition for syncing. */
        fprintf(stderr, "\nNOTICE: no wallet passphrase set — booting in "
            "NO-SPEND mode (0 keys minted). The node will SYNC normally; "
            "sending/receiving stays disabled until you make a wallet "
            "decision: set ZCL_WALLET_PASSPHRASE to create an ENCRYPTED "
            "wallet (recommended), or pass -allow-plaintext-wallet to create "
            "an unencrypted one. No private keys are written to node.db in "
            "this mode.\n\n");
        break;
    }
}

static bool onlynet_peer_is_onion(const char *peer)
{
    if (!peer)
        return false;
    const char *colon = strchr(peer, ':');
    size_t n = colon ? (size_t)(colon - peer) : strlen(peer);
    static const char suffix[] = ".onion";
    return n > sizeof(suffix) - 1 &&
           memcmp(peer + n - (sizeof(suffix) - 1), suffix,
                  sizeof(suffix) - 1) == 0;
}

static bool onlynet_bind_is_loopback(const char *bind)
{
    return bind && (strcmp(bind, "127.0.0.1") == 0 ||
                    strcmp(bind, "::1") == 0);
}

const char *app_private_listeners_refusal(const struct app_context *ctx,
                                            bool real_tor_linked)
{
    if (!ctx || !ctx->private_listeners || !ctx->p2p_bind_address)
        return NULL;
    if (!onlynet_bind_is_loopback(ctx->p2p_bind_address))
        return "-private-listeners refuses a -bind= that is not 127.0.0.1 or ::1";
    /* The onion service forwards to 127.0.0.1:<p2p port>. */
    if (strcmp(ctx->p2p_bind_address, "::1") == 0 &&
        app_tor_should_start(real_tor_linked, ctx->no_tor))
        return "-private-listeners with Tor needs -bind=127.0.0.1: the onion "
               "service forwards to 127.0.0.1, not ::1";
    return NULL;
}

/* -onlynet=onion: the operator flags that make the node dial a clearnet
 * file-service host (fs_client_sync: getaddrinfo + connect). */
static const char *onlynet_clearnet_flag_refusal(const struct app_context *ctx)
{
    if ((ctx->file_service_peer && ctx->file_service_peer[0]) ||
        (ctx->filesync_peer && ctx->filesync_peer[0]))
        return "-onlynet=onion refuses -fileservice=HOST and -filesync=HOST "
               "(a bulk clearnet file-service dial would disclose this IP)";
    if (ctx->allow_clearnet_snapshot_fetch)
        return "-onlynet=onion refuses -allow-clearnet-snapshot-fetch "
               "(hardcoded clearnet snapshot seeds would be dialled)";
    return NULL;
}

const char *app_onlynet_onion_refusal(const struct app_context *ctx,
                                      bool real_tor_linked)
{
    if (!ctx || !ctx->onlynet_onion)
        return NULL;
    if (ctx->no_tor)
        return "-onlynet=onion cannot be combined with -no-tor (Tor is the "
               "only transport it allows)";
    if (!real_tor_linked)
        return "-onlynet=onion needs a real-Tor build, but this binary "
               "linked the Tor stub (`--version` prints `tor: stub`)";
    const char *flag_refusal = onlynet_clearnet_flag_refusal(ctx);
    if (flag_refusal)
        return flag_refusal;
    for (int i = 0; i < ctx->n_addnode_peers; i++)
        if (!onlynet_peer_is_onion(ctx->addnode_peers[i]))
            return "-onlynet=onion refuses a clearnet -addnode= target; "
                   "use -addnode=<56 chars>.onion:8033";
    for (int i = 0; i < ctx->n_connect_peers; i++)
        if (!onlynet_peer_is_onion(ctx->connect_peers[i]))
            return "-onlynet=onion refuses a clearnet -connect= target; "
                   "use -connect=<56 chars>.onion:8033";
    if (!onlynet_bind_is_loopback(ctx->p2p_bind_address))
        return "-onlynet=onion needs -bind=127.0.0.1 (or ::1) so no "
               "inbound clearnet connection is accepted; the onion service "
               "forwards to the local port";
    return NULL;
}
