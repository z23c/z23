/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Clearnet frontend service lifecycle: the start/stop adapters for the
 * operator-facing surfaces — local file-transfer server, JSON-RPC HTTP
 * endpoint, block-explorer API cache, HTTPS explorer, the miner, the
 * embedded Tor onion service — plus the onion request adapter and the
 * spec-table registrar that wires them into svc->frontend_kernel. The store
 * payment processor adapters remain here beside the store RPC composition,
 * but their spec is owned by svc->runtime_kernel because the worker writes
 * node.db and must drain at the runtime durability boundary.
 *
 * Part of the boot composition root (paired with engine/composition/src/boot_services.c
 * via config/boot_internal.h). These services are OPTIONAL and gated on the
 * runtime profile; a start failure degrades the node rather than crashing it.
 * The frontend kernel is torn down by zcl_service_kernel_stop_all() from the
 * shutdown path. The payment adapter is the exception: its tracked worker is
 * started and joined by the later runtime kernel so node.db remains live
 * through its join. Other thread-spawning surfaces (HTTPS, Tor, miner, file
 * server) own their internal worker lifecycles inside the called functions.
 */

#include "config/boot_internal.h"
#include "config/consensus_state_install_runtime.h"
#include "config/boot_background_workers.h"
#include "config/boot_mesh_pairing.h"
#include "config/boot_msg_callbacks.h"
#include "config/boot_zcode_swarm.h"
#include "config/mesh_distcc.h"
#include "config/wallet_history_provider.h"
#include "controllers/api_controller.h"
#include "controllers/explorer_controller.h"
#include "controllers/store_buyer_controller.h"
#include "controllers/store_sell_controller.h"
#include "net/file_service.h"
#include "net/rom_seed.h"
#include "config/rom_bundle_admission.h"
#include "net/https_server.h"
#include "services/https_deferred_start.h"
#include "net/acme_arm_file.h"
#include "net/acme_challenge.h"
#include "net/acme_selfsigned.h"
#include "platform/directory_compat.h"
#include "util/util.h"
#include "net/onion_service.h"
#include "net/tor_integration.h"
#include "util/log_macros.h"
#include "rpc/httpserver.h"
#include "rpc/protocol.h"
#include "config/boot_agent_rest.h"
#include "chain/chainparams.h"
#include "keys/key_io.h"
#include "script/standard.h"
#include "vcs/package_store.h"
#include "config/boot_zcode_swarm.h"
#include "install/front_door.h"
#include "util/file_io.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern _Atomic int g_deferred_proof_validation_below_height;

/* The stamped front-door shim is ~5 KB of POSIX sh. A file larger than this
 * is not read, and leaves the install tree armed as before. */
#define PUBLIC_INSTALL_SHIM_MAX (64u * 1024u)

/* Tor → controller bridge: hands an onion HTTP request straight to the same
 * controller surface the clearnet endpoints use (no SOCKS, no port). */
static size_t onion_request_adapter(const char *method, const char *path,
                                    const uint8_t *body, size_t body_len,
                                    uint8_t *response, size_t response_max,
                                    void *user_data);

static bool boot_file_service_start(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->app_ctx || !boot_profile_has_file_service(svc->app_ctx)) {
        fs_server_onion_decide(FS_ONION_DISABLED);
        return true;
    }
    if (svc->defer_offer_service) {
        fs_server_onion_decide(FS_ONION_DEFERRED);
        printf("File service server deferred during fresh bootstrap receiver mode\n");
        return true;
    }
    struct wallet_history_provider_budget budget;
    enum wallet_history_provider_config_result config =
        wallet_history_provider_read_budget(&budget);
    if (config != WALLET_HISTORY_PROVIDER_DISABLED) {
        if (config == WALLET_HISTORY_PROVIDER_INVALID || !svc->offer_thread_started) {
            fs_server_onion_decide(FS_ONION_FAILED);
            LOG_FAIL("file_service", "history production needs valid budgets and an offer worker");
        }
        return true;
    }
    if (!fs_server_start(svc->datadir, (uint16_t)svc->app_ctx->fs_port,
                         svc->app_ctx->p2p_bind_address)) {
        fs_server_onion_decide(FS_ONION_FAILED);
        LOG_FAIL("file_service", "-bind=%s is not a listen address",
                 svc->app_ctx->p2p_bind_address);
    }
    return true;
}

static void boot_file_service_stop(void *ctx)
{
    (void)ctx;
    fs_server_stop();
}

/* ROM artifact seeding: register + announce the free/capped ROM/sync artifacts
 * (consensus-state bundle + header seed) present in the datadir. Enabled by
 * default alongside the file service; disabled with -noromseed. Caps overridable
 * with -romseed-peer-bps / -romseed-global-bps / -romseed-max-inflight.
 *
 * -rombundlereplicadir=PATH additionally scans a SECOND, operator-designated
 * directory (typically fed by tools/dev/rom_bundle_replicate.c from a
 * second disk or a sibling node) and admits any consensus-state bundle found
 * there into the SAME rom_seed catalog, but ONLY through the receipt-gated
 * path (config/rom_bundle_admission.h) — a bundle with no adjoining verified
 * consensus_state_replay_receipt.v1 is never registered, so this node never
 * serves it. Every fetcher still re-verifies content after download
 * (docs/ROM_DELIVERY.md) regardless of what either scan path admitted. */
static bool boot_rom_seed_start(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->app_ctx || !boot_profile_has_file_service(svc->app_ctx))
        return true;
    if (svc->defer_offer_service)
        return true;
    if (!GetBoolArg("-romseed", true)) {
        rom_seed_set_enabled(false);
        printf("ROM seed: disabled via -noromseed\n");
        return true;
    }
    rom_seed_set_enabled(true);

    int64_t peer_bps = GetArgInt("-romseed-peer-bps", 0);
    int64_t global_bps = GetArgInt("-romseed-global-bps", 0);
    int64_t inflight = GetArgInt("-romseed-max-inflight", 0);
    if (peer_bps > 0) rom_seed_set_peer_bps_cap((uint64_t)peer_bps);
    if (global_bps > 0) rom_seed_set_global_bps_cap((uint64_t)global_bps);
    if (inflight > 0) rom_seed_set_max_inflight_per_peer((uint32_t)inflight);

    rom_seed_start_scan(svc->datadir, (uint16_t)svc->app_ctx->fs_port);

    const char *replica_dir = GetArg("-rombundlereplicadir", "");
    if (replica_dir && replica_dir[0])
        rom_bundle_admission_start_scan(replica_dir);
    return true;
}

static void boot_rom_seed_stop(void *ctx)
{
    (void)ctx;
    rom_bundle_admission_stop_scan();
    rom_seed_stop_scan();
}

static bool boot_rpc_http_bind(const struct app_context *app,
                               const struct rpc_table *table, const char *datadir, bool early)
{
    rpc_http_forbid_tls(app->private_listeners || app->testnet_profile != NULL);
    rpc_http_forbid_cookie(app->rpc_no_cookie);
    if (!rpc_http_set_tls_bind(app->p2p_bind_address))
        LOG_FAIL("rpc_http", "Cannot use -bind=%s for RPC connections; set -bind to a local IP address",
                 app->p2p_bind_address);
    rpc_http_set_rest_handler(boot_agent_rest_handle, NULL);
    bool (*start)(const struct rpc_table *, uint16_t, const char *, const char *,
                  const char *) = early ? rpc_http_start_local : rpc_http_start;
    if (!start(table, (uint16_t)app->rpc_port, app->rpc_user, app->rpc_password,
               datadir)) {
        rpc_http_set_rest_handler(NULL, NULL);
        LOG_FAIL("rpc_http", "Cannot start the RPC server on port %d; check whether another program is using this port",
                 app->rpc_port);
    }
    return true;
}

static _Atomic bool g_rpc_bound_early;

static bool boot_rpc_offline(const struct app_context *app)
{
    return app->no_services || app->mint_anchor || app->full_fold || app->cold_start_seed_oneshot ||
        app->backfill_nullifiers || app->backfill_zslp ||
        app->verify_consensus_bundle || app->install_consensus_bundle ||
        app->export_consensus_bundle || app->ratify_mint_anchor ||
        app->verify_rom || app->promote_shielded_history;
}

void boot_rpc_http_start_early(const struct app_context *app, struct rpc_table *table)
{
    /* Workers must inherit the late confinement boundary. */
    if (boot_rpc_offline(app) || app->sandbox_steady || app->confine)
        return;
    if (atexit(boot_rpc_http_stop_if_running) != 0) {
        LOG_WARN("rpc_http", "Could not register early RPC exit cleanup");
        return;
    }
    rpc_table_init(table);
    set_rpc_warmup_started("Opening database");
    g_rpc_bound_early = boot_rpc_http_bind(app, table, app->datadir, true);
}

static bool boot_rpc_http_start(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->app_ctx)
        return false;
    if (rpc_http_is_running()) {
        if (g_rpc_bound_early)
            rpc_http_start_deferred((uint16_t)svc->app_ctx->rpc_port);
        g_rpc_bound_early = false;
    } else if (!boot_rpc_http_bind(svc->app_ctx, svc->rpc_table, svc->datadir, false)) {
        return false;
    }
    /* Readiness follows the listening workers: warmup clears only after bind. */
    set_rpc_warmup_finished();
    boot_projection_warmup_publish_rpc();
    boot_frontend_async_note_rpc_bound();
    return true;
}

void boot_rpc_http_stop_if_running(void)
{
    if (rpc_http_is_running())
        rpc_http_stop();
    g_rpc_bound_early = false;
    rpc_http_set_rest_handler(NULL, NULL);
}

[[noreturn]] void boot_exit_failure(void)
{
    if (g_rpc_bound_early)
        boot_rpc_http_stop_if_running();
    _exit(EXIT_FAILURE);
}

static void boot_rpc_http_stop(void *ctx)
{
    (void)ctx;
    boot_rpc_http_stop_if_running();
    /* Symmetry with boot_rpc_http_start's set_rpc_warmup_finished(): the
     * kernel supports stop_all -> start_all, so the warmup flag is re-armed
     * on stop rather than answering RPC as "ready" during re-initialisation. */
    set_rpc_warmup_started("RPC server restarting");
}

/* The rpc_http frontend service spec. boot_register_frontend_services()
 * installs exactly this value, so the restart regression test can drive a
 * stop_all -> start_all cycle over the REAL hooks without also booting Tor,
 * the explorer and the miner — and can never drift from what boots.
 *
 * INDEPENDENT, not OPTIONAL. A front door that will not bind is still a
 * failure and degrades the node, but must not unwind the other services: the
 * explorer does not need the front door to bind in order to listen. */
struct zcl_service_spec boot_frontend_rpc_http_spec(struct boot_svc_ctx *svc)
{
    return (struct zcl_service_spec){
        .name = "rpc_http",
        .start = boot_rpc_http_start,
        .stop = boot_rpc_http_stop,
        .ctx = svc,
        .flags = ZCL_SERVICE_INDEPENDENT,
    };
}

static bool boot_api_inproc_rpc(const char *method, const char *params_json,
                               char *out, size_t out_cap, void *ctx)
{
    struct json_value params = {0}, result = {0}, response = {0}, id = {0};
    bool rpc_ok = false;
    if (json_read(&params, params_json, strlen(params_json)) &&
        params.type == JSON_ARR)
        rpc_ok = rpc_table_execute(ctx, method, &params, &result);
    else
        json_rpc_error_full(&result, RPC_INVALID_PARAMS,
                            "Expected a JSON array", method);

    json_set_int(&id, 1);
    bool ok = rpc_http_test_build_response_envelope(rpc_ok, method, &result,
                                                     &id, &response);
    if (ok)
        ok = json_write(&response, out, out_cap) < out_cap;
    json_free(&response);
    json_free(&result);
    json_free(&params);
    if (!ok)
        out[0] = '\0';
    return ok;
}

void boot_configure_frontend_rpc(struct boot_svc_ctx *svc)
{
    if (svc && svc->rpc_table) {
        api_set_inproc_rpc(boot_api_inproc_rpc, svc->rpc_table);
        explorer_set_inproc_rpc(api_rpc_call);
        return;
    }

    explorer_set_inproc_rpc(NULL);
    api_set_inproc_rpc(NULL, NULL);
    if (!svc || !svc->app_ctx)
        return;

    char cookie_path[1024], cookie[256] = "";
    snprintf(cookie_path, sizeof(cookie_path), "%s/.cookie", svc->datadir);
    FILE *cf = svc->app_ctx->rpc_no_cookie ? NULL : fopen(cookie_path, "r");
    if (cf) {
        size_t n = fread(cookie, 1, sizeof(cookie) - 1, cf);
        fclose(cf);
        cookie[n] = '\0';
        char *nl = strchr(cookie, '\n');
        if (nl)
            *nl = '\0';
        char *colon = strchr(cookie, ':');
        if (colon) {
            *colon = '\0';
            api_set_rpc_backend(cookie, colon + 1, svc->app_ctx->rpc_port);
            explorer_set_rpc(cookie, colon + 1, svc->app_ctx->rpc_port);
            return;
        }
    }

    if (svc->app_ctx->rpc_user && svc->app_ctx->rpc_password) {
        api_set_rpc_backend(svc->app_ctx->rpc_user,
                            svc->app_ctx->rpc_password,
                            svc->app_ctx->rpc_port);
        explorer_set_rpc(svc->app_ctx->rpc_user,
                         svc->app_ctx->rpc_password,
                         svc->app_ctx->rpc_port);
        return;
    }

    api_set_rpc_backend(NULL, NULL, svc->app_ctx->rpc_port);
    explorer_set_rpc(NULL, NULL, svc->app_ctx->rpc_port);
}

/* PURE defer decision for the API cache start, declared in
 * config/boot_internal.h and unit-tested in
 * tests/harness/src/test_api_controller_supervision.c. See the header
 * comment for the full contract: classic IBD (best header more than 1000
 * blocks ahead of the chain tip) OR a fresh mainnet-style genesis boot
 * (chain at/below 0 while the proof-validation defer height is positive),
 * which regtest/testnet never see because their defer height is 0. */
bool boot_api_cache_should_defer(int chain_tip_h, int best_header_h,
                                 int deferred_below_h)
{
    if (best_header_h - chain_tip_h > 1000)
        return true;
    return chain_tip_h <= 0 && deferred_below_h > 0;
}

static bool boot_api_cache_start(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->app_ctx || !boot_profile_has_explorer(svc->app_ctx))
        return true;

    int chain_tip_h = active_chain_height(&svc->state->chain_active);
    int best_header = svc->state->pindex_best_header ?
        svc->state->pindex_best_header->nHeight : chain_tip_h;
    if (boot_api_cache_should_defer(chain_tip_h, best_header,
                                    g_deferred_proof_validation_below_height)) {
        printf("API cache refresh deferred during IBD or fresh genesis "
               "(chain=%d, headers=%d, behind=%d, defer_proofs_below=%d); "
               "the first /api request starts it lazily\n",
               chain_tip_h, best_header, best_header - chain_tip_h,
               g_deferred_proof_validation_below_height);
        return true;
    }

    boot_configure_frontend_rpc(svc);
    api_start_cache();
    return true;
}

static void boot_api_cache_stop(void *ctx)
{
    (void)ctx;
    api_stop_cache();
}

/* The clearnet certificate lives under <datadir>/ssl:
 *
 *   fullchain.pem / privkey.pem
 *       the CA-issued pair. Written ONLY by `z23-acme`. Preferred
 *       whenever it is readable, and adopted with no restart when it
 *       appears or is renewed (https_server_watch_certificate).
 *   self-signed-placeholder.pem / self-signed-placeholder-key.pem
 *       the node's self-signed certificate, kept at distinct names so it
 *       cannot be mistaken for the CA-issued pair.
 *   acme-challenge
 *       the one line the worker hands the node during a validation
 *       (net/acme_arm_file.h).
 *
 * Bootstrap: TLS-ALPN-01 is answered by this listener, and a listener needs
 * key material to bind. The self-signed pair lets the listener exist so the
 * first CA certificate can be issued; the challenge response does not need
 * the placeholder to be trusted.
 *
 * The front door announces at start (and on every swap) whether what it
 * serves names itself as its own issuer — see net/acme_selfsigned.h. */
/* Name <datadir>/public-install to the HTTPS front door, which then owns
 * GET / and GET /install.sh as well as the bootstrap and release bytes under
 * it — unless the shim stamped there names no bootstrap anyone could install.
 * That shim is the all-zero-digest copy from this repository: it refuses
 * before it opens a socket, and serving it would hide this node's own
 * source-build installer (contexts/commons/views/src/install_sh_view.c).
 *
 * An absent or unreadable shim leaves the tree armed — a stamped origin may
 * hold only bootstrap or release bytes. */
static void boot_https_arm_public_install(const char *datadir)
{
    char install_root[1024];
    char shim_path[1088];
    char *shim_text = NULL;
    size_t shim_len = 0;

    snprintf(install_root, sizeof(install_root), "%s/public-install", datadir);
    snprintf(shim_path, sizeof(shim_path), "%s/install.sh", install_root);
    if (zcl_read_whole_file_text(shim_path, PUBLIC_INSTALL_SHIM_MAX,
                                 &shim_text, &shim_len, "https") &&
        !fd_shim_names_a_bootstrap(shim_text)) {
        printf("HTTPS: %s names no published bootstrap - serving the "
               "built-in source-build installer at /install.sh instead\n",
               shim_path);
        free(shim_text);
        return;
    }
    free(shim_text);
    https_server_set_public_install_root(install_root);
}

static bool boot_https_serve_pair_missing(struct boot_svc_ctx *svc,
                                          const char *cert_path,
                                          const char *key_path,
                                          const char *placeholder_cert,
                                          const char *placeholder_key,
                                          const char *handoff_path,
                                          const char *https_domain,
                                          const char **serve_cert,
                                          const char **serve_key)
{
    *serve_cert = cert_path;
    *serve_key = key_path;
    if (access(cert_path, R_OK) != 0 || access(key_path, R_OK) != 0) {
        if (!acme_selfsigned_ensure(placeholder_cert, placeholder_key,
                                    https_domain) ||
            access(placeholder_cert, R_OK) != 0 ||
            access(placeholder_key, R_OK) != 0) {
            printf("HTTPS: no certificate at %s and no self-signed "
                   "placeholder could be placed at %s - block explorer not "
                   "on clearnet, and this host cannot answer a TLS-ALPN-01 "
                   "challenge to obtain one\n", cert_path, placeholder_cert);
            return true;
        }
        *serve_cert = placeholder_cert;
        *serve_key = placeholder_key;
        printf("HTTPS: no certificate authority has issued anything for this "
               "host yet (%s absent).\n"
               "HTTPS: starting on the self-signed placeholder at %s so the\n"
               "HTTPS: TLS-ALPN-01 challenge can be answered. To get a real\n"
               "HTTPS: certificate with no restart afterwards, run:\n"
               "HTTPS:   z23-acme obtain --domain %s --agree-tos \\\n"
               "HTTPS:     --account %s/ssl/account.pem --cert %s \\\n"
               "HTTPS:     --key %s --handoff %s\n",
               cert_path, placeholder_cert,
               (https_domain && https_domain[0]) ? https_domain
                                                 : "<your.domain>",
               svc->datadir, cert_path, key_path, handoff_path);
    }
    return false;
}

static void boot_https_setup_alt_domain_cert(struct boot_svc_ctx *svc,
                                             const char *alt,
                                             const char *handoff_path)
{
    char alt_dir[1024], alt_cert[1152], alt_key[1152];
    if (!acme_domain_is_ldh(alt) || strchr(alt, '*')) {
        printf("HTTPS: refusing invalid extra name %s before creating "
               "any certificate path\n", alt);
        return;
    }
    if (snprintf(alt_dir, sizeof(alt_dir), "%s/ssl/%s", svc->datadir,
                 alt) >= (int)sizeof(alt_dir)) {
        printf("HTTPS: the path for the extra name %s does not fit; that "
               "name is not served from its own certificate\n", alt);
        return;
    }
    snprintf(alt_cert, sizeof(alt_cert), "%s/fullchain.pem", alt_dir);
    snprintf(alt_key, sizeof(alt_key), "%s/privkey.pem", alt_dir);
    if (platform_directory_create(alt_dir, 0700) != 0 && errno != EEXIST) {
        printf("HTTPS: cannot create %s - %s is not served from its own "
               "certificate\n", alt_dir, alt);
        return;
    }
    if (!https_server_watch_certificate_for_name(alt, alt_cert, alt_key))
        return;
    if (access(alt_cert, R_OK) == 0 && access(alt_key, R_OK) == 0) {
        printf("HTTPS: also serving %s from %s\n", alt, alt_cert);
    } else {
        printf("HTTPS: %s is configured but has no certificate yet. It is "
               "served the main certificate until one lands at %s; to get "
               "one with no restart, run:\n"
               "HTTPS:   z23-acme obtain --domain %s --agree-tos \\\n"
               "HTTPS:     --account %s/ssl/account.pem --cert %s \\\n"
               "HTTPS:     --key %s --handoff %s\n",
               alt, alt_cert, alt, svc->datadir, alt_cert, alt_key,
               handoff_path);
    }
}

static void boot_https_watch_alt_domain_certs(struct boot_svc_ctx *svc,
                                              const char *handoff_path)
{
    for (int i = 0; i < svc->app_ctx->n_https_alt_domains; i++) {
        const char *alt = svc->app_ctx->https_alt_domains[i];
        if (!alt || !alt[0])
            continue;
        boot_https_setup_alt_domain_cert(svc, alt, handoff_path);
    }
}

static void boot_https_explorer_listen_or_defer(struct boot_svc_ctx *svc,
                                                const char *serve_cert,
                                                const char *serve_key,
                                                const char *https_domain)
{
    int chain_tip_h = active_chain_height(&svc->state->chain_active);
    int best_header = svc->state->pindex_best_header ?
        svc->state->pindex_best_header->nHeight : chain_tip_h;
    bool near_tip = (best_header - chain_tip_h < 1000) &&
                    (chain_tip_h > g_deferred_proof_validation_below_height - 10000);
    if (near_tip) {
        if (https_server_start_on_port(serve_cert, serve_key, https_domain,
                                       svc->app_ctx->https_port,
                                       svc->app_ctx->https_port - 363,
                                       svc->app_ctx->p2p_bind_address))
            https_explorer_announce_ready(https_domain,
                                          svc->app_ctx->p2p_bind_address,
                                          svc->app_ctx->https_port);
    } else {
        printf("HTTPS: deferred during IBD (chain=%d, headers=%d, "
               "behind=%d). Will start when near tip.\n",
               chain_tip_h, best_header, best_header - chain_tip_h);
        /* The engine copies the paths, and refuses ones too long to keep. */
        ZCL_IGNORE_RESULT(https_deferred_start_set(serve_cert, serve_key,
                                                   https_domain,
                                                   svc->app_ctx->https_port,
                                                   svc->app_ctx->https_port - 363,
                                                   svc->app_ctx->p2p_bind_address),
                          "the set logs its own refusal; boot continues without the deferred start");
    }
}

static bool boot_https_explorer_start(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->app_ctx || !boot_profile_has_explorer(svc->app_ctx))
        return true;

    char ssl_dir[1024], cert_path[1024], key_path[1024];
    char placeholder_cert[1024], placeholder_key[1024], handoff_path[1024];
    snprintf(ssl_dir, sizeof(ssl_dir), "%s/ssl", svc->datadir);
    snprintf(cert_path, sizeof(cert_path), "%s/ssl/fullchain.pem",
             svc->datadir);
    snprintf(key_path, sizeof(key_path), "%s/ssl/privkey.pem",
             svc->datadir);
    snprintf(placeholder_cert, sizeof(placeholder_cert),
             "%s/ssl/self-signed-placeholder.pem", svc->datadir);
    snprintf(placeholder_key, sizeof(placeholder_key),
             "%s/ssl/self-signed-placeholder-key.pem", svc->datadir);
    snprintf(handoff_path, sizeof(handoff_path), "%s/ssl/%s", svc->datadir,
             ACME_HANDOFF_FILENAME);
    boot_https_arm_public_install(svc->datadir);
    https_server_set_front_paths(svc->app_ctx->site_home,
                                 svc->app_ctx->site_start);
    if (platform_directory_create(ssl_dir, 0700) != 0 && errno != EEXIST) {
        printf("HTTPS: cannot create %s - block explorer not on clearnet\n",
               ssl_dir);
        return true;
    }

    /* Point the TLS-ALPN-01 responder at the file the worker writes. The
     * responder reads it lazily and only when a client has already
     * negotiated "acme-tls/1", so an ordinary browser handshake never
     * touches the filesystem. */
    acme_alpn_challenge_set_handoff_file(handoff_path);

    /* Optional TLS servername (-httpsdomain=). NULL is fine: with a single
     * cert the server presents that cert regardless of SNI. */
    const char *https_domain = svc->app_ctx->https_domain;

    /* Whichever pair is chosen below must be readable before a listener is
     * started; the self-signed pair is the fallback. */
    const char *serve_cert;
    const char *serve_key;
    if (boot_https_serve_pair_missing(svc, cert_path, key_path,
                                      placeholder_cert, placeholder_key,
                                      handoff_path, https_domain,
                                      &serve_cert, &serve_key))
        return true;

    boot_configure_frontend_rpc(svc);

    /* Watch the CA-ISSUED pair regardless of which pair is being served. If
     * the placeholder is on the wire, this is how the first real certificate
     * replaces it; if a real certificate is on the wire, this is how the
     * worker's ninety-day renewal reaches the listener. Set before start so
     * the start path records the watched pair's identity. */
    https_server_watch_certificate(cert_path, key_path);

    /* ADDITIONAL names on this same listener (-httpsaltdomain=NAME), each
     * with its own certificate selected by TLS SNI. The pair for a name
     * lives in <datadir>/ssl/NAME/fullchain.pem and .../privkey.pem (the same
     * filenames `z23-acme` writes). Watched, never required: a name
     * without an issued certificate is not served from its own certificate
     * yet, and does not affect other names.
     *
     * The directory is created here, like <datadir>/ssl, so the certificate
     * worker need not make it. */
    boot_https_watch_alt_domain_certs(svc, handoff_path);

    boot_https_explorer_listen_or_defer(svc, serve_cert, serve_key,
                                        https_domain);
    return true;
}

static void boot_https_explorer_stop(void *ctx)
{
    (void)ctx;
    https_server_stop();
}

static bool boot_miner_start(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    const struct app_context *app = svc ? svc->app_ctx : NULL;
    if (!svc || !app || !app->gen)
        return true;

    svc->gen->ms = svc->state;
    svc->gen->coins_tip = svc->coins_tip;
    svc->gen->mempool = svc->mempool;
    svc->gen->params = svc->params;
    svc->gen->num_threads = app->gen_threads > 0 ? app->gen_threads : 1;
    svc->gen->block_found = boot_submit_mined_block;
    svc->gen->block_found_ctx = svc;
    svc->gen->coinbase_script.size = 0;

    if (app->miner_address) {
        size_t pk_pfx_len, sc_pfx_len;
        const unsigned char *pk_pfx = chain_params_base58_prefix(
            svc->params, B58_PUBKEY_ADDRESS, &pk_pfx_len);
        const unsigned char *sc_pfx = chain_params_base58_prefix(
            svc->params, B58_SCRIPT_ADDRESS, &sc_pfx_len);
        struct tx_destination dest;
        if (decode_destination(app->miner_address, pk_pfx, pk_pfx_len,
                               sc_pfx, sc_pfx_len, &dest))
            script_for_destination(&svc->gen->coinbase_script, &dest);
    }

    gen_start(svc->gen);
    return true;
}

static void boot_miner_stop(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (svc && svc->gen && svc->gen->running)
        gen_stop(svc->gen);
}

bool boot_onion_tor_should_start_early(const struct app_context *app)
{
    if (!app || app->no_services || !app->datadir || !app->datadir[0])
        return false;
    /* Offline bundle install-on-next-boot respawns before services start;
     * starting Tor early wastes offline-worker-drain time and churns an
     * unused descriptor. If install defers or fails and boot continues into
     * app_init_services(), boot_onion_tor_start() still starts Tor normally. */
    if (boot_install_bundle_pending(app->datadir))
        return false;
    return true;
}

bool boot_onion_tor_start_early(const struct app_context *app)
{
    if (!app || !app->datadir)
        return false;

    /* No "<datadir>/onion-keys exists" fallback: Tor is on by default, and a
     * stub build must not start a Tor that cannot bootstrap. Say which binary
     * this is instead.
     *
     * Argv that ASKED for an onion never reaches here at all:
     * app_tor_policy_refusal_code() refused the boot at parse time. */
    const bool real_tor = app_tor_real_build_linked();
    if (!real_tor) {
        if (app->onion_persist || app->onion_rotate || app->tor)
            fprintf(stderr,
                    "Warning: Tor flags have no effect: this binary linked "
                    "the Tor stub (`z23 --version` prints `tor: stub`)\n");
        printf("Tor: unavailable — this binary linked the Tor stub; rebuild "
               "with `make tor-full` for an onion and Tor-routed dialling\n");
        return true;
    }

    if (!boot_profile_has_onion(app)) {
        if (app->onion_persist || app->onion_rotate)
            fprintf(stderr,
                    "Warning: -onion-persist/-onion-rotate have no effect: "
                    "Tor was turned off with -no-tor\n");
        printf("Tor: off (-no-tor); this node publishes no onion and dials "
               "clearnet only\n");
        return true;
    }

    tor_integration_mark_requested();
    tor_integration_configure_identity(app->onion_persist, app->onion_rotate);
    /* Private wallet broadcast connects outbound only: no onion service
     * directory and no inbound request handler. */
    tor_integration_set_serve_onion(app->wallet_broadcast != 1);
    if (app->wallet_broadcast != 1) {
        onion_service_start(app->datadir);
        tor_integration_set_handler(onion_request_adapter, NULL);
    } else {
        printf("Tor: private wallet broadcast serves no onion service\n");
    }
    printf("Starting embedded Tor (parallel with chain boot)...\n");
    if (!tor_integration_start(app->datadir, (uint16_t)app->p2p_port) ||
        !tor_integration_is_enabled()) {
        LOG_FAIL("onion_tor",
                 "Tor was requested (-tor or onion-node) but did not start; "
                 "refusing to report READY=1 as a no-onion node");
    }
    const char *onion = tor_integration_get_onion_address();
    if (onion)
        printf("Tor .onion address: %s\n", onion);
    else
        printf("Tor: bootstrapping...\n");
    return true;
}

/* The retry entry point handed to the Tor watch. The first start already marked
 * Tor requested, set its identity and started the onion service, and those stay
 * set. Only Tor itself is retried, and a retry that was already under way when
 * the node stopped is refused rather than bringing Tor back. */
static bool boot_onion_tor_retry(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->app_ctx)
        return false;
    if (!tor_integration_retry_start(svc->app_ctx->datadir,
                                     (uint16_t)svc->app_ctx->p2p_port) ||
        !tor_integration_is_enabled())
        LOG_FAIL("onion_tor", "the embedded Tor retry did not start Tor");
    return true;
}

static bool boot_onion_tor_start(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->app_ctx)
        return false;
    bool ok = boot_onion_tor_start_early(svc->app_ctx);

    /* Arm the watch AFTER the first start attempt so the first failure is
     * covered; its detect reads core's live predicates. */
    if (boot_profile_has_onion(svc->app_ctx) &&
        app_tor_real_build_linked())
        boot_tor_watch_arm(&svc->tor_watch, svc->app_ctx->datadir,
                           boot_onion_tor_retry, svc);
    return ok;
}

static void boot_onion_tor_stop(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (svc)
        boot_tor_watch_disarm(&svc->tor_watch);
    tor_integration_stop();
    onion_service_stop();
}

/* Store BUYER + SELLER — the programmatic buying and listing halves of the
 * store, gated on the same profile as the store itself.
 *
 * This is a plain command registration rather than a service spec because it
 * must happen while the RPC table is still being built: app_init_services
 * calls it alongside the wallet and ZSLP registrations, before
 * boot_rpc_http_start hands that table to the listener. */
void boot_register_store_buyer_rpc(struct boot_svc_ctx *svc)
{
    if (!svc || !svc->app_ctx || !boot_profile_has_store(svc->app_ctx))
        return;
    rpc_store_buyer_set_state(svc->app_ctx->datadir);
    register_store_buyer_rpc_commands(svc->rpc_table);
    /* The selling half. A merchant CLI cannot open node.db while this node
     * holds its lease, so `app.store.list-product` proxies storesell_* in
     * here exactly as the buyer leaves proxy storebuy_*. */
    rpc_store_sell_set_state(svc->app_ctx->datadir);
    register_store_sell_rpc_commands(svc->rpc_table);
}

static bool boot_store_payment_start(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->app_ctx || !boot_profile_has_store(svc->app_ctx))
        return true;
    if (!boot_running(svc))
        LOG_FAIL("store", "payment processor start preceded runtime readiness");
    if (svc->defer_payment_service) {
        printf("Store payment processor deferred during bootstrap receiver mode\n");
        return true;
    }
    if (!boot_start_payment_service(svc)) {
        fprintf(stderr,
                "WARNING: failed to start tracked payment processor thread\n");
    }
    return true;
}

static void boot_store_payment_stop(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (svc)
        boot_join_payment_service(svc);
}

struct zcl_service_spec boot_store_payment_spec(struct boot_svc_ctx *svc)
{
    return (struct zcl_service_spec){
        .name = "store_payment",
        .start = boot_store_payment_start,
        .stop = boot_store_payment_stop,
        .ctx = svc,
        .flags = ZCL_SERVICE_OPTIONAL,
    };
}

bool boot_register_store_payment_runtime(struct boot_svc_ctx *svc)
{
    if (!svc)
        LOG_FAIL("store", "payment runtime registration: null service context");
    struct zcl_service_spec payment = boot_store_payment_spec(svc);
    return zcl_service_kernel_register(&svc->runtime_kernel, &payment);
}

/* ZCODE package store: local content-addressed store under
 * <datadir>/zcode, disabled by default (-packagehost=1 enables). A failure
 * to open is loud but never fatal — hosting simply stays off. */
static bool boot_zcode_store_start(void *ctx)
{
    (void)ctx;
    if (!GetBoolArg("-packagehost", false))
        return true;
    if (!vcs_package_store_open_global()) {
        fprintf(stderr,
                "WARNING: -packagehost=1 but the package store failed "
                "to open; hosting disabled\n");
        return true;
    }
    printf("ZCODE package store: hosting enabled (quota %llu bytes)\n",
           (unsigned long long)vcs_package_store_quota_bytes());
    return true;
}

static void boot_zcode_store_stop(void *ctx)
{
    (void)ctx;
    /* The swarm engine borrows the global store: it must be freed
     * BEFORE the store closes. */
    mesh_distcc_shutdown();
    /* Budget shutdown logs any outstanding leases and lets borrowers drain. */
    (void)boot_zcode_swarm_shutdown();
    boot_mesh_pairing_shutdown();
    if (vcs_package_store_global())
        vcs_package_store_close_global();
}

/* Register every clearnet frontend service into svc->frontend_kernel.
 * Called once from app_init_services in boot_services.c before the kernel
 * is started. Returns false on the first registration failure. */
bool boot_register_frontend_services(struct boot_svc_ctx *svc)
{
    /* ZCODE package swarm: net↔vcs engine hooks. The engine
     * itself is created lazily on first use when -packagehost=1 and the
     * store is open; wiring the hooks is always safe. */
    boot_zcode_swarm_wire(svc);
    mesh_distcc_wire(svc);
    boot_mesh_pairing_wire(svc);

    const struct zcl_service_spec specs[] = {
        {
            .name = "file_service",
            .start = boot_file_service_start,
            .stop = boot_file_service_stop,
            .ctx = svc,
            .flags = ZCL_SERVICE_OPTIONAL,
        },
        {
            .name = "rom_seed",
            .start = boot_rom_seed_start,
            .stop = boot_rom_seed_stop,
            .ctx = svc,
            .flags = ZCL_SERVICE_OPTIONAL,
        },
        boot_frontend_rpc_http_spec(svc),
        {
            .name = "api_cache",
            .start = boot_api_cache_start,
            .stop = boot_api_cache_stop,
            .ctx = svc,
            .flags = ZCL_SERVICE_OPTIONAL,
        },
        {
            .name = "https_explorer",
            .start = boot_https_explorer_start,
            .stop = boot_https_explorer_stop,
            .ctx = svc,
            .flags = ZCL_SERVICE_OPTIONAL,
        },
        {
            .name = "miner",
            .start = boot_miner_start,
            .stop = boot_miner_stop,
            .ctx = svc,
            .flags = ZCL_SERVICE_OPTIONAL,
        },
        {
            .name = "onion_tor",
            .start = boot_onion_tor_start,
            .stop = boot_onion_tor_stop,
            .ctx = svc,
            .flags = ZCL_SERVICE_OPTIONAL,
        },
        {
            .name = "zcode_store",
            .start = boot_zcode_store_start,
            .stop = boot_zcode_store_stop,
            .ctx = svc,
            .flags = ZCL_SERVICE_OPTIONAL,
        },
        boot_beta6_bootstrap_spec(svc),
    };

    for (size_t i = 0; i < sizeof(specs) / sizeof(specs[0]); i++) {
        if (!zcl_service_kernel_register(&svc->frontend_kernel, &specs[i]))
            return false;
    }
    return true;
}

extern size_t onion_service_handle_request(const char *, const char *,
    const uint8_t *, size_t, uint8_t *, size_t);

static size_t onion_request_adapter(const char *method, const char *path,
    const uint8_t *req_data, size_t req_len,
    uint8_t *resp, size_t resp_max, void *ctx)
{
    (void)ctx;
    return onion_service_handle_request(method, path,
        req_data, req_len, resp, resp_max);
}
