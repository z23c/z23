/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The config/-side implementation of core/modules/net's signed discovery port
 * (net/onion_discovery.h onion_signed_peer_source_fn). core/modules/net is
 * ranked below contexts/commons/modules/vcs in engine/composition/lib_module_order.def and may not
 * include it, so the dependency is inverted here — the same shape
 * net_runtime_port.h and node_db_runtime.h use.
 *
 * THREE SOURCES, ALL ADDITIVE. Peer discovery is liveness-critical, so
 * every source ADDS candidates and none may remove, filter, or rank
 * down what another found:
 *
 *   1. signed endpoint records (zid/zendp.h "ZIDE",
 *      vcs/zendp_swarm.h) — signature over a validity window, a
 *      monotonic seq, AND a signing key resolved to an ACTIVE on-chain
 *      anchor. The strongest provenance that exists;
 *   2. signed onion-service descriptors (vcs/zdesc_swarm.h) —
 *      signature and window, verified against a caller-supplied key,
 *      NOT chain-bound;
 *   3. the unsigned wallet scrape, passed through to the onion service
 *      unchanged — the only source on a node that has never seen a
 *      signed document.
 *
 * CAPACITY IS RESERVED, NOT RACED. Sources 1 and 2 share this one
 * registered function and together may fill at most HALF of the
 * caller's capacity: a flood of signed records must not be able to
 * squeeze the unsigned scrape off the slate, because a record is a hint
 * about where to look and the scrape is sometimes the only source there
 * is. Within that half, endpoint records go first (chain-bound beats
 * key-bound) and descriptors fill what is left.
 *
 * A RECORD IS A HINT. Even a chain-anchored record does not prove who
 * answers at the address; that needs the Noise transport, default
 * OFF today. Nothing here narrows peer selection, and nothing here may
 * grow into something that does. */

#include "config/boot_onion_discovery.h"

#include "config/boot_endpoint_records.h"

#include "base/log_macros.h"
#include "net/onion_peer_merge.h"
#include "platform/time_compat.h"
#include "vcs/zdesc_swarm.h"
#include "vcs/zendp_swarm.h"

#include <string.h>

#define BOOT_SIGNED_PEERS_MAX 32u
#define BOOT_ONION_LOG "boot.onion_discovery"

static size_t boot_collect_endpoint_onions(uint64_t now, struct onion_peer *out,
                                          size_t max)
{
    /* Snapshot the whole bounded directory so refused records cannot use up
     * the output quota before we reach the usable ones. */
    struct zendp_record_view records[ZENDP_DIR_MAX];
    size_t count = zendp_global_records(now, records, ZENDP_DIR_MAX);
    size_t kept = 0;
    for (size_t i = 0; i < count && kept < max; i++) {
        const struct zendp *ep = &records[i].ep;
        if (ep->onion[ZENDP_ONION_LEN] != '\0') {
            LOG_WARN(BOOT_ONION_LOG, "refusing endpoint record with unterminated hostname");
            continue;
        }
        /* The signed-body validator logs malformed claims and enforces
         * 1..65535 through the nonzero uint16_t port before narrowing. */
        if (!zendp_valid(ep))
            continue;
        if (!(ep->flags & ZENDP_HAS_ONION))
            continue;

        out[kept] = (struct onion_peer){ .height = (int)ep->height };
        memcpy(out[kept].hostname, ep->onion, sizeof(ep->onion));
        kept++;
    }
    return kept;
}

static size_t boot_collect_descriptor_onions(uint64_t now, struct onion_peer *out,
                                            size_t max)
{
    char hosts[ZDESC_DIR_MAX][ZDESC_ONION_LEN + 1];
    size_t count = zdesc_global_onions(now, hosts, ZDESC_DIR_MAX);
    size_t kept = 0;
    for (size_t i = 0; i < count && kept < max; i++) {
        if (hosts[i][ZDESC_ONION_LEN] != '\0' || !onion_hostname_valid(hosts[i])) {
            LOG_WARN(BOOT_ONION_LOG, "refusing descriptor without a valid v3 onion hostname");
            continue;
        }
        /* Descriptors carry neither a port nor a height. */
        out[kept] = (struct onion_peer){0};
        memcpy(out[kept].hostname, hosts[i], sizeof(hosts[i]));
        kept++;
    }
    return kept;
}

int boot_signed_onion_peers(void *unused_ctx, struct onion_peer *out, size_t max)
{
    (void)unused_ctx;
    if (max < 2)
        return 0; /* Leave the sole slot to the unsigned source. */
    if (!out)
        LOG_RETURN(0, BOOT_ONION_LOG, "signed discovery has no output buffer");
    if (max > BOOT_SIGNED_PEERS_MAX)
        max = BOOT_SIGNED_PEERS_MAX;

    int64_t now = platform_time_wall_unix();
    if (now <= 0)
        LOG_RETURN(0, BOOT_ONION_LOG, "signed discovery cannot read wall time");

    size_t budget = max / 2u;
    size_t kept = boot_collect_endpoint_onions((uint64_t)now, out, budget);
    if (kept < budget)
        kept += boot_collect_descriptor_onions((uint64_t)now, out + kept,
                                              budget - kept);
    return (int)kept;
}

void boot_onion_discovery_register(onion_blog_serve_fn blog_serve,
                                   onion_peer_discover_fn peer_discover,
                                   const char *datadir)
{
    /* Close the chain binding before anything can accept a record: with
     * no lookup registered, vcs/zendp_swarm refuses every record by
     * name (ZENDP_ERR_NO_ANCHOR_LOOKUP) rather than trusting one. */
    boot_endpoint_records_register();

    /* Then load what the operator has already accepted, re-verifying
     * each record against the chain as it goes. On the BOOT THREAD, once
     * — the discovery projection below runs on the shared supervisor
     * tick runner, where a blocking node.db read is exactly the hazard
     * that has had this node killed by its own watchdog. The loader
     * reports rejected records and returns the number installed. */
    (void)boot_endpoint_records_load(datadir);

    /* The load decides each record's chain verdict ONCE. This is what
     * keeps deciding it: a supervised worker on its OWN thread that
     * re-asks the chain whenever the fold reports an identity status
     * change, so a key revoked while the node stays up stops being
     * offered to peer discovery without waiting for the record's signed
     * expiry or a restart. Its own thread, not the tick runner, for the
     * same reason the load is boot-only. */
    boot_endpoint_records_start_revalidation();

    onion_service_set_app_handlers(blog_serve, peer_discover);
    /* Additive: signed sources are asked first, the unsigned scrape
     * still fills the remaining capacity. */
    onion_service_set_signed_peer_source(boot_signed_onion_peers, NULL);
}
