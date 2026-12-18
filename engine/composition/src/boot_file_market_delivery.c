/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Composition adapter from the encrypted file-service request gate to the
 * authoritative market-payment application service. */

#include "config/boot_file_market_delivery.h"

#include "config/boot_internal.h"
#include "net/file_market_delivery.h"
#include "platform/time_compat.h"
#include "services/file_market_content_service.h"
#include "services/file_market_payment_service.h"
#include "services/market_moderation_service.h"
#include "sync/sync_state.h"
#include "util/log_macros.h"
#include "wallet/wallet.h"

#include <string.h>

static enum file_market_delivery_authorization
boot_authorize_file_market_chunk(
    const uint8_t offer_id[32], const uint8_t buyer_pubkey[32],
    uint32_t chunk_index, void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->node_db || !svc->node_db->open || !svc->state ||
        !svc->wallet || !offer_id || !buyer_pubkey)
        return FILE_MARKET_DELIVERY_UNKNOWN;

    /* Scanned-through, never best_block_height: a chunk is authorized only
     * when every block through the tip was read, so an incomplete scan
     * answers UNKNOWN and serves nothing. */
    int wallet_projection_height =
        wallet_read_scanned_through_height(svc->wallet);

    struct market_payment_authorization authorization;
    struct zcl_result result = market_payment_authorize_chunk(
        svc->node_db, svc->state, sync_get_state() == SYNC_AT_TIP,
        wallet_projection_height, offer_id, buyer_pubkey, chunk_index,
        (int64_t)platform_time_wall_time_t(), &authorization);
    if (!result.ok) {
        LOG_WARN("market", "paid chunk authorization failed: code=%d %s",
                 result.code, result.message);
        return FILE_MARKET_DELIVERY_UNKNOWN;
    }
    if (authorization.authorized &&
        strcmp(authorization.status, "CONFIRMED") == 0)
        return FILE_MARKET_DELIVERY_AUTHORIZED;
    if (strcmp(authorization.status, "UNKNOWN") == 0)
        return FILE_MARKET_DELIVERY_UNKNOWN;
    if (strcmp(authorization.status, "CONFLICTED") == 0)
        return FILE_MARKET_DELIVERY_CONFLICTED;
    if (strcmp(authorization.status, "PENDING") == 0)
        return FILE_MARKET_DELIVERY_PENDING;
    return FILE_MARKET_DELIVERY_REJECTED;
}

static bool boot_load_file_market_chunk(
    const uint8_t offer_id[32], uint32_t chunk_index,
    struct file_market_delivery_chunk *out, void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc || !svc->node_db || !svc->node_db->open)
        return false;
    struct zcl_result loaded = file_market_content_load_chunk(
        svc->node_db, offer_id, chunk_index, out);
    if (!loaded.ok)
        LOG_WARN("market", "Could not read part of the purchased file. Try the download again: code=%d %s",
                 loaded.code, loaded.message);
    return loaded.ok;
}

/* This node's own hosting decision for one offer's bytes, answered by the
 * node's active listing-visibility profile — general-audience.v1 unless the
 * operator opted in to open-view. The profile lives in app/services; core/modules/net
 * never names it, so it arrives here as an injected port like authorize and
 * load. market_moderation_may_serve_offer_id() is fail-closed for every
 * failure class (absent context, closed db, unknown offer id, unreadable
 * mark, invalid profile), so this adapter adds no policy of its own. */
static bool boot_moderation_may_serve_chunk(const uint8_t offer_id[32],
                                            void *ctx)
{
    (void)ctx;
    if (market_moderation_may_serve_offer_id(offer_id))
        return true;
    market_moderation_observe_serve_refusal(offer_id);
    return false;
}

void boot_wire_file_market_delivery(struct boot_svc_ctx *svc)
{
    if (!svc || !svc->params) {
        file_market_delivery_reset_handlers();
        return;
    }
    file_market_delivery_set_handlers(
        svc->params->consensus.hashGenesisBlock.data,
        boot_authorize_file_market_chunk,
        boot_load_file_market_chunk,
        boot_moderation_may_serve_chunk,
        svc);
}
