/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: render an inert fetch handoff from verified native offer pins. */
#include "mcp_fleet_offer.h"
#include "mcp_rpc.h"
#include <stdio.h>
#include <string.h>
static void offer_comparison(struct mcp_buf *reply, const struct zcl_fleet_offer *a,
                             const struct zcl_fleet_offer *b)
{
    bool same_bundle = strcmp(a->root, b->root) == 0 && strcmp(a->sha, b->sha) == 0 &&
        a->size == b->size;
    mcp_buf_str(reply, ",\"comparison\":{\"post_id\":"); mcp_buf_json_str(reply, b->id);
    mcp_buf_str(reply, ",\"signer\":"); mcp_buf_json_str(reply, b->signer);
    mcp_buf_str(reply, strcmp(a->signer, b->signer) == 0 ?
        ",\"same_signer\":true" : ",\"same_signer\":false");
    mcp_buf_str(reply, same_bundle ? ",\"same_bundle\":true}" : ",\"same_bundle\":false}");
}

bool mcp_fleet_offer_prepare(const struct zcl_fleet_offer *offer,
                             const struct zcl_fleet_offer *comparison,
                             const char *out, struct mcp_buf *reply)
{
    if (!out || out[0] != '/') return false;
    mcp_buf_str(reply, "{\"ok\":true,\"post_id\":"); mcp_buf_json_str(reply, offer->id);
    mcp_buf_str(reply, ",\"signer\":"); mcp_buf_json_str(reply, offer->signer);
    mcp_buf_str(reply, ",\"scope\":"); mcp_buf_json_str(reply, offer->scope);
    mcp_buf_str(reply, ",\"tool\":\"z23_run\",\"arguments\":{\"path\":\"fleet.bundle.fetch\",\"input\":{\"root\":");
    mcp_buf_json_str(reply, offer->root); mcp_buf_str(reply, ",\"sha256\":"); mcp_buf_json_str(reply, offer->sha);
    char size[32]; (void)snprintf(size, sizeof size, ",\"size\":%lld,\"out\":", (long long)offer->size);
    mcp_buf_str(reply, size); mcp_buf_json_str(reply, out);
    if (offer->peer[0]) { mcp_buf_str(reply, ",\"peer\":"); mcp_buf_json_str(reply, offer->peer); }
    mcp_buf_str(reply, "}}");
    if (offer->commit[0]) {
        struct json_value manifest;
        json_init(&manifest); json_set_object(&manifest);
        bool ok = zcl_fleet_offer_manifest(offer, &manifest);
        if (ok) { mcp_buf_str(reply, ",\"manifest\":"); mcp_buf_json_value(reply, &manifest); }
        json_free(&manifest);
        if (!ok) return false;
    }
    if (comparison) offer_comparison(reply, offer, comparison);
    mcp_buf_str(reply, "}");
    return !reply->oom;
}
