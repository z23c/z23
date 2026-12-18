/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Pure JSON-RPC parsers for mempool expiry, MagicBean peer health,
 * z23 <-> zclassicd mempool relay parity, and tip-block tx counts.
 * Zero I/O, zero side effects; consumed by slo_monitor_io and unit tests. */
// one-result-type-ok:pure-parsers — pure JSON-RPC parsers populating struct slo_opt out-parameters; no fallible I/O.

#include "services/slo_monitor.h"

#include "json/json.h"

#include <string.h>

static const struct json_value *unwrap_result(const struct json_value *root)
{
    if (!root || root->type != JSON_OBJ)
        return root;
    const struct json_value *err = json_get(root, "error");
    if (err && !json_is_null(err))
        return NULL;
    const struct json_value *r = json_get(root, "result");
    return r ? r : root;
}

static bool parse_opt_int(const struct json_value *obj, const char *key,
                          struct slo_opt *out)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_INT)
        return false;
    *out = (struct slo_opt){ true, json_get_int(v) };
    return true;
}

void slo_relay_parse_mempool_info(const char *raw, struct slo_opt *txs,
                                  struct slo_opt *expired)
{
    if (txs)
        *txs = (struct slo_opt){ 0 };
    if (expired)
        *expired = (struct slo_opt){ 0 };
    if (!raw || !raw[0])
        return;
    struct json_value root;
    json_init(&root);
    if (json_read(&root, raw, strlen(raw))) {
        const struct json_value *info = unwrap_result(&root);
        if (info && info->type == JSON_OBJ) {
            if (txs)
                (void)parse_opt_int(info, "size", txs);
            if (expired && !parse_opt_int(info, "expired", expired))
                (void)parse_opt_int(info, "expired_count", expired);
        }
    }
    json_free(&root);
}

static bool peer_is_magicbean(const struct json_value *peer)
{
    const char *subver = json_get_str(json_get(peer, "subver"));
    return subver && strstr(subver, "MagicBean") != NULL;
}

static bool peer_has_penalty(const struct json_value *peer)
{
    struct slo_opt score = { 0 };
    if (parse_opt_int(peer, "misbehavior", &score) && score.v > 0)
        return true;
    if (parse_opt_int(peer, "banscore", &score) && score.v > 0)
        return true;
    return false;
}

static bool count_magicbean_peers(const struct json_value *list,
                                  int64_t *mb_out, int64_t *bad_out)
{
    int64_t mb = 0, bad = 0;
    for (size_t i = 0; i < json_size(list); i++) {
        const struct json_value *p = json_at(list, i);
        if (!p || p->type != JSON_OBJ || !json_get(p, "addr"))
            return false;
        if (peer_is_magicbean(p)) {
            mb++;
            if (peer_has_penalty(p))
                bad++;
        }
    }
    *mb_out = mb;
    *bad_out = bad;
    return true;
}

void slo_relay_parse_peers(const char *raw, struct slo_opt *magicbean_peers,
                           struct slo_opt *magicbean_misbehaving)
{
    if (magicbean_peers)
        *magicbean_peers = (struct slo_opt){ 0 };
    if (magicbean_misbehaving)
        *magicbean_misbehaving = (struct slo_opt){ 0 };
    if (!raw || !raw[0])
        return;
    struct json_value root;
    json_init(&root);
    if (json_read(&root, raw, strlen(raw))) {
        const struct json_value *list = unwrap_result(&root);
        int64_t mb = 0, bad = 0;
        if (list && list->type == JSON_ARR &&
            count_magicbean_peers(list, &mb, &bad)) {
            if (magicbean_peers)
                *magicbean_peers = (struct slo_opt){ true, mb };
            if (magicbean_misbehaving)
                *magicbean_misbehaving = (struct slo_opt){ true, bad };
        }
    }
    json_free(&root);
}

void slo_relay_parse_banned(const char *raw, struct slo_opt *banned_peers)
{
    if (!banned_peers)
        return;
    *banned_peers = (struct slo_opt){ 0 };
    if (!raw || !raw[0])
        return;
    struct json_value root;
    json_init(&root);
    if (json_read(&root, raw, strlen(raw))) {
        const struct json_value *list = unwrap_result(&root);
        if (list && list->type == JSON_ARR)
            *banned_peers = (struct slo_opt){ true, (int64_t)json_size(list) };
    }
    json_free(&root);
}

static bool arr_contains_txid(const struct json_value *arr, const char *txid)
{
    if (!arr || arr->type != JSON_ARR || !txid)
        return false;
    for (size_t i = 0; i < json_size(arr); i++) {
        const char *s = json_get_str(json_at(arr, i));
        if (s && strcmp(s, txid) == 0)
            return true;
    }
    return false;
}

static bool oracle_entry_expired(const struct json_value *entry,
                                 struct slo_opt oracle_height)
{
    if (!oracle_height.has || oracle_height.v <= 0 || !entry ||
        entry->type != JSON_OBJ)
        return false;
    struct slo_opt exp = { 0 };
    return parse_opt_int(entry, "expiryheight", &exp) && exp.v > 0 &&
           oracle_height.v >= exp.v;
}

static int64_t count_oracle_missing(const struct json_value *omap,
                                    const struct json_value *zarr,
                                    struct slo_opt oracle_height)
{
    int64_t miss = 0;
    for (size_t i = 0; i < omap->num_children; i++) {
        const char *txid = omap->keys ? omap->keys[i] : NULL;
        if (!txid || oracle_entry_expired(&omap->children[i], oracle_height))
            continue;
        if (!arr_contains_txid(zarr, txid))
            miss++;
    }
    return miss;
}

void slo_relay_parse_oracle_missing(const char *oracle_raw,
                                    const char *z23_raw,
                                    struct slo_opt oracle_height,
                                    struct slo_opt *missing)
{
    if (!missing)
        return;
    *missing = (struct slo_opt){ 0 };
    if (!oracle_raw || !oracle_raw[0] || !z23_raw || !z23_raw[0])
        return;
    struct json_value oroot, zroot;
    json_init(&oroot);
    json_init(&zroot);
    if (json_read(&oroot, oracle_raw, strlen(oracle_raw)) &&
        json_read(&zroot, z23_raw, strlen(z23_raw))) {
        const struct json_value *omap = unwrap_result(&oroot);
        const struct json_value *zarr = unwrap_result(&zroot);
        if (omap && omap->type == JSON_OBJ && zarr && zarr->type == JSON_ARR)
            *missing = (struct slo_opt){
                true, count_oracle_missing(omap, zarr, oracle_height)
            };
    }
    json_free(&oroot);
    json_free(&zroot);
}

void slo_relay_parse_tip_tx_count(const char *block_raw,
                                  struct slo_opt *tip_tx_count)
{
    if (!tip_tx_count)
        return;
    *tip_tx_count = (struct slo_opt){ 0 };
    if (!block_raw || !block_raw[0])
        return;
    struct json_value root;
    json_init(&root);
    if (json_read(&root, block_raw, strlen(block_raw))) {
        const struct json_value *blk = unwrap_result(&root);
        const struct json_value *txs =
            (blk && blk->type == JSON_OBJ) ? json_get(blk, "tx") : NULL;
        if (txs && txs->type == JSON_ARR)
            *tip_tx_count = (struct slo_opt){ true, (int64_t)json_size(txs) };
    }
    json_free(&root);
}
