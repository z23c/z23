/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zw.h"
#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool zw_block_hash_text(const char *s)
{
    if (!s || strlen(s) != ZW_BLOCK_HASH - 1) return false;
    for (size_t i = 0; s[i]; i++)
        if (!isxdigit((unsigned char)s[i])) return false;
    return true;
}

static bool block_selector(const char *text, char selector[ZW_BLOCK_HASH])
{
    while (isspace((unsigned char)*text)) text++;
    size_t n = strlen(text);
    while (n && isspace((unsigned char)text[n - 1])) n--;
    if (!n || n >= ZW_BLOCK_HASH) return false;
    memcpy(selector, text, n);
    selector[n] = 0;
    if (zw_block_hash_text(selector)) {
        for (size_t i = 0; i < n; i++) selector[i] = (char)tolower((unsigned char)selector[i]);
        return true;
    }
    if (strspn(selector, "0123456789") != n) return false;
    size_t skip = strspn(selector, "0");
    if (skip == n) skip--;
    memmove(selector, selector + skip, n - skip + 1);
    return true;
}

static bool zw_block_json_int(const struct json_value *v, const char *key, int64_t *out)
{
    const struct json_value *field = json_get(v, key);
    if (!field || field->type != JSON_INT || field->val.i < 0) return false;
    *out = field->val.i;
    return true;
}

static bool block_reply(const struct json_value *v, const char *query, struct zw_block *b)
{
    const char *hash = json_get_str(json_get(v, "hash"));
    const struct json_value *tx = json_get(v, "tx");
    if (!zw_block_hash_text(hash) || !tx || tx->type != JSON_ARR) return false;
    if (!zw_block_json_int(v, "height", &b->height) || !zw_block_json_int(v, "time", &b->timestamp) || !zw_block_json_int(v, "size", &b->bytes))
        return false;
    char height[32], normalized[ZW_BLOCK_HASH];
    snprintf(height, sizeof(height), "%" PRId64, b->height);
    (void)block_selector(hash, normalized);
    if (strcmp(query, height) && strcmp(query, normalized)) return false;
    if (!zw_node_read_number(json_get(v, "difficulty"), &b->difficulty)) b->difficulty = -1;
    memcpy(b->hash, hash, sizeof(b->hash));
    const char *previous = json_get_str(json_get(v, "previousblockhash"));
    if (zw_block_hash_text(previous)) memcpy(b->previous, previous, sizeof(b->previous));
    b->txs = json_size(tx);
    return true;
}

enum zw_err zw_q_block(struct zw_rpc *rpc, struct zw_result *out)
{
    char query[ZW_BLOCK_HASH], params[80];
    if (!block_selector(out->block_query, query)) return ZW_ERR_BAD_REPLY;
    snprintf(params, sizeof(params), "[\"%s\",1]", query);
    struct json_value reply;
    json_init(&reply);
    enum zw_err e = zw_rpc_call(rpc, "getblock", params, &reply, &out->rpc);
    if (e == ZW_OK && !block_reply(&reply, query, &out->block)) e = ZW_ERR_BAD_REPLY;
    json_free(&reply);
    return e;
}

void zw_node_lookup(struct zw_worker *w, struct zw_model *m, const char *text)
{
    struct zw_node_blocks *b = &m->node_blocks;
    b->lookup_ticket++;
    b->have_lookup = false;
    b->height_lookup = false;
    b->lookup_pending = false;
    while (isspace((unsigned char)*text)) text++;
    b->show_lookup = *text != 0;
    char selector[ZW_BLOCK_HASH];
    if (!block_selector(text, selector) || m->conn != ZW_CONN_ONLINE) return;
    b->lookup_pending = true;
    b->height_lookup = strlen(selector) < ZW_BLOCK_HASH - 1;
    zw_worker_enqueue_block(w, ZW_Q_NODE_LOOKUP, m->generation, b->lookup_ticket, selector);
}
