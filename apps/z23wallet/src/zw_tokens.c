/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zw_tokens_internal.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
bool zw_token_text(const struct json_value *obj, const char *key, char *buf, size_t cap)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_STR) return false;
    size_t n = strlen(v->val.s);
    if (n >= cap) return false;
    memcpy(buf, v->val.s, n + 1);
    return true;
}

static bool hex_field(const struct json_value *obj, const char *key, size_t size)
{
    uint8_t raw[32];
    return zcl_hex_decode(json_get_str(json_get(obj, key)), raw, size);
}

/* Format the protocol's positive signed-64-bit integer string exactly. */
static bool zw_token_amount_text(const char *s, int64_t decimals, char out[24])
{
    size_t n = strlen(s);
    if (!n || n > 19 || s[0] == '0' || strspn(s, "0123456789") != n ||
        (n == 19 && strcmp(s, "9223372036854775807") > 0) || decimals < 0 || decimals > 8) return false;
    size_t places = (size_t)decimals;
    if (!places) snprintf(out, 24, "%s", s);
    else if (n > places) snprintf(out, 24, "%.*s.%s", (int)(n - places), s, s + n - places);
    else {
        memcpy(out, "0.", 2);
        memset(out + 2, '0', places - n);
        memcpy(out + 2 + places - n, s, n + 1);
    }
    return true;
}

static bool zw_token_parse_row(const struct json_value *v, struct token_row *row)
{
    const struct json_value *d = json_get(v, "decimals");
    return d && d->type == JSON_INT && hex_field(v, "token_id", 32) &&
        zw_token_text(v, "token_id", row->id, sizeof(row->id)) && zw_token_text(v, "ticker", row->ticker, sizeof(row->ticker)) &&
        zw_token_text(v, "name", row->name, sizeof(row->name)) &&
        zw_token_amount_text(json_get_str(json_get(v, "available_units")), d->val.i, row->amount);
}

static bool bound_receipt(const struct json_value *v)
{
    const char *scope = json_get_str(json_get(v, "wallet_scope"));
    return !strcmp(json_get_str(json_get(v, "schema")), "zcl.zslp_wallet_inventory.v1") &&
        (!strcmp(scope, "dev") || !strcmp(scope, "prod") || !strcmp(scope, "test")) &&
        hex_field(v, "network_genesis", 32) && hex_field(v, "wallet_instance_id", 16) &&
        hex_field(v, "money_snapshot_root", 32);
}

static enum zw_err parse_receipt(const struct json_value *v, struct zw_result *out)
{
    const struct json_value *list = json_get(v, "tokens"), *height = json_get(v, "tip_height");
    if (!bound_receipt(v) || !list || list->type != JSON_ARR || json_size(list) > 4096 ||
        !height || height->type != JSON_INT || height->val.i < 0) return ZW_ERR_BAD_REPLY;
    size_t count = json_size(list);
    struct zw_tokens *data = zcl_calloc(1, sizeof(*data) + count * sizeof(*data->rows), "native token inventory");
    if (!data) return ZW_ERR_NOMEM;
    data->height = height->val.i;
    data->count = count;
    for (size_t i = 0; i < count; i++) {
        if (!zw_token_parse_row(json_at(list, i), &data->rows[i])) { free(data); return ZW_ERR_BAD_REPLY; }
    }
    out->tokens = data;
    return ZW_OK;
}

static enum zw_err legacy_index(struct zw_rpc *rpc, struct zw_result *out)
{
    struct json_value v = {0};
    enum zw_err e = zw_rpc_inventory_read(rpc, "zslp_getindexinfo", "[]", &v, &out->rpc);
    out->token_index_enabled = e == ZW_OK && json_get_bool(json_get(&v, "enabled"));
    json_free(&v);
    return e;
}

enum zw_err zw_tokens_query(struct zw_rpc *rpc, struct zw_result *out)
{
    if (!rpc->ep.valid) return ZW_ERR_SEARCHING;
    bool legacy = rpc->ep.profile == ZW_PROFILE_ZCLASSICD;
    if (legacy) {
        enum zw_err e = legacy_index(rpc, out);
        if (e != ZW_OK || !out->token_index_enabled || out->kind == ZW_Q_TOKEN_INDEX) return e;
    } else if (rpc->ep.profile != ZW_PROFILE_Z23 || rpc->missing_walletsummary) {
        return ZW_ERR_SEARCHING;
    }
    struct json_value v = {0};
    enum zw_err err = zw_rpc_inventory_read(rpc, legacy ? "zslp_listunspent" : "zslp_wallet_inventory",
                                            legacy ? "[1]" : "[]", &v, &out->rpc);
    if (err == ZW_OK) err = legacy ? zw_legacy_tokens(&v, out) : parse_receipt(&v, out);
    if (!legacy || (err == ZW_ERR_RPC && out->rpc.code == -32601))
        out->token_index_enabled = err == ZW_OK;
    json_free(&v);
    return err;
}

bool zw_tokens_connected(const struct zw_model *m)
{
    return m->conn == ZW_CONN_ONLINE && m->have_chain && m->chain.chain[0] && m->have_wallet &&
           !m->wallet_cached && m->port && m->datadir[0] &&
           ((m->profile == ZW_PROFILE_Z23 && !m->wallet.legacy) || m->profile == ZW_PROFILE_ZCLASSICD);
}

bool zw_tokens_available(const struct zw_model *m)
{
    return m->tokens_enabled && zw_tokens_connected(m);
}

void zw_tokens_clear(struct zw_model *m)
{
    free(m->tokens);
    m->tokens = NULL;
    m->tokens_enabled = m->tokens_read = false;
}

void zw_tokens_tip_changed(struct zw_model *m, const struct zw_chain *chain)
{
    if (!m->tokens || m->tokens->legacy) return;
    if (m->chain.blocks == chain->blocks && !memcmp(m->chain.tip_hash, chain->tip_hash, sizeof(chain->tip_hash)))
        return;
    free(m->tokens);
    m->tokens = NULL;
    m->tokens_read = false;
    m->tokens_revision++;
}

static bool inventory_matches_tip(const struct zw_model *m, const struct zw_result *r)
{
    return r->err == ZW_OK && r->tokens && (r->tokens->legacy || r->tokens->height == m->chain.blocks);
}

bool zw_tokens_apply(struct zw_model *m, struct zw_result *r)
{
    bool current = zw_tokens_connected(m) && r->generation == m->generation && zw_result_same_endpoint(m, r);
    bool changed = current && (r->token_index_enabled != m->tokens_enabled ||
                              (r->token_index_enabled && r->kind == ZW_Q_TOKENS));
    if (changed) {
        zw_tokens_clear(m);
        m->tokens_enabled = r->token_index_enabled;
        m->tokens_read = r->kind == ZW_Q_TOKENS;
        if (m->tokens_enabled && inventory_matches_tip(m, r)) {
            m->tokens = r->tokens;
            r->tokens = NULL;
        }
        m->tokens_revision++;
    }
    zw_result_release(r);
    return changed;
}

static size_t token_rows(void *ctx)
{
    const struct zw_model *m = ctx;
    return zw_tokens_available(m) && m->tokens ? m->tokens->count : 0;
}

const char *zw_token_row_id(const struct zw_model *m, int64_t row)
{
    return row >= 0 && (uint64_t)row < token_rows((void *)m) ? m->tokens->rows[row].id : NULL;
}

static bool token_cell(void *ctx, size_t row, size_t col, char *out, size_t cap, enum gui_style *style)
{
    const struct zw_model *m = ctx;
    if (row >= token_rows(ctx) || col > 2) return false;
    const struct token_row *item = &m->tokens->rows[row];
    const char *cells[] = {item->ticker, item->name, item->amount};
    *style = col == 2 ? GS_AMOUNT_MONO : GS_BODY;
    if (!col && !item->ticker[0]) snprintf(out, cap, "%.8s...", item->id);
    else snprintf(out, cap, "%s", cells[col][0] ? cells[col] : "(unnamed token)");
    return true;
}

void zw_tokens_source(struct gui_ui *ui, struct gui_table_source *source, const struct zw_model *m)
{
    *source = (struct gui_table_source){"wallet.tokens", token_rows, token_cell, NULL, (void *)m};
    gui_ui_table_source(ui, source);
}

static const char *token_empty_status(const struct zw_model *m)
{
    if (m->tokens) return "This wallet has no token balances to display.";
    return m->tokens_read ? "Token balances are unavailable." : "Checking token balances...";
}

void zw_screen_tokens_build(struct gui_tree *tree, const struct zw_model *m)
{
    bool legacy = m->profile == ZW_PROFILE_ZCLASSICD;
    bool loaded = m->tokens != NULL;
    const char *notice = "Balances include confirmed token outputs this wallet can spend.";
    if (legacy) notice = "The wallet token index reports confirmed token outputs and mint batons.";
    if (loaded && legacy && !m->tokens->synced) notice = "The token index is still building. Balances may be incomplete.";
    gui_text(tree, "tokens_notice", GS_BODY, notice);
    gui_flag(tree, GUI_F_WRAP);
    gui_text(tree, "tokens_title", GS_GROUP_TITLE, "Your token balances");
    if (token_rows((void *)m)) {
        static const struct gui_column cols[] = {{"Token", GUI_COL_FIT, false, false},
            {"Name", 0, false, false}, {"Amount", GUI_COL_FIT, true, false}};
        gui_table(tree, "tokens_table", "wallet.tokens", cols, 3);
        gui_attr(tree, GUI_A_H, 170);
    } else {
        gui_text(tree, "tokens_status", GS_MUTED, token_empty_status(m));
        gui_flag(tree, GUI_F_WRAP);
    }
    if (legacy && loaded) zw_token_output_table(tree, m);
    gui_spacer(tree, 1);
}
