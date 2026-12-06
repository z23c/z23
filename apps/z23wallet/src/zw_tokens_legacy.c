/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zw_tokens_internal.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool legacy_amount(const char *s, int64_t decimals)
{
    if (decimals < 0 || decimals > 9) return false;
    size_t whole = strspn(s, "0123456789");
    if (!whole || whole > 20 || (whole > 1 && s[0] == '0')) return false;
    const char *fraction = s + whole;
    if (decimals && *fraction++ != '.') return false;
    size_t places = (size_t)decimals;
    if (strlen(fraction) != places || strspn(fraction, "0123456789") != places) return false;
    char units[32];
    snprintf(units, sizeof(units), "%.*s%s", (int)whole, s, fraction);
    const char *digits = units + strspn(units, "0");
    return strlen(digits) < 20 || (strlen(digits) == 20 && strcmp(digits, "18446744073709551615") <= 0);
}

/* Use the token ID when a chain ticker cannot be displayed safely in this font. */
static bool legacy_ticker(const struct json_value *v, struct token_row *row)
{
    const struct json_value *s = json_get(v, "ticker");
    if (!s || s->type != JSON_STR) return false;
    size_t n = strlen(s->val.s);
    if (n >= sizeof(row->ticker)) return true;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s->val.s[i];
        if (ch < 32 || ch >= 127) return true;
    }
    memcpy(row->ticker, s->val.s, n + 1);
    return true;
}

static bool legacy_row(const struct json_value *v, struct token_row *row)
{
    uint8_t id[32];
    const struct json_value *d = json_get(v, "decimals");
    return d && d->type == JSON_INT && zw_token_text(v, "tokenid", row->id, sizeof(row->id)) &&
        zcl_hex_decode(row->id, id, sizeof(id)) && legacy_ticker(v, row) &&
        zw_token_text(v, "amount", row->amount, sizeof(row->amount)) && legacy_amount(row->amount, d->val.i);
}

static bool integer_in(const struct json_value *v, int64_t min, int64_t max)
{
    return v && v->type == JSON_INT && v->val.i >= min && v->val.i <= max;
}

static bool legacy_output(const struct json_value *v, struct token_output *o)
{
    const char *id = json_get_str(json_get(v, "txid")), *role = json_get_str(json_get(v, "role"));
    const struct json_value *index = json_get(v, "vout"), *depth = json_get(v, "confirmations");
    const struct json_value *protection = json_get(v, "protected");
    uint8_t hash[32];
    if (!legacy_row(v, &o->token) || !zcl_hex_decode(id, hash, sizeof(hash)) ||
        !integer_in(index, 0, UINT32_MAX) || !integer_in(depth, 1, INT32_MAX) ||
        !protection || protection->type != JSON_BOOL ||
        !zw_token_text(v, "address", o->address, sizeof(o->address))) return false;
    o->baton = !strcmp(role, "mintbaton");
    if (!o->baton && strcmp(role, "token")) return false;
    o->protected = protection->val.b;
    snprintf(o->outpoint, sizeof(o->outpoint), "%s:%u", id, (unsigned)index->val.i);
    snprintf(o->confirmations, sizeof(o->confirmations), "%d", (int)depth->val.i);
    return true;
}

static bool bounded_rows(const struct json_value *v)
{
    return v && v->type == JSON_ARR && json_size(v) <= 4096;
}

enum zw_err zw_legacy_tokens(const struct json_value *v, struct zw_result *out)
{
    const struct json_value *balances = json_get(v, "balances"), *outputs = json_get(v, "outputs");
    const struct json_value *synced = json_get(v, "synced");
    if (!bounded_rows(balances) || !bounded_rows(outputs) || !synced || synced->type != JSON_BOOL) return ZW_ERR_BAD_REPLY;
    size_t count = json_size(balances), noutputs = json_size(outputs);
    struct zw_tokens *s = zcl_calloc(1, sizeof(*s) + count * sizeof(*s->rows) + noutputs * sizeof(*s->outputs),
                                    "beta15 token inventory");
    if (!s) return ZW_ERR_NOMEM;
    s->legacy = true;
    s->synced = synced->val.b;
    s->count = count;
    s->noutputs = noutputs;
    s->outputs = (struct token_output *)(void *)(s->rows + count);
    for (size_t i = 0; i < count; i++) {
        if (!legacy_row(json_at(balances, i), &s->rows[i])) { free(s); return ZW_ERR_BAD_REPLY; }
        snprintf(s->rows[i].name, sizeof(s->rows[i].name), "%s", s->rows[i].ticker);
    }
    for (size_t i = 0; i < noutputs; i++) {
        if (!legacy_output(json_at(outputs, i), &s->outputs[i])) { free(s); return ZW_ERR_BAD_REPLY; }
    }
    out->tokens = s;
    return ZW_OK;
}

static size_t output_rows(void *ctx)
{
    const struct zw_model *m = ctx;
    return zw_tokens_available(m) && m->tokens ? m->tokens->noutputs : 0;
}

static const char *const fields[] = {"Token", "Kind", "Amount", "Address", "Confirmations", "Output", "Protected"};

static size_t display_rows(void *ctx)
{
    const struct zw_model *m = ctx;
    return output_rows(ctx) * (m->narrow ? 7u : 1u);
}

static bool output_cell(void *ctx, size_t row, size_t col, char *out, size_t cap, enum gui_style *style)
{
    const struct zw_model *m = ctx;
    if (row >= display_rows(ctx) || col > 6) return false;
    if (m->narrow) {
        if (col > 1) return false;
        if (!col) {
            snprintf(out, cap, "%s", fields[row % 7]);
            *style = GS_MUTED;
            return true;
        }
        col = row % 7;
        row /= 7;
    }
    const struct token_output *o = &m->tokens->outputs[row];
    const char *cells[] = {o->token.ticker[0] ? o->token.ticker : o->token.id, o->baton ? "Mint baton" : "Tokens",
        o->baton ? "—" : o->token.amount, o->address, o->confirmations, o->outpoint, o->protected ? "Yes" : "No"};
    if (!col && !o->token.ticker[0]) snprintf(out, cap, "%.8s...", o->token.id);
    else snprintf(out, cap, "%s", cells[col]);
    *style = col == 2 ? GS_AMOUNT_MONO : GS_BODY;
    return true;
}

void zw_token_output_source(struct gui_ui *ui, struct gui_table_source *source, const struct zw_model *m)
{
    *source = (struct gui_table_source){"wallet.token_outputs", display_rows, output_cell, NULL, (void *)m};
    gui_ui_table_source(ui, source);
}

void zw_token_output_table(struct gui_tree *tree, const struct zw_model *m)
{
    gui_text(tree, "tokens_outputs_title", GS_GROUP_TITLE, "Token outputs and mint batons");
    if (!output_rows((void *)m)) { gui_text(tree, "tokens_outputs_none", GS_MUTED, "No confirmed token outputs."); return; }
    static const struct gui_column cols[] = {{"Token", 75, false, false}, {"Kind", 109, false, false},
        {"Amount", GUI_COL_FIT, true, false}, {"Address", 0, false, false}, {"Conf.", 65, true, false},
        {"Output", 95, false, false}, {"Protected", 92, false, false}};
    static const struct gui_column compact[] = {{"Field", 132, false, false}, {"Value", 0, false, false}};
    if (m->narrow) gui_table(tree, "tokens_outputs", "wallet.token_outputs", compact, 2);
    else gui_table(tree, "tokens_outputs", "wallet.token_outputs", cols, 7);
    gui_attr(tree, GUI_A_H, 170);
}
