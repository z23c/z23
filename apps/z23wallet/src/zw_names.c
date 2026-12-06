/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: show owned Beta15 names from the connected node's local index. */
#include <stdio.h>
#include <string.h>

#include "zw.h"

void zw_names_probe(struct zw_rpc *r, struct zw_info *info)
{
    info->names_enabled = info->names_synced = false;
    if (!r->ep.valid || r->ep.profile != ZW_PROFILE_ZCLASSICD || r->opt->profile == ZW_PROFILE_RELEASE2) return;
    struct json_value status = {0};
    struct zw_rpc_error error = {0};
    if (zw_rpc_call(r, "znam_getindexinfo", "[]", &status, &error) == ZW_OK) {
        info->names_enabled = json_get_bool(json_get(&status, "enabled"));
        info->names_synced = json_get_bool(json_get(&status, "synced"));
    }
    json_free(&status);
}

static bool zw_name_valid(const char *name)
{
    if (!name || !*name || *name == '-') return false;
    size_t n = strlen(name);
    return n <= 63 && name[n - 1] != '-' && strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789-") == n;
}

static bool valid_owned_rows(const struct json_value *rows)
{
    if (rows->type != JSON_ARR) return false;
    for (size_t i = 0; i < rows->num_children; i++) {
        const struct json_value *row = &rows->children[i];
        const struct json_value *value = json_get(row, "value"), *type = json_get(row, "type");
        const struct json_value *height = json_get(row, "registeredheight");
        if (!zw_name_valid(json_get_str(json_get(row, "name"))) ||
            !value || value->type != JSON_STR || !type || type->type != JSON_STR ||
            !height || height->type != JSON_INT || height->val.i < 0 || height->val.i > INT32_MAX) return false;
    }
    return true;
}

enum zw_err zw_names_read(struct zw_rpc *r, struct zw_result *out)
{
    zw_names_probe(r, &out->info);
    if (!out->info.names_enabled || !out->info.names_synced) return ZW_OK;
    enum zw_err e = zw_rpc_call(r, "znam_listmine", "[]", &out->name_rows, &out->rpc);
    if (e != ZW_OK || valid_owned_rows(&out->name_rows)) return e;
    out->rpc.kind = ZW_ERR_BAD_REPLY;
    snprintf(out->rpc.message, sizeof(out->rpc.message), "invalid owned names from znam_listmine");
    return ZW_ERR_BAD_REPLY;
}

bool zw_names_available(const struct zw_model *m)
{
    return m->conn == ZW_CONN_ONLINE && m->profile == ZW_PROFILE_ZCLASSICD && m->have_info &&
           m->info.names_enabled && zw_receive_chain_index(m) >= 0;
}

void zw_names_clear(struct zw_model *m)
{
    m->names_failed = false;
    json_set_null(&m->name_rows);
}

bool zw_names_apply(struct zw_model *m, struct zw_result *r)
{
    bool current = zw_names_available(m) && zw_result_same_endpoint(m, r);
    if (current) {
        m->info.names_enabled = r->info.names_enabled;
        m->info.names_synced = r->info.names_synced;
        zw_names_clear(m);
        m->names_failed = r->err != ZW_OK;
        if (!m->names_failed && m->info.names_synced) {
            m->name_rows = r->name_rows;
            r->name_rows = (struct json_value){0};
        }
    }
    zw_result_release(r);
    return current;
}

static size_t names_count(void *ctx)
{
    const struct zw_model *m = ctx;
    return m->name_rows.num_children;
}

const char *zw_name_row_text(const struct zw_model *m, int64_t row, bool *has_target)
{
    if (row < 0 || (uint64_t)row >= m->name_rows.num_children || !zw_names_available(m)) return NULL;
    const struct json_value *entry = &m->name_rows.children[row];
    const char *target = json_get_str(json_get(entry, "value"));
    *has_target = target[0] != '\0';
    return *has_target ? target : json_get_str(json_get(entry, "name"));
}

static bool names_cell(void *ctx, size_t row, size_t col, char *buf, size_t cap, enum gui_style *style)
{
    const struct zw_model *m = ctx;
    if (row >= m->name_rows.num_children || col >= 4 || !cap) return false;
    const struct json_value *entry = &m->name_rows.children[row];
    static const char *const keys[] = { "name", "value", "type" };
    if (col == 3) snprintf(buf, cap, "%lld", (long long)zw_geti(entry, "registeredheight", 0));
    else snprintf(buf, cap, "%s%s", col == 0 ? "@" : "", json_get_str(json_get(entry, keys[col])));
    for (char *c = buf; *c; c++) if ((unsigned char)*c < 32 || *c == 127) *c = ' ';
    *style = GS_BODY;
    return true;
}

void zw_names_source(struct gui_ui *ui, struct gui_table_source *source, const struct zw_model *m)
{
    *source = (struct gui_table_source){ "names.owned", names_count, names_cell, NULL, (void *)m };
    gui_ui_table_source(ui, source);
}

void zw_screen_names_build(struct gui_tree *t, const struct zw_model *m)
{
    static const struct gui_column columns[] = {
        {"Name", GUI_COL_FIT, false, false}, {"Points to", 0, false, false},
        {"Type", GUI_COL_FIT, false, false}, {"Registered", GUI_COL_FIT, true, false}
    };
    zw_group_begin(t, "names_group", "My names", 15, 14, true);
    if (!m->info.names_synced) gui_text(t, "names_status", GS_BODY, "The name index is syncing.");
    else if (m->names_failed) gui_text(t, "names_status", GS_BODY, "Could not read the wallet's names.");
    else if (m->name_rows.type != JSON_ARR) gui_text(t, "names_status", GS_MUTED, "Loading names...");
    else if (!m->name_rows.num_children) gui_text(t, "names_status", GS_BODY, "This wallet owns no names.");
    else {
        gui_table(t, "names_table", "names.owned", columns, 4);
        gui_attr(t, GUI_A_GROW, 1);
    }
    zw_group_end(t, 15, 15);
}
