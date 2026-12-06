/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zw.h"
#include "zw_node_tiles.h"
#include "base/utc_tm.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void zw_block_row_names(unsigned row, char meta[16], char copy[16])
{
    snprintf(meta, 16, "nb_age%u", row);
    snprintf(copy, 16, "block.copy%u", row);
}

static void block_row(struct gui_tree *t, const struct zw_block *row, unsigned index)
{
    char meta[16], copy[16], height[32];
    zw_block_row_names(index, meta, copy);
    zw_fmt_int(row->height, height, sizeof(height));
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 12);
    gui_text(t, NULL, GS_BODY, height);
    gui_text_bind(t, meta, GS_MUTED, meta);
    gui_attr(t, GUI_A_GROW, 1);
    gui_flag(t, GUI_F_WRAP);
    gui_button(t, copy, GS_BUTTON_SECONDARY, "Copy hash", copy);
    gui_end(t);
    char hash[20];
    snprintf(hash, sizeof(hash), "nb_hash%u", index);
    gui_text_bind(t, hash, GS_MUTED, hash);
    gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE);
}

bool zw_node_blocks_fit(const struct zw_model *m, struct gui_ui *ui)
{
    bool changed = false;
    const struct gui_theme_entry *theme = gui_theme(GS_MUTED);
    int32_t px = gui_ui_text_px(ui, GS_MUTED);
    for (size_t i = 0; i < m->node_blocks.count; i++) {
        char key[20], split[ZW_BLOCK_HASH + 1];
        snprintf(key, sizeof(key), "nb_hash%u", (unsigned)i);
        int at = gui_tree_find(ui->tree, key);
        if (at < 0) continue;
        const char *hash = m->node_blocks.rows[i].hash;
        int32_t width = ui->tree->nodes[at].frame.w;
        if (gui_text_width(theme->font, px, hash, 64) > width) {
            snprintf(split, sizeof(split), "%.32s\n%.32s", hash, hash + 32);
            hash = split;
        }
        changed |= gui_ui_set(ui, key, hash);
    }
    return changed;
}

static void zw_block_lookup_text(const struct zw_block *r, char *out, size_t cap)
{
    char height[32], bytes[32], stamp[48] = "—", difficulty[32] = "—";
    struct tm utc;
    if (zcl_utc_tm((time_t)r->timestamp, &utc)) {
        char month[8];
        strftime(month, sizeof(month), "%b", &utc);
        snprintf(stamp, sizeof(stamp), "%d %s %d, %02d:%02d:%02d", utc.tm_mday, month, utc.tm_year + 1900,
                 utc.tm_hour, utc.tm_min, utc.tm_sec);
    }
    zw_fmt_int(r->height, height, sizeof(height));
    zw_fmt_int(r->bytes, bytes, sizeof(bytes));
    if (r->difficulty >= 0) snprintf(difficulty, sizeof(difficulty), "%.2f", r->difficulty);
    snprintf(out, cap, "Block %s · mined %s UTC · %zu %s · %s bytes · difficulty %s",
             height, stamp, r->txs, r->txs == 1 ? "transaction" : "transactions", bytes, difficulty);
}

static void lookup_result(struct gui_tree *t, const struct zw_node_blocks *b)
{
    if (!zw_node_lookup_visible(b)) return;
    if (b->lookup_pending) {
        gui_text(t, "node_lookup_result", GS_MUTED, "Looking up block…");
        return;
    }
    if (!b->have_lookup) {
        gui_text(t, "node_lookup_result", GS_WARN_TEXT, "No block found for that height or hash.");
        return;
    }
    char text[320];
    zw_block_lookup_text(&b->found, text, sizeof(text));
    gui_text(t, "node_lookup_result", GS_BODY, text);
    gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE);
    gui_text_bind(t, "node_lookup_hash", GS_MUTED, "nb_lookup_hash");
    gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE);
    gui_button(t, "block.copy_lookup", GS_BUTTON_SECONDARY, "Copy lookup hash", "block.copy_lookup");
}

void zw_node_blocks_build(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_node_blocks *b = &m->node_blocks;
    gui_box(t, "node_blocks", GUI_COL, GS_BODY);
    gui_attr(t, GUI_A_GROW, 1);
    gui_flag(t, GUI_F_SCROLL_Y);
    gui_attr(t, GUI_A_PAD, 20);
    gui_attr(t, GUI_A_GAP, 10);
    gui_text(t, "node_blocks_title", GS_BODY, "Latest blocks");
    double spacing = zw_node_block_spacing(m);
    if (spacing > 0) {
        char label[80];
        snprintf(label, sizeof(label), "Average block spacing: %.1f seconds", spacing);
        gui_text(t, NULL, GS_MUTED, label);
    }
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_input(t, "node_lookup", GUI_IN_TEXT, "", "Look up a block: height or hash", 96);
    gui_attr(t, GUI_A_GROW, 1);
    gui_button(t, "node_lookup_go", GS_BUTTON_SECONDARY, "Look up", "block.lookup");
    gui_end(t);
    lookup_result(t, b);
    for (size_t i = 0; i < b->count; i++) block_row(t, &b->rows[i], (unsigned)i);
    gui_end(t);
}

void zw_node_blocks_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s)
{
    const struct zw_node_blocks *blocks = &m->node_blocks;
    char lookup[ZW_BLOCK_HASH + 1] = "";
    if (blocks->have_lookup && zw_node_lookup_visible(blocks)) {
        const char *hash = blocks->found.hash;
        snprintf(lookup, sizeof(lookup), "%.32s\n%.32s", hash, hash + 32);
    }
    gui_ui_set(ui, "nb_lookup_hash", lookup);
    for (size_t i = 0; i < m->node_blocks.count; i++) {
        const struct zw_block *r = &m->node_blocks.rows[i];
        char key[16], copy[16], age[48], bytes[48], text[144];
        zw_block_row_names((unsigned)i, key, copy);
        zw_node_format_age(now_s >= r->timestamp ? now_s - r->timestamp : 0, age, sizeof(age));
        if (r->bytes >= 10240) snprintf(bytes, sizeof(bytes), "%.1f KB", (double)r->bytes / 1024.0);
        else snprintf(bytes, sizeof(bytes), "%" PRId64 " bytes", r->bytes);
        snprintf(text, sizeof(text), "%s · %zu %s · %s", age, r->txs, r->txs == 1 ? "transaction" : "transactions", bytes);
        gui_ui_set(ui, key, text);
    }
}

static const char *displayed_hash(const char *shown, const char *hash)
{
    if (!strcmp(shown, hash)) return hash;
    if (strlen(shown) == 65 && shown[32] == '\n' &&
        !memcmp(shown, hash, 32) && !strcmp(shown + 33, hash + 32)) return hash;
    return NULL;
}

const char *zw_node_block_copy(const struct zw_model *m, const struct gui_ui *ui, const char *action)
{
    const struct zw_node_blocks *blocks = &m->node_blocks;
    if (!m->node_blocks_open || blocks->generation != m->generation) return NULL;
    if (!strcmp(action, "block.copy_lookup")) {
        if (!blocks->have_lookup || !zw_node_lookup_visible(blocks)) return NULL;
        return displayed_hash(gui_ui_get(ui, "nb_lookup_hash"), blocks->found.hash);
    }
    for (size_t i = 0; i < m->node_blocks.count; i++) {
        char meta[16], copy[16];
        zw_block_row_names((unsigned)i, meta, copy);
        if (strcmp(copy, action)) continue;
        char key[20];
        snprintf(key, sizeof(key), "nb_hash%u", (unsigned)i);
        return displayed_hash(gui_ui_get(ui, key), m->node_blocks.rows[i].hash);
    }
    return NULL;
}
