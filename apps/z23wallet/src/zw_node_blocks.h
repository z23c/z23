/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZW_NODE_BLOCKS_H
#define ZW_NODE_BLOCKS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { ZW_LATEST_BLOCKS = 6, ZW_BLOCK_HASH = 65 };
struct zw_block {
    int64_t height, timestamp, bytes;
    size_t txs;
    double difficulty;
    char hash[ZW_BLOCK_HASH], previous[ZW_BLOCK_HASH];
};
struct zw_node_blocks {
    struct zw_block rows[ZW_LATEST_BLOCKS], found;
    size_t count;
    int64_t tip;
    uint32_t generation, lookup_ticket, batch;
    uint8_t attempted;
    bool started, waiting, show_lookup, have_lookup, height_lookup, lookup_pending;
    uint8_t tip_hash[32], prior_tip_hash[32];
    bool have_tip_hash, check_parent;
};
struct zw_model;
struct zw_worker;
struct gui_tree;
struct gui_ui;
struct zw_rpc;
struct zw_result;
void zw_node_blocks_poll(struct zw_worker *w, struct zw_model *m);
bool zw_node_blocks_apply(struct zw_worker *w, struct zw_model *m, const struct zw_result *r, bool visible);
bool zw_node_lookup_visible(const struct zw_node_blocks *b);
void zw_node_lookup(struct zw_worker *w, struct zw_model *m, const char *text);
double zw_node_block_spacing(const struct zw_model *m);
void zw_node_blocks_build(struct gui_tree *t, const struct zw_model *m);
void zw_node_blocks_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s);
bool zw_node_blocks_fit(const struct zw_model *m, struct gui_ui *ui);
const char *zw_node_block_copy(const struct zw_model *m, const struct gui_ui *ui, const char *action);
#endif
