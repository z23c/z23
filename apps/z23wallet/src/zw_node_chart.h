/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZW_NODE_CHART_H
#define ZW_NODE_CHART_H
#include <stdbool.h>

struct gui_tree;
struct zw_node_history;

/* History is read on each paint and must outlive the current widget tree. */
void zw_node_chart_build(struct gui_tree *tree, const struct zw_node_history *history);
bool zw_node_chart_available(const struct zw_node_history *history);

#endif
