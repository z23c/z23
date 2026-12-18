/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef Z23_WALLET_NODE_TILES_H
#define Z23_WALLET_NODE_TILES_H

#include <stddef.h>
#include <stdint.h>

void zw_node_format_rate(double solps, char *out, size_t cap);
void zw_node_format_age(int64_t seconds, char *out, size_t cap);

#endif
