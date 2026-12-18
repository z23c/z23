/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTN_INTERNAL_H
#define ZTN_INTERNAL_H

#include "ztrafficnet/ztrafficnet.h"

#define ZTN_NONE SIZE_MAX

struct ztn_index {
    double max_speed, distance_scale;
};

size_t ztn_node_index(const ztn_net *net, uint32_t id);
const ztn_turn *ztn_lookup_turn(const ztn_net *net, uint32_t in, uint32_t out);
double ztn_edge_time(const ztn_net *net, const ztn_edge *edge);
double ztn_distance(const ztn_node *a, const ztn_node *b);
enum zcontract_err ztn_validate(const ztn_net *net, ztn_scratch scratch,
                               const ztn_route *route, struct ztn_index *index);

#endif
