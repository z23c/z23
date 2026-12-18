/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zroadnet/zroadnet.h"

enum zcontract_err zroadnet_parking_init(struct zroadnet_parking *parking,
                                         const struct zroadnet_network *net)
{
    if (!parking || !net)
        return ZCONTRACT_INVALID_ARG;
    if (!net->node_count)
        return ZCONTRACT_OUT_OF_RANGE;
    parking->network = net;
    parking->count = 0;
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_stall_add(struct zroadnet_parking *parking, uint32_t road,
                                      uint32_t offset_mm, enum zroadnet_stall_kind kind,
                                      uint32_t *stall)
{
    if (!parking || !parking->network || !stall)
        return ZCONTRACT_INVALID_ARG;
    const struct zroadnet_network *net = parking->network;
    if (road >= net->road_count || (kind != ZROADNET_CURBSIDE && kind != ZROADNET_LOT))
        return ZCONTRACT_OUT_OF_RANGE;
    if (offset_mm > net->lanes[net->roads[road].first_lane].length_mm)
        return ZCONTRACT_OUT_OF_RANGE;
    if (parking->count == ZROADNET_MAX_STALLS)
        return ZCONTRACT_CAPACITY;
    uint32_t id = parking->count;
    parking->stalls[id] = (struct zroadnet_stall){
        .road = road, .offset_mm = offset_mm, .kind = kind, .state = ZROADNET_VACANT,
    };
    ++parking->count;
    *stall = id;
    return ZCONTRACT_OK;
}

static double squared_distance(const struct zroadnet_network *net, uint32_t node,
                               const struct zroadnet_stall *stall)
{
    const struct zroadnet_lane *lane = &net->lanes[net->roads[stall->road].first_lane];
    struct zcity_road_node a = net->nodes[lane->from], b = net->nodes[lane->to];
    double fraction = (double)stall->offset_mm / lane->length_mm;
    double dx = (double)a.x - net->nodes[node].x + ((double)b.x - a.x) * fraction;
    double dz = (double)a.z - net->nodes[node].z + ((double)b.z - a.z) * fraction;
    return dx * dx + dz * dz;
}

enum zcontract_err zroadnet_stall_nearest(const struct zroadnet_parking *parking, uint32_t node,
                                          uint32_t *stall)
{
    if (!parking || !parking->network || !stall)
        return ZCONTRACT_INVALID_ARG;
    const struct zroadnet_network *net = parking->network;
    if (node >= net->node_count)
        return ZCONTRACT_OUT_OF_RANGE;
    uint32_t best = parking->count;
    double distance = 0;
    for (uint32_t i = 0; i < parking->count; ++i) {
        const struct zroadnet_stall *candidate = &parking->stalls[i];
        if (candidate->state != ZROADNET_VACANT || net->roads[candidate->road].blocked)
            continue;
        double d = squared_distance(net, node, candidate);
        if (best == parking->count || d < distance) {
            distance = d;
            best = i;
        }
    }
    if (best == parking->count)
        return ZCONTRACT_NOT_FOUND;
    *stall = best;
    return ZCONTRACT_OK;
}

static enum zcontract_err stall_request(const struct zroadnet_parking *parking, uint32_t stall,
                                        zcontract_handle vehicle)
{
    if (!parking || !parking->network || !zcontract_handle_is_valid(vehicle))
        return ZCONTRACT_INVALID_ARG;
    return stall < parking->count ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

enum zcontract_err zroadnet_stall_reserve(struct zroadnet_parking *parking, uint32_t stall,
                                          zcontract_handle vehicle)
{
    enum zcontract_err status = stall_request(parking, stall, vehicle);
    if (status != ZCONTRACT_OK)
        return status;
    struct zroadnet_stall *s = &parking->stalls[stall];
    if (s->state != ZROADNET_VACANT || parking->network->roads[s->road].blocked)
        return ZCONTRACT_DENIED;
    for (uint32_t i = 0; i < parking->count; ++i)
        if (parking->stalls[i].vehicle == vehicle)
            return ZCONTRACT_DENIED;
    s->vehicle = vehicle;
    s->state = ZROADNET_RESERVED;
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_stall_park(struct zroadnet_parking *parking, uint32_t stall,
                                       zcontract_handle vehicle)
{
    enum zcontract_err status = stall_request(parking, stall, vehicle);
    if (status != ZCONTRACT_OK)
        return status;
    struct zroadnet_stall *s = &parking->stalls[stall];
    if (s->vehicle != vehicle || s->state != ZROADNET_RESERVED
        || parking->network->roads[s->road].blocked)
        return ZCONTRACT_DENIED;
    s->state = ZROADNET_PARKED;
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_stall_release(struct zroadnet_parking *parking, uint32_t stall,
                                          zcontract_handle vehicle)
{
    enum zcontract_err status = stall_request(parking, stall, vehicle);
    if (status != ZCONTRACT_OK)
        return status;
    struct zroadnet_stall *s = &parking->stalls[stall];
    if (s->vehicle != vehicle)
        return ZCONTRACT_DENIED;
    s->state = ZROADNET_VACANT;
    s->vehicle = 0;
    return ZCONTRACT_OK;
}
