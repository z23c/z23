/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

size_t zrp_next(const zrp_network *n, size_t id, zrp_direction dir)
{
    const zrp_segment *seg = &n->segments[id];
    if (dir == ZRP_FORWARD) return seg->turnout.target[seg->turnout.selected];
    size_t previous = seg->previous;
    if (previous == ZRP_NONE || zrp_next(n, previous, ZRP_FORWARD) != id) return ZRP_NONE;
    return previous;
}

double zrp_boundary(const zrp_segment *seg, unsigned edge)
{
    return seg->length * ((double)edge / seg->spec.blocks);
}

unsigned zrp_block(const zrp_segment *seg, double s)
{
    unsigned lo = 0, hi = seg->spec.blocks;
    while (hi - lo > 1) {
        unsigned mid = (lo + hi) / 2;
        if (s < zrp_boundary(seg, mid)) hi = mid;
        else lo = mid;
    }
    return lo;
}

enum zcontract_err zrp_signal(const zrp_network *n, size_t id, unsigned block,
                             zrp_direction dir, zrp_aspect *out)
{
    if (!out || !zrp_valid_segment(n, id) || (dir != ZRP_FORWARD && dir != ZRP_REVERSE))
        return ZCONTRACT_INVALID_ARG;
    const zrp_segment *seg = &n->segments[id];
    if (block >= seg->spec.blocks) return ZCONTRACT_INVALID_ARG;
    if (seg->owner[block]) {
        *out = ZRP_RED;
        return ZCONTRACT_OK;
    }
    int next = (int)block + dir;
    if (next < 0 || next >= (int)seg->spec.blocks) {
        id = zrp_next(n, id, dir);
        if (id == ZRP_NONE) {
            *out = ZRP_GREEN;
            return ZCONTRACT_OK;
        }
        seg = &n->segments[id];
        next = dir == ZRP_FORWARD ? 0 : (int)seg->spec.blocks - 1;
    }
    *out = seg->owner[next] ? ZRP_YELLOW : ZRP_GREEN;
    return ZCONTRACT_OK;
}

enum zcontract_err zrp_walk(const zrp_network *n, zrp_location *p, double distance)
{
    zrp_direction dir = distance < 0 ? ZRP_REVERSE : ZRP_FORWARD;
    double left = fabs(distance);
    for (size_t i = 0; i <= n->segment_count; ++i) {
        const zrp_segment *seg = &n->segments[p->segment];
        double edge = dir == ZRP_FORWARD ? seg->length : 0;
        double room = fabs(edge - p->s);
        if (left <= room) {
            p->s += dir * left;
            return ZCONTRACT_OK;
        }
        size_t next = zrp_next(n, p->segment, dir);
        if (next == ZRP_NONE) return ZCONTRACT_OUT_OF_RANGE;
        left -= room;
        p->segment = next;
        p->s = dir == ZRP_FORWARD ? 0 : n->segments[next].length;
    }
    return ZCONTRACT_CAPACITY;
}

static enum zcontract_err reserve(const zrp_segment *seg, unsigned owner, double lo,
                                  double hi, uint32_t *mask)
{
    unsigned first = zrp_block(seg, lo);
    unsigned last = zrp_block(seg, hi);
    if (first && lo == zrp_boundary(seg, first)) --first;
    uint32_t bits = 0;
    for (unsigned i = first; i <= last; ++i) {
        if (seg->owner[i] && seg->owner[i] != owner) return ZCONTRACT_DENIED;
        bits |= UINT32_C(1) << i;
    }
    if (*mask & bits) return ZCONTRACT_DENIED;
    *mask |= bits;
    return ZCONTRACT_OK;
}

static enum zcontract_err reserve_end(const zrp_network *n, zrp_location p, zrp_direction dir,
                                      unsigned owner, zrp_footprint *body)
{
    const zrp_segment *seg = &n->segments[p.segment];
    double edge = dir == ZRP_FORWARD ? seg->length : 0;
    if (p.s != edge) return ZCONTRACT_OK;
    size_t next = zrp_next(n, p.segment, dir);
    if (next == ZRP_NONE) {
        if (dir == ZRP_REVERSE && seg->previous != ZRP_NONE) return ZCONTRACT_DENIED;
        return ZCONTRACT_OK;
    }
    seg = &n->segments[next];
    edge = dir == ZRP_FORWARD ? 0 : seg->length;
    return reserve(seg, owner, edge, edge, &body->blocks[next]);
}

enum zcontract_err zrp_occupancy(const zrp_network *n, const zrp_train *train, size_t id,
                                zrp_footprint *body)
{
    zrp_location p = train->head;
    unsigned owner = (unsigned)id + 1;
    enum zcontract_err err = reserve_end(n, p, ZRP_FORWARD, owner, body);
    if (err != ZCONTRACT_OK) return err;
    double left = train->length;
    for (size_t i = 0; i <= n->segment_count; ++i) {
        const zrp_segment *seg = &n->segments[p.segment];
        double lo = fmax(0, p.s - left);
        err = reserve(seg, owner, lo, p.s, &body->blocks[p.segment]);
        if (err != ZCONTRACT_OK) return err;
        if (left <= p.s)
            return reserve_end(n, (zrp_location){p.segment, lo}, ZRP_REVERSE, owner, body);
        size_t next = zrp_next(n, p.segment, ZRP_REVERSE);
        if (next == ZRP_NONE) return ZCONTRACT_OUT_OF_RANGE;
        left -= p.s;
        p = (zrp_location){next, n->segments[next].length};
    }
    return ZCONTRACT_CAPACITY;
}

void zrp_mark(zrp_network *n, size_t id, const zrp_footprint *body)
{
    unsigned owner = (unsigned)id + 1;
    for (size_t i = 0; i < n->segment_count; ++i) {
        zrp_segment *seg = &n->segments[i];
        for (unsigned j = 0; j < seg->spec.blocks; ++j) {
            if (body->blocks[i] & (UINT32_C(1) << j)) seg->owner[j] = owner;
            else if (seg->owner[j] == owner) seg->owner[j] = 0;
        }
    }
}

static enum zcontract_err locate(const zrp_network *n, zrp_location *where, double offset,
                                 zrp_track_pose *pose)
{
    enum zcontract_err err = zrp_walk(n, where, -offset);
    if (err != ZCONTRACT_OK) return err;
    return zrp_sample(n, *where, pose);
}

static zs_vec midpoint(zs_vec a, zs_vec b)
{
    return (zs_vec){0.5 * a.x + 0.5 * b.x, 0.5 * a.y + 0.5 * b.y, 0.5 * a.z + 0.5 * b.z};
}

enum zcontract_err zrp_layout(const zrp_network *n, zrp_train *train)
{
    double offset = 0;
    for (size_t i = 0; i < train->spec.car_count; ++i) {
        zrp_car_spec spec = train->spec.cars[i];
        zrp_car_pose *car = &train->cars[i];
        double inset = (spec.length_m - spec.bogie_spacing_m) / 2;
        zrp_track_pose front, rear;
        car->front = car->rear = train->head;
        enum zcontract_err err = locate(n, &car->front, offset + inset, &front);
        if (err != ZCONTRACT_OK) return err;
        err = locate(n, &car->rear, offset + inset + spec.bogie_spacing_m, &rear);
        if (err != ZCONTRACT_OK) return err;
        zs_vec chord = zrp_sub(front.position, rear.position);
        zs_frame frame = zs_start(chord, midpoint(front.up_banked, rear.up_banked));
        if (!frame.ok) return ZCONTRACT_INVALID_ARG;
        car->front_position = front.position;
        car->rear_position = rear.position;
        car->center = midpoint(front.position, rear.position);
        car->forward = frame.tangent;
        car->up_banked = frame.normal;
        car->right = frame.binormal;
        offset += spec.length_m + train->spec.gap_m;
    }
    return ZCONTRACT_OK;
}

static bool brakes_valid(double service, double emergency)
{
    return isfinite(service) && service > 0 && service <= 100 &&
           isfinite(emergency) && emergency >= service && emergency <= 100;
}

static bool drive_valid(zrp_train_spec spec)
{
    return isfinite(spec.mass_kg) && spec.mass_kg >= 1 &&
           isfinite(spec.traction_n) && spec.traction_n >= 0 &&
           isfinite(spec.davis_a) && spec.davis_a >= 0 &&
           isfinite(spec.davis_b) && spec.davis_b >= 0 &&
           isfinite(spec.davis_c) && spec.davis_c >= 0 &&
           brakes_valid(spec.service_mps2, spec.emergency_mps2);
}

static double consist_length(zrp_train_spec spec)
{
    if (!spec.car_count || spec.car_count > ZRP_MAX_CARS ||
        !isfinite(spec.gap_m) || spec.gap_m < 0)
        return NAN;
    double length = 0;
    for (size_t i = 0; i < spec.car_count; ++i) {
        zrp_car_spec car = spec.cars[i];
        if (!isfinite(car.length_m) || !isfinite(car.bogie_spacing_m) ||
            car.bogie_spacing_m < 0.01 || car.length_m < car.bogie_spacing_m)
            return NAN;
        if (i) length += spec.gap_m;
        length += car.length_m;
    }
    return length;
}

enum zcontract_err zrp_place(zrp_network *n, zrp_train_spec spec, zrp_location head, size_t *id)
{
    if (!id || !zrp_valid_location(n, head) || !drive_valid(spec)) return ZCONTRACT_INVALID_ARG;
    if (spec.car_count > ZRP_MAX_CARS) return ZCONTRACT_CAPACITY;
    double length = consist_length(spec);
    if (!isfinite(length)) return ZCONTRACT_INVALID_ARG;
    zrp_location tail = head;
    enum zcontract_err err = zrp_walk(n, &tail, -length);
    if (err != ZCONTRACT_OK) return err;
    size_t slot = 0;
    while (slot < ZRP_MAX_TRAINS && n->trains[slot].active) ++slot;
    if (slot == ZRP_MAX_TRAINS) return ZCONTRACT_CAPACITY;
    zrp_train train = {.spec = spec, .head = head, .length = length, .active = true};
    zrp_footprint body = {0};
    err = zrp_occupancy(n, &train, slot, &body);
    if (err != ZCONTRACT_OK) return err;
    err = zrp_layout(n, &train);
    if (err != ZCONTRACT_OK) return err;
    n->trains[slot] = train;
    zrp_mark(n, slot, &body);
    *id = slot;
    return ZCONTRACT_OK;
}

enum zcontract_err zrp_remove(zrp_network *n, size_t id)
{
    if (!zrp_valid_train(n, id)) return ZCONTRACT_INVALID_ARG;
    zrp_mark(n, id, &(zrp_footprint){0});
    n->trains[id] = (zrp_train){0};
    return ZCONTRACT_OK;
}
