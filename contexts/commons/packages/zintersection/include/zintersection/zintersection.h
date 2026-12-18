/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZINTERSECTION_H
#define ZINTERSECTION_H

#include <stddef.h>
#include <stdint.h>

#define ZIX_QUEUE_CAPACITY 32u

enum zix_control { ZIX_SIGNALIZED, ZIX_ALL_WAY_STOP, ZIX_TWO_WAY_STOP, ZIX_ROUNDABOUT };
enum zix_approach { ZIX_N, ZIX_E, ZIX_S, ZIX_W };
enum zix_movement { ZIX_THROUGH, ZIX_LEFT, ZIX_RIGHT, ZIX_CROSSWALK };
enum zix_indication { ZIX_RED, ZIX_YELLOW, ZIX_GREEN, ZIX_DONT_WALK, ZIX_FLASHING_DONT_WALK, ZIX_WALK };
enum zix_status { ZIX_OK, ZIX_INVALID, ZIX_FULL, ZIX_DENIED, ZIX_NOT_FOUND };

struct zix_route {
    enum zix_approach approach;
    enum zix_movement movement;
};

/* Mask constructors return zero for an invalid enum. */
unsigned zix_approach_bit(enum zix_approach leg);
unsigned zix_movement_bit(enum zix_approach leg, enum zix_movement movement);

struct zix_config {
    enum zix_control control;
    unsigned approaches;       /* Three or four approach bits. */
    unsigned priority_approaches; /* Two-way stop only: all present legs of one axis. */
    double green_s, yellow_s, all_red_s;
    double walk_s, flashing_s;
    double extension_s;        /* Zero disables the one extension per normal vehicle phase. */
};

struct zix_arrival {
    uint64_t id, tick;           /* Nonzero ID, unique among queued and admitted vehicles. */
    struct zix_route route;
};

/* Caller-owned. Access members only through the functions below after initialization. */
struct zix_junction {
    struct zix_config cfg;
    struct zix_arrival queue[ZIX_QUEUE_CAPACITY];
    uint64_t occupant;
    size_t count, phase;
    unsigned vehicles, crosswalks, active, walking, emergency_pending, emergency_active;
    unsigned stage;
    double remaining_s;
    bool extended;
};

/* Initialize with a clear box. An error leaves the destination unchanged. */
enum zix_status zix_init(struct zix_junction *junction, const struct zix_config *config);
/* Demand contains only available vehicle movement bits. At most one transition per
 * call, and each newly displayed interval starts in full, even with a large dt. */
enum zix_status zix_step(struct zix_junction *junction, double dt, unsigned demand);
enum zix_status zix_preempt(struct zix_junction *junction, struct zix_route corridor);
enum zix_status zix_get_indication(const struct zix_junction *junction,
                                  struct zix_route route, enum zix_indication *out);
enum zix_status zix_conflicts(const struct zix_junction *junction,
                             struct zix_route a, struct zix_route b, bool *out);

/* Register every arrival at a tick before polling admission for that tick.
 * All errors and denials leave the junction unchanged. */
enum zix_status zix_arrive(struct zix_junction *junction, struct zix_arrival arrival);
/* circulating reports conflicting circulating traffic for a roundabout entry. */
enum zix_status zix_request_entry(struct zix_junction *junction, uint64_t id,
                                  bool exit_clear, bool circulating);
enum zix_status zix_release(struct zix_junction *junction, uint64_t id);

/* Stop and roundabout controls only. Each crosswalk has one shared reservation;
 * hold it until the last pedestrian has cleared the leg. */
enum zix_status zix_request_crosswalk(struct zix_junction *junction, enum zix_approach leg);
enum zix_status zix_release_crosswalk(struct zix_junction *junction, enum zix_approach leg);

#endif
