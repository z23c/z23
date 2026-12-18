/* zaoi — priority-accumulating, bandwidth-capped area-of-interest scheduler.
 *
 * Decides which dirty entities an observer receives on each network tick.
 * Every entity is classified into one of four update tiers by distance,
 * view-cone alignment, speed and an explicit interacting flag. Each dirty
 * entity accumulates priority every tick, so distant entities cannot be
 * starved. A per-observer token bucket caps the bytes sent per second, so a
 * residential uplink never saturates.
 *
 * Caller owns all storage (zaoi_scheduler, zaoi_packet). No heap allocation,
 * no global state, no dependencies beyond the C23 standard library.
 *
 * Apache-2.0 licensed.
 */
#ifndef ZAOI_H
#define ZAOI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Entities tracked per observer. */
#define ZAOI_MAX_ENTITIES 512u
/* Wire cost of one packet entry before its payload: id + component mask. */
#define ZAOI_ENTRY_HEADER_BYTES 8u

/* Update tiers, nearest and most urgent first. */
typedef enum zaoi_tier {
    ZAOI_TIER_HERO = 0,    /* 60 Hz: close, or interacting with the observer */
    ZAOI_TIER_NEAR = 1,    /* 15 Hz: mid-range */
    ZAOI_TIER_FAR = 2,     /* 2 Hz: distant */
    ZAOI_TIER_HORIZON = 3  /* 0.2 Hz: silhouette beyond the view radius */
} zaoi_tier;

typedef struct zaoi_vec3 {
    double x, y, z;
} zaoi_vec3;

/* Observer pose and per-tick byte budget. */
typedef struct zaoi_observer {
    zaoi_vec3 pos;
    zaoi_vec3 forward;     /* view direction; zero disables the cone boost */
    double view_radius;    /* finite, > 0; tier boundaries scale with it */
    double bytes_per_sec;  /* finite, > 0; token bucket refill rate */
    double burst_bytes;    /* finite, > 0; token bucket capacity */
} zaoi_observer;

/* Caller-supplied state of one replicated entity. */
typedef struct zaoi_entity {
    uint32_t id;
    zaoi_vec3 pos;
    zaoi_vec3 velocity;
    bool interacting;
    uint32_t dirty_mask;     /* component bits changed since the last send */
    uint32_t payload_bytes;  /* bytes of one update, > 0 */
} zaoi_entity;

/* Internal per-entity record; treat as opaque. */
typedef struct zaoi_slot {
    zaoi_entity e;
    uint32_t pending_mask;   /* OR of dirty bits not yet sent */
    double priority;         /* accumulated priority since the last send */
    double age_s;            /* seconds since the last send */
} zaoi_slot;

/* Fixed-capacity scheduler for one observer. Opaque layout. */
typedef struct zaoi_scheduler {
    zaoi_observer observer;
    double tokens;           /* bytes available in the token bucket */
    size_t count;
    zaoi_slot slots[ZAOI_MAX_ENTITIES];
} zaoi_scheduler;

/* One tick's output. Entries are in priority order, highest first. */
typedef struct zaoi_packet {
    size_t count;
    uint32_t ids[ZAOI_MAX_ENTITIES];
    uint32_t dirty_masks[ZAOI_MAX_ENTITIES];
    size_t bytes;                 /* total bytes, headers included */
    size_t dropped_count;         /* eligible dirty entities deferred by budget */
    double budget_utilization;    /* bytes / effective budget, in [0, 1] */
} zaoi_packet;

/* Initialise a scheduler. The token bucket starts full. */
bool zaoi_scheduler_init(zaoi_scheduler *s, const zaoi_observer *obs);

/* Replace the observer pose and budget. Tokens are clamped to the new burst. */
bool zaoi_scheduler_set_observer(zaoi_scheduler *s, const zaoi_observer *obs);

/* Add or update an entity. Dirty bits are OR-ed into the pending mask.
 * Returns false on NULL, invalid fields, or a full scheduler. */
bool zaoi_upsert(zaoi_scheduler *s, const zaoi_entity *e);

/* Stop tracking an entity. Returns false if the id is not tracked. */
bool zaoi_remove(zaoi_scheduler *s, uint32_t id);

/* Number of tracked entities. */
size_t zaoi_tracked(const zaoi_scheduler *s);

/* Classify one entity. Returns the tier; if rate_hz is non-NULL it receives
 * the tier rate times the cone, speed and interacting boosts. Priority
 * accumulates at that rate. Invalid inputs return HORIZON with zero rate. */
zaoi_tier zaoi_classify(const zaoi_observer *obs, const zaoi_entity *e,
                        double *rate_hz);

/* Nominal update rate of a tier, in Hz. */
double zaoi_tier_hz(zaoi_tier tier);

/* Advance one tick of dt seconds and emit at most max_packet_bytes.
 *
 * Refills the token bucket, accumulates priority for dirty entities, then
 * packs eligible updates within the packet and token limits. If the first
 * entry that fits both packet and burst needs more tokens, save the refill.
 * Sent entities have their pending mask cleared and their accumulator reset.
 * Returns false for NULL, dt that is negative or non-finite, or
 * max_packet_bytes == 0. */
bool zaoi_schedule_packet(zaoi_scheduler *s, double dt, size_t max_packet_bytes,
                          zaoi_packet *out);

#ifdef __cplusplus
}
#endif

#endif /* ZAOI_H */
