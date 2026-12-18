/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef SKY_COMBAT_WORLD_SERVER_H
#define SKY_COMBAT_WORLD_SERVER_H

#include "sky_combat/world_metrics.h"
#include "sky_combat/world_roster.h"
#include "znetplay/z23_world_wire_v1.h"

#define WORLD_SERVER_SIM_REVISION 1u
#define WORLD_SERVER_SNAPSHOT_HZ 30u
#define WORLD_SERVER_MAX_FUTURE_LEAD 24u
#define WORLD_SERVER_COOKIE_KEY_BYTES 32u

struct world_server;

struct world_server_config {
    uint32_t epoch, seed, map_id, env_warmth;
    /* Fill from OS entropy for live use. The seed is public and independent. */
    uint8_t cookie_key[WORLD_SERVER_COOKIE_KEY_BYTES];
};

struct world_server_io {
    void *ctx;
    /* Return true when accepted for transmission. Copy any retained bytes. */
    bool (*send)(void *ctx, struct world_endpoint peer, const uint8_t *bytes, size_t len);
    uint64_t (*now_us)(void *ctx);
    /* Optional bounded receive pass. Only this callback may call receive
     * on the same server from inside a step. */
    void (*drain)(void *ctx, struct world_server *server);
};

/* One allocation, owned by the caller. All operations are single-threaded. */
struct world_server *world_server_create(const struct world_server_config *cfg,
                                        struct world_server_io io);
void world_server_destroy(struct world_server *server);
void world_server_receive(struct world_server *server, struct world_endpoint peer,
                          const uint8_t *bytes, size_t len);
/* Include an optional between-tick receive pass in the next tick's telemetry. */
void world_server_account_io(struct world_server *server, uint64_t duration_us);
/* Advance one simulation tick. The caller supplies 60 Hz pacing. */
void world_server_step(struct world_server *server);
/* Emit shutdown LEAVE to current peers. Call once before destruction. */
void world_server_shutdown(struct world_server *server);
struct world_metrics *world_server_metrics(struct world_server *server);

#endif
