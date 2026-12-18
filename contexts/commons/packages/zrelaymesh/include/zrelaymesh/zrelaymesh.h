#ifndef ZRELAYMESH_H
#define ZRELAYMESH_H

#include <stddef.h>
#include <stdint.h>

enum { ZRM_PEERS = 256, ZRM_SESSIONS = 256, ZRM_RETRY_MS = 250, ZRM_PROBE_MS = 5000 };
typedef enum { ZRM_OPEN, ZRM_CONE, ZRM_SYMMETRIC } zrm_nat;
typedef enum { ZRM_INVALID, ZRM_PUNCHING, ZRM_DIRECT, ZRM_RELAY } zrm_state;

typedef struct {
    uint32_t id, region, asn, rtt_ms;
    unsigned uptime_pct;
    unsigned family;             /* 4 or 6, network order bytes, IPv4 first four */
    uint8_t address[16];
    zrm_nat nat;
} zrm_peer;

typedef struct {
    zrm_peer peer;
    uint64_t credit, refill_ms, tokens_milli;
} zrm_account;

typedef struct {
    uint64_t handle, last_ms, start_ms, probe_ms;
    uint32_t a, b;
    unsigned limit;
    bool probed;
    zrm_state state;
} zrm_session;

/* Caller-owned, single writer. Treat fields as read-only after initialization. */
typedef struct {
    zrm_account peers[ZRM_PEERS];
    zrm_session sessions[ZRM_SESSIONS];
    size_t count;
    uint64_t serial;
    uint32_t bytes_per_sec, cost;
} zrm_mesh;

typedef struct {
    zrm_state state;
    bool probe_both;             /* send a paired probe now, including in relay */
} zrm_action;

/* Observations of the same socket at two distinct destinations. */
zrm_nat zrm_classify(bool publicly_reachable, bool mapping_changed);
bool zrm_init(zrm_mesh *mesh, uint32_t bytes_per_sec, uint32_t contributed_per_byte);
bool zrm_register(zrm_mesh *mesh, const zrm_peer *peer);
bool zrm_contribute(zrm_mesh *mesh, uint32_t peer_id, uint64_t verified_bytes);

/* Times are monotonic milliseconds. Zero is the failure handle. */
uint64_t zrm_punch_begin(zrm_mesh *mesh, uint32_t a, uint32_t b, uint64_t now);
zrm_action zrm_punch_step(zrm_mesh *mesh, uint64_t handle, uint64_t now);
/* Caller has verified bidirectional direct reachability for this handle. */
bool zrm_punch_ack(zrm_mesh *mesh, uint64_t handle, uint64_t now);
bool zrm_close(zrm_mesh *mesh, uint64_t handle);
bool zrm_relay_admit_bytes(zrm_mesh *mesh, uint64_t handle, uint32_t sender,
                           uint64_t bytes, uint64_t now);

/* ids has room for k entries. Returns the number written. */
size_t zrm_select_diverse_peers(const zrm_mesh *mesh, uint32_t region, size_t k,
                                size_t max_per_bucket, uint32_t *ids);
#endif
