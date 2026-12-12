/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Internal helpers for the mesh stream implementation. */
#ifndef ZCL_MESH_STREAM_INTERNAL_H
#define ZCL_MESH_STREAM_INTERNAL_H

#include "config/mesh_stream.h"
#include "net/noise_transport.h"
#ifdef ZCL_TESTING
#include "platform/socket_compat.h"
#endif

#include <stdbool.h>
#include <string.h>

struct db_mesh_pairing;
struct msg_processor;
struct net_manager;

/* A table position is only a hint. Never retain an unreferenced node. */
struct mesh_peer_hint {
    size_t slot_plus_one;
    int32_t node_id;
};

struct p2p_node *boot_mesh_capture_hint(struct net_manager *nm,
                                        const struct mesh_peer_hint *hint);
struct p2p_node *mesh_stream_find_hinted(struct net_manager *nm, const struct mesh_stream *st,
                                         struct mesh_peer_hint *hint,
                                         struct noise_transport_snapshot *snap);
#ifdef ZCL_TESTING
size_t mesh_stream_test_hint_hits(void);
bool mesh_tcp_poll_test_uses_poll(void);
struct mesh_tcp_poll_ops;
struct mesh_tcp_poll_test_counts {
    unsigned adds, modifies, removes, closed_removes;
};
uint64_t mesh_tcp_poll_test_registration(platform_socket_t fd,
                                         struct mesh_tcp_poll_test_counts *calls);
bool mesh_tcp_poll_test_turns(const struct mesh_tcp_poll_ops *ops, unsigned turns,
                             void (*between)(unsigned));
#endif

struct stream_data_authority {
    const _Atomic bool *ended;
    const struct mesh_stream_service *service;
    const void *db;
    uint64_t epoch;
    int64_t changes;
    int64_t data_version;
    int64_t checked_at;
    int64_t expires_at;
    uint64_t feature_pairing_generation;
    uint8_t peer_static[32];
    char feature_pairing_id[65];
    bool local_initiator;
    bool paired;
    bool refused;
};

bool mesh_stream_peer_pairing_allows(const struct mesh_stream_service *service,
                                    int64_t now, const uint8_t peer_static[32]);
struct p2p_node *mesh_stream_find_peer(struct net_manager *nm, const struct mesh_stream *st,
                                      struct noise_transport_snapshot *snap);
void mesh_stream_drop_peer(struct net_manager *nm, struct p2p_node *peer);

bool mesh_stream_feature_pairing(struct mesh_stream *st,
                                 const struct mesh_stream_service *service,
                                 int64_t now, struct db_mesh_pairing *row);
bool mesh_stream_feature_pairing_current(struct mesh_stream *st,
                                         const struct mesh_stream_service *service,
                                         int64_t now);
bool mesh_stream_with_pairing_locked(struct mesh_stream *st,
                                     const struct mesh_stream_service *service,
                                     int64_t now, void (*write)(void *), void *ctx);
void mesh_stream_build_data_authority(const struct mesh_stream *st,
                                      const struct mesh_stream_service *service,
                                      struct stream_data_authority *out);
bool mesh_stream_data_pairing_current(struct stream_data_authority *authority);
bool mesh_stream_with_data_authority_locked(struct stream_data_authority *authority,
                                            void (*write)(void *), void *ctx);
void mesh_stream_record_feature(struct mesh_stream *st,
                                const struct db_mesh_pairing *row,
                                bool awaiting_ack);
void mesh_stream_clear_features(struct mesh_stream *st);

/* Every byte of a service name is lowercase, a digit, '_' or '.'. */
static inline bool stream_service_name_chars_ok(const char *name, size_t name_len)
{
    for (size_t i = 0; i < name_len; i++) {
        char c = name[i];
        bool printable = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                         c == '_' || c == '.';
        if (!printable)
            return false;
    }
    return true;
}

static inline uint64_t stream_first_local_id(uint64_t parity,
                                             const struct mesh_stream_service *service)
{
    if (service->priority == MESH_STREAM_PRIO_INTERACTIVE)
        return parity | MESH_STREAM_ID_INTERACTIVE;
    if (service->allow_extended_window)
        return parity | MESH_STREAM_ID_BULK_CONTROL;
    return parity;
}

/* A stream's frames are only honoured on the SAME established Noise
 * session the stream was opened on: a frame arriving over a newer or
 * different connection is not this stream's frame. */
static inline bool stream_binds_session(const struct mesh_stream *st,
                                        const struct noise_transport_snapshot *snap)
{
    if (!snap || !snap->established ||
        snap->connection_generation != st->connection_generation)
        return false;

    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++) {
        diff |= (uint8_t)(snap->transcript_hash[i] ^ st->transcript_hash[i]);
        diff |= (uint8_t)(snap->remote_static[i] ^ st->peer_static[i]);
    }
    return diff == 0;
}

static inline bool mesh_stream_same_session(
    const struct noise_transport_snapshot *now,
    const struct noise_transport_snapshot *expected)
{
    return now->established &&
           now->connection_generation == expected->connection_generation &&
           now->connection_serial == expected->connection_serial &&
           memcmp(now->remote_static, expected->remote_static, 32) == 0 &&
           memcmp(now->transcript_hash, expected->transcript_hash, 32) == 0;
}

/* The stream mutex protects negotiated features and credit. */
static inline uint32_t mesh_stream_window_limit(const struct mesh_stream *st)
{
    return (st->negotiated_features & MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M)
               ? MESH_STREAM_EXTENDED_WINDOW : MESH_STREAM_INITIAL_WINDOW;
}

/* Encode and write outbound ZSTRM frames. */
bool mesh_stream_send_open(
    struct msg_processor *mp, struct p2p_node *node, uint64_t id,
    const char *name, uint32_t initial_window, const uint8_t *payload,
    size_t payload_len, const struct noise_transport_snapshot *expected);
bool mesh_stream_send_data(
    struct msg_processor *mp, struct p2p_node *node, uint64_t id,
    const uint8_t *payload, size_t payload_len, bool bulk,
    const struct noise_transport_snapshot *expected,
    struct stream_data_authority *authority);
bool mesh_stream_send_u32(
    struct msg_processor *mp, struct p2p_node *node,
    const struct noise_transport_snapshot *snap, uint8_t kind, uint64_t id,
    uint32_t value);
bool mesh_stream_send_close(
    struct msg_processor *mp, struct p2p_node *node, uint64_t id,
    enum mesh_stream_refusal reason, const uint8_t *payload, size_t payload_len);

/* Inbound OPEN cadence, all under the stream lane lock. */
bool mesh_stream_open_admit_locked(const uint8_t peer_static[32],
                                   int64_t now_unix, bool *overflow);
bool mesh_stream_open_overflow_charge_locked(int64_t now_unix);
void mesh_stream_open_promote_locked(const uint8_t peer_static[32],
                                     int64_t now_unix);
void mesh_stream_open_demote_locked(const uint8_t peer_static[32],
                                    int64_t now_unix);
void mesh_stream_open_rate_clear_locked(void);

/* Check and consume a one-shot credit wake under the stream lane lock.
 * Returns true iff the stream had an armed wake whose threshold is now met. */
bool mesh_stream_wake_on_credit_locked(struct mesh_stream *st);

/* Notify the tunnel socket worker on its stream service's credit edge. */
void mesh_tunnel_credit_ready_locked(const struct mesh_stream *st);

/* Observe the bound peer before a bulk producer takes ownership of bytes. */
bool mesh_stream_bulk_send_congested_locked(const struct mesh_stream *st);

/* The stream lock is held. The callback may issue one nonblocking send.
 * An authority failure closes the stream without invoking the callback. */
bool mesh_stream_with_sink_authority_locked(struct mesh_stream *st,
                                            void (*write)(void *), void *ctx);

#if defined(ZCL_TESTING)
void mesh_stream_test_sink_boundary(bool sending);
bool mesh_stream_test_lane_available(void);
#endif

/* An I/O pin keeps the slot and service state alive through pauses. Close
 * stops admission immediately and runs its wire send and callback on unpin.
 * Only the pinned slot's immutable binding and explicitly loaned buffers
 * may be accessed while unlocked. Unpin returns with the lane lock held. */
void mesh_stream_io_pin(struct mesh_stream *st);
void mesh_stream_io_unlock(void);
void mesh_stream_io_relock(void);
void mesh_stream_io_unpin(struct mesh_stream *st);

/* The caller owns an I/O pin and a peer reference for this producer turn. */
bool mesh_stream_send_to_peer_locked(struct mesh_stream *st,
                                     struct p2p_node *candidate,
                                     const struct noise_transport_snapshot *session,
                                     const uint8_t *payload, size_t payload_len);

/* Record sender credit-arrival to next-send delay once a woken stream sends. */
void mesh_stream_note_credit_send_locked(struct mesh_stream *st);

/* Clear wake state on stream close and log one compact summary line when any
 * credit wake occurred on this stream. */
void mesh_stream_clear_credit_wake_locked(struct mesh_stream *st);

#if defined(ZCL_TESTING) || defined(ZCL_FUZZ_SEAMS)
void mesh_stream_wake_test_reset(void);
#endif

#endif /* ZCL_MESH_STREAM_INTERNAL_H */
