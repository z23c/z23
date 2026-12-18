/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCL_TEST_MESH_TUNNEL_FIXTURE_H
#define ZCL_TEST_MESH_TUNNEL_FIXTURE_H
#include "test/test_core.h"

#include "config/boot_internal.h"
#include "../../../../engine/composition/src/boot_mesh_status_internal.h"
#include "../../../../engine/composition/src/mesh_receive_ring.h"
#include "../../../../engine/composition/src/mesh_relay_internal.h"
#include "../../../../engine/composition/src/mesh_tcp_poll.h"
#include "../../../../engine/composition/src/mesh_tunnel_internal.h"
#include "config/mesh_stream.h"
#include "config/mesh_tunnel.h"
#include "config/runtime.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_term_fixture.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "chain/chainparams.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "net/protocol.h"
#include "platform/private_directory.h"
#include "platform/socket_compat.h"
#include "services/p2p_node_noise.h"
#include "platform/time_compat.h"
#include "rpc/server.h"
#include "json/json.h"
#include "config/mesh_relay.h"
#include "config/mesh_stream_e2e.h"
#include "platform/rng.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

bool mesh_tunnel_test_io_start(void);
void mesh_tunnel_test_listener_event(short events);

#define TUNNEL_TEST_WIRE_MAX 65536u
/* A pairing window that brackets any clock this test could read. */
#define TUNNEL_TEST_PAIRED_AT INT64_C(1)
#define TUNNEL_TEST_EXPIRES INT64_C(4102444800)
/* The offset of a CLOSE frame's service payload: prefix, kind, id, reason,
 * length. The stream layer composes it; this test reads it back. */
#define TUNNEL_TEST_CLOSE_PAYLOAD (MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 3u)
/* Enough ticks for one loopback round trip to settle, and short enough
 * that a wedged copy fails the assertion instead of the group. */
#define TUNNEL_TEST_SETTLE_ROUNDS 40
#define TUNNEL_TEST_IO_WAIT_MS 2000
/* Far more than the beats that follow it may carry, so a sender that
 * ignored its credit would be caught pushing the rest. */
#define TUNNEL_TEST_FLOOD_BYTES (size_t)(512u * 1024u)
#define TUNNEL_TEST_CLIENT_SNDBUF (1024 * 1024)
#define TUNNEL_TEST_CREDIT_ROUNDS 3
#define TUNNEL_TEST_SEEDED_WINDOW (512u * 1024u)

/* ── The loopback wire (the stream fixture's, one service further on) ─── */

struct tunnel_test_wire {
    struct msg_processor *mp;
    struct p2p_node *a;
    struct p2p_node *b;
    struct send_segment *a_queue;
    struct send_segment *b_queue;
    struct mesh_term_fixture *f;
};
struct tunnel_credit_view {
    uint64_t id;
    uint32_t capacity;
    uint32_t target;
    uint32_t recv_credit;
    uint32_t send_credit;
    uint32_t max_capacity;
    size_t total_capacity;
    size_t streams;
    size_t negotiated;
    bool backed;
};
struct tunnel_live_conn {
    platform_socket_t target;
    platform_socket_t client;
    platform_socket_t served;
    uint64_t id;
    uint16_t port;
    uint16_t entrance;
};
struct tunnel_final_conn {
    platform_socket_t listener;
    platform_socket_t sender;
    platform_socket_t reader;
    platform_socket_t attached;
    size_t filler;
    uint64_t id;
};
extern thread_local platform_socket_t tunnel_noise_tcp[2];
extern _Atomic int64_t g_tunnel_relay_credit_us;
extern struct platform_clock_source g_tunnel_relay_credit_clock;
struct send_segment *tunnel_sentinel(struct p2p_node *node);
size_t tunnel_take(struct p2p_node *from, struct send_segment *sentinel,
                          struct noise_transport *to_transport, uint8_t *out,
                          size_t out_cap, bool *more);
size_t tunnel_pump_mode(struct p2p_node *from, struct send_segment *sentinel,
                               struct noise_transport *to_transport,
                               struct msg_processor *mp, struct p2p_node *to,
                               bool legacy_receiver);
size_t tunnel_pump(struct p2p_node *from, struct send_segment *sentinel,
                          struct noise_transport *to_transport,
                          struct msg_processor *mp, struct p2p_node *to);
platform_socket_t tunnel_listen_local(uint16_t *port, int rcvbuf);
platform_socket_t tunnel_dial_local(uint16_t port);
platform_socket_t tunnel_accept_local(platform_socket_t listener);
void tunnel_drop(platform_socket_t *sock);
bool tunnel_read_exact(platform_socket_t sock, char *out, size_t want);
size_t tunnel_drain(platform_socket_t sock);
bool tunnel_read_credit(struct mesh_stream *st, void *ctx);
struct tunnel_credit_view tunnel_credit_view(void);
bool tunnel_budget_matches(size_t bytes, size_t leases);
bool tunnel_feature_frame(struct tunnel_test_wire *w,
                                 struct p2p_node *receiver, uint64_t id,
                                 uint8_t kind, uint32_t value, bool short_body);
void tunnel_beat(struct tunnel_test_wire *w, int rounds);
bool tunnel_bulk_loopback(struct tunnel_test_wire *wire,
                                 platform_socket_t sender, platform_socket_t reader,
                                 size_t bytes);
bool tunnel_pair_responder(struct mesh_term_fixture *f, char out[65]);
size_t tunnel_open_payload(uint16_t port, uint8_t out[8]);
bool tunnel_file_equals(const char *path, const char *expected,
                               size_t expected_len);
bool tunnel_inject_open(struct tunnel_test_wire *wire, uint16_t port,
                               uint64_t stream_id, uint32_t window);
bool tunnel_failed_open_refused(struct tunnel_test_wire *wire,
                                       uint16_t port, uint64_t stream_id, uint32_t window,
                                       platform_socket_t target,
                                       enum mesh_stream_refusal reason,
                                       const char *token);
int tunnel_allow_transaction_case(struct tunnel_test_wire *wire,
                                         uint16_t port,
                                         platform_socket_t target,
                                         const char *dir);
int tunnel_allow_text_cases(void);
void tunnel_test_node_drop(struct p2p_node *node,
                                  struct send_segment *queue);
bool tunnel_roundtrip(struct tunnel_test_wire *wire,
                             platform_socket_t client,
                             platform_socket_t served);
bool tunnel_take_close(struct tunnel_test_wire *wire,
                              const char *token, uint8_t *answer,
                              size_t answer_cap, size_t *answer_len);
void tunnel_live_init(struct tunnel_live_conn *c);
void tunnel_live_drop(struct tunnel_live_conn *c);
bool tunnel_live_open(const char *paired, const char *peer_b,
                             const char *why, struct tunnel_live_conn *c);
bool tunnel_live_accept(struct tunnel_live_conn *c);
bool tunnel_noise_tcp_open(void);
int tunnel_owner_capability_case(struct tunnel_test_wire *wire);
int tunnel_relay_readiness_case(void);
int tunnel_relay_idle_shutdown_case(void);
int tunnel_relay_credit_case(bool negotiate);
int tunnel_deny_live_case(struct tunnel_test_wire *wire,
                                 const char *peer_b);
int tunnel_missing_db_live_case(struct tunnel_test_wire *wire,
                                       const char *peer_b,
                                       struct db_service *dbsvc);
int tunnel_revoke_live_case(struct tunnel_test_wire *wire,
                                   const char *peer_b);
bool tunnel_row_of(uint64_t id, struct mesh_tunnel_row *out);
int tunnel_health_flow_case(struct tunnel_test_wire *wire,
                                   const char *peer_b);
int tunnel_health_inbound_case(struct tunnel_test_wire *wire,
                                      const char *peer_b);
int tunnel_health_refused_case(struct tunnel_test_wire *wire,
                                      const char *peer_b);
int tunnel_health_peer_case(struct tunnel_test_wire *wire,
                                   const char *peer_b);
int tunnel_health_scan_case(struct tunnel_test_wire *wire,
                                   const char *peer_b);
int tunnel_health_rpc_case(struct tunnel_test_wire *wire,
                                  const char *peer_b);
int tunnel_peer_frame_case(struct tunnel_test_wire *wire);
int tunnel_changed_pairing_key_case(struct tunnel_test_wire *wire,
                                           const char *peer_b);
int tunnel_record_boundary_case(struct mesh_term_fixture *f);
int tunnel_revoked_entrance_case(struct tunnel_test_wire *wire,
                                        const char *peer_b);
int tunnel_open_ephemeral_rpc_case(const char *peer_b);
int tunnel_listener_fairness_case(struct tunnel_test_wire *wire,
                                         const char *peer_b);
int tunnel_listener_terminal_case(const char *peer, short events);
int tunnel_relay_continuation_case(struct tunnel_test_wire *wire);
int tunnel_readiness_worker_case(struct tunnel_test_wire *wire,
                                        const char *listen_peer);
int tunnel_stopped_case(struct tunnel_test_wire *wire,
                               const char *listen_peer);
bool tunnel_receive_data(struct tunnel_test_wire *wire, uint64_t id,
                                const char *data, size_t data_len);
bool tunnel_receive_close(struct tunnel_test_wire *wire, uint64_t id);
bool tunnel_receive_final_data(struct tunnel_test_wire *wire, uint64_t id,
                                      const char *data, size_t data_len);
bool tunnel_read_filler(platform_socket_t sock, size_t remaining);
size_t tunnel_fill_socket(platform_socket_t sock);
bool tunnel_final_open(struct tunnel_test_wire *wire,
                              struct tunnel_final_conn *c, bool backpressure,
                              const char *prefix, size_t prefix_len);
bool tunnel_final_open_unpaired(struct tunnel_test_wire *wire,
                                       struct tunnel_final_conn *c);
void tunnel_final_drop(struct tunnel_test_wire *wire,
                              struct tunnel_final_conn *c);
bool tunnel_take_word(struct tunnel_test_wire *wire, uint8_t kind,
                              uint64_t id, uint32_t *value);
int tunnel_without_pairing_case(struct tunnel_test_wire *wire,
                                       const char *description);
int tunnel_growth_case(struct tunnel_test_wire *wire, bool pressure);
int tunnel_seed_peer_pressure_case(struct tunnel_test_wire *wire);
int tunnel_sink_backpressure_case(struct tunnel_test_wire *wire);
int tunnel_sink_invalidation_case(struct tunnel_test_wire *wire, const char *pairing_id,
                                  bool committed_elsewhere, bool reconnect);
int tunnel_sink_close_case(struct tunnel_test_wire *wire, bool reset);
int tunnel_unpaired_inline_close_case(struct tunnel_test_wire *wire);
int tunnel_paired_clean_drain_case(struct tunnel_test_wire *wire, const char *pairing_id,
                                  bool revoke);
int tunnel_sink_inline_revocation_case(struct tunnel_test_wire *wire, const char *pairing_id,
                                       bool with_prefix);
int tunnel_initial_reservation_case(struct tunnel_test_wire *wire);
int tunnel_direct_burst_case(struct tunnel_test_wire *wire);
int tunnel_pairing_transactions_case(struct tunnel_test_wire *wire);

enum tunnel_enqueue_mutation {
    TUNNEL_ENQUEUE_EXPIRE,
    TUNNEL_ENQUEUE_ACTIVE_RECORD,
    TUNNEL_ENQUEUE_RAW_SAME,
    TUNNEL_ENQUEUE_RAW_OTHER,
};

int tunnel_pinned_close_case(struct tunnel_test_wire *wire);
int tunnel_enqueue_pairing_case(struct tunnel_test_wire *wire,
    enum tunnel_enqueue_mutation mutation, const char *pairing_id,
    bool expect_data, const char *name);
int tunnel_inline_data_case(struct tunnel_test_wire *wire);
int tunnel_final_data_case(struct tunnel_test_wire *wire, bool backpressure,
                                   size_t prefix_len, const char *description);
int tunnel_stalled_drain_case(struct tunnel_test_wire *wire, bool shutdown);
#endif
