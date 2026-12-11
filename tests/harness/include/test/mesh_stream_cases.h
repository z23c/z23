/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef TEST_MESH_STREAM_CASES_H
#define TEST_MESH_STREAM_CASES_H

#include "config/mesh_stream.h"
#include "platform/clock.h"

struct mesh_term_fixture;
struct msg_processor;
struct net_manager;
struct p2p_node;
struct send_segment;
struct noise_transport;

#define STREAM_TEST_ECHO "echo"
#define STREAM_TEST_GUARD "guarded"
#define STREAM_TEST_WINDOW 4096u
/* A pairing window that brackets any clock this test could read: the
 * lane under test grades the row, not the hour the box thinks it is. */
#define STREAM_TEST_PAIRED_AT INT64_C(1)
#define STREAM_TEST_PAIRING_EXPIRES INT64_C(4102444800)

struct stream_test_visit {
    uint64_t id;
    bool found;
    bool ok;
    uint32_t credit;
    const uint8_t *bytes;
    size_t len;
    bool local_initiator;
    bool ended;
    enum mesh_stream_refusal end_reason;
    uint32_t send_credit;
    uint32_t recv_credit;
    bool retryable_grant;
    uint32_t credit_wake_min;
    uint32_t credit_wake_samples;
    size_t live;
};

struct stream_test_link {
    struct msg_processor *mp;
    struct p2p_node *node;
    struct send_segment *queue;
    struct noise_transport *peer_transport;
};

extern int64_t g_stream_test_wall_s;
extern const clock_iface_t g_stream_test_clock;

void stream_test_counters_reset(void);

bool stream_test_register(const char *name, uint64_t capability);

bool stream_test_close_visit(struct mesh_stream *st, void *ctx);

bool stream_test_read_visit(struct mesh_stream *st, void *ctx);

bool stream_test_send(uint64_t id, bool initiator, const void *bytes,
                             size_t len);

size_t stream_test_window_frame(uint64_t id, uint32_t credit,
                                       uint8_t *out, size_t cap);

void stream_test_peer_key(uint8_t out[32], uint8_t n);

int stream_test_open_as(const struct stream_test_link *lk,
                               const uint8_t peer[32], uint64_t id,
                               const char *service);

bool stream_test_pair_stand_in(struct mesh_term_fixture *f,
                                      const uint8_t peer[32], uint8_t n);

bool stream_test_end_all_visit(struct mesh_stream *st, void *ctx);

int stream_test_case_ninth_paired(struct mesh_term_fixture *f,
                                         struct p2p_node *a,
                                         struct send_segment *a_queue,
                                         struct msg_processor *mp,
                                         struct p2p_node *b,
                                         struct send_segment *b_queue);

int stream_test_case_live_tiers(struct mesh_term_fixture *f,
                                      const struct stream_test_link *lk);

int stream_test_case_paired_cadence_tier(struct mesh_term_fixture *f,
                                                struct p2p_node *a,
                                                struct send_segment *a_queue,
                                                struct msg_processor *mp,
                                                struct p2p_node *b,
                                                struct send_segment *b_queue);

int stream_test_case_failed_open_keeps_ended(
    struct mesh_term_fixture *f, struct p2p_node *a,
    struct send_segment *a_queue, struct p2p_node *b,
    struct send_segment *b_queue);

int stream_test_case_ended_id_kept(struct mesh_term_fixture *f,
                                          struct p2p_node *a,
                                          struct send_segment *a_queue,
                                          struct msg_processor *mp,
                                          struct p2p_node *b,
                                          struct send_segment *b_queue);

int stream_test_case_verdicts_leave_room(struct mesh_term_fixture *f,
                                                struct p2p_node *a,
                                                struct send_segment *a_queue,
                                                struct msg_processor *mp,
                                                struct p2p_node *b,
                                                struct send_segment *b_queue);

int stream_test_frame_length_overflow(struct msg_processor *mp,
                                             struct p2p_node *node);

int stream_test_case_tick_fairness(struct p2p_node *a);

int stream_test_case_tick_close(struct mesh_term_fixture *f,
                                      struct p2p_node *a,
                                      struct send_segment *a_queue);

int stream_test_case_tick_idle(struct p2p_node *a);

int stream_drr_test(const struct stream_test_link *link);

int stream_test_case_multi_session(const char *dir,
                                          struct net_manager *nm,
                                          struct msg_processor *mp);

extern size_t g_opens;
extern size_t g_closes;
extern size_t g_releases;
extern enum mesh_stream_refusal g_last_close;
extern uint8_t g_last_data[512];
extern size_t g_last_data_len;

int stream_test_pairing_cache(struct mesh_term_fixture *f);
int stream_test_memory_data_version(void);

#endif
