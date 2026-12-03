/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pipelining, retry, resume, and cancellation scheduling proofs. */

#include "test/test_core.h"

#include "session/mesh_private_object_schedule.h"

static int schedule_window(void)
{
    int failures = 0;
    TEST_CASE("private object scheduler fills and advances an eight-chunk window") {
        struct mesh_private_object_schedule_v1 schedule;
        struct mesh_private_object_scheduled_request request;
        ASSERT(mesh_private_object_schedule_v1_init(&schedule, 10, 100));
        for (uint32_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++) {
            ASSERT_EQ(mesh_private_object_schedule_v1_next(
                          &schedule, 1000, &request),
                      MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
            ASSERT_EQ(request.chunk_index, i);
            ASSERT_EQ(request.request_id, 100 + i);
            ASSERT_EQ(request.attempt, 1);
            ASSERT_EQ(request.deadline_ms, 6000);
        }
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule, 1000, &request),
                  MESH_PRIVATE_OBJECT_SCHEDULE_WAIT);
        ASSERT(mesh_private_object_schedule_v1_complete_chunk(&schedule, 3));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule, 1001, &request),
                  MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
        ASSERT_EQ(request.chunk_index, 8);
        ASSERT(mesh_private_object_schedule_v1_complete_chunk(&schedule, 8));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule, 1002, &request),
                  MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
        ASSERT_EQ(request.chunk_index, 9);
    } TEST_END
    return failures;
}

static int schedule_resume_and_correlation(void)
{
    int failures = 0;
    TEST_CASE("private object scheduler resumes with exact response correlation") {
        struct mesh_private_object_schedule_v1 schedule;
        struct mesh_private_object_scheduled_request first, retry, ignored;
        ASSERT(mesh_private_object_schedule_v1_init(&schedule, 2, 9));
        ASSERT(mesh_private_object_schedule_v1_complete_chunk(&schedule, 1));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule, 10, &first),
                  MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
        ASSERT_EQ(first.chunk_index, 0);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule, first.deadline_ms, &retry),
                  MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
        ASSERT_EQ(retry.chunk_index, 0);
        ASSERT(retry.request_id != first.request_id);
        ASSERT_EQ(retry.attempt, 2);
        ASSERT(!mesh_private_object_schedule_v1_accepts_response(
            &schedule, 0, first.request_id));
        ASSERT(mesh_private_object_schedule_v1_accepts_response(
            &schedule, 0, retry.request_id));
        ASSERT(mesh_private_object_schedule_v1_complete_chunk(&schedule, 0));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule, retry.deadline_ms - 1, &ignored),
                  MESH_PRIVATE_OBJECT_SCHEDULE_COMPLETE);
        ASSERT(mesh_private_object_schedule_v1_complete_chunk(&schedule, 0));
    } TEST_END
    return failures;
}

static int schedule_unissued_request(void)
{
    int failures = 0;
    TEST_CASE("private object scheduler does not charge unsent requests") {
        struct mesh_private_object_schedule_v1 schedule;
        struct mesh_private_object_scheduled_request first, second;
        ASSERT(mesh_private_object_schedule_v1_init(&schedule, 1, 20));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&schedule, 10, &first),
                  MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
        ASSERT(mesh_private_object_schedule_v1_unissue(
            &schedule, first.request_id));
        ASSERT(!mesh_private_object_schedule_v1_accepts_response(
            &schedule, 0, first.request_id));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&schedule, 11, &second),
                  MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
        ASSERT_EQ(second.attempt, 1);
        ASSERT(second.request_id != first.request_id);
    } TEST_END
    return failures;
}

static int schedule_retry_and_cancel(void)
{
    int failures = 0;
    TEST_CASE("private object scheduler bounds retries and cancellation") {
        struct mesh_private_object_schedule_v1 schedule;
        struct mesh_private_object_scheduled_request request;
        ASSERT(mesh_private_object_schedule_v1_init(&schedule, 1, UINT64_MAX));
        uint64_t now = 1;
        for (uint8_t attempt = 1;
             attempt <= MESH_PRIVATE_OBJECT_REQUEST_MAX_ATTEMPTS; attempt++) {
            ASSERT_EQ(mesh_private_object_schedule_v1_next(
                          &schedule, now, &request),
                      MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
            ASSERT_EQ(request.attempt, attempt);
            ASSERT(request.request_id != 0);
            now = request.deadline_ms;
        }
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule, now, &request),
                  MESH_PRIVATE_OBJECT_SCHEDULE_EXHAUSTED);
        mesh_private_object_schedule_v1_cancel(&schedule);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule, now, &request),
                  MESH_PRIVATE_OBJECT_SCHEDULE_CANCELLED);
        ASSERT(!mesh_private_object_schedule_v1_complete_chunk(&schedule, 0));
    } TEST_END
    return failures;
}

static int schedule_invalid(void)
{
    int failures = 0;
    TEST_CASE("private object scheduler rejects impossible bounds") {
        struct mesh_private_object_schedule_v1 schedule;
        struct mesh_private_object_scheduled_request request;
        ASSERT(!mesh_private_object_schedule_v1_init(&schedule, 0, 1));
        ASSERT(!mesh_private_object_schedule_v1_init(
            &schedule, (uint32_t)MESH_PRIVATE_OBJECT_MAX_CHUNKS + 1u, 1));
        ASSERT(!mesh_private_object_schedule_v1_init(&schedule, 1, 0));
        ASSERT(mesh_private_object_schedule_v1_init(&schedule, 1, 1));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule, 0, &request),
                  MESH_PRIVATE_OBJECT_SCHEDULE_INVALID);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(
                      &schedule,
                      UINT64_MAX - MESH_PRIVATE_OBJECT_REQUEST_TIMEOUT_MS + 1u,
                      &request), MESH_PRIVATE_OBJECT_SCHEDULE_INVALID);
        ASSERT(!mesh_private_object_schedule_v1_complete_chunk(&schedule, 1));
    } TEST_END
    return failures;
}

static int schedule_peer_fair_share(void)
{
    int failures = 0;
    TEST_CASE("three holders share work deterministically within individual caps") {
        struct mesh_private_object_schedule_v1 s;
        struct mesh_private_object_scheduled_request r[6], out;
        const uint64_t expected[] = {10, 20, 30, 10, 20, 30};
        ASSERT(mesh_private_object_schedule_v1_init(&s, 9, 1));
        ASSERT(mesh_schedule_add_peer(&s, 30, 2, 2));
        ASSERT(mesh_schedule_add_peer(&s, 10, 2, 2));
        ASSERT(mesh_schedule_add_peer(&s, 20, 2, 2));
        for (unsigned i = 0; i < 6; i++) {
            ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 100, &r[i]),
                      MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
            ASSERT_EQ(r[i].peer_id, expected[i]);
        }
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 101, &out),
                  MESH_PRIVATE_OBJECT_SCHEDULE_WAIT);
        ASSERT_EQ(s.inflight_count, 6);
        ASSERT(mesh_private_object_schedule_v1_complete_chunk(&s, r[0].chunk_index));
        ASSERT_EQ(s.peers[1].completed, 1);
        ASSERT_EQ(s.peers[1].in_flight, 1);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 102, &out),
                  MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST);
        ASSERT_EQ(out.peer_id, 10);
        ASSERT(mesh_private_object_schedule_v1_unissue(&s, out.request_id));
        ASSERT_EQ(s.peers[1].in_flight, 1);
        mesh_private_object_schedule_v1_cancel(&s);
        ASSERT_EQ(s.inflight_count, 0);
        for (unsigned i = 0; i < 3; i++) ASSERT_EQ(s.peers[i].in_flight, 0);
    } TEST_END
    return failures;
}

static int schedule_peer_poison(void)
{
    int failures = 0;
    TEST_CASE("bad chunks are reclaimed and quarantine releases all poison work") {
        struct mesh_private_object_schedule_v1 s;
        struct mesh_private_object_scheduled_request bad, honest, retry, extra, filler;
        ASSERT(mesh_private_object_schedule_v1_init(&s, 5, 1));
        ASSERT(mesh_schedule_add_peer(&s, 1, 2, 2));
        ASSERT(mesh_schedule_add_peer(&s, 2, 2, 2));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 100, &bad), 0);
        ASSERT_EQ(bad.peer_id, 1);
        ASSERT(mesh_schedule_report_bad_chunk(&s, bad.request_id));
        ASSERT_EQ(s.peers[0].auth_failures, 1);
        ASSERT(!s.peers[0].quarantined);
        ASSERT(!mesh_schedule_report_bad_chunk(&s, bad.request_id));
        ASSERT_EQ(s.peers[0].auth_failures, 1);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 101, &honest), 0);
        ASSERT_EQ(honest.peer_id, 2);
        ASSERT_EQ(honest.chunk_index, bad.chunk_index);
        ASSERT(mesh_private_object_schedule_v1_complete_chunk(&s, honest.chunk_index));
        uint64_t now = s.peers[0].cooldown_until_ms;
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, now, &retry), 0);
        ASSERT_EQ(retry.peer_id, 2);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, now, &bad), 0);
        ASSERT_EQ(bad.peer_id, 1);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, now, &filler), 0);
        ASSERT_EQ(filler.peer_id, 2);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, now, &extra), 0);
        ASSERT_EQ(extra.peer_id, 1);
        ASSERT(mesh_schedule_report_bad_chunk(&s, bad.request_id));
        ASSERT(s.peers[0].quarantined);
        ASSERT_EQ(s.peers[0].auth_failures, 2);
        ASSERT_EQ(s.peers[0].in_flight, 0);
        ASSERT(!mesh_private_object_schedule_v1_accepts_response(
            &s, extra.chunk_index, extra.request_id));
        ASSERT(mesh_private_object_schedule_v1_complete_chunk(&s, retry.chunk_index));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, now, &honest), 0);
        ASSERT_EQ(honest.peer_id, 2);
    } TEST_END
    return failures;
}

static int schedule_peer_timeout(void)
{
    int failures = 0;
    TEST_CASE("timeout boundary rejects stale responses and backup finishes") {
        struct mesh_private_object_schedule_v1 s;
        struct mesh_private_object_scheduled_request first, backup;
        ASSERT(mesh_private_object_schedule_v1_init(&s, 1, 1));
        ASSERT(mesh_schedule_add_peer(&s, 1, 1, 2));
        ASSERT(mesh_schedule_add_peer(&s, 2, 1, 2));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 100, &first), 0);
        ASSERT_EQ(mesh_schedule_reclaim_timed_out(&s, 99, 10), 0);
        ASSERT_EQ(mesh_schedule_reclaim_timed_out(&s, 109, 10), 0);
        ASSERT_EQ(mesh_schedule_reclaim_timed_out(&s, 110, 0), 0);
        ASSERT_EQ(mesh_schedule_reclaim_timed_out(&s, 110, 10), 1);
        ASSERT_EQ(mesh_schedule_reclaim_timed_out(&s, 110, 10), 0);
        ASSERT_EQ(s.peers[0].timeouts, 1);
        ASSERT_EQ(s.peers[0].in_flight, 0);
        ASSERT(s.peers[0].cooldown_until_ms > 110);
        ASSERT(!mesh_private_object_schedule_v1_accepts_response(
            &s, first.chunk_index, first.request_id));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 110, &backup), 0);
        ASSERT_EQ(backup.peer_id, 2);
        ASSERT_EQ(backup.chunk_index, first.chunk_index);
        ASSERT_EQ(backup.attempt, 2);
        ASSERT(mesh_private_object_schedule_v1_complete_chunk(&s, backup.chunk_index));
        ASSERT_EQ(s.peers[1].completed, 1);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 111, &backup),
                  MESH_PRIVATE_OBJECT_SCHEDULE_COMPLETE);
    } TEST_END
    return failures;
}

static int schedule_peer_saturation(void)
{
    int failures = 0;
    TEST_CASE("backoff is bounded and timestamps saturate without signed overflow") {
        struct mesh_private_object_schedule_v1 s;
        struct mesh_private_object_scheduled_request r;
        const uint64_t times[] = {(uint64_t)INT64_MAX - 10, UINT64_MAX - 10};
        for (unsigned i = 0; i < 2; i++) {
            ASSERT(mesh_private_object_schedule_v1_init(&s, 1, 1));
            ASSERT(mesh_schedule_add_peer(&s, 1, 1, 2));
            ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, times[i], &r), 0);
            ASSERT_EQ(mesh_schedule_reclaim_timed_out(&s, times[i] + 1, 1), 1);
            ASSERT(s.peers[0].cooldown_until_ms >= times[i] + 1);
            ASSERT(s.peers[0].cooldown_until_ms - (times[i] + 1) <= 60000);
            if (i == 1) ASSERT_EQ(s.peers[0].cooldown_until_ms, UINT64_MAX);
        }
        ASSERT(mesh_private_object_schedule_v1_init(&s, 1, 1));
        ASSERT(mesh_schedule_add_peer(&s, 1, 1, 2));
        uint64_t now = 100;
        uint64_t prior = 0;
        for (unsigned i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_MAX_ATTEMPTS; i++) {
            ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, now, &r), 0);
            ASSERT_EQ(mesh_schedule_reclaim_timed_out(&s, now + 1, 1), 1);
            uint64_t backoff = s.peers[0].cooldown_until_ms - (now + 1);
            ASSERT(backoff >= prior);
            ASSERT(backoff <= 60000);
            prior = backoff;
            now = s.peers[0].cooldown_until_ms;
        }
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, now, &r),
                  MESH_PRIVATE_OBJECT_SCHEDULE_EXHAUSTED);
    } TEST_END
    return failures;
}

static int schedule_peer_closed(void)
{
    int failures = 0;
    TEST_CASE("all quarantined holders fail closed with no work or retry consumption") {
        struct mesh_private_object_schedule_v1 s;
        struct mesh_private_object_scheduled_request r;
        ASSERT(mesh_private_object_schedule_v1_init(&s, 1, 1));
        ASSERT(mesh_schedule_add_peer(&s, 1, 1, 1));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 100, &r), 0);
        ASSERT(mesh_schedule_report_bad_chunk(&s, r.request_id));
        for (unsigned i = 0; i < 20; i++) {
            ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 10000 + i, &r),
                      MESH_PRIVATE_OBJECT_SCHEDULE_EXHAUSTED);
            ASSERT_EQ(s.inflight_count, 0);
            ASSERT_EQ(s.attempts[0], 1);
            ASSERT_EQ(r.request_id, 0);
        }
    } TEST_END
    return failures;
}

static int schedule_peer_bounds(void)
{
    int failures = 0;
    TEST_CASE("peer registration and reports reject invalid or exhausted bounds") {
        struct mesh_private_object_schedule_v1 s;
        ASSERT(mesh_private_object_schedule_v1_init(&s, 1, 1));
        ASSERT(!mesh_schedule_add_peer(NULL, 1, 1, 1));
        ASSERT(!mesh_schedule_add_peer(&s, 0, 1, 1));
        ASSERT(!mesh_schedule_add_peer(&s, 1, 0, 1));
        ASSERT(!mesh_schedule_add_peer(&s, 1, 9, 1));
        ASSERT(!mesh_schedule_add_peer(&s, 1, 1, 0));
        for (unsigned i = 0; i < MESH_PRIVATE_OBJECT_SCHEDULE_MAX_PEERS; i++)
            ASSERT(mesh_schedule_add_peer(&s, i + 1, 1, 1));
        ASSERT(!mesh_schedule_add_peer(&s, 1, 1, 1));
        ASSERT(!mesh_schedule_add_peer(&s, 100, 1, 1));
        ASSERT(!mesh_schedule_report_bad_chunk(&s, 0));
        ASSERT(!mesh_schedule_report_bad_chunk(&s, 123));
        ASSERT_EQ(mesh_schedule_reclaim_timed_out(NULL, 100, 1), 0);
        mesh_private_object_schedule_v1_cancel(&s);
        ASSERT(!mesh_schedule_add_peer(&s, 100, 1, 1));
        ASSERT(!mesh_schedule_report_bad_chunk(&s, 123));
    } TEST_END
    return failures;
}

static int schedule_peer_automatic_expiry(void)
{
    int failures = 0;
    TEST_CASE("next automatically reclaims a stalled holder at the default timeout") {
        struct mesh_private_object_schedule_v1 s;
        struct mesh_private_object_scheduled_request first, next;
        ASSERT(mesh_private_object_schedule_v1_init(&s, 1, 1));
        ASSERT(mesh_schedule_add_peer(&s, 1, 1, 2));
        ASSERT(mesh_schedule_add_peer(&s, 2, 1, 2));
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, 100, &first), 0);
        ASSERT_EQ(mesh_private_object_schedule_v1_next(&s, first.deadline_ms, &next), 0);
        ASSERT_EQ(next.peer_id, 2);
        ASSERT_EQ(s.peers[0].timeouts, 1);
        ASSERT_EQ(s.inflight_count, 1);
        ASSERT(mesh_private_object_schedule_v1_unissue(&s, next.request_id));
        ASSERT_EQ(s.peers[1].in_flight, 0);
        ASSERT(mesh_schedule_report_bad_chunk(&s, first.request_id) == false);
        ASSERT_EQ(s.peers[0].auth_failures, 0);
    } TEST_END
    return failures;
}

int test_mesh_private_object_schedule(void)
{
    return schedule_window() + schedule_resume_and_correlation() +
        schedule_unissued_request() + schedule_retry_and_cancel() +
        schedule_invalid() + schedule_peer_fair_share() +
        schedule_peer_poison() + schedule_peer_timeout() +
        schedule_peer_saturation() + schedule_peer_closed() +
        schedule_peer_bounds() + schedule_peer_automatic_expiry();
}
