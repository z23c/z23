/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_zssh — harness group for the zssh module (contexts/commons/modules/zssh/).
 *
 * Runs ONLY the module end-to-end suite, tests/test_zssh.c, which pumps a
 * real client and server engine against each other over in-memory FIFOs and
 * links the real layers. Its main is renamed for this translation unit, and
 * the group reports 0 when the suite exits 0 and 1 otherwise. The four layer
 * tests (auth, channel, kex, packet) stay standalone module tests and are not
 * registered here.
 */

#define main zssh_e2e_suite_main
#include "../../../contexts/commons/modules/zssh/tests/test_zssh.c"
#undef main

/* Finish a real encrypted packet only after its receiver loses reply room. */
static size_t s287_block_packet(const uint8_t *payload, size_t len)
{
    fresh_channel();
    raw_send(CL, payload, len);
    const uint8_t *packet = g_q[CL] + g_qh[CL];
    size_t n = g_qt[CL] - g_qh[CL], consumed = 99;
    CHECK(zssh_input(&g_conn[SV], packet, 4, &consumed) == ZSSH_CHANNEL_READY);
    CHECK(consumed == 4);
    size_t fill = ZSSH_TXQ_SIZE - ZSSH_TXQ_RESERVE + 1u;
    memset(g_outbuf, 0x5a, fill);
    CHECK(zssh_txq_append(&IMPL(SV)->txq, g_outbuf, fill));
    CHECK(zssh_input(&g_conn[SV], packet + 4, n - 4, &consumed) == ZSSH_NEED_OUTPUT);
    CHECK(consumed == n - 4);
    CHECK(IMPL(SV)->rxlen == n);
    CHECK(IMPL(SV)->rx_total == n);
    CHECK(IMPL(SV)->rx.seq == 3);
    return fill;
}

static void s287_data_dispatched(void)
{
    uint8_t data[8] = {0};
    size_t got = 99;
    CHECK(IMPL(SV)->rxlen == 0);
    CHECK(IMPL(SV)->rx_total == 0);
    CHECK(IMPL(SV)->rx.seq == 4);
    CHECK(zssh_channel_recv(&g_conn[SV], data, sizeof data, &got) == ZSSH_OK);
    CHECK(got == 3);
    CHECK(memcmp(data, "abc", 3) == 0);
}

static void g_s287_drain_data(void)
{
    static const uint8_t data[] = { ZSSH_MSG_CHANNEL_DATA, 0,0,0,0, 0,0,0,3, 'a','b','c' };
    size_t fill = s287_block_packet(data, sizeof data), consumed = 99, produced = 99;
    CHECK(zssh_pump(&g_conn[SV], nullptr, 0, &consumed, nullptr, 0, &produced) == ZSSH_NEED_OUTPUT);
    CHECK(consumed == 0);
    CHECK(produced == 0);
    CHECK(IMPL(SV)->rx.seq == 3);
    CHECK(zssh_pump(&g_conn[SV], nullptr, 0, &consumed, g_outbuf, sizeof g_outbuf, &produced) == ZSSH_CHANNEL_READY);
    CHECK(consumed == 0);
    CHECK(produced == fill);
    s287_data_dispatched();

    fill = s287_block_packet(data, sizeof data);
    CHECK(zssh_output_consume(&g_conn[SV], 0) == ZSSH_OK);
    CHECK(IMPL(SV)->rx.seq == 3);
    /* One byte restores exactly the reserve, even with most output pending. */
    CHECK(zssh_output_consume(&g_conn[SV], 1) == ZSSH_OK);
    s287_data_dispatched();
    CHECK(zssh_txq_pending(&IMPL(SV)->txq) == fill - 1);
}

static void g_s287_drain_reply(void)
{
    static const uint8_t request[] = { ZSSH_MSG_GLOBAL_REQUEST, 0,0,0,1, 'x', 1 };
    size_t fill = s287_block_packet(request, sizeof request), consumed = 99, produced = 99;
    CHECK(zssh_pump(&g_conn[SV], nullptr, 0, &consumed, g_outbuf, sizeof g_outbuf, &produced) == ZSSH_CHANNEL_READY);
    CHECK(consumed == 0);
    CHECK(produced > fill);
    CHECK(IMPL(SV)->rxlen == 0);
    CHECK(zssh_txq_pending(&IMPL(SV)->txq) == 0);
    q_push(SV, g_outbuf + fill, produced - fill);
    size_t len = 0;
    CHECK(raw_next(CL, SV, &len));
    CHECK(len == 1);
    CHECK(g_raw[0] == ZSSH_MSG_REQUEST_FAILURE);

    fill = s287_block_packet(request, sizeof request);
    CHECK(zssh_output_consume(&g_conn[SV], fill) == ZSSH_OK);
    CHECK(IMPL(SV)->rxlen == 0);
    CHECK(zssh_txq_pending(&IMPL(SV)->txq) > 0);
}

static void g_s287_drain_failure(void)
{
    static const uint8_t invalid[] = { ZSSH_MSG_UNIMPLEMENTED, 0,0,0,0 };
    size_t fill = s287_block_packet(invalid, sizeof invalid), consumed = 99, produced = 99;
    CHECK(zssh_pump(&g_conn[SV], nullptr, 0, &consumed, g_outbuf, sizeof g_outbuf, &produced) == ZSSH_STATUS_FAILED);
    CHECK(consumed == 0);
    CHECK(produced > fill);
    expect_pair_failed(SV, ZSSH_E_PROTOCOL);

    fill = s287_block_packet(invalid, sizeof invalid);
    CHECK(zssh_output_consume(&g_conn[SV], fill) == ZSSH_FAILED);
    expect_pair_failed(SV, ZSSH_E_PROTOCOL);
    CHECK(zssh_output_consume(&g_conn[SV], 0) == ZSSH_OK);
}

/* The assembler owns one packet; a second packet stays in the caller's tail. */
static void g_s287_packet_tail(void)
{
    static const uint8_t data[] = { ZSSH_MSG_CHANNEL_DATA, 0,0,0,0, 0,0,0,3, 'a','b','c' };
    size_t fill = s287_block_packet(data, sizeof data);
    size_t first = g_qt[CL];
    raw_send(CL, data, sizeof data);
    const uint8_t *tail = g_q[CL] + first;
    size_t tail_len = g_qt[CL] - first, consumed = 99, produced = 99;
    CHECK(zssh_pump(&g_conn[SV], tail, tail_len, &consumed, g_outbuf, 1, &produced) == ZSSH_NEED_OUTPUT);
    CHECK(consumed == 0);
    CHECK(produced == 1);
    CHECK(zssh_txq_pending(&IMPL(SV)->txq) == fill - 1);
    s287_data_dispatched();
    CHECK(zssh_pump(&g_conn[SV], tail, tail_len, &consumed, g_outbuf, sizeof g_outbuf, &produced) == ZSSH_CHANNEL_READY);
    CHECK(consumed == tail_len);
    CHECK(produced == fill - 1);
    CHECK(IMPL(SV)->rx.seq == 5);
    uint8_t received[8] = {0};
    size_t got = 99;
    CHECK(zssh_channel_recv(&g_conn[SV], received, sizeof received, &got) == ZSSH_OK);
    CHECK(got == 3);
    CHECK(memcmp(received, "abc", 3) == 0);
}

int test_zssh(void)
{
    (void)zssh_e2e_suite_main();
    RUN(g_s287_drain_data);
    RUN(g_s287_drain_reply);
    RUN(g_s287_drain_failure);
    RUN(g_s287_packet_tail);
    return g_fail == 0 ? 0 : 1;
}
