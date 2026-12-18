/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Included by tests/test_zcodeline.c after the shared helpers. */

static void reseal(uint8_t *buf, size_t len)
{
    struct zcontract_digest digest;
    uint64_t sum;
    uint8_t *p = buf + 12;
    zcontract_digest_init(&digest);
    zcontract_digest_update(&digest, buf, 12);
    zcontract_digest_update(&digest, buf + 20, len - 20);
    sum = zcontract_digest_finish(&digest);
    p[0] = (uint8_t)sum;
    p[1] = (uint8_t)(sum >> 8);
    p[2] = (uint8_t)(sum >> 16);
    p[3] = (uint8_t)(sum >> 24);
    p[4] = (uint8_t)(sum >> 32);
    p[5] = (uint8_t)(sum >> 40);
    p[6] = (uint8_t)(sum >> 48);
    p[7] = (uint8_t)(sum >> 56);
}

static void test_codec(void)
{
    struct zcl_line_rec storage[2];
    struct zcl_line_rec decoded[2];
    struct zcl_line_rec line;
    struct zcl_line_rec saved_recs[2];
    struct zcl_ledger led;
    struct zcl_ledger out;
    struct zcl_ledger saved_led;
    uint8_t buf[ZCL_WIRE_HEADER_BYTES + ZCL_WIRE_REC_BYTES * 2];
    uint8_t saved_buf[sizeof buf];
    size_t n = 0;
    size_t saved_n = 1234;
    memset(storage, 0xa5, sizeof storage);
    memset(decoded, 0xa5, sizeof decoded);
    memset(&out, 0xa5, sizeof out);
    zcl_ledger_init(&led, storage, 2);
    fill(&line, 3, 4, 5, ZCL_AUTHOR_AGENT_1, 6);
    line.chapter_id = 16;
    line.churn_count = 2;
    line.complexity_weight = 9;
    assert(zcl_ledger_add_line(&led, &line));
    fill(&line, 8, 4, 5, ZCL_AUTHOR_HUMAN, 6);
    line.flags = ZCL_FLAG_DEAD;
    line.death_tick = 12;
    assert(zcl_ledger_add_line(&led, &line));
    memset(buf, 0x7e, sizeof buf);
    assert(zcl_ledger_encode(&led, buf, sizeof buf, &n));
    assert(n == sizeof buf);
    assert(buf[0] == 'Z');
    assert(buf[1] == 'C');
    assert(buf[2] == 'L');
    assert(buf[3] == 'N');
    assert(zcl_ledger_decode(buf, n, &out, decoded, 2));
    assert(out.count == 2);
    assert(out.capacity == 2);
    assert(memcmp(decoded, storage, sizeof storage) == 0);
    memcpy(saved_buf, buf, sizeof buf);
    memset(decoded, 0xa5, sizeof decoded);
    saved_led = out;
    memcpy(saved_recs, decoded, sizeof decoded);
    buf[12] ^= 1;
    assert(!zcl_ledger_decode(buf, n, &out, decoded, 2));
    assert(memcmp(&out, &saved_led, sizeof out) == 0);
    assert(memcmp(decoded, saved_recs, sizeof decoded) == 0);
    memcpy(buf, saved_buf, sizeof buf);
    buf[22 + 20] = 9;
    reseal(buf, n);
    assert(!zcl_ledger_decode(buf, n, &out, decoded, 2));
    assert(memcmp(decoded, saved_recs, sizeof decoded) == 0);
    memcpy(buf, saved_buf, sizeof buf);
    memset(buf + 44, 0, 8);
    reseal(buf, n);
    assert(!zcl_ledger_decode(buf, n, &out, decoded, 2));
    memcpy(buf, saved_buf, sizeof buf);
    memcpy(buf + 20 + ZCL_WIRE_REC_BYTES, buf + 20, 8);
    reseal(buf, n);
    assert(!zcl_ledger_decode(buf, n, &out, decoded, 2));
    assert(memcmp(decoded, saved_recs, sizeof decoded) == 0);
    memcpy(buf, saved_buf, sizeof buf);
    buf[6] = 1;
    assert(!zcl_ledger_decode(buf, n, &out, decoded, 2));
    buf[6] = 0;
    buf[4] = 2;
    assert(!zcl_ledger_decode(buf, n, &out, decoded, 2));
    assert(!zcl_ledger_decode(saved_buf, n - 1, &out, decoded, 2));
    assert(!zcl_ledger_decode(saved_buf, n + 1, &out, decoded, 2));
    assert(!zcl_ledger_decode(saved_buf, n, &out, decoded, 1));
    assert(memcmp(decoded, saved_recs, sizeof decoded) == 0);
    memset(buf, 0x7e, sizeof buf);
    saved_n = n;
    assert(!zcl_ledger_encode(&led, buf, 8, &n));
    assert(n == saved_n);
    assert(buf[0] == 0x7e);
    assert(!zcl_ledger_encode(&led, (uint8_t *)storage, sizeof buf, &n));
    assert(!zcl_ledger_decode(saved_buf, saved_n, (struct zcl_ledger *)decoded, decoded, 2));
    assert(memcmp(decoded, saved_recs, sizeof decoded) == 0);
}

static void test_known(void)
{
    uint64_t digest = zcl_known_digest();
    assert(digest != 0);
    assert(digest == zcl_known_digest());
    if (printf("%016" PRIx64 "\n", digest) < 0)
        assert(0);
    assert(digest == UINT64_C(0x3c18033da149deee));
}
