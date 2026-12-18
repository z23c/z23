/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zogg/zogg.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
static uint64_t g_fnv = UINT64_C(14695981039346656037);
static uint8_t g_buf[65536];
static uint8_t g_acc[4][2048];
static uint8_t g_pay[700];
static const uint8_t k_a0[2] = { 'a', 'a' };
static const uint8_t k_a1[4] = { 'b', 'b', 'b', 'b' };
static const uint8_t k_a2[1] = { 'c' };
static const uint8_t k_b0[3] = { 'd', 'd', 'd' };
static const uint8_t k_b1[8] = { 'e', 'e', 'e', 'e', 'e', 'e', 'e', 'e' };
static const uint8_t k_one[1] = { 0x42 };
static void mixb(uint8_t b)
{
    g_fnv = (g_fnv ^ b) * UINT64_C(1099511628211);
}
static void mixn(const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        mixb(p[i]);
}
static void mix32(uint32_t v)
{
    for (int s = 0; s < 4; s++)
        mixb((uint8_t)(v >> (8 * s)));
}
static void expect(int got, int want)
{
    assert(got == want);
    mixb((uint8_t)got);
}
static void eqpkt(const zogg_packet *p, uint32_t serial, uint32_t len,
                  const uint8_t *data, uint8_t bos, uint8_t eos, int64_t g)
{
    assert(p->serial == serial);
    assert(p->len == len);
    assert(p->bos == bos);
    assert(p->eos == eos);
    assert(p->granule == g);
    mix32(serial);
    mix32(len);
    if (len == 0) {
        assert(p->data == NULL);
        return;
    }
    assert(memcmp(p->data, data, len) == 0);
    mixn(data, len);
}
static uint32_t put(uint32_t at, uint8_t flags, int64_t g, uint32_t serial,
                    uint32_t seq, const uint8_t *body, uint32_t bl)
{
    zogg_slice sl;
    uint32_t n = 0;
    sl.data = body;
    sl.len = bl;
    expect(zogg_pack_page(g_buf + at, (uint32_t)sizeof g_buf - at, &n,
                          flags, g, serial, seq, &sl, 1), ZOGG_OK);
    return n;
}
static void open1(zogg_demux *d, uint32_t cap)
{
    expect(zogg_demux_init(d), ZOGG_OK);
    expect(zogg_demux_bind(d, 0, g_acc[0], cap), ZOGG_OK);
}
static void must(zogg_demux *d, uint32_t at, uint32_t n, int fin, int want)
{
    zogg_packet pk;
    uint32_t cons = 5;
    uint32_t nout = 5;
    expect(zogg_demux_push(d, g_buf + at, n, fin, &cons, &pk, 1, &nout), want);
    if (want != ZOGG_OK) {
        assert(cons == 0);
        assert(nout == 0);
    }
}
static void crc_ok(void)
{
    static const uint8_t dig[9] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };
    static const uint8_t page[28] = { 0x4f, 0x67, 0x67, 0x53, 0x00, 0x02,
        0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x29, 0xd6, 0x40, 0x21, 1, 0 };
    uint8_t z[28];
    uint32_t c = 1;
    zogg_page pg;
    expect(zogg_crc32(dig, 9, &c), ZOGG_OK);
    assert(c == 0x89A1897Fu);
    mix32(c);
    expect(zogg_crc32(NULL, 0, &c), ZOGG_OK);
    assert(c == 0);
    expect(zogg_page_decode(page, 28, 1, &pg), ZOGG_OK);
    assert(pg.crc == 0x2140d629u);
    assert(pg.flags == ZOGG_BOS);
    assert(pg.serial == 1);
    assert(pg.nseg == 1);
    assert(pg.lace[0] == 0);
    assert(pg.body == NULL);
    memcpy(z, page, 28);
    z[22] = z[23] = z[24] = z[25] = 0;
    expect(zogg_crc32(z, 28, &c), ZOGG_OK);
    assert(c == pg.crc);
}
static void round_one(void)
{
    static const uint8_t body[4] = { 9, 8, 7, 6 };
    uint8_t acc[8];
    uint8_t z[64];
    zogg_page pg;
    zogg_reasm r;
    zogg_packet pk;
    uint32_t c = 0;
    uint32_t n = put(0, ZOGG_BOS, 42, 0x11u, 0, body, 4);
    expect(zogg_page_decode(g_buf, n, 1, &pg), ZOGG_OK);
    assert(pg.granule == 42);
    assert(pg.sequence == 0);
    assert(pg.nseg == 1);
    assert(pg.lace[0] == 4);
    assert(pg.body_len == 4);
    assert(memcmp(pg.body, body, 4) == 0);
    memcpy(z, g_buf, n);
    z[22] = z[23] = z[24] = z[25] = 0;
    expect(zogg_crc32(z, n, &c), ZOGG_OK);
    assert(c == pg.crc);
    expect(zogg_reasm_init(&r, acc, (uint32_t)sizeof acc), ZOGG_OK);
    expect(zogg_reasm_begin(&r, &pg), ZOGG_OK);
    expect(zogg_reasm_next(&r, &pk), ZOGG_OK);
    eqpkt(&pk, 0x11u, 4, body, 1, 0, 42);
    expect(zogg_reasm_next(&r, &pk), ZOGG_NEED);
}
static void round_multi(void)
{
    static const uint8_t a[4] = { 1, 2, 3, 4 };
    static const uint8_t c[3] = { 5, 6, 7 };
    zogg_slice sl[3];
    zogg_page pg;
    zogg_demux d;
    zogg_packet got[3];
    uint32_t n = 0;
    uint32_t cons = 0;
    uint32_t nout = 0;
    sl[0].data = a;
    sl[0].len = 4;
    sl[1].data = NULL;
    sl[1].len = 0;
    sl[2].data = c;
    sl[2].len = 3;
    expect(zogg_pack_page(g_buf, 1024, &n, (uint8_t)(ZOGG_BOS | ZOGG_EOS),
                          7, 3u, 0, sl, 3), ZOGG_OK);
    expect(zogg_page_decode(g_buf, n, 1, &pg), ZOGG_OK);
    assert(pg.nseg == 3);
    assert(pg.lace[0] == 4);
    assert(pg.lace[1] == 0);
    assert(pg.lace[2] == 3);
    assert(pg.body_len == 7);
    open1(&d, 32);
    must(&d, 0, n, 1, ZOGG_ERR_OVERFLOW);
    assert(d.n == 0);
    expect(zogg_demux_push(&d, g_buf, n, 1, &cons, got, 3, &nout), ZOGG_OK);
    assert(nout == 3);
    eqpkt(&got[0], 3u, 4, a, 1, 0, 7);
    eqpkt(&got[1], 3u, 0, NULL, 0, 0, 7);
    eqpkt(&got[2], 3u, 3, c, 0, 1, 7);
}
static void lace255(void)
{
    uint8_t body[255];
    uint8_t acc[255];
    zogg_page pg;
    zogg_reasm r;
    zogg_packet pk;
    uint32_t n = 0;
    uint32_t np = 0;
    for (uint32_t i = 0; i < 255; i++)
        body[i] = (uint8_t)i;
    expect(zogg_packet_pages(g_buf, 2048, &n, &np, 1, 1, 5, 4u, 0,
                             body, 255, 255), ZOGG_OK);
    assert(np == 1);
    expect(zogg_page_decode(g_buf, n, 1, &pg), ZOGG_OK);
    assert(pg.nseg == 2);
    assert(pg.lace[0] == 255);
    assert(pg.lace[1] == 0);
    expect(zogg_reasm_init(&r, acc, 255), ZOGG_OK);
    expect(zogg_reasm_begin(&r, &pg), ZOGG_OK);
    expect(zogg_reasm_next(&r, &pk), ZOGG_OK);
    eqpkt(&pk, 4u, 255, body, 1, 1, 5);
}
static void span3(uint32_t len, uint32_t limit)
{
    static const uint8_t fl[3] = {
        ZOGG_BOS, ZOGG_CONT, (uint8_t)(ZOGG_CONT | ZOGG_EOS)
    };
    static const int64_t gs[3] = { -1, -1, 99 };
    const uint32_t bl[3] = { 255, 255, len - 510 };
    static const uint32_t want[3] = { 0, 0, 1 };
    zogg_demux d;
    zogg_page pg;
    zogg_packet pk;
    uint32_t np = 0, n = 0, off = 0;
    memset(&pk, 0, sizeof pk);
    expect(zogg_packet_pages(g_buf, (uint32_t)sizeof g_buf, &n, &np, 1, 1,
                             99, 0xAAu, 0, g_pay, len, limit), ZOGG_OK);
    assert(np == 3);
    open1(&d, len);
    for (int i = 0; i < 3; i++) {
        uint32_t cons = 0;
        uint32_t nout = 7;
        expect(zogg_page_decode(g_buf + off, n - off, 1, &pg), ZOGG_OK);
        assert(pg.flags == fl[i]);
        assert(pg.granule == gs[i]);
        assert(pg.body_len == bl[i]);
        assert(pg.nseg == 1 && pg.lace[0] == bl[i]);
        assert(pg.sequence == (uint32_t)i);
        expect(zogg_demux_push(&d, g_buf + off, pg.page_len, 1, &cons, &pk,
                               1, &nout), ZOGG_OK);
        assert(nout == want[i]);
        assert(cons == pg.page_len);
        off += cons;
    }
    assert(off == n);
    eqpkt(&pk, 0xAAu, len, g_pay, 1, 1, 99);
}
static void stream_reuse(void)
{
    zogg_demux d;
    zogg_packet pk;
    uint32_t n, np, cons, nout;
    expect(zogg_packet_pages(g_buf, sizeof g_buf, &n, &np, 1, 1, 0, 1, 0,
                             g_pay, 255, 254), ZOGG_ERR_RANGE);
    open1(&d, 8);
    for (uint32_t i = 0; i < 50; i++) {
        uint8_t flags = i == 0 ? ZOGG_BOS : (i == 49 ? ZOGG_EOS : 0);
        n = put(0, flags, i, 1, i, g_pay + i, 8);
        expect(zogg_demux_push(&d, g_buf, n, 1, &cons, &pk, 1, &nout), ZOGG_OK);
        assert(cons == n && nout == 1);
        eqpkt(&pk, 1, 8, g_pay + i, i == 0, i == 49, i);
    }
    assert(zogg_demux_closed(&d));
}
static void compact_partial(void)
{
    zogg_demux d;
    zogg_packet pk;
    uint32_t n, np, cons, nout;
    open1(&d, 300);
    n = put(0, ZOGG_BOS, 0, 1, 0, g_pay, 8);
    must(&d, 0, n, 1, ZOGG_OK);
    expect(zogg_packet_pages(g_buf, sizeof g_buf, &n, &np, 0, 1, 1, 1, 1,
                             g_pay, 300, 255), ZOGG_OK);
    assert(np == 2);
    expect(zogg_demux_push(&d, g_buf, n, 1, &cons, NULL, 0, &nout), ZOGG_OK);
    assert(nout == 0 && cons < n);
    uint32_t off = cons;
    expect(zogg_demux_push(&d, g_buf + off, n - off, 1, &cons, &pk, 1, &nout),
           ZOGG_OK);
    assert(nout == 1 && cons == n - off);
    eqpkt(&pk, 1, 300, g_pay, 0, 1, 1);
}
static void overflow_atomic(void)
{
    zogg_page pg;
    zogg_packet pk;
    zogg_reasm r;
    uint8_t acc[255] = { 0 };
    uint32_t n = put(0, ZOGG_BOS, 0, 1, 0, g_pay, 256);
    expect(zogg_page_decode(g_buf, n, 1, &pg), ZOGG_OK);
    expect(zogg_reasm_init(&r, acc, sizeof acc), ZOGG_OK);
    expect(zogg_reasm_begin(&r, &pg), ZOGG_OK);
    expect(zogg_reasm_next(&r, &pk), ZOGG_ERR_OVERFLOW);
    assert(r.seg_i == 0 && r.body_off == 0 && r.acc_len == 0 && acc[0] == 0);
}
static void mux(void)
{
    zogg_demux d;
    zogg_packet got[6];
    uint32_t at = 0;
    uint32_t off = 0;
    uint32_t n;
    at += put(at, ZOGG_BOS, 1, 0x11111111u, 0, k_a0, 2);
    at += put(at, ZOGG_BOS, 2, 0x22222222u, 0, k_b0, 3);
    at += put(at, 0, 3, 0x22222222u, 1, k_b1, 8);
    at += put(at, 0, 4, 0x11111111u, 1, k_a1, 4);
    at += put(at, ZOGG_EOS, 5, 0x11111111u, 2, k_a2, 1);
    at += put(at, ZOGG_EOS, 6, 0x22222222u, 2, NULL, 0);
    n = at;
    expect(zogg_demux_init(&d), ZOGG_OK);
    expect(zogg_demux_bind(&d, 0, g_acc[0], 64), ZOGG_OK);
    expect(zogg_demux_bind(&d, 1, g_acc[1], 64), ZOGG_OK);
    for (uint32_t i = 0; i < 6; i++) {
        uint32_t cons = 0;
        uint32_t nout = 0;
        expect(zogg_demux_push(&d, g_buf + off, n - off, 1, &cons, &got[i],
                               1, &nout), ZOGG_OK);
        assert(nout == 1);
        off += cons;
        if (i == 4)
            assert(zogg_demux_closed(&d) == 0);
    }
    assert(off == n);
    assert(zogg_demux_closed(&d) == 1);
    eqpkt(&got[0], 0x11111111u, 2, k_a0, 1, 0, 1);
    eqpkt(&got[1], 0x22222222u, 3, k_b0, 1, 0, 2);
    eqpkt(&got[2], 0x22222222u, 8, k_b1, 0, 0, 3);
    eqpkt(&got[3], 0x11111111u, 4, k_a1, 0, 0, 4);
    eqpkt(&got[4], 0x11111111u, 1, k_a2, 0, 1, 5);
    eqpkt(&got[5], 0x22222222u, 0, NULL, 0, 1, 6);
}
static void reject(void)
{
    uint8_t raw[64];
    uint8_t big[20];
    uint8_t lace = 4;
    uint8_t lace1 = 1;
    zogg_page pg;
    zogg_demux d;
    zogg_packet pk;
    uint32_t n = 0, a, b, c, cons = 1, nout = 1;
    union { zogg_page pg; uint8_t bytes[sizeof(zogg_page)]; } u;
    expect(zogg_crc32(k_one, 1, NULL), ZOGG_ERR_NULL);
    expect(zogg_crc32(NULL, 1, &n), ZOGG_ERR_NULL);
    expect(zogg_page_decode(NULL, 1, 1, &pg), ZOGG_ERR_NULL);
    expect(zogg_page_decode(k_one, 1, 1, NULL), ZOGG_ERR_NULL);
    expect(zogg_page_encode(NULL, 8, &n, 0, 0, 1u, 0, NULL, 0, NULL, 0),
           ZOGG_ERR_NULL);
    expect(zogg_demux_init(NULL), ZOGG_ERR_NULL);
    expect(zogg_demux_push(NULL, k_one, 1, 1, &cons, &pk, 1, &nout),
           ZOGG_ERR_NULL);
    n = put(0, ZOGG_BOS, 0, 1u, 0, k_one, 1);
    g_buf[0] ^= 0xff;
    expect(zogg_page_decode(g_buf, n, 1, &pg), ZOGG_ERR_CAPTURE);
    expect(zogg_page_decode(g_buf, 8, 0, &pg), ZOGG_ERR_CAPTURE);
    n = put(0, ZOGG_BOS, 0, 1u, 0, k_one, 1);
    g_buf[4] = 1;
    expect(zogg_page_decode(g_buf, n, 1, &pg), ZOGG_ERR_VERSION);
    n = put(0, ZOGG_BOS, 0, 1u, 0, k_one, 1);
    g_buf[n - 1] ^= 1u;
    expect(zogg_page_decode(g_buf, n, 1, &pg), ZOGG_ERR_CRC);
    n = put(0, ZOGG_BOS, 0, 1u, 0, k_one, 1);
    g_buf[26] = 5;
    expect(zogg_page_decode(g_buf, 27, 1, &pg), ZOGG_ERR_TRUNC);
    n = put(0, ZOGG_BOS, 0, 1u, 0, k_one, 1);
    expect(zogg_page_decode(g_buf, 10, 0, &pg), ZOGG_NEED);
    open1(&d, 32);
    must(&d, 0, 10, 0, ZOGG_NEED);
    n = put(0, ZOGG_BOS, 0, 1u, 0, k_one, 1);
    expect(zogg_page_decode(g_buf, n - 1, 1, &pg), ZOGG_ERR_TRUNC);
    a = put(0, ZOGG_BOS, 0, 5u, 0, k_one, 1);
    b = put(a, 0, 0, 5u, 2, k_one, 1);
    open1(&d, 32);
    must(&d, 0, a, 1, ZOGG_OK);
    must(&d, a, b, 1, ZOGG_ERR_SEQUENCE);
    a = put(0, ZOGG_BOS, 0, 7u, 0, k_one, 1);
    b = put(a, 0, 1, 7u, 1, k_one, 1);
    c = put(a + b, ZOGG_BOS, 2, 7u, 2, k_one, 1);
    open1(&d, 32);
    must(&d, 0, a, 1, ZOGG_OK);
    must(&d, a, b, 1, ZOGG_OK);
    must(&d, a + b, c, 1, ZOGG_ERR_BOS);
    a = put(0, ZOGG_BOS, 0, 1u, 0, k_one, 1);
    b = put(a, 0, 0, 1u, 1, k_one, 1);
    c = put(a + b, ZOGG_BOS, 0, 2u, 0, k_one, 1);
    open1(&d, 32);
    expect(zogg_demux_bind(&d, 1, g_acc[1], 32), ZOGG_OK);
    must(&d, 0, a, 1, ZOGG_OK);
    must(&d, a, b, 1, ZOGG_OK);
    must(&d, a + b, c, 1, ZOGG_ERR_BOS);
    a = put(0, (uint8_t)(ZOGG_BOS | ZOGG_EOS), 0, 8u, 0, k_one, 1);
    b = put(a, 0, 1, 8u, 1, k_one, 1);
    open1(&d, 32);
    must(&d, 0, a, 1, ZOGG_OK);
    must(&d, a, b, 1, ZOGG_ERR_EOS);
    memset(big, 0x3c, sizeof big);
    n = put(0, ZOGG_BOS, 0, 9u, 0, big, 20);
    open1(&d, 4);
    must(&d, 0, n, 1, ZOGG_ERR_OVERFLOW);
    expect(zogg_page_encode(g_buf, 8, &n, 0, 0, 1u, 0, k_one, 1, &lace1, 1),
           ZOGG_ERR_OVERFLOW);
    memset(raw, 0x5a, sizeof raw);
    raw[8] = 1; raw[9] = 2; raw[10] = 3; raw[11] = 4;
    n = 99;
    expect(zogg_page_encode(raw, (uint32_t)sizeof raw, &n, ZOGG_BOS, 0, 1u,
                            0, raw + 8, 4, &lace, 1), ZOGG_ERR_ALIAS);
    assert(n == 99);
    assert(raw[0] == 0x5a);
    assert(raw[8] == 1);
    n = put(0, ZOGG_BOS, 0, 1u, 0, k_one, 1);
    assert(n <= (uint32_t)sizeof u.bytes);
    memcpy(u.bytes, g_buf, n);
    expect(zogg_page_decode(u.bytes, n, 1, &u.pg), ZOGG_ERR_ALIAS);
    expect(zogg_page_encode(g_buf, 64, &n, 0x08, 0, 1u, 0, NULL, 0, NULL, 0),
           ZOGG_ERR_RANGE);
    n = put(0, ZOGG_BOS, 0, 1u, 0, k_one, 1);
    g_buf[5] = 0x80;
    expect(zogg_page_decode(g_buf, n, 1, &pg), ZOGG_ERR_RANGE);
}
int main(void)
{
    for (uint32_t i = 0; i < sizeof g_pay; i++)
        g_pay[i] = (uint8_t)(i * 17u + 3u);
    crc_ok();
    round_one();
    round_multi();
    lace255();
    span3(600, 255);
    span3(700, 300);
    stream_reuse();
    compact_partial();
    overflow_atomic();
    mux();
    reject();
    if (printf("%016" PRIx64 "\n", g_fnv) < 0)
        return 1;
    return 0;
}
