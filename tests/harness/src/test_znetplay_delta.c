/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Snapshot delta codec and malformed packet tests. */

#include "test/test_core.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include "znetplay/znetplay.h"

#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static struct znetplay_entity_state make_entity(uint32_t id, int32_t x,
                                                int32_t y, int32_t z,
                                                int32_t vx, int32_t vy,
                                                int32_t vz, uint16_t yaw,
                                                uint16_t pitch, uint16_t roll,
                                                uint16_t hp, uint8_t team,
                                                uint32_t flags)
{
    struct znetplay_entity_state e;
    memset(&e, 0, sizeof(e));
    e.entity_id = id;
    e.flags = flags;
    e.pos_mm[0] = x;
    e.pos_mm[1] = y;
    e.pos_mm[2] = z;
    e.vel_mms[0] = vx;
    e.vel_mms[1] = vy;
    e.vel_mms[2] = vz;
    e.yaw_u16 = yaw;
    e.pitch_u16 = pitch;
    e.roll_u16 = roll;
    e.hp = hp;
    e.team = team;
    e.pad = 0u;
    return e;
}

static bool snapshots_equal(const struct znetplay_entity_state *a, size_t an,
                            const struct znetplay_entity_state *b, size_t bn)
{
    if (an != bn) return false;
    if (an == 0u) return true;
    for (size_t i = 0; i < an; ++i) {
        if (memcmp(&a[i], &b[i], offsetof(struct znetplay_entity_state, pad)) != 0)
            return false;
    }
    return true;
}

/* ── 2. Delta Exactness, Compression Ratio, & Despawns ───────────────── */

static int test_delta_roundtrip(void)
{
    int failures = 0;
    TEST("znetplay: full snapshot, unchanged minimal header, delta & despawn") {
        struct znetplay_entity_state snap0[4] = {
            make_entity(10u, 1000, 2000, 3000, 100, -50, 25, 1000u, 200u, 50u,
                        100u, 1u, 0x01u),
            make_entity(20u, -5000, 400, 9000, 0, 120, -30, 4000u, 0u, 0u,
                        80u, 2u, 0x03u),
            make_entity(30u, 20000, -100, 500, -200, 10, 0, 8000u, 300u, 120u,
                        60u, 1u, 0x07u),
            make_entity(40u, 0, 0, 0, 0, 0, 0, 0u, 0u, 0u, 0u, 0u, 0u),
        };
        uint8_t pkt[ZNETPLAY_DEFAULT_MTU];
        struct znetplay_delta_encode_result enc;
        struct znetplay_delta_header hdr;
        struct znetplay_entity_state decoded[8];
        size_t dec_n = 0u;

        /* Full snapshot from empty baseline. */
        ASSERT_EQ(znetplay_delta_encode(NULL, 0u, snap0, 4u, 0u, 1u, 0u,
                                        pkt, sizeof(pkt), &enc),
                  ZNETPLAY_OK);
        ASSERT(!enc.more);
        ASSERT_EQ(enc.update_count, 4u);
        ASSERT_EQ(enc.despawn_count, 0u);
        ASSERT_EQ(znetplay_delta_decode(NULL, 0u, pkt, enc.bytes_written,
                                        decoded, 8u, &dec_n, &hdr),
                  ZNETPLAY_OK);
        ASSERT(snapshots_equal(decoded, dec_n, snap0, 4u));
        ASSERT_EQ(hdr.target_tick, 1u);

        /* Unchanged snapshot encodes minimal 22-byte header only. */
        ASSERT_EQ(znetplay_delta_encode(snap0, 4u, snap0, 4u, 1u, 2u, 0u,
                                        pkt, sizeof(pkt), &enc),
                  ZNETPLAY_OK);
        ASSERT_EQ(enc.bytes_written, ZNETPLAY_HEADER_BYTES);
        ASSERT_EQ(enc.update_count, 0u);
        ASSERT_EQ(enc.despawn_count, 0u);
        ASSERT(!enc.more);
        ASSERT_EQ(znetplay_delta_decode(snap0, 4u, pkt, enc.bytes_written,
                                        decoded, 8u, &dec_n, &hdr),
                  ZNETPLAY_OK);
        ASSERT(snapshots_equal(decoded, dec_n, snap0, 4u));

        /* Next tick: entity 10 moves smoothly (POS_DELTA), entity 20 despawns,
         * entity 30 teleports > 32767mm (full POS) + loses HP, entity 40 unchanged,
         * entity 50 spawns. */
        struct znetplay_entity_state snap1[4] = {
            make_entity(10u, 1450, 1920, 3010, 100, -50, 25, 1000u, 200u, 50u,
                        100u, 1u, 0x01u),
            make_entity(30u, 200000, -100, 500, -200, 10, 0, 8000u, 300u, 120u,
                        45u, 1u, 0x07u),
            make_entity(40u, 0, 0, 0, 0, 0, 0, 0u, 0u, 0u, 0u, 0u, 0u),
            make_entity(50u, 777, 888, 999, 12, 34, 56, 512u, 64u, 32u,
                        120u, 2u, 0x11u),
        };
        ASSERT_EQ(znetplay_entity_diff_mask(&snap0[0], &snap1[0]),
                  ZNETPLAY_FIELD_POS_DELTA);
        ASSERT_EQ(znetplay_entity_diff_mask(&snap0[2], &snap1[1]),
                  (uint8_t)(ZNETPLAY_FIELD_POS | ZNETPLAY_FIELD_HP));

        ASSERT_EQ(znetplay_delta_encode(snap0, 4u, snap1, 4u, 1u, 3u, 0u,
                                        pkt, sizeof(pkt), &enc),
                  ZNETPLAY_OK);
        ASSERT(!enc.more);
        ASSERT_EQ(enc.update_count, 3u);
        ASSERT_EQ(enc.despawn_count, 1u);
        ASSERT_EQ(znetplay_delta_decode(snap0, 4u, pkt, enc.bytes_written,
                                        decoded, 8u, &dec_n, &hdr),
                  ZNETPLAY_OK);
        ASSERT(snapshots_equal(decoded, dec_n, snap1, 4u));
        ASSERT_EQ(hdr.update_count, 3u);
        ASSERT_EQ(hdr.despawn_count, 1u);
        PASS();
    } _test_next:;
    return failures;
}

static int test_delta_skycombat_ratio(void)
{
    int failures = 0;
    TEST("znetplay: 24-aircraft Sky Combat delta compression ratio") {
        struct znetplay_entity_state base[24];
        struct znetplay_entity_state cur[24];
        for (size_t i = 0u; i < 24u; ++i) {
            base[i] = make_entity((uint32_t)(100u + i),
                                  (int32_t)(i * 10000), (int32_t)(i * 500),
                                  50000, 250, 0, 0, 1024u, 0u, 0u,
                                  100u, (uint8_t)(i % 2u), 0x01u);
            cur[i] = base[i];
            cur[i].pos_mm[0] += 420;
            cur[i].pos_mm[1] += (int32_t)(i % 5u) - 2;
            if ((i % 6u) == 0u) cur[i].hp -= 5u;
        }
        uint8_t full_pkt[ZNETPLAY_DEFAULT_MTU];
        uint8_t delta_pkt[ZNETPLAY_DEFAULT_MTU];
        struct znetplay_delta_encode_result full_enc, delta_enc;

        ASSERT_EQ(znetplay_delta_encode(NULL, 0u, cur, 24u, 0u, 10u, 0u,
                                        full_pkt, sizeof(full_pkt), &full_enc),
                  ZNETPLAY_OK);
        ASSERT(!full_enc.more);
        ASSERT_EQ(znetplay_delta_encode(base, 24u, cur, 24u, 9u, 10u, 0u,
                                        delta_pkt, sizeof(delta_pkt), &delta_enc),
                  ZNETPLAY_OK);
        ASSERT(!delta_enc.more);

        ASSERT(delta_enc.bytes_written <= ZNETPLAY_DEFAULT_MTU);
        ASSERT(delta_enc.bytes_written * 2u < full_enc.bytes_written);

        struct znetplay_entity_state dec[24];
        size_t dec_n = 0u;
        ASSERT_EQ(znetplay_delta_decode(base, 24u, delta_pkt,
                                        delta_enc.bytes_written, dec, 24u,
                                        &dec_n, NULL),
                  ZNETPLAY_OK);
        ASSERT(snapshots_equal(dec, dec_n, cur, 24u));
        printf("    [metric] 24-aircraft full=%zu B delta=%zu B ratio=%.2fx\n",
               full_enc.bytes_written, delta_enc.bytes_written,
               (double)full_enc.bytes_written / (double)delta_enc.bytes_written);
        PASS();
    } _test_next:;
    return failures;
}

/* ── 3. MTU Continuation Splitting (200 Moving Entities) ─────────────── */

static int apply_multi_packet_split(const struct znetplay_entity_state *base,
                                    size_t base_n,
                                    const struct znetplay_entity_state *target,
                                    size_t target_n, size_t mtu,
                                    struct znetplay_entity_state *final_out,
                                    size_t final_cap, size_t *final_n,
                                    size_t *out_packets,
                                    size_t *out_total_bytes)
{
    static struct znetplay_entity_state ping[256];
    static struct znetplay_entity_state pong[256];
    if (base_n > 256u || final_cap > 256u) return -1;
    if (base_n > 0u) memcpy(ping, base, base_n * sizeof(*base));

    struct znetplay_entity_state *cur = ping;
    struct znetplay_entity_state *nxt = pong;
    size_t cur_n = base_n;
    size_t cursor = 0u;
    size_t packets = 0u;
    size_t total_bytes = 0u;
    uint8_t pkt[ZNETPLAY_DEFAULT_MTU];

    for (;;) {
        struct znetplay_delta_encode_result enc;
        enum znetplay_status rc =
            znetplay_delta_encode(base, base_n, target, target_n, 10u, 11u,
                                  cursor, pkt, mtu, &enc);
        if (rc != ZNETPLAY_OK || enc.bytes_written > mtu) return -2;
        packets++;
        total_bytes += enc.bytes_written;

        size_t nxt_n = 0u;
        struct znetplay_delta_header hdr;
        rc = znetplay_delta_decode(cur, cur_n, pkt, enc.bytes_written,
                                   nxt, 256u, &nxt_n, &hdr);
        if (rc != ZNETPLAY_OK || hdr.more != enc.more) return -3;

        struct znetplay_entity_state *tmp = cur;
        cur = nxt;
        nxt = tmp;
        cur_n = nxt_n;

        if (!enc.more) break;
        if (enc.next_index <= cursor || packets > 64u) return -4;
        cursor = enc.next_index;
    }

    if (cur_n > final_cap) return -5;
    if (cur_n > 0u) memcpy(final_out, cur, cur_n * sizeof(*cur));
    *final_n = cur_n;
    *out_packets = packets;
    *out_total_bytes = total_bytes;
    return 0;
}

static int test_mtu_continuation_200_entities(void)
{
    int failures = 0;
    TEST("znetplay: 200 moving entities + despawns split across <=1200B packets") {
        static struct znetplay_entity_state base[220];
        static struct znetplay_entity_state target[200];
        static struct znetplay_entity_state reconstructed[256];

        for (size_t i = 0u; i < 220u; ++i) {
            base[i] = make_entity((uint32_t)(i + 1u),
                                  (int32_t)(i * 1000), (int32_t)(i * -500),
                                  (int32_t)(i * 250), (int16_t)(i % 300u),
                                  (int16_t)-(int32_t)(i % 150u), 10,
                                  (uint16_t)(i * 131u), (uint16_t)(i * 17u),
                                  (uint16_t)(i * 7u), 100u,
                                  (uint8_t)(i % 4u), (uint32_t)(i & 0x0Fu));
        }
        for (size_t i = 0u; i < 200u; ++i) {
            target[i] = base[i];
            target[i].pos_mm[0] += 350 + (int32_t)(i % 20u);
            target[i].pos_mm[1] -= 125;
            target[i].pos_mm[2] += 40;
            target[i].vel_mms[0] += 5;
            target[i].yaw_u16 = (uint16_t)(target[i].yaw_u16 + 64u);
            target[i].hp = (uint16_t)(target[i].hp - (i % 7u));
        }

        size_t rec_n = 0u, full_pkts = 0u, full_bytes = 0u;
        ASSERT_EQ(apply_multi_packet_split(NULL, 0u, target, 200u,
                                           ZNETPLAY_DEFAULT_MTU, reconstructed,
                                           256u, &rec_n, &full_pkts,
                                           &full_bytes),
                  0);
        ASSERT(full_pkts >= 6u);
        ASSERT(snapshots_equal(reconstructed, rec_n, target, 200u));

        size_t delta_pkts = 0u, delta_bytes = 0u;
        ASSERT_EQ(apply_multi_packet_split(base, 220u, target, 200u,
                                           ZNETPLAY_DEFAULT_MTU, reconstructed,
                                           256u, &rec_n, &delta_pkts,
                                           &delta_bytes),
                  0);
        ASSERT(delta_pkts >= 4u);
        ASSERT(delta_bytes < full_bytes);
        ASSERT(snapshots_equal(reconstructed, rec_n, target, 200u));
        printf("    [metric] 200-entity full=%zu B (%zu pkts) delta=%zu B (%zu pkts)\n",
               full_bytes, full_pkts, delta_bytes, delta_pkts);

        uint8_t tiny[24];
        struct znetplay_delta_encode_result enc;
        ASSERT_EQ(znetplay_delta_encode(NULL, 0u, target, 200u, 0u, 1u, 0u,
                                        tiny, sizeof(tiny), &enc),
                  ZNETPLAY_ERR_MTU);
        PASS();
    } _test_next:;
    return failures;
}

/* ── 256-entity continuation, faults, and population matrix ──────────── */

enum {
    k_ws = 320,
    k_pkts = 40,
    k_tie = 513,
    k_flag_at = 4, /* 3-byte magic, version, then packet flags */
    k_budget_keep = 28
};

static_assert(k_budget_keep == 28, "1200-byte budget keeps 28 records");
static_assert((ZNETPLAY_DEFAULT_MTU - ZNETPLAY_HEADER_BYTES) /
                      ZNETPLAY_MAX_RECORD_BYTES ==
                  28u,
              "default MTU keeps 28 worst-case records");

static const uint64_t k_fnv_basis = UINT64_C(0xCBF29CE484222325);
static const uint64_t k_fnv_prime = UINT64_C(0x100000001B3);

static struct znetplay_entity_state ws_a[k_ws];
static struct znetplay_entity_state ws_b[k_ws];
static struct znetplay_entity_state ws_c[k_ws];
static struct znetplay_entity_state ws_pub[k_ws];
static struct znetplay_entity_state ws_kept[k_tie];
static struct znetplay_interest_item ws_items[k_tie];
static uint8_t ws_pkts[k_pkts][ZNETPLAY_DEFAULT_MTU];
static size_t ws_pkt_len[k_pkts];
static bool ws_more[k_pkts];
static size_t ws_pkt_count;
static enum znetplay_status ws_last_decode;

enum { k_wire_ord_bytes = 2 };

struct pop_digest {
    uint64_t fnv;
    unsigned char sha[SHA3_256_OUTPUT_SIZE];
    struct sha3_256_ctx sha_ctx;
};

static void fill_squad(struct znetplay_entity_state *dst, size_t n)
{
    for (size_t i = 0u; i < n; ++i) {
        dst[i] = make_entity((uint32_t)(i + 1u), (int32_t)(i * 1000),
                             (int32_t)(i * -500), (int32_t)(i * 250), 0, 0, 0,
                             0u, 0u, 0u, 100u, 1u, 0u);
    }
}

static void move_one(struct znetplay_entity_state *e, size_t i)
{
    e->pos_mm[0] += 350 + (int32_t)(i % 20u);
    e->pos_mm[1] -= 125;
    e->pos_mm[2] += 40;
    e->vel_mms[0] += 5;
    e->yaw_u16 = (uint16_t)(e->yaw_u16 + 64u);
    e->hp = (uint16_t)(e->hp - (uint16_t)(i % 7u));
}

static void move_squad(const struct znetplay_entity_state *src,
                       struct znetplay_entity_state *dst, size_t n)
{
    for (size_t i = 0u; i < n; ++i) {
        dst[i] = src[i];
        move_one(&dst[i], i);
    }
}

static void teleport_pose(struct znetplay_entity_state *e)
{
    e->pos_mm[0] += 50000;
    e->pos_mm[1] -= 9000;
    e->vel_mms[0] = 80;
    e->hp = 7u;
}

static int id_is_drop(uint32_t id)
{
    return (id % 8u) == 0u;
}

static void write_kept(const struct znetplay_entity_state *src, size_t n,
                       struct znetplay_entity_state *dst, size_t *w, int *saw)
{
    for (size_t i = 0u; i < n; ++i) {
        if (!id_is_drop(src[i].entity_id)) {
            dst[*w] = src[i];
            *w += 1u;
            continue;
        }
        if (*saw != 0) continue;
        dst[*w] = src[i];
        teleport_pose(&dst[*w]);
        *w += 1u;
        *saw = 1;
    }
}

static void write_spawns(const struct znetplay_entity_state *src, size_t n,
                         struct znetplay_entity_state *dst, size_t *w)
{
    for (size_t i = 0u; i < n; ++i) {
        if (!id_is_drop(src[i].entity_id)) continue;
        dst[*w] = src[i];
        dst[*w].entity_id = 100000u + src[i].entity_id;
        teleport_pose(&dst[*w]);
        *w += 1u;
    }
}

static size_t churn_squad(const struct znetplay_entity_state *src, size_t n,
                          struct znetplay_entity_state *dst)
{
    size_t w = 0u;
    int saw = 0;
    write_kept(src, n, dst, &w, &saw);
    write_spawns(src, n, dst, &w);
    return w;
}

static int churn_count_ok(size_t n, size_t got)
{
    size_t expect = n;
    if ((n / 8u) > 0u) expect = n + 1u;
    if (got != expect) return -1;
    return 0;
}

static int squad_sorted(const struct znetplay_entity_state *e, size_t n)
{
    if (n == 0u) return 0;
    for (size_t i = 1u; i < n; ++i) {
        if (e[i].entity_id <= e[i - 1u].entity_id) return -1;
    }
    return 0;
}

static void digest_init(struct pop_digest *d)
{
    d->fnv = k_fnv_basis;
    sha3_256_init(&d->sha_ctx);
}

static void digest_byte(struct pop_digest *d, unsigned char b)
{
    d->fnv ^= (uint64_t)b;
    d->fnv *= k_fnv_prime;
}

static void digest_bytes(struct pop_digest *d, const void *p, size_t n)
{
    const unsigned char *b = p;
    for (size_t i = 0u; i < n; ++i) digest_byte(d, b[i]);
    sha3_256_write(&d->sha_ctx, b, n);
}

static void digest_u32(struct pop_digest *d, uint32_t v)
{
    unsigned char b[4];
    b[0] = (unsigned char)v;
    b[1] = (unsigned char)(v >> 8);
    b[2] = (unsigned char)(v >> 16);
    b[3] = (unsigned char)(v >> 24);
    digest_bytes(d, b, 4u);
}

static void digest_finish(struct pop_digest *d)
{
    sha3_256_finalize(&d->sha_ctx, d->sha);
}

static int digests_match(const struct pop_digest *a, const struct pop_digest *b)
{
    if (a->fnv != b->fnv) return -1;
    if (memcmp(a->sha, b->sha, sizeof(a->sha)) != 0) return -2;
    return 0;
}

static int flag_matches(size_t idx, size_t cursor)
{
    uint8_t flags = ws_pkts[idx][k_wire_ord_bytes + k_flag_at];
    int cont = (flags & ZNETPLAY_PKT_CONTINUATION) != 0u;
    int more = (flags & ZNETPLAY_PKT_MORE) != 0u;
    if (cont != (cursor > 0u)) return -1;
    if (more != (int)ws_more[idx]) return -2;
    return 0;
}

static int capture_delta(const struct znetplay_entity_state *base, size_t base_n,
                         const struct znetplay_entity_state *target,
                         size_t target_n)
{
    size_t cursor = 0u;
    ws_pkt_count = 0u;
    for (;;) {
        struct znetplay_delta_encode_result enc;
        enum znetplay_status rc;
        if (ws_pkt_count >= (size_t)k_pkts) return -1;
        ws_pkts[ws_pkt_count][0] = (uint8_t)(ws_pkt_count & 0xFFu);
        ws_pkts[ws_pkt_count][1] = (uint8_t)((ws_pkt_count >> 8u) & 0xFFu);
        rc = znetplay_delta_encode(base, base_n, target, target_n, 10u, 11u,
                                   cursor, ws_pkts[ws_pkt_count] + k_wire_ord_bytes,
                                   ZNETPLAY_DEFAULT_MTU - k_wire_ord_bytes, &enc);
        if (rc != ZNETPLAY_OK) return -2;
        if (enc.bytes_written < ZNETPLAY_HEADER_BYTES) return -3;
        if (enc.bytes_written + (size_t)k_wire_ord_bytes > ZNETPLAY_DEFAULT_MTU)
            return -3;
        ws_pkt_len[ws_pkt_count] = enc.bytes_written + (size_t)k_wire_ord_bytes;
        ws_more[ws_pkt_count] = enc.more;
        if (flag_matches(ws_pkt_count, cursor) != 0) return -5;
        ws_pkt_count++;
        if (!enc.more) return 0;
        if (enc.next_index <= cursor) return -4;
        cursor = enc.next_index;
    }
}

static int capture_shape(void)
{
    if (ws_pkt_count == 0u) return -1;
    for (size_t i = 0u; i < ws_pkt_count; ++i) {
        bool last = (i + 1u == ws_pkt_count);
        if (ws_pkt_len[i] > ZNETPLAY_DEFAULT_MTU) return -2;
        if (ws_more[i] == last) return -3;
    }
    return 0;
}

static int packets_bounded(void)
{
    if (ws_pkt_count < 3u) return -1;
    return capture_shape();
}

static size_t packet_len_for(size_t idx, size_t trim)
{
    size_t len = ws_pkt_len[idx];
    if (trim == 0u) return len;
    if (idx + 1u != ws_pkt_count) return len;
    if (trim >= len) return 0u;
    return len - trim;
}

/* Reject a fragment the receiver cannot admit using wire bytes alone:
 * the 2-byte wire ordinal catches drop/swap/duplicate, the header flags/cursor
 * catch continuation breaks, and truncation fails in znetplay_delta_decode. */
static int header_chain_break(size_t expected_ord, uint16_t wire_ord,
                              size_t cursor,
                              const struct znetplay_delta_header *hdr)
{
    int cont = (hdr->pkt_flags & ZNETPLAY_PKT_CONTINUATION) != 0u;
    if (cont != (cursor > 0u)) return -15;
    if (hdr->more) {
        if (hdr->next_index <= cursor) return -12;
    } else if (hdr->next_index != 0u) {
        return -18;
    }
    if ((size_t)wire_ord != expected_ord) return -14;
    return 0;
}

static int apply_one(struct znetplay_entity_state *cur, size_t cur_n,
                     struct znetplay_entity_state *nxt, size_t *nxt_n,
                     size_t idx, size_t expected_ord, size_t trim,
                     size_t *cursor, bool *saw_terminal)
{
    struct znetplay_delta_header hdr;
    size_t len;
    uint16_t wire_ord;
    enum znetplay_status rc;
    int chain;
    if (idx >= ws_pkt_count) return -9;
    if (*saw_terminal) return -10;
    len = packet_len_for(idx, trim);
    if (len < (size_t)k_wire_ord_bytes) {
        ws_last_decode = ZNETPLAY_ERR_WIRE;
        return -11;
    }
    wire_ord = (uint16_t)((uint16_t)ws_pkts[idx][0] |
                          ((uint16_t)ws_pkts[idx][1] << 8u));
    rc = znetplay_delta_decode(cur_n ? cur : NULL, cur_n,
                               ws_pkts[idx] + k_wire_ord_bytes,
                               len - (size_t)k_wire_ord_bytes, nxt,
                               (size_t)k_ws, nxt_n, &hdr);
    ws_last_decode = rc;
    if (rc != ZNETPLAY_OK) return -11;
    chain = header_chain_break(expected_ord, wire_ord, *cursor, &hdr);
    if (chain != 0) return chain;
    if (!hdr.more) {
        *saw_terminal = true;
        return 0;
    }
    *cursor = hdr.next_index;
    return 0;
}

static int apply_sequence(const struct znetplay_entity_state *base, size_t base_n,
                          const size_t *order, size_t order_n, size_t trim,
                          struct znetplay_entity_state *out, size_t *out_n)
{
    static struct znetplay_entity_state ping[k_ws];
    static struct znetplay_entity_state pong[k_ws];
    struct znetplay_entity_state *cur = ping;
    struct znetplay_entity_state *nxt = pong;
    size_t cur_n = base_n;
    size_t cursor = 0u;
    bool saw_terminal = false;
    if (base_n > (size_t)k_ws) return -1;
    if (order_n == 0u) return -1;
    if (base_n > 0u) memcpy(ping, base, base_n * sizeof(*base));
    for (size_t i = 0u; i < order_n; ++i) {
        size_t nxt_n = 0u;
        struct znetplay_entity_state *tmp;
        int rc = apply_one(cur, cur_n, nxt, &nxt_n, order[i], i, trim, &cursor,
                           &saw_terminal);
        if (rc != 0) return rc;
        tmp = cur;
        cur = nxt;
        nxt = tmp;
        cur_n = nxt_n;
    }
    if (!saw_terminal) return -13;
    if (cur_n > 0u) memcpy(out, cur, cur_n * sizeof(*cur));
    *out_n = cur_n;
    return 0;
}

/* Publish only after the presented chain is complete and matches target. */
static int publish_exact(const struct znetplay_entity_state *base, size_t base_n,
                         const size_t *order, size_t order_n, size_t trim,
                         const struct znetplay_entity_state *target,
                         size_t target_n, struct znetplay_entity_state *published,
                         size_t *published_n)
{
    static struct znetplay_entity_state got[k_ws];
    size_t got_n = 0u;
    int rc = apply_sequence(base, base_n, order, order_n, trim, got, &got_n);
    if (rc != 0) return rc;
    if (!snapshots_equal(got, got_n, target, target_n)) return -20;
    if (got_n > 0u) memcpy(published, got, got_n * sizeof(*got));
    *published_n = got_n;
    return 0;
}

static size_t fault_identity(size_t *order)
{
    for (size_t i = 0u; i < ws_pkt_count; ++i) order[i] = i;
    return ws_pkt_count;
}

static size_t fault_drop(size_t *order)
{
    size_t mid = ws_pkt_count / 2u;
    size_t n = 0u;
    for (size_t i = 0u; i < ws_pkt_count; ++i) {
        if (i == mid) continue;
        order[n++] = i;
    }
    return n;
}

static size_t fault_swap(size_t *order)
{
    size_t n = fault_identity(order);
    size_t tmp;
    if (n < 2u) return 0u;
    tmp = order[0];
    order[0] = order[1];
    order[1] = tmp;
    return n;
}

static size_t fault_dup(size_t *order)
{
    size_t mid = ws_pkt_count / 2u;
    size_t n = 0u;
    for (size_t i = 0u; i < ws_pkt_count; ++i) {
        order[n++] = i;
        if (i == mid) order[n++] = i;
    }
    return n;
}

static int entity_same(const struct znetplay_entity_state *a,
                       const struct znetplay_entity_state *b)
{
    if (a->entity_id != b->entity_id || a->flags != b->flags) return 0;
    for (size_t i = 0u; i < 3u; ++i) {
        if (a->pos_mm[i] != b->pos_mm[i]) return 0;
        if (a->vel_mms[i] != b->vel_mms[i]) return 0;
    }
    if (a->yaw_u16 != b->yaw_u16 || a->pitch_u16 != b->pitch_u16) return 0;
    if (a->roll_u16 != b->roll_u16 || a->hp != b->hp) return 0;
    if (a->team != b->team) return 0;
    return 1;
}

static int entities_same(const struct znetplay_entity_state *a,
                         const struct znetplay_entity_state *b, size_t n)
{
    for (size_t i = 0u; i < n; ++i) {
        if (!entity_same(&a[i], &b[i])) return 0;
    }
    return 1;
}

/* Protocol refusal only. A chain that decodes and then mismatches the
 * known target is not a refusal. */
static int refuse_closed(const struct znetplay_entity_state *base, size_t base_n,
                         const size_t *order, size_t order_n, size_t trim)
{
    static struct znetplay_entity_state scratch[k_ws];
    size_t got_n = 0u;
    int rc;
    if (base_n > (size_t)k_ws) return -1;
    if (base_n > 0u) memcpy(ws_pub, base, base_n * sizeof(*base));
    rc = apply_sequence(base, base_n, order, order_n, trim, scratch, &got_n);
    if (rc == 0) return -2;
    if (!entities_same(ws_pub, base, base_n)) return -4;
    return rc;
}

static int refuse_faults(const struct znetplay_entity_state *base, size_t base_n)
{
    size_t order[k_pkts + 1u];
    size_t n = fault_drop(order);
    if (refuse_closed(base, base_n, order, n, 0u) != -14) return -1;
    n = fault_swap(order);
    if (refuse_closed(base, base_n, order, n, 0u) != -15) return -2;
    n = fault_dup(order);
    if (refuse_closed(base, base_n, order, n, 0u) != -12) return -3;
    n = fault_identity(order);
    if (refuse_closed(base, base_n, order, n, 1u) != -11) return -4;
    if (ws_last_decode != ZNETPLAY_ERR_WIRE) return -5;
    return 0;
}

static int unchanged_is_header(size_t n)
{
    struct znetplay_delta_encode_result enc;
    uint8_t pkt[64];
    enum znetplay_status rc =
        znetplay_delta_encode(ws_a, n, ws_a, n, 1u, 2u, 0u, pkt, sizeof(pkt),
                              &enc);
    if (rc != ZNETPLAY_OK) return -1;
    if (enc.bytes_written != ZNETPLAY_HEADER_BYTES) return -2;
    if (enc.more) return -3;
    if (enc.update_count != 0u) return -4;
    if (enc.despawn_count != 0u) return -5;
    return 0;
}

static void fill_over_cap(struct znetplay_entity_state *dst, size_t n)
{
    for (size_t i = 0u; i < n; ++i) {
        dst[i] = make_entity((uint32_t)(i + 1u), 0, 0, 0, 0, 0, 0, 0u, 0u, 0u,
                             1u, 1u, 0u);
    }
}

static int order_capacity_refusals(void)
{
    static struct znetplay_entity_state
        over_cap[ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT + 1u];
    struct znetplay_entity_state swapped;
    struct znetplay_delta_encode_result enc;
    uint8_t pkt[64];
    enum znetplay_status rc;
    fill_squad(ws_c, 256u);
    swapped = ws_c[0];
    ws_c[0] = ws_c[255];
    ws_c[255] = swapped;
    rc = znetplay_delta_encode(NULL, 0u, ws_c, 256u, 0u, 1u, 0u, pkt, sizeof(pkt),
                               &enc);
    if (rc != ZNETPLAY_ERR_ORDER) return -1;
    fill_squad(ws_c, 256u);
    ws_c[3].entity_id = ws_c[2].entity_id;
    rc = znetplay_delta_encode(NULL, 0u, ws_c, 256u, 0u, 1u, 0u, pkt, sizeof(pkt),
                               &enc);
    if (rc != ZNETPLAY_ERR_ORDER) return -2;
    fill_over_cap(over_cap, ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT + 1u);
    rc = znetplay_delta_encode(NULL, 0u, over_cap,
                               ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT + 1u, 0u, 1u,
                               0u, pkt, sizeof(pkt), &enc);
    if (rc != ZNETPLAY_ERR_CAPACITY) return -3;
    return 0;
}

static int accept_identity(const struct znetplay_entity_state *base,
                           size_t base_n,
                           const struct znetplay_entity_state *target,
                           size_t target_n)
{
    size_t order[k_pkts];
    size_t n = fault_identity(order);
    size_t pub_n = 0u;
    int rc = publish_exact(base, base_n, order, n, 0u, target, target_n, ws_pub,
                           &pub_n);
    if (rc != 0) return rc;
    if (pub_n != target_n) return -30;
    return 0;
}

static int run_256_suite(void)
{
    int rc;
    fill_squad(ws_a, 256u);
    move_squad(ws_a, ws_b, 256u);
    rc = capture_delta(ws_a, 256u, ws_b, 256u);
    if (rc != 0) return rc;
    rc = packets_bounded();
    if (rc != 0) return rc;
    rc = accept_identity(ws_a, 256u, ws_b, 256u);
    if (rc != 0) return rc;
    rc = refuse_faults(ws_a, 256u);
    if (rc != 0) return rc;
    rc = unchanged_is_header(256u);
    if (rc != 0) return rc;
    return order_capacity_refusals();
}

static int test_delta_256_continuation(void)
{
    int failures = 0;
    TEST("znetplay: 256-entity continuations reassemble; faults stay unpublished") {
        ASSERT_EQ(run_256_suite(), 0);
        printf("    [metric] 256-entity delta packets=%zu\n", ws_pkt_count);
        PASS();
    } _test_next:;
    return failures;
}

static void digest_captured(struct pop_digest *d, uint8_t tag)
{
    digest_bytes(d, &tag, 1u);
    digest_u32(d, (uint32_t)ws_pkt_count);
    for (size_t i = 0u; i < ws_pkt_count; ++i) {
        digest_u32(d, (uint32_t)ws_pkt_len[i]);
        digest_bytes(d, ws_pkts[i], ws_pkt_len[i]);
    }
}

static int roundtrip_scenario(const struct znetplay_entity_state *base,
                              size_t base_n,
                              const struct znetplay_entity_state *target,
                              size_t target_n, struct pop_digest *d, uint8_t tag)
{
    size_t order[k_pkts];
    size_t n;
    size_t pub_n = 0u;
    int rc = capture_delta(base, base_n, target, target_n);
    if (rc != 0) return rc;
    rc = capture_shape();
    if (rc != 0) return rc;
    n = fault_identity(order);
    rc = publish_exact(base, base_n, order, n, 0u, target, target_n, ws_pub,
                       &pub_n);
    if (rc != 0) return rc;
    digest_captured(d, tag);
    return 0;
}

static void fill_nearest(size_t n)
{
    for (size_t i = 0u; i < n; ++i) {
        uint32_t id = (uint32_t)(i + 1u);
        ws_items[i].state = make_entity(id, (int32_t)(id * 1000u), 0, 0, 0, 0,
                                        0, 0u, 0u, 0u, 100u, 1u, 0u);
        ws_items[i].priority = 1u;
        ws_items[i].pad = 0u;
    }
}

static int kept_ids_are(size_t n)
{
    for (size_t i = 0u; i < n; ++i) {
        if (ws_kept[i].entity_id != (uint32_t)(i + 1u)) return -1;
    }
    return 0;
}

static void digest_kept(struct pop_digest *d, uint8_t tag, uint32_t a,
                        uint32_t b, size_t n)
{
    digest_bytes(d, &tag, 1u);
    digest_u32(d, a);
    digest_u32(d, b);
    digest_u32(d, (uint32_t)n);
    for (size_t i = 0u; i < n; ++i) digest_u32(d, ws_kept[i].entity_id);
}

static int interest_keep(size_t n, size_t budget, size_t expect,
                         struct pop_digest *d)
{
    struct znetplay_interest_config cfg;
    size_t got = 0u;
    enum znetplay_status rc;
    memset(&cfg, 0, sizeof(cfg));
    cfg.mtu_budget_bytes = budget;
    fill_nearest(n);
    rc = znetplay_filter_interest(ws_items, n, &cfg, ws_kept, n, &got);
    if (rc != ZNETPLAY_OK) return -1;
    if (got != expect) return -2;
    if (kept_ids_are(got) != 0) return -3;
    digest_kept(d, (uint8_t)'I', (uint32_t)n, (uint32_t)budget, got);
    return 0;
}

static void fill_tie(void)
{
    for (size_t i = 0u; i < (size_t)k_tie; ++i) {
        uint32_t id = (uint32_t)((size_t)k_tie - i);
        ws_items[i].state =
            make_entity(id, 10, 10, 10, 0, 0, 0, 0u, 0u, 0u, 1u, 1u, 0u);
        ws_items[i].priority = 4u;
        ws_items[i].pad = 0u;
    }
}

static int tie_keep(size_t max_keep, struct pop_digest *d)
{
    struct znetplay_interest_config cfg;
    size_t got = 0u;
    enum znetplay_status rc;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_entities = max_keep;
    rc = znetplay_filter_interest(ws_items, (size_t)k_tie, &cfg, ws_kept,
                                 (size_t)k_tie, &got);
    if (rc != ZNETPLAY_OK) return -1;
    if (got != max_keep) return -2;
    if (kept_ids_are(got) != 0) return -3;
    digest_kept(d, (uint8_t)'T', (uint32_t)max_keep, 0u, got);
    return 0;
}

static int tie_slot_intact(const struct znetplay_entity_state *saved)
{
    if (!entity_same(&ws_kept[0], &saved[0])) return -1;
    if (!entity_same(&ws_kept[k_tie - 1], &saved[1])) return -2;
    return 0;
}

static int tie_overflow(void)
{
    struct znetplay_interest_config cfg;
    struct znetplay_entity_state saved[2];
    size_t got = 99u;
    enum znetplay_status rc;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_entities = (size_t)k_tie;
    memset(ws_kept, 0x5A, sizeof(ws_kept));
    saved[0] = ws_kept[0];
    saved[1] = ws_kept[k_tie - 1];
    rc = znetplay_filter_interest(ws_items, (size_t)k_tie, &cfg, ws_kept,
                                 (size_t)k_tie, &got);
    if (rc != ZNETPLAY_ERR_CAPACITY) return -1;
    if (got != 99u) return -2;
    return tie_slot_intact(saved);
}

static int population_one(size_t n, struct pop_digest *d)
{
    size_t churn_n;
    size_t keep_mtu = (size_t)k_budget_keep;
    fill_squad(ws_a, n);
    if (roundtrip_scenario(NULL, 0u, ws_a, n, d, (uint8_t)'F') != 0) return -1;
    move_squad(ws_a, ws_b, n);
    if (roundtrip_scenario(ws_a, n, ws_b, n, d, (uint8_t)'M') != 0) return -2;
    churn_n = churn_squad(ws_a, n, ws_b);
    if (churn_count_ok(n, churn_n) != 0) return -3;
    if (squad_sorted(ws_b, churn_n) != 0) return -4;
    if (roundtrip_scenario(ws_a, n, ws_b, churn_n, d, (uint8_t)'C') != 0)
        return -5;
    if (interest_keep(n, 0u, n, d) != 0) return -6;
    if (n < keep_mtu) keep_mtu = n;
    if (interest_keep(n, ZNETPLAY_DEFAULT_MTU, keep_mtu, d) != 0) return -7;
    return 0;
}

static int population_matrix(struct pop_digest *d)
{
    static const size_t ns[] = {2u, 8u, 32u, 64u, 128u, 256u};
    digest_init(d);
    for (size_t i = 0u; i < sizeof(ns) / sizeof(ns[0]); ++i) {
        if (population_one(ns[i], d) != 0) return -1;
    }
    fill_tie();
    if (tie_keep(256u, d) != 0) return -2;
    if (tie_keep(512u, d) != 0) return -3;
    if (tie_overflow() != 0) return -4;
    digest_finish(d);
    if (d->fnv == k_fnv_basis) return -5;
    return 0;
}

static int test_delta_population_matrix(void)
{
    int failures = 0;
    TEST("znetplay: populations 2/8/32/64/128/256 replay to the same digest") {
        struct pop_digest a;
        struct pop_digest b;
        ASSERT_EQ(population_matrix(&a), 0);
        ASSERT_EQ(population_matrix(&b), 0);
        ASSERT_EQ(digests_match(&a, &b), 0);
        PASS();
    } _test_next:;
    return failures;
}

struct oracle_rank {
    size_t index;
    uint64_t distance_lo;
    unsigned distance_hi;
};

static struct oracle_rank oracle_distance(size_t index, const int32_t viewer[3])
{
    struct oracle_rank rank = {.index = index};
    for (size_t axis = 0u; axis < 3u; ++axis) {
        int64_t delta = (int64_t)ws_items[index].state.pos_mm[axis] - viewer[axis];
        uint64_t square = (uint64_t)delta * (uint64_t)delta;
        rank.distance_hi += square > UINT64_MAX - rank.distance_lo;
        rank.distance_lo += square;
    }
    return rank;
}

static bool oracle_better(struct oracle_rank a, struct oracle_rank b)
{
    const struct znetplay_interest_item *lhs = &ws_items[a.index];
    const struct znetplay_interest_item *rhs = &ws_items[b.index];
    if (lhs->priority != rhs->priority) return lhs->priority > rhs->priority;
    if (a.distance_hi != b.distance_hi) return a.distance_hi < b.distance_hi;
    if (a.distance_lo != b.distance_lo) return a.distance_lo < b.distance_lo;
    return lhs->state.entity_id < rhs->state.entity_id;
}

static size_t oracle_select(struct oracle_rank *top, size_t n, size_t k,
                            const struct znetplay_interest_config *cfg)
{
    size_t kept = 0u;
    if (k == 0u) return 0u;
    for (size_t i = 0u; i < n; ++i) {
        struct oracle_rank rank = oracle_distance(i, cfg->viewer_pos_mm);
        if (cfg->max_dist_sq_mm2 > 0u &&
            (rank.distance_hi > 0u || rank.distance_lo > cfg->max_dist_sq_mm2))
            continue;
        if (kept == k && !oracle_better(rank, top[k - 1u])) continue;
        size_t pos = kept < k ? kept++ : k - 1u;
        while (pos > 0u && oracle_better(rank, top[pos - 1u])) {
            top[pos] = top[pos - 1u];
            --pos;
        }
        top[pos] = rank;
    }
    return kept;
}

static void oracle_sort_ids(struct oracle_rank *top, size_t kept)
{
    for (size_t i = 1u; i < kept; ++i) {
        struct oracle_rank rank = top[i];
        uint32_t id = ws_items[rank.index].state.entity_id;
        size_t pos = i;
        while (pos > 0u && ws_items[top[pos - 1u].index].state.entity_id > id) {
            top[pos] = top[pos - 1u];
            --pos;
        }
        top[pos] = rank;
    }
}

static void fill_oracle_items(size_t n, uint32_t seed, unsigned pattern)
{
    for (size_t i = 0u; i < n; ++i) {
        seed = seed * UINT32_C(1664525) + UINT32_C(1013904223);
        uint32_t id = (seed >> 16u) % 511u;
        int32_t pos = (int32_t)(seed >> 20u) - 2048;
        uint16_t priority = (uint16_t)seed;
        if (pattern == 1u) {
            id %= 7u;
            pos %= 3;
            priority %= 3u;
        } else if (pattern == 2u) {
            pos = (seed & 256u) != 0u ? INT32_MAX : INT32_MIN;
            priority %= 3u;
        } else if (pattern == 3u) {
            id = 0u;
            pos = 0;
            priority = 0u;
        }
        ws_items[i].state = make_entity(id, pos, pos, pos, 0, 0, 0, 0u, 0u,
                                        0u, 100u, 1u, (uint32_t)i);
        ws_items[i].state.pad = 0xA5u;
        ws_items[i].priority = priority;
    }
}

static bool matches_interest_oracle(size_t n, size_t k, unsigned pattern,
                                    bool by_id)
{
    static struct oracle_rank top[ZNETPLAY_INTEREST_MAX_KEEP];
    struct znetplay_interest_config cfg = {
        .max_entities = k,
        .sort_by_entity_id = by_id,
    };
    if (pattern == 2u) {
        for (size_t axis = 0u; axis < 3u; ++axis)
            cfg.viewer_pos_mm[axis] = INT32_MIN;
    }
    if (pattern == 4u) cfg.max_dist_sq_mm2 = 256u * 256u;
    size_t kept = oracle_select(top, n, k, &cfg);
    if (by_id) oracle_sort_ids(top, kept);
    size_t got = k_tie;
    if (znetplay_filter_interest(ws_items, n, &cfg, ws_kept, k, &got) !=
        ZNETPLAY_OK || got != kept)
        return false;
    for (size_t i = 0u; i < got; ++i) {
        if (!entity_same(&ws_kept[i], &ws_items[top[i].index].state) ||
            ws_kept[i].pad != 0u)
            return false;
    }
    return true;
}

static int test_interest_oracle(void)
{
    static const size_t limits[] = {0u, 1u, 22u, 64u, 256u, 512u};
    static const size_t counts[] = {0u, 256u, 513u};
    int failures = 0;
    TEST("znetplay: interest matches stable insertion oracle in both orders") {
        for (size_t c = 0u; c < sizeof(counts) / sizeof(counts[0]); ++c) {
            for (uint32_t seed = 1u; seed <= 8u; ++seed) {
                for (unsigned pattern = 0u; pattern < 5u; ++pattern) {
                    fill_oracle_items(counts[c], seed, pattern);
                    for (size_t k = 0u; k < sizeof(limits) / sizeof(limits[0]); ++k) {
                        ASSERT(matches_interest_oracle(counts[c], limits[k],
                                                            pattern, false));
                        ASSERT(matches_interest_oracle(counts[c], limits[k],
                                                            pattern, true));
                    }
                }
            }
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_delta_dense_spawn_records(void)
{
    enum { spawn_bytes = 5, mtu_spawns = (ZNETPLAY_DEFAULT_MTU -
                                          ZNETPLAY_HEADER_BYTES) / spawn_bytes };
    static uint8_t pkt[ZNETPLAY_HEADER_BYTES + spawn_bytes *
                       ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT + 4u] = {
        'Z', 'N', 'P', ZNETPLAY_WIRE_VERSION, ZNETPLAY_PKT_FULL,
    };
    static struct znetplay_entity_state out[ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT];
    size_t got = 0u;
    int failures = 0;
    TEST("znetplay: minimum-size spawns at the MTU and full snapshot bound") {
        zcl_write_u16_le(pkt + 20u, 0u);
        for (uint32_t i = 0u; i < ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT; ++i) {
            uint8_t *record = pkt + ZNETPLAY_HEADER_BYTES + spawn_bytes * i;
            zcl_write_u32_le(record, i);
            record[4] = ZNETPLAY_REC_SPAWN;
        }
        zcl_write_u16_le(pkt + 18u, mtu_spawns);
        ASSERT_EQ(znetplay_delta_decode(NULL, 0u, pkt, ZNETPLAY_HEADER_BYTES +
                                        spawn_bytes * mtu_spawns, out,
                                        ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT,
                                        &got, NULL), ZNETPLAY_OK);
        ASSERT_EQ(got, mtu_spawns);
        zcl_write_u16_le(pkt + 18u, ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT);
        ASSERT_EQ(znetplay_delta_decode(NULL, 0u, pkt, sizeof(pkt) - 4u, out,
                                        ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT,
                                        &got, NULL), ZNETPLAY_OK);
        ASSERT_EQ(got, ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT);
        zcl_write_u16_le(pkt + 20u, 1u);
        zcl_write_u32_le(pkt + sizeof(pkt) - 4u, ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT - 1u);
        ASSERT_EQ(znetplay_delta_decode(NULL, 0u, pkt, sizeof(pkt), out,
                                        ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT,
                                        &got, NULL), ZNETPLAY_ERR_ORDER);
        PASS();
    } _test_next:;
    return failures;
}

static int test_delta_sparse_update_despawn(void)
{
    enum { n = 256 };
    struct znetplay_delta_encode_result enc;
    uint8_t pkt[64];
    size_t got = 0u;
    int failures = 0;
    TEST("znetplay: despawn compaction preserves sparse update membership") {
        fill_over_cap(ws_a, n);
        memcpy(ws_b, ws_a + 1u, (n - 1u) * sizeof(ws_b[0]));
        ws_b[n - 2u].team = 2u;
        ASSERT_EQ(znetplay_delta_encode(ws_a, n, ws_b, n - 1u, 1u, 2u, 0u,
                                        pkt, sizeof(pkt), &enc), ZNETPLAY_OK);
        ASSERT_EQ(enc.update_count, 1u);
        ASSERT_EQ(enc.despawn_count, 1u);
        ASSERT_EQ(znetplay_delta_decode(ws_a, n, pkt, enc.bytes_written, ws_c,
                                        n, &got, NULL), ZNETPLAY_OK);
        ASSERT_EQ(got, n - 1u);
        ASSERT(entities_same(ws_b, ws_c, got));

        zcl_write_u16_le(pkt + 20u, 3u);
        zcl_write_u32_le(pkt + enc.bytes_written, 128u);
        zcl_write_u32_le(pkt + enc.bytes_written + 4u, n);
        ASSERT_EQ(znetplay_delta_decode(ws_a, n, pkt, enc.bytes_written + 8u,
                                        ws_c, n, &got, NULL), ZNETPLAY_ERR_ORDER);
        ASSERT_EQ(got, n - 1u);
        PASS();
    } _test_next:;
    return failures;
}

int test_znetplay_deltas(void);
int test_znetplay_deltas(void)
{
    return test_delta_roundtrip() + test_delta_skycombat_ratio() +
           test_mtu_continuation_200_entities() + test_delta_256_continuation() +
           test_delta_population_matrix() + test_interest_oracle() +
           test_delta_dense_spawn_records() + test_delta_sparse_update_despawn();
}
