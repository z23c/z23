#include "zrelaymesh/zrelaymesh.h"

#include <stdio.h>
#include <stdlib.h>

static void check(bool ok, int line, const char *expression)
{
    if (ok) return;
    fprintf(stderr, "line %d failed: %s\n", line, expression);
    exit(EXIT_FAILURE);
}

#define CHECK(x) check((x), __LINE__, #x)

/* Sequential cases reinitialize the caller-owned mesh before use. */
static zrm_mesh m;

static zrm_peer peer(unsigned id)
{
    return (zrm_peer){.id = id, .region = 7, .asn = 64000 + id, .rtt_ms = 10,
                      .uptime_pct = 100, .family = 4, .address = {10, (uint8_t)id, 1, 1},
                      .nat = ZRM_SYMMETRIC};
}

static void setup(zrm_mesh *mesh, unsigned n, zrm_nat nat)
{
    CHECK(zrm_init(mesh, 100, 2));
    for (unsigned i = 1; i <= n; ++i) {
        zrm_peer p = peer(i);
        p.nat = nat;
        CHECK(zrm_register(mesh, &p));
    }
}

static void direct(void)
{
    CHECK(zrm_classify(true, false) == ZRM_OPEN);
    CHECK(zrm_classify(false, true) == ZRM_SYMMETRIC);
    setup(&m, 2, zrm_classify(false, false));
    CHECK(m.peers[0].peer.nat == ZRM_CONE);
    uint64_t h = zrm_punch_begin(&m, 1, 2, 15);
    CHECK(h);
    CHECK(!zrm_punch_ack(&m, h, 15));
    CHECK(zrm_punch_step(&m, h, 14).state == ZRM_INVALID);
    zrm_action a = zrm_punch_step(&m, h, 15);
    CHECK(a.state == ZRM_PUNCHING);
    CHECK(a.probe_both);
    CHECK(!zrm_punch_step(&m, h, 16).probe_both);
    CHECK(!zrm_punch_ack(&m, h, 15));
    CHECK(zrm_punch_ack(&m, h, 17));
    CHECK(!zrm_punch_ack(&m, h, 18));
    CHECK(zrm_punch_step(&m, h, 10000).state == ZRM_DIRECT);
    CHECK(!zrm_punch_step(&m, h, 20000).probe_both);
}

static uint64_t fallback(zrm_mesh *mesh, uint32_t b)
{
    uint64_t h = zrm_punch_begin(mesh, 1, b, 0);
    CHECK(h);
    CHECK(zrm_punch_step(mesh, h, 0).probe_both);
    CHECK(!zrm_punch_step(mesh, h, 249).probe_both);
    CHECK(zrm_punch_step(mesh, h, 250).probe_both);
    CHECK(zrm_punch_step(mesh, h, 499).state == ZRM_PUNCHING);
    CHECK(!zrm_relay_admit_bytes(mesh, h, 1, 1, 499));
    zrm_action a = zrm_punch_step(mesh, h, 500);
    CHECK(a.state == ZRM_RELAY);
    CHECK(!a.probe_both);
    return h;
}

static void upgrade(void)
{
    setup(&m, 2, ZRM_SYMMETRIC);
    uint64_t h = fallback(&m, 2);
    CHECK(!zrm_relay_admit_bytes(&m, h, 1, 1, 500));
    CHECK(zrm_contribute(&m, 1, 201));
    CHECK(!zrm_relay_admit_bytes(&m, h, 1, 0, 500));
    CHECK(!zrm_relay_admit_bytes(&m, h, 1, UINT64_MAX, 500));
    CHECK(zrm_relay_admit_bytes(&m, h, 1, 100, 500));
    CHECK(!zrm_relay_admit_bytes(&m, h, 1, 1, 1500));
    CHECK(zrm_contribute(&m, 1, 1));
    CHECK(zrm_relay_admit_bytes(&m, h, 1, 1, 1500));
    CHECK(!zrm_punch_step(&m, h, 5499).probe_both);
    CHECK(zrm_punch_step(&m, h, 5500).probe_both);
    CHECK(zrm_punch_ack(&m, h, 5501));
    CHECK(zrm_punch_step(&m, h, 5501).state == ZRM_DIRECT);
    CHECK(zrm_contribute(&m, 1, 200));
    CHECK(!zrm_relay_admit_bytes(&m, h, 1, 1, 5502));
}

static void shared_budget(void)
{
    setup(&m, 3, ZRM_SYMMETRIC);
    uint64_t h = fallback(&m, 2), other = fallback(&m, 3);
    CHECK(zrm_contribute(&m, 1, UINT64_MAX));
    CHECK(!zrm_contribute(&m, 1, 1));
    CHECK(zrm_contribute(&m, 2, 200));
    CHECK(!zrm_relay_admit_bytes(&m, other, 2, 1, 500));
    CHECK(zrm_relay_admit_bytes(&m, h, 1, 100, 500));
    CHECK(zrm_relay_admit_bytes(&m, h, 2, 100, 500));
    CHECK(!zrm_relay_admit_bytes(&m, other, 1, 1, 509));
    CHECK(zrm_relay_admit_bytes(&m, other, 1, 1, 510));
    CHECK(!zrm_relay_admit_bytes(&m, h, 1, 1, 505));
    CHECK(zrm_relay_admit_bytes(&m, h, 1, 1, 525));
    CHECK(zrm_relay_admit_bytes(&m, h, 1, 1, 530));
    CHECK(!zrm_relay_admit_bytes(&m, h, 1, 101, UINT64_MAX));
    CHECK(zrm_relay_admit_bytes(&m, h, 1, 100, UINT64_MAX));
    CHECK(m.peers[0].credit == UINT64_MAX - 406);
}

static void capacity(void)
{
    setup(&m, ZRM_PEERS, ZRM_OPEN);
    zrm_peer extra = peer(ZRM_PEERS + 1);
    CHECK(!zrm_register(&m, &extra));
    for (unsigned i = 2; i <= ZRM_PEERS; ++i)
        CHECK(zrm_punch_begin(&m, 1, i, 0) == i - 1);
    CHECK(zrm_punch_begin(&m, 2, 3, 0) == ZRM_SESSIONS);
    CHECK(!zrm_punch_begin(&m, 2, 4, 0));
    CHECK(zrm_close(&m, 1));
    CHECK(!zrm_close(&m, 1));
    CHECK(!zrm_punch_begin(&m, 3, 1, 0));
    uint64_t h = zrm_punch_begin(&m, 1, 2, 0);
    CHECK(h > ZRM_SESSIONS);
    for (unsigned i = 0; i < 4; ++i)
        CHECK(zrm_punch_step(&m, h, i * 250).probe_both);
    CHECK(!zrm_punch_ack(&m, 1, 750));
    CHECK(zrm_punch_step(&m, h, 1000).state == ZRM_RELAY);
}

static void relay_256(void)
{
    setup(&m, 256, ZRM_SYMMETRIC);
    zrm_peer extra = peer(257);
    CHECK(!zrm_register(&m, &extra));
    CHECK(m.count == 256);
    CHECK(!zrm_contribute(&m, 257, 2));
    CHECK(!zrm_punch_begin(&m, 256, 257, 0));

    uint32_t ids[256];
    CHECK(zrm_select_diverse_peers(&m, 7, 256, 1, ids) == 256);
    for (uint32_t id = 1; id <= 256; ++id) {
        CHECK(ids[id - 1] == id);
        uint32_t next = id == 256 ? 1 : id + 1;
        CHECK(zrm_punch_begin(&m, id, next, 0) == id);
    }
    CHECK(!zrm_punch_begin(&m, 1, 3, 0));

    const uint64_t now = 2 * ZRM_RETRY_MS;
    for (uint32_t id = 1; id <= 256; ++id) {
        CHECK(zrm_punch_step(&m, id, now).state == ZRM_RELAY);
        CHECK(!zrm_relay_admit_bytes(&m, id, 257, 1, now));
        CHECK(zrm_contribute(&m, id, 2));
        CHECK(zrm_relay_admit_bytes(&m, id, id, 1, now));
    }
}

static void diversity(void)
{
    setup(&m, 0, ZRM_OPEN);
    for (unsigned i = 20; i; --i) {
        zrm_peer p = peer(i);
        p.address[1] = 0;
        p.address[2] = (uint8_t)i;
        CHECK(zrm_register(&m, &p));
    }
    zrm_peer slow = peer(21), fast = peer(22), away = peer(23);
    slow.uptime_pct = 90;
    fast.rtt_ms = 50;
    away.region = 8;
    CHECK(zrm_register(&m, &slow));
    CHECK(zrm_register(&m, &fast));
    CHECK(zrm_register(&m, &away));
    uint32_t ids[64], again[64];
    CHECK(zrm_select_diverse_peers(&m, 7, 64, 1, ids) == 3);
    CHECK(ids[0] == 1);
    CHECK(ids[1] == 22);
    CHECK(ids[2] == 21);
    CHECK(zrm_select_diverse_peers(&m, 7, 64, 1, again) == 3);
    for (size_t i = 0; i < 3; ++i) CHECK(ids[i] == again[i]);
    CHECK(zrm_select_diverse_peers(&m, 7, 2, 2, ids) == 2);
    CHECK(ids[1] == 2);
    CHECK(zrm_select_diverse_peers(&m, 7, 64, 2, ids) == 4);
}

static void ipv6_asn(void)
{
    setup(&m, 1, ZRM_OPEN);
    for (unsigned i = 2; i <= 5; ++i) {
        zrm_peer p = peer(i);
        p.family = 6;
        p.address[1] = 1;
        p.address[3] = i < 4 ? 1 : (uint8_t)i;
        p.address[4] = (uint8_t)i;
        if (i == 4) p.asn = 64001;
        CHECK(zrm_register(&m, &p));
    }
    uint32_t ids[5];
    CHECK(zrm_select_diverse_peers(&m, 7, 5, 1, ids) == 3);
    CHECK(ids[0] == 1);
    CHECK(ids[1] == 2);
    CHECK(ids[2] == 5);
    CHECK(zrm_select_diverse_peers(&m, 7, 5, 2, ids) == 5);
}

static void matching(void)
{
    setup(&m, 1, ZRM_OPEN);
    zrm_peer b = peer(2), c = peer(3), expensive = peer(4);
    b.asn = 64001;
    c.address[1] = 1;
    b.rtt_ms = c.rtt_ms = 11;
    CHECK(zrm_register(&m, &b));
    CHECK(zrm_register(&m, &c));
    uint32_t ids[2];
    CHECK(zrm_select_diverse_peers(&m, 7, 2, 1, ids) == 2);
    CHECK(ids[0] == 2 && ids[1] == 3);
    expensive.rtt_ms = UINT32_MAX;
    CHECK(zrm_register(&m, &expensive));
    CHECK(zrm_select_diverse_peers(&m, 7, 2, 1, ids) == 2);
    CHECK(ids[0] == 2 && ids[1] == 3);
}

static void guards(void)
{
    setup(&m, 1, ZRM_CONE);
    uint32_t id = 99;
    CHECK(!zrm_init(NULL, 1, 1));
    CHECK(!zrm_init(&m, 0, 1));
    CHECK(!zrm_init(&m, 1, 0));
    CHECK(!zrm_register(&m, NULL));
    CHECK(!zrm_contribute(NULL, 1, 1));
    CHECK(!zrm_punch_begin(NULL, 1, 2, 0));
    CHECK(!zrm_punch_begin(&m, 1, 1, 0));
    CHECK(!zrm_punch_begin(&m, 1, 2, 0));
    CHECK(zrm_punch_step(NULL, 1, 0).state == ZRM_INVALID);
    CHECK(!zrm_punch_ack(NULL, 1, 0));
    CHECK(!zrm_close(NULL, 1));
    CHECK(!zrm_relay_admit_bytes(NULL, 1, 1, 1, 0));
    CHECK(!zrm_select_diverse_peers(NULL, 7, 1, 1, &id));
    CHECK(!zrm_select_diverse_peers(&m, 7, 1, 1, NULL));
    CHECK(!zrm_select_diverse_peers(&m, 7, 1, 0, &id));
    CHECK(!zrm_select_diverse_peers(&m, 7, 0, 1, &id));
    CHECK(id == 99);
}

static void metadata(void)
{
    setup(&m, 1, ZRM_OPEN);
    zrm_peer p = peer(1);
    CHECK(!zrm_register(&m, &p));
    p.id = 2;
    p.family = 5;
    CHECK(!zrm_register(&m, &p));
    p.family = 6;
    p.address[0] = p.address[1] = p.address[2] = p.address[3] = 0;
    CHECK(!zrm_register(&m, &p));
    p.address[10] = p.address[11] = 255;
    p.address[12] = 10;
    CHECK(!zrm_register(&m, &p));
    p = peer(2);
    p.asn = 0;
    CHECK(!zrm_register(&m, &p));
    p = peer(2);
    p.nat = (zrm_nat)99;
    CHECK(!zrm_register(&m, &p));
    CHECK(m.count == 1);
}

int main(void)
{
    direct();
    upgrade();
    shared_budget();
    capacity();
    relay_256();
    diversity();
    ipv6_asn();
    matching();
    guards();
    metadata();
    puts("zrelaymesh tests passed");
    return 0;
}
