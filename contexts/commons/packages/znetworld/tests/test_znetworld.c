// SPDX-License-Identifier: Apache-2.0
#include "znetworld/znetworld.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void partitions(void)
{
    znw_entity e;
    assert(znw_own(&e, 1, 0, 7, 3) == ZNW_ERR_INVALID);
    assert(znw_own(&e, 1, 1, 0, 3) == ZNW_ERR_INVALID);
    assert(!znw_own(&e, 1, 1, 7, 3));
    for (uint64_t n = 1; n <= 1000; ++n) {
        uint64_t a = e.owner_peer_id, b = 3 - a, r = 6 + b;
        assert(znw_offer(&e, a, n, b, r, 2) == ZNW_ERR_STATE);
        assert(!znw_offer(&e, a, n, b, r, 3));
        assert(znw_commit(&e, a, n) == ZNW_ERR_STATE);
        assert(znw_ack(&e, a, r, n) == ZNW_ERR_STATE);
        assert(znw_ack(&e, b, r + 1, n) == ZNW_ERR_STATE);
        assert(znw_write(&e, a, n, 1) == ZNW_ERR_NOT_OWNER);
        assert(znw_write(&e, b, n + 1, 2) == ZNW_ERR_NOT_OWNER);
        assert(!znw_ack(&e, b, r, n));
        assert(znw_write(&e, b, n, 2) == ZNW_ERR_NOT_OWNER);
        assert(!znw_commit(&e, a, n));
        assert(e.auth_epoch == n + 1 && e.region_id == r);
        assert(znw_write(&e, a, n, 1) == ZNW_ERR_NOT_OWNER);
        assert(znw_write(&e, a, n + 1, 1) == ZNW_ERR_NOT_OWNER);
        assert(znw_write(&e, b, n, 2) == ZNW_ERR_NOT_OWNER);
        assert(!znw_write(&e, b, n + 1, n));
        assert(znw_ack(&e, b, r, n) == ZNW_ERR_STATE);
        assert(e.value == n);
    }
    e.auth_epoch = UINT64_MAX;
    assert(znw_offer(&e, 1, UINT64_MAX, 2, 8, 4) == ZNW_ERR_STATE);
}

static void congestion(void)
{
    znw_link l;
    assert(!znw_connect(&l, 1, 600, 60000));
    assert(!znw_sample(&l, 1, 20, 0));
    assert(!znw_sample(&l, 1, 270, 0.15));
    assert(l.hz == 45 && l.bps == 45000 && l.tick_bytes == 750);
    assert(l.rtt_ms == 51.25 && l.jitter_ms == 62.5 && l.loss > 0);
    for (int i = 0; i < 64; ++i) {
        assert(!znw_sample(&l, 1, 20, 0.15));
        assert(l.hz >= 5 && l.bps >= 600);
    }
    assert(l.hz == 5 && l.bps == 600);
    for (int i = 0; i < 100; ++i) {
        znw_link old = l;
        assert(!znw_sample(&l, 1, 20, 0));
        assert(l.hz >= old.hz && l.hz <= 60);
        assert(l.bps >= old.bps && l.bps <= 60000);
        assert(l.tick_bytes >= old.tick_bytes);
    }
    assert(l.hz == 60 && l.bps == 60000);
    assert(!znw_sample(&l, 1, 120, 0));
    assert(l.hz == 45);
}

static void invalid_samples(void)
{
    znw_link l;
    assert(!znw_connect(&l, 2, 60, UINT32_MAX));
    const double bad[] = { NAN, INFINITY, -INFINITY, -1 };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        assert(znw_sample(&l, 2, bad[i], 0) == ZNW_ERR_INVALID);
        assert(znw_sample(&l, 2, 10, bad[i]) == ZNW_ERR_INVALID);
    }
    assert(znw_sample(&l, 2, 10, 1.1) == ZNW_ERR_INVALID);
    assert(znw_sample(&l, 1, 10, 0) == ZNW_ERR_INVALID);
    assert(!l.sampled && l.bps == UINT32_MAX);
}

static void peer_capacity(void)
{
    static_assert(ZNW_PEERS == 256);
    static_assert(sizeof(znw_world) <= 20 * 1024);
    const uint64_t region = 7, last = ZNW_PEERS, extra = last + 1;
    const uint32_t mask = ZNW_PERM_VIEW | ZNW_PERM_EDIT_TERRAIN;
    znw_world world;
    assert(znw_open(&world, region) == ZNW_OK);

    for (uint64_t peer = 1; peer <= last; ++peer)
        assert(znw_permit(&world, peer, mask) == ZNW_OK);
    assert(znw_permit(&world, extra, mask) == ZNW_ERR_FULL);
    assert(znw_check(&world, extra, region, mask) == ZNW_ERR_PERMISSION);
    for (uint64_t peer = 1; peer <= last; ++peer)
        assert(znw_check(&world, peer, region, mask) == ZNW_OK);

    assert(znw_permit(&world, last, 0) == ZNW_OK);
    assert(znw_check(&world, last, region, mask) == ZNW_ERR_PERMISSION);
    assert(znw_permit(&world, last, mask) == ZNW_OK);
    assert(znw_check(&world, last, region, mask) == ZNW_OK);
    assert(znw_permit(&world, extra, mask) == ZNW_ERR_FULL);

    assert(znw_permit(&world, last, 0) == ZNW_OK);
    assert(znw_permit(&world, extra, mask) == ZNW_OK);
    assert(znw_check(&world, extra, region, mask) == ZNW_OK);
    assert(znw_permit(&world, last, mask) == ZNW_ERR_FULL);
    assert(znw_check(&world, last, region, mask) == ZNW_ERR_PERMISSION);
}

static void convergence(void)
{
    const znw_root expected = {{
        0x37,0x7a,0x3a,0x2a,0x03,0x44,0xf5,0x04,0x55,0x8f,0xd8,0xc2,0xfd,0xd3,0x34,0x49,
        0xad,0xed,0x81,0x5b,0xe9,0x6b,0x82,0x86,0xb2,0x4b,0x5c,0xc4,0x90,0x64,0xd1,0x88
    }};
    znw_world a, b;
    assert(!znw_open(&a, 7));
    znw_edit x = { .region_id = 7, .peer_id = 1, .edit_seq = 1,
                   .operation = ZNW_PERM_EDIT_TERRAIN, .value = 11 };
    znw_edit y = x;
    y.peer_id = 2;
    y.value = 22;
    assert(!znw_permit(&a, 1, x.operation));
    assert(znw_apply(&a, (znw_edit[]){x,y}, 2) == ZNW_ERR_PERMISSION);
    assert(!a.world_rev && !a.cells[0].value);
    assert(!znw_permit(&a, 2, x.operation));
    assert(znw_check(&a, 2, 8, x.operation) == ZNW_ERR_PERMISSION);
    assert(znw_apply(&a, (znw_edit[]){x,x}, 2) == ZNW_ERR_CONFLICT);
    b = a;
    assert(!znw_apply(&a, (znw_edit[]){x,y}, 2));
    assert(!znw_apply(&b, (znw_edit[]){y,x}, 2));
    assert(znw_apply(&a, &x, 1) == ZNW_ERR_CONFLICT);
    znw_root da, db;
    assert(!znw_digest(&a, &da) && !znw_digest(&b, &db));
    assert(!memcmp(da.bytes, db.bytes, 32));
    assert(!memcmp(da.bytes, expected.bytes, 32));
    assert(a.cells[0].value == 22);
    x.base_world_rev = y.base_world_rev = 1;
    x.peer_id = 2;
    x.edit_seq = 2;
    assert(!znw_apply(&a, (znw_edit[]){x,y}, 2));
    assert(a.cells[0].value == 11);
}

static void assets(void)
{
    znw_world w;
    assert(!znw_open(&w, 5));
    znw_edit spawn = { .region_id = 5, .peer_id = 7, .edit_seq = 1,
                       .operation = ZNW_PERM_SPAWN_PROP };
    assert(!znw_permit(&w, 7, ZNW_PERM_VIEW | ZNW_PERM_SPAWN_PROP));
    assert(znw_apply(&w, &spawn, 1) == ZNW_ERR_ASSET);
    spawn.asset = (znw_root){{
        0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd,
        0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32
    }};
    assert(znw_sync(&w, 7, &spawn.asset, "abd", 3) == ZNW_ERR_ASSET);
    assert(znw_apply(&w, &spawn, 1) == ZNW_ERR_ASSET);
    assert(!znw_sync(&w, 7, &spawn.asset, "abc", 3));
    assert(!znw_apply(&w, &spawn, 1));
    spawn.base_world_rev = 1;
    assert(!znw_permit(&w, 7, 0));
    assert(znw_apply(&w, &spawn, 1) == ZNW_ERR_PERMISSION);
    assert(!znw_permit(&w, 7, ZNW_PERM_VIEW | ZNW_PERM_SPAWN_PROP));
    assert(znw_apply(&w, &spawn, 1) == ZNW_ERR_ASSET);
    assert(znw_digest(&w, &w.cells[1].asset) == ZNW_ERR_INVALID);
    assert(znw_apply(&w, w.cells, 1) == ZNW_ERR_INVALID);
    assert(znw_sync(&w, 7, &w.cells[0].asset, "abc", 3) == ZNW_ERR_INVALID);
    assert(znw_sync(&w, 7, &spawn.asset, &w, 3) == ZNW_ERR_INVALID);
    assert(znw_sync(&w, 7, &spawn.asset, spawn.asset.bytes, 3) == ZNW_ERR_INVALID);
    const unsigned char block[136] = {0};
    const znw_root full = {{
        0xe7,0x72,0xc9,0xcf,0x9e,0xb9,0xc9,0x91,0xcd,0xfc,0xf1,0x25,0x00,0x1b,0x45,0x4f,
        0xdb,0xc0,0xa9,0x5f,0x18,0x8d,0x1b,0x4c,0x84,0x4a,0xa0,0x32,0xad,0x6e,0x07,0x5e
    }};
    assert(!znw_sync(&w, 7, &full, block, sizeof block));
    assert(znw_apply(&w, &spawn, 1) == ZNW_ERR_ASSET);
}

int main(void)
{
    partitions();
    congestion();
    invalid_samples();
    peer_capacity();
    convergence();
    assets();
    puts("znetworld tests passed");
    return 0;
}
