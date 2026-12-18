// SPDX-License-Identifier: Apache-2.0
#include "zstream/zstream.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const char one[] = "abc";
static const uint8_t two[136] = {};
static const uint8_t hash1[32] = {
    0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17,
    0x2d, 0x6b, 0xd3, 0x90, 0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d,
    0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32};
static const uint8_t hash2[32] = {
    0xe7, 0x72, 0xc9, 0xcf, 0x9e, 0xb9, 0xc9, 0x91, 0xcd, 0xfc, 0xf1,
    0x25, 0x00, 0x1b, 0x45, 0x4f, 0xdb, 0xc0, 0xa9, 0x5f, 0x18, 0x8d,
    0x1b, 0x4c, 0x84, 0x4a, 0xa0, 0x32, 0xad, 0x6e, 0x07, 0x5e};

static void initial(zstr_world *w) {
  assert(zstr_init(w, (zstr_limits){128, 64, 2}));
  assert(zstr_stage_revision(w, 0, 1, one, 3, hash1));
  assert(zstr_commit_swap(w, 0));
  assert(!zstr_rollback(w, 0));
}

static void swap_test(void) {
  zstr_world w;
  initial(&w);
  zstr_borrow a, b, c;
  assert(zstr_borrow_begin(&w, 0, &a));
  assert(zstr_borrow_begin(&w, 0, &b));
  assert(zstr_stage_revision(&w, 0, 2, two, sizeof two, hash2));
  assert(zstr_commit_swap(&w, 0));
  assert(zstr_borrow_begin(&w, 0, &c));
  assert(c.rev == 2 && c.data == two && a.rev == 1 &&
         !memcmp(a.data, "abc", 3));
  zstr_frame f;
  assert(zstr_tick(&w, (zstr_camera){}, 0, &f));
  assert(!f.released[0] && w.slots[0].prev.borrows == 2);
  assert(zstr_borrow_end(&w, a));
  assert(!zstr_borrow_end(&w, a));
  assert(zstr_tick(&w, (zstr_camera){}, 0, &f));
  assert(!f.released[0] && w.slots[0].prev.borrows == 1);
  assert(zstr_borrow_end(&w, b));
  assert(zstr_tick(&w, (zstr_camera){}, 0, &f));
  assert(f.released[0] == one && f.stats.reclaimed == 1);
  assert(zstr_borrow_end(&w, c));
}

static void recovery(bool automatic) {
  zstr_world w;
  initial(&w);
  zstr_borrow old, bad, restored;
  assert(zstr_borrow_begin(&w, 0, &old));
  uint64_t before = zstr_digest(&w);
  assert(!zstr_stage_revision(&w, 0, 2, two, sizeof two, hash1));
  assert(!zstr_commit_swap(&w, 0));
  assert(zstr_digest(&w) == before);
  assert(zstr_stage_revision(&w, 0, 2, two, sizeof two, hash2));
  assert(zstr_commit_swap(&w, 0));
  assert(zstr_borrow_begin(&w, 0, &bad));
  if (!automatic)
    assert(zstr_rollback(&w, 0));
  zstr_frame f;
  assert(zstr_tick(&w, (zstr_camera){}, automatic, &f));
  assert(!zstr_rollback(&w, 0));
  assert(f.stats.rollbacks == 1 && !f.released[0]);
  assert(zstr_borrow_begin(&w, 0, &restored));
  assert(restored.data == old.data && restored.rev == old.rev);
  assert(!memcmp(w.slots[0].active.content_hash, hash1, 32));
  assert(w.slots[0].active.borrows == 2 && w.slots[0].prev.borrows == 1);
  assert(zstr_borrow_end(&w, old));
  assert(zstr_borrow_end(&w, restored));
  assert(zstr_borrow_end(&w, bad));
  assert(zstr_tick(&w, (zstr_camera){}, 0, &f));
  assert(f.released[0] == two);
}

static void invalid(void) {
  zstr_world w;
  initial(&w);
  zstr_borrow b;
  assert(!zstr_borrow_begin(&w, ZSTR_SLOTS, &b));
  assert(!zstr_borrow_begin(&w, 0, &w.leases[1]));
  assert(!zstr_stage_revision(&w, 1, 1, one, 3, hash1));
  assert(!zstr_stage_revision(&w, 0, 3, two, sizeof two, hash2));
  assert(zstr_borrow_begin(&w, 0, &b));
  zstr_borrow fake = b;
  fake.rev++;
  assert(!zstr_borrow_end(&w, fake));
  assert(zstr_borrow_end(&w, b));
  assert(!zstr_register_page(&w, 0, (zstr_bounds){{NAN}, 1, 1, 0}));
  assert(!zstr_register_page(&w, 0, (zstr_bounds){{0}, INFINITY, 1, 0}));
  zstr_frame f;
  assert(!zstr_tick(&w, (zstr_camera){.vel = {INFINITY}}, 0, &f));
  assert(!zstr_tick(&w, (zstr_camera){.pos = {NAN}}, 0, &f));
  assert(!zstr_tick(&w, (zstr_camera){}, 0, (void *)&w));
}

static void delayed(void) {
  zstr_world w;
  assert(zstr_init(&w, (zstr_limits){64, 64, 2}));
  assert(zstr_register_page(&w, 0, (zstr_bounds){{0}, 1, 64, 0}));
  assert(zstr_register_page(&w, 1, (zstr_bounds){{10}, 1, 64, 0}));
  zstr_frame f;
  zstr_camera cam = {};
  assert(zstr_tick(&w, cam, 0, &f));
  zstr_command first = f.commands[0];
  assert(zstr_tick(&w, cam, 0, &f));
  assert(!f.count && f.stats.reserved_bytes == 64);
  assert(zstr_complete(&w, first, false));
  assert(zstr_tick(&w, cam, 0, &f));
  assert(!zstr_complete(&w, first, true));
  assert(zstr_complete(&w, f.commands[0], true));
  cam.pos[0] = 10;
  assert(zstr_tick(&w, cam, 0, &f));
  zstr_command drop = f.commands[0];
  assert(drop.evict && !zstr_pin(&w, 0, true));
  assert(zstr_tick(&w, cam, 0, &f));
  assert(!f.count && f.stats.reserved_bytes == 64);
  assert(zstr_complete(&w, drop, false));
  assert(w.stats.hitches == 2 && w.stats.resident_bytes == 64);
}

static uint64_t travel(void) {
  zstr_world w;
  assert(zstr_init(&w, (zstr_limits){512, 128, 3}));
  for (unsigned i = 0; i < 256; i++)
    assert(zstr_register_page(&w, i, (zstr_bounds){{(float)i}, 1, 64, 0}));
  zstr_camera cam = {.vel = {4}, .lookahead_s = 1};
  zstr_borrow b;
  for (unsigned i = 0; i < 256; i++) {
    cam.pos[0] = (float)i;
    zstr_frame f;
    assert(zstr_tick(&w, cam, 0, &f));
    assert(f.count <= 3 && f.stats.upload_bytes <= 128);
    assert(f.stats.reserved_bytes <= 512);
    if (!i)
      assert(f.count == 2 && f.commands[0].page_id == 4);
    for (unsigned j = 0; j < f.count; j++) {
      zstr_command c = f.commands[j];
      if (c.evict)
        assert(c.page_id != 4 && c.page_id != 3);
      assert(zstr_complete(&w, c, true));
      assert(w.stats.resident_bytes <= 512);
    }
    if (!i) {
      assert(zstr_page_begin(&w, 4, &b));
      assert(zstr_pin(&w, 3, true));
    }
  }
  assert(w.stats.evictions > 100 && w.pages[255].state == ZSTR_RESIDENT);
  assert(zstr_borrow_end(&w, b));
  return zstr_digest(&w);
}

static void limits(void) {
  zstr_world w;
  assert(zstr_init(&w, (zstr_limits){256, 256, 1}));
  assert(zstr_register_page(&w, 0, (zstr_bounds){{0}, 1, 64, 1}));
  assert(zstr_register_page(&w, 1, (zstr_bounds){{0}, 1, 64, 0}));
  zstr_frame f;
  assert(zstr_tick(&w, (zstr_camera){}, 0, &f));
  assert(f.count == 1 && f.commands[0].page_id == 1);
  assert(zstr_complete(&w, f.commands[0], true));
  zstr_borrow held[ZSTR_LEASES], spare;
  for (unsigned i = 0; i < ZSTR_LEASES; i++)
    assert(zstr_page_begin(&w, 1, &held[i]));
  assert(!zstr_page_begin(&w, 1, &spare));
  assert(zstr_borrow_end(&w, held[0]));
  assert(zstr_page_begin(&w, 1, &spare));
  assert(!zstr_borrow_end(&w, held[0]));
  assert(zstr_borrow_end(&w, spare));
  for (unsigned i = 1; i < ZSTR_LEASES; i++)
    assert(zstr_borrow_end(&w, held[i]));
  assert(w.pages[1].borrows == 0);
}

int main(void) {
  limits();
  swap_test();
  recovery(false);
  recovery(true);
  invalid();
  delayed();
  uint64_t digest = travel();
  assert(digest == travel());
  assert(digest == UINT64_C(0xe8dd4eefc61af03b));
  printf("zstream passed %016llx\n", (unsigned long long)digest);
}
