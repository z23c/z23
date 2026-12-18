/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdesk/zdesk.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static struct zdesk_workspace w, base, local, remote, merged;
static struct zdesk_history h;
static struct zdesk_view v;
static struct zdesk_conflicts logbook;
static uint8_t data[ZDESK_BYTES], copy[ZDESK_BYTES];
static char json[4096];
static const struct zdesk_command create = {ZDESK_CREATE,
                                            1,
                                            {.title = "Plan",
                                             .body = "A\n\"\\\001",
                                             .priority = 4,
                                             .tags = "a,b",
                                             .assignee = "Jo"}};

static const struct zdesk_command batch[] = {
    {ZDESK_MOVE, 1, {.board = 1, .column = 2}},
    {ZDESK_EDIT, 1, {.title = "Edited", .priority = 9}},
    {ZDESK_CREATE, 256, {.title = "Last"}}};
static const struct zdesk_command del[] = {{.action = ZDESK_DELETE, .id = 1},
                                           {.action = ZDESK_DELETE, .id = 1}};
static bool replay(uint64_t first, uint64_t second, uint64_t third) {
  if (!zdesk_redo(&w, &h) || zdesk_digest(&w) != first || !zdesk_redo(&w, &h) ||
      zdesk_digest(&w) != second || !zdesk_redo(&w, &h) ||
      zdesk_digest(&w) != third || zdesk_redo(&w, &h))
    return false;
  return zdesk_undo(&w, &h) && zdesk_undo(&w, &h) &&
         zdesk_apply(&w, &h, batch, 1) && !zdesk_redo(&w, &h) &&
         zdesk_undo(&w, &h);
}
static bool rollback(uint64_t first, uint64_t second, uint64_t third) {
  if (!zdesk_undo(&w, &h) || zdesk_digest(&w) != second ||
      !zdesk_undo(&w, &h) || zdesk_digest(&w) != first)
    return false;
  if (zdesk_apply(&w, &h, del, 2) || zdesk_digest(&w) != first ||
      !zdesk_undo(&w, &h) || w.cards[0].present || zdesk_undo(&w, &h))
    return false;
  return replay(first, second, third);
}
static bool edits(void) {
  if (!zdesk_apply(&w, &h, &create, 1))
    return false;
  base = w;
  uint64_t first = zdesk_digest(&w);
  if (!zdesk_apply(&w, &h, batch, 3) || w.cards[0].board != 1 ||
      w.cards[0].column != 2 || strcmp(w.cards[0].title, "Edited") ||
      !w.cards[255].present)
    return false;
  uint64_t second = zdesk_digest(&w);
  if (!zdesk_apply(&w, &h, del, 1) || w.cards[0].present)
    return false;
  uint64_t third = zdesk_digest(&w);
  return rollback(first, second, third);
}
static bool migration(void) {
  size_t n = zdesk_save(&base, 1, data, sizeof data);
  if (n != 389 || !zdesk_load(&remote, data, n) ||
      remote.cards[0].assignee[0] ||
      strcmp(remote.cards[0].body, base.cards[0].body) ||
      strcmp(remote.cards[0].tags, "a,b"))
    return false;
  return zdesk_save(&remote, 2, data, sizeof data) == 421 && data[4] == 2;
}
static bool snapshots(void) {
  size_t n = zdesk_save(&base, 2, data, sizeof data);
  if (n != 421 || memcmp(data, "ZDSK\002\000\001\000\001\000", 10) ||
      !zdesk_load(&remote, data, n) ||
      zdesk_digest(&remote) != zdesk_digest(&base) ||
      zdesk_save(&remote, 2, copy, n) != n || memcmp(data, copy, n) ||
      zdesk_save(&base, 2, copy, n - 1))
    return false;
  data[14] ^= 1;
  if (zdesk_load(&remote, data, n) || zdesk_load(&remote, data, n - 1) ||
      zdesk_digest(&remote) != zdesk_digest(&base))
    return false;
  return migration();
}

static bool collaboration(void) {
  local = remote = base;
  local.cards[0].priority = 8;
  remote.cards[0].title[0] = 'F';
  zdesk_merge(&base, &local, &remote, &merged, &logbook);
  if (logbook.count || merged.cards[0].priority != 8 ||
      strcmp(merged.cards[0].title, "Flan"))
    return false;
  remote.cards[0].priority = 2;
  local.cards[0].title[0] = 'S';
  remote.cards[0].board = 1;
  zdesk_merge(&base, &local, &remote, &merged, &logbook);
  if (logbook.count != 2 || logbook.items[0].id != 1 ||
      logbook.items[0].field != ZDESK_PRIORITY ||
      logbook.items[1].field != ZDESK_TITLE || merged.cards[0].board != 1 ||
      merged.cards[0].priority != 8 || strcmp(merged.cards[0].title, "Slan"))
    return false;
  local.cards[0] = (struct zdesk_card){0};
  zdesk_merge(&base, &local, &remote, &merged, &logbook);
  return logbook.count == 1 && logbook.items[0].field == ZDESK_EXISTENCE &&
         !merged.cards[0].present;
}

static bool inspection(void) {
  size_t n = zdesk_inspect_json(&w, json, sizeof json);
  return n && strlen(json) == n &&
         strstr(json, "\"body\":\"A\\u000a\\\"\\\\\\u0001\"") &&
         strstr(json, "\"assignee\":\"Jo\"") &&
         !zdesk_inspect_json(&w, json, n);
}
static bool keys(struct zdesk_player p, uint64_t start) {
  uint64_t end = p.digest;
  if (start == end || !zdesk_play(&p, &w, &h, &v, ZDESK_KEY_UNDO, 0, 0) ||
      p.digest != start || !zdesk_play(&p, &w, &h, &v, ZDESK_KEY_REDO, 0, 0) ||
      p.digest != end)
    return false;
  return inspection();
}
static bool playtest(void) {
  if (!zdesk_layout(&w, 1200, 800, &v))
    return false;
  struct zdesk_player p = {0};
  struct zdesk_rect a = v.cards[0], b = v.columns[4];
  if (zdesk_hit(&v, -1, 0) || zdesk_hit(&v, 1200, 0) ||
      zdesk_hit(&v, a.x + a.w, a.y) == 1 ||
      !zdesk_play(&p, &w, &h, &v, ZDESK_CLICK, a.x, a.y) || p.selected != 1)
    return false;
  uint64_t start = p.digest;
  if (!zdesk_play(&p, &w, &h, &v, ZDESK_DRAG, b.x, b.y) ||
      w.cards[0].board != 1 || w.cards[0].column != 1 ||
      zdesk_hit(&v, a.x, a.y) == 1)
    return false;
  return keys(p, start);
}
static bool constraints(void) {
  struct zdesk_rect boxes[2];
  const struct zdesk_item items[] = {{2, 10, 30}, {1, 5, 100}};
  if (!zdesk_solve((struct zdesk_rect){0, 0, 110, 20},
                   (struct zdesk_flex){false, 3, 4}, items, 2, boxes) ||
      boxes[0].w != 30 || boxes[1].x != 37 || boxes[1].w != 70 ||
      boxes[1].h != 14)
    return false;
  return true;
}
static struct zdesk_workspace all;
static bool populate(void) {
  static struct zdesk_command ops[ZDESK_CARDS];
  for (unsigned i = 0; i < ZDESK_CARDS; i++) {
    ops[i] = create;
    ops[i].id = i + 1;
  }
  static struct zdesk_history full;
  if (!zdesk_apply(&all, &full, ops, ZDESK_CARDS) ||
      !zdesk_layout(&all, 128, 544, &v) ||
      zdesk_hit(&v, v.cards[255].x, v.cards[255].y) != 256 ||
      zdesk_save(&all, 2, data, sizeof data) != sizeof data ||
      !zdesk_load(&remote, data, sizeof data))
    return false;
  for (unsigned i = 0; i < ZDESK_CARDS; i++) {
    ops[i].action = ZDESK_MOVE;
    ops[i].value.board = i % 2;
    ops[i].value.column = i % 3;
  }
  if (!zdesk_apply(&all, &full, ops, ZDESK_CARDS) ||
      zdesk_apply(&all, &full, ops, 1))
    return false;
  return true;
}
static bool benchmark(void) {
  if (!constraints() || !populate())
    return false;
  clock_t start = clock();
  const unsigned passes = 1000;
  for (unsigned pass = 0; pass < passes; pass++) {
    if (!zdesk_layout(&all, 1440, 900, &v))
      return false;
    unsigned i = pass % ZDESK_CARDS;
    struct zdesk_rect r = v.cards[i];
    if (zdesk_hit(&v, r.x + r.w / 2, r.y + r.h / 2) != i + 1)
      return false;
  }
  clock_t end = clock();
  if (start == (clock_t)-1 || end == (clock_t)-1)
    return false;
  double ms = 1000.0 * (end - start) / CLOCKS_PER_SEC;
  printf("256 cards, %u layout + hit-test passes: %.3f ms, %.3f us/pass\n",
         passes, ms, ms * 1000 / passes);
  return true;
}
int main(void) {
  static const struct {
    const char *name;
    bool (*run)(void);
  } cases[] = {{"transaction history", edits},
               {"snapshot migration", snapshots},
               {"agent merge", collaboration},
               {"playtest and JSON", playtest},
               {"layout benchmark", benchmark}};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
    if (!cases[i].run()) {
      fprintf(stderr, "FAILED %s\n", cases[i].name);
      return 1;
    }
    printf("PASS %s\n", cases[i].name);
  }
  return 0;
}
