/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdesk/zdesk.h"
#include <stdio.h>
static struct zdesk_workspace w;
static struct zdesk_history h;
static struct zdesk_view v;
static char json[4096];

static bool demo(void) {
  static const struct zdesk_command seed[] = {
      {ZDESK_CREATE,
       1,
       {.title = "Draft field guide",
        .body = "Document offline editing.",
        .tags = "docs,review",
        .assignee = "Ada",
        .priority = 3}},
      {ZDESK_CREATE,
       2,
       {.title = "Check screenshots", .column = 1, .assignee = "Lin"}},
      {ZDESK_CREATE,
       3,
       {.title = "Publish release notes", .board = 1, .priority = 2}}};
  struct zdesk_player p = {0};
  if (!zdesk_apply(&w, &h, seed, 3) || !zdesk_layout(&w, 1280, 800, &v))
    return false;
  struct zdesk_rect a = v.cards[0], b = v.columns[2];
  uint64_t start = zdesk_digest(&w);
  if (!zdesk_play(&p, &w, &h, &v, ZDESK_CLICK, a.x, a.y) ||
      !zdesk_play(&p, &w, &h, &v, ZDESK_DRAG, b.x, b.y) ||
      w.cards[0].column != 2)
    return false;
  uint64_t end = p.digest;
  return end != start && zdesk_play(&p, &w, &h, &v, ZDESK_KEY_UNDO, 0, 0) &&
         p.digest == start &&
         zdesk_play(&p, &w, &h, &v, ZDESK_KEY_REDO, 0, 0) && p.digest == end &&
         zdesk_inspect_json(&w, json, sizeof json);
}
int main(void) {
  if (!demo()) {
    fputs("Workspace replay or inspection failed\n", stderr);
    return 1;
  }
  return puts(json) < 0;
}
