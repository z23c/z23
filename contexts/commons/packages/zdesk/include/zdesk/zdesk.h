/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZDESK_H
#define ZDESK_H
#include <stddef.h>
#include <stdint.h>

enum {
  ZDESK_BOARDS = 2,
  ZDESK_COLUMNS = 3,
  ZDESK_CARDS = 256,
  ZDESK_HISTORY = 512,
  ZDESK_BYTES = 16 + ZDESK_CARDS * (5 + 64 + 256 + 48 + 32),
  ZDESK_BOARD_ID = 300,
  ZDESK_COLUMN_ID = 400,
  ZDESK_ROOT = 500
};
struct zdesk_card {
  bool present;
  uint8_t board, column, priority;
  char title[64], body[256], tags[48], assignee[32];
};
struct zdesk_workspace {
  struct zdesk_card cards[ZDESK_CARDS];
};
enum zdesk_action { ZDESK_CREATE, ZDESK_MOVE, ZDESK_EDIT, ZDESK_DELETE };
struct zdesk_command {
  enum zdesk_action action;
  unsigned id;
  struct zdesk_card value;
};
struct zdesk_change {
  unsigned id;
  bool first;
  struct zdesk_card before, after;
};
struct zdesk_history {
  size_t applied, count;
  struct zdesk_change log[ZDESK_HISTORY];
};
bool zdesk_apply(struct zdesk_workspace *, struct zdesk_history *,
                 const struct zdesk_command *, size_t);
bool zdesk_undo(struct zdesk_workspace *, struct zdesk_history *);
bool zdesk_redo(struct zdesk_workspace *, struct zdesk_history *);

enum zdesk_field {
  ZDESK_EXISTENCE,
  ZDESK_POSITION,
  ZDESK_PRIORITY,
  ZDESK_TITLE,
  ZDESK_BODY,
  ZDESK_TAGS,
  ZDESK_ASSIGNEE
};
struct zdesk_conflict {
  unsigned id;
  enum zdesk_field field;
};
struct zdesk_conflicts {
  size_t count;
  struct zdesk_conflict items[ZDESK_CARDS * 6];
};
void zdesk_merge(const struct zdesk_workspace *base,
                 const struct zdesk_workspace *local,
                 const struct zdesk_workspace *remote,
                 struct zdesk_workspace *out, struct zdesk_conflicts *);
size_t zdesk_save(const struct zdesk_workspace *, unsigned version, uint8_t *,
                  size_t);
bool zdesk_load(struct zdesk_workspace *, const uint8_t *, size_t);
uint64_t zdesk_digest(const struct zdesk_workspace *);
size_t zdesk_inspect_json(const struct zdesk_workspace *, char *, size_t);

struct zdesk_rect {
  int x, y, w, h;
};
struct zdesk_item {
  unsigned grow, min, max;
};
struct zdesk_flex {
  bool vertical;
  unsigned padding, gap;
};
bool zdesk_solve(struct zdesk_rect, struct zdesk_flex,
                 const struct zdesk_item *, size_t, struct zdesk_rect *);
struct zdesk_view {
  struct zdesk_rect root, boards[ZDESK_BOARDS],
      columns[ZDESK_BOARDS * ZDESK_COLUMNS], cards[ZDESK_CARDS];
};
bool zdesk_layout(const struct zdesk_workspace *, int width, int height,
                  struct zdesk_view *);
unsigned zdesk_hit(const struct zdesk_view *, int x, int y);
enum zdesk_event { ZDESK_CLICK, ZDESK_DRAG, ZDESK_KEY_UNDO, ZDESK_KEY_REDO };
struct zdesk_player {
  unsigned selected;
  uint64_t digest;
};
bool zdesk_play(struct zdesk_player *, struct zdesk_workspace *,
                struct zdesk_history *, struct zdesk_view *, enum zdesk_event,
                int x, int y);
#endif
