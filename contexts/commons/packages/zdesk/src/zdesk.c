/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdesk/zdesk.h"
#include <limits.h>
#include <string.h>

typedef struct zdesk_card Card;
typedef struct zdesk_workspace Workspace;
typedef struct zdesk_history History;
typedef struct zdesk_rect Rect;

static bool valid_pair(unsigned c, unsigned next) {
  return !((c == 224 && next < 160) || (c == 237 && next >= 160) ||
           (c == 240 && next < 144) || (c == 244 && next >= 144));
}
static unsigned sequence_length(unsigned c) {
  if (c < 194 || c > 244)
    return 0;
  return c < 224 ? 1 : c < 240 ? 2 : 3;
}
// Require well-formed UTF-8 and zero padding for unique wire representations.
static bool valid_text(const char *s, size_t n) {
  size_t i = 0;
  while (i < n && s[i]) {
    unsigned c = (unsigned char)s[i++];
    if (c < 128)
      continue;
    unsigned k = sequence_length(c);
    if (!k || n - i < k || !valid_pair(c, (unsigned char)s[i]))
      return false;
    while (k--)
      if (((unsigned char)s[i++] & 192) != 128)
        return false;
  }
  if (i == n)
    return false;
  while (i < n)
    if (s[i++])
      return false;
  return true;
}
static bool valid(const Card *c) {
  return c->board < ZDESK_BOARDS && c->column < ZDESK_COLUMNS && c->title[0] &&
         valid_text(c->title, sizeof c->title) &&
         valid_text(c->body, sizeof c->body) &&
         valid_text(c->tags, sizeof c->tags) &&
         valid_text(c->assignee, sizeof c->assignee);
}
static bool change(Card *c, const struct zdesk_command *op) {
  Card v = op->value;
  switch (op->action) {
  case ZDESK_CREATE:
    if (c->present)
      return false;
    break;
  case ZDESK_MOVE:
    if (!c->present)
      return false;
    v = *c;
    v.board = op->value.board;
    v.column = op->value.column;
    break;
  case ZDESK_EDIT:
    if (!c->present)
      return false;
    v.board = c->board;
    v.column = c->column;
    break;
  case ZDESK_DELETE:
    if (!c->present)
      return false;
    *c = (Card){0};
    return true;
  default:
    return false;
  }
  v.present = true;
  if (!valid(&v))
    return false;
  *c = v;
  return true;
}

bool zdesk_apply(Workspace *w, History *h, const struct zdesk_command *ops,
                 size_t n) {
  if (!n || n > ZDESK_HISTORY - h->applied)
    return false;
  // Validate against a private copy, including dependencies inside the batch.
  Workspace next = *w;
  for (size_t i = 0; i < n; i++) {
    unsigned id = ops[i].id;
    if (!id || id > ZDESK_CARDS || !change(&next.cards[id - 1], ops + i))
      return false;
  }
  for (size_t i = 0; i < n; i++) {
    unsigned id = ops[i].id;
    Card *c = &w->cards[id - 1];
    struct zdesk_change *d = &h->log[h->applied++];
    d->id = id;
    d->first = i == 0;
    d->before = *c;
    change(c, ops + i);
    d->after = *c;
  }
  h->count = h->applied;
  return true;
}
bool zdesk_undo(Workspace *w, History *h) {
  if (!h->applied)
    return false;
  const struct zdesk_change *d;
  do {
    d = &h->log[--h->applied];
    w->cards[d->id - 1] = d->before;
  } while (!d->first);
  return true;
}
bool zdesk_redo(Workspace *w, History *h) {
  if (h->applied == h->count)
    return false;
  do {
    const struct zdesk_change *d = &h->log[h->applied++];
    w->cards[d->id - 1] = d->after;
  } while (h->applied < h->count && !h->log[h->applied].first);
  return true;
}

static bool same(const Card *a, const Card *b) {
  return a->present == b->present &&
         (!a->present ||
          (a->board == b->board && a->column == b->column &&
           a->priority == b->priority && !strcmp(a->title, b->title) &&
           !strcmp(a->body, b->body) && !strcmp(a->tags, b->tags) &&
           !strcmp(a->assignee, b->assignee)));
}
static void conflict(struct zdesk_conflicts *log, unsigned id,
                     enum zdesk_field field) {
  log->items[log->count++] = (struct zdesk_conflict){id, field};
}
void zdesk_merge(const Workspace *base, const Workspace *local,
                 const Workspace *remote, Workspace *out,
                 struct zdesk_conflicts *log) {
  log->count = 0;
  for (unsigned i = 0; i < ZDESK_CARDS; i++) {
    const Card *b = base->cards + i, *l = local->cards + i,
               *r = remote->cards + i;
    Card m = *l;
    if (same(l, b))
      m = *r;
    else if (!same(r, b) && !same(l, r)) {
      if (!b->present || !l->present || !r->present)
        conflict(log, i + 1, ZDESK_EXISTENCE);
      else {
        // A column belongs to a board, so position merges as one field.
        unsigned bp = b->board * ZDESK_COLUMNS + b->column,
                 lp = l->board * ZDESK_COLUMNS + l->column,
                 rp = r->board * ZDESK_COLUMNS + r->column;
        if (lp == bp) {
          m.board = r->board;
          m.column = r->column;
        } else if (rp != bp && lp != rp)
          conflict(log, i + 1, ZDESK_POSITION);
        const struct {
          size_t offset, len;
          enum zdesk_field field;
        } fields[] = {
            {offsetof(Card, priority), 1, ZDESK_PRIORITY},
            {offsetof(Card, title), sizeof m.title, ZDESK_TITLE},
            {offsetof(Card, body), sizeof m.body, ZDESK_BODY},
            {offsetof(Card, tags), sizeof m.tags, ZDESK_TAGS},
            {offsetof(Card, assignee), sizeof m.assignee, ZDESK_ASSIGNEE}};
        for (size_t j = 0; j < sizeof fields / sizeof *fields; j++) {
          size_t k = fields[j].offset, n = fields[j].len;
          const char *x = (const char *)b + k, *y = (const char *)l + k,
                     *z = (const char *)r + k;
          if (!memcmp(x, y, n))
            memcpy((char *)&m + k, z, n);
          else if (memcmp(x, z, n) && memcmp(y, z, n))
            conflict(log, i + 1, fields[j].field);
        }
      }
    }
    out->cards[i] = m;
  }
}

static uint64_t hash(const uint8_t *p, size_t n) {
  uint64_t h = UINT64_C(14695981039346656037);
  while (n--)
    h = (h ^ *p++) * UINT64_C(1099511628211);
  return h;
}
static void put(uint8_t *p, uint64_t v, unsigned n) {
  for (unsigned i = 0; i < n; i++)
    p[i] = (uint8_t)(v >> (8 * i));
}
static uint64_t get(const uint8_t *p, unsigned n) {
  uint64_t v = 0;
  for (unsigned i = 0; i < n; i++)
    v |= (uint64_t)p[i] << (8 * i);
  return v;
}
static size_t stride(unsigned version) {
  return 5 + sizeof((Card *)0)->title + sizeof((Card *)0)->body +
         sizeof((Card *)0)->tags +
         (version == 2 ? sizeof((Card *)0)->assignee : 0);
}
size_t zdesk_save(const Workspace *w, unsigned version, uint8_t *buf,
                  size_t cap) {
  if ((version != 1 && version != 2) || cap < 16)
    return 0;
  size_t pos = 8;
  unsigned count = 0;
  for (unsigned i = 0; i < ZDESK_CARDS; i++) {
    const Card *c = w->cards + i;
    if (!c->present)
      continue;
    if (!valid(c) || stride(version) > cap - pos - 8)
      return 0;
    count++;
    put(buf + pos, i + 1, 2);
    pos += 2;
    buf[pos++] = c->board;
    buf[pos++] = c->column;
    buf[pos++] = c->priority;
    memcpy(buf + pos, c->title, sizeof c->title);
    pos += sizeof c->title;
    memcpy(buf + pos, c->body, sizeof c->body);
    pos += sizeof c->body;
    memcpy(buf + pos, c->tags, sizeof c->tags);
    pos += sizeof c->tags;
    if (version == 2) {
      memcpy(buf + pos, c->assignee, sizeof c->assignee);
      pos += sizeof c->assignee;
    }
  }
  memcpy(buf, "ZDSK", 4);
  put(buf + 4, version, 2);
  put(buf + 6, count, 2);
  put(buf + pos, hash(buf, pos), 8);
  return pos + 8;
}
uint64_t zdesk_digest(const Workspace *w) {
  uint8_t data[ZDESK_BYTES];
  size_t n = zdesk_save(w, 2, data, sizeof data);
  return n ? get(data + n - 8, 8) : 0;
}
bool zdesk_load(Workspace *w, const uint8_t *buf, size_t n) {
  if (n < 16 || memcmp(buf, "ZDSK", 4))
    return false;
  unsigned version = get(buf + 4, 2), count = get(buf + 6, 2);
  if ((version != 1 && version != 2) || count > ZDESK_CARDS ||
      n != 16 + count * stride(version) ||
      get(buf + n - 8, 8) != hash(buf, n - 8))
    return false;
  Workspace next = {0};
  unsigned prev = 0;
  size_t pos = 8;
  for (unsigned i = 0; i < count; i++) {
    unsigned id = get(buf + pos, 2);
    pos += 2;
    if (id <= prev || id > ZDESK_CARDS)
      return false;
    prev = id;
    Card *c = next.cards + id - 1;
    c->present = true;
    c->board = buf[pos++];
    c->column = buf[pos++];
    c->priority = buf[pos++];
    memcpy(c->title, buf + pos, sizeof c->title);
    pos += sizeof c->title;
    memcpy(c->body, buf + pos, sizeof c->body);
    pos += sizeof c->body;
    memcpy(c->tags, buf + pos, sizeof c->tags);
    pos += sizeof c->tags;
    if (version == 2) {
      memcpy(c->assignee, buf + pos, sizeof c->assignee);
      pos += sizeof c->assignee;
    }
    if (!valid(c))
      return false;
  }
  *w = next;
  return true;
}

struct output {
  char *p;
  size_t left;
};
static void emit(struct output *o, char c) {
  if (o->left) {
    *o->p++ = c;
    o->left--;
  }
}
static void literal(struct output *o, const char *s) {
  while (*s)
    emit(o, *s++);
}
static void number(struct output *o, uint64_t n) {
  if (n >= 10)
    number(o, n / 10);
  emit(o, (char)('0' + n % 10));
}
static void quote(struct output *o, const char *s) {
  const char hex[] = "0123456789abcdef";
  emit(o, '"');
  while (*s) {
    unsigned c = (unsigned char)*s++;
    if (c < 32) {
      literal(o, "\\u00");
      emit(o, hex[c / 16]);
      emit(o, hex[c % 16]);
    } else {
      if (c == '"' || c == '\\')
        emit(o, '\\');
      emit(o, (char)c);
    }
  }
  emit(o, '"');
}
size_t zdesk_inspect_json(const Workspace *w, char *buf, size_t cap) {
  struct output o = {buf, cap};
  literal(&o, "{\"digest\":\"");
  number(&o, zdesk_digest(w));
  literal(&o, "\",\"boards\":");
  number(&o, ZDESK_BOARDS);
  literal(&o, ",\"columnsPerBoard\":");
  number(&o, ZDESK_COLUMNS);
  literal(&o, ",\"cards\":[");
  bool comma = false;
  for (unsigned i = 0; i < ZDESK_CARDS; i++) {
    const Card *c = w->cards + i;
    if (!c->present)
      continue;
    if (!valid(c))
      return 0;
    if (comma)
      emit(&o, ',');
    comma = true;
    literal(&o, "{\"id\":");
    number(&o, i + 1);
    literal(&o, ",\"board\":");
    number(&o, c->board);
    literal(&o, ",\"column\":");
    number(&o, c->column);
    literal(&o, ",\"priority\":");
    number(&o, c->priority);
    literal(&o, ",\"title\":");
    quote(&o, c->title);
    literal(&o, ",\"body\":");
    quote(&o, c->body);
    literal(&o, ",\"tags\":");
    quote(&o, c->tags);
    literal(&o, ",\"assignee\":");
    quote(&o, c->assignee);
    emit(&o, '}');
  }
  literal(&o, "]}");
  if (!o.left)
    return 0;
  *o.p = 0;
  return cap - o.left;
}

static bool fits(Rect box) {
  return box.x >= 0 && box.y >= 0 && box.w >= 0 && box.h >= 0 &&
         box.x <= INT_MAX - box.w && box.y <= INT_MAX - box.h;
}
static void distribute(const struct zdesk_item *items, size_t n,
                       unsigned *sizes, uint64_t axis, uint64_t used) {
  // Redistribute space left by capped children. Carry integer remainders
  // forward.
  while (used < axis) {
    uint64_t weight = 0;
    for (size_t i = 0; i < n; i++)
      if (sizes[i] < items[i].max)
        weight += items[i].grow;
    if (!weight)
      break;
    uint64_t extra = axis - used, carry = 0;
    for (size_t i = 0; i < n; i++) {
      unsigned room = items[i].max - sizes[i];
      if (!room)
        continue;
      carry += extra * items[i].grow;
      uint64_t take = carry / weight;
      carry %= weight;
      if (take > room)
        take = room;
      sizes[i] += take;
      used += take;
    }
  }
}
bool zdesk_solve(Rect box, struct zdesk_flex f, const struct zdesk_item *items,
                 size_t n, Rect *out) {
  if (!n || n > ZDESK_CARDS || !fits(box))
    return false;
  bool v = f.vertical;
  uint64_t axis = v ? box.h : box.w, cross = v ? box.w : box.h;
  uint64_t used = 2ULL * f.padding + (n - 1) * (uint64_t)f.gap;
  unsigned sizes[ZDESK_CARDS];
  if (2ULL * f.padding > cross)
    return false;
  for (size_t i = 0; i < n; i++) {
    if (items[i].min > items[i].max)
      return false;
    sizes[i] = items[i].min;
    used += sizes[i];
  }
  if (used > axis)
    return false;
  distribute(items, n, sizes, axis, used);
  int pos = (v ? box.y : box.x) + f.padding;
  int start = (v ? box.x : box.y) + f.padding, span = cross - 2 * f.padding;
  for (size_t i = 0; i < n; i++) {
    int len = sizes[i];
    out[i] = v ? (Rect){start, pos, span, len} : (Rect){pos, start, len, span};
    if (i + 1 < n)
      pos += len + f.gap;
  }
  return true;
}
static bool place_cards(const Workspace *w, struct zdesk_view *view,
                        struct zdesk_item *items) {
  for (unsigned i = 0; i < ZDESK_CARDS; i++) {
    if (w->cards[i].present && !valid(w->cards + i))
      return false;
    items[i].max = 96;
  }
  for (unsigned k = 0; k < ZDESK_BOARDS * ZDESK_COLUMNS; k++) {
    unsigned ids[ZDESK_CARDS], n = 0;
    Rect rects[ZDESK_CARDS], col = view->columns[k];
    for (unsigned i = 0; i < ZDESK_CARDS; i++) {
      const Card *c = w->cards + i;
      if (c->present && c->board == k / ZDESK_COLUMNS &&
          c->column == k % ZDESK_COLUMNS)
        ids[n++] = i;
    }
    if (!n)
      continue;
    unsigned gap = (unsigned)(col.h - 4) >= 3 * n ? 2 : 0;
    if (!zdesk_solve(col, (struct zdesk_flex){true, 2, gap}, items, n, rects))
      return false;
    for (unsigned i = 0; i < n; i++)
      view->cards[ids[i]] = rects[i];
  }
  return true;
}
bool zdesk_layout(const Workspace *w, int width, int height,
                  struct zdesk_view *view) {
  if (width < 128 || height < 544)
    return false;
  *view = (struct zdesk_view){.root = {0, 0, width, height}};
  struct zdesk_item items[ZDESK_CARDS];
  for (unsigned i = 0; i < ZDESK_CARDS; i++)
    items[i] = (struct zdesk_item){1, 1, UINT_MAX};
  if (!zdesk_solve(view->root, (struct zdesk_flex){true, 4, 4}, items,
                   ZDESK_BOARDS, view->boards))
    return false;
  for (unsigned b = 0; b < ZDESK_BOARDS; b++) {
    if (!zdesk_solve(view->boards[b], (struct zdesk_flex){false, 2, 4}, items,
                     ZDESK_COLUMNS, view->columns + b * ZDESK_COLUMNS))
      return false;
  }
  return place_cards(w, view, items);
}
/* Half-open hit test in int64 so x+w cannot wrap and the body is not a
 * copy of gui_rect_contains. */
static bool covers(Rect r, int x, int y) {
  int64_t left = r.x;
  int64_t top = r.y;
  int64_t right = left + (int64_t)r.w;
  int64_t bottom = top + (int64_t)r.h;
  int64_t px = x;
  int64_t py = y;
  return px >= left && px < right && py >= top && py < bottom;
}
unsigned zdesk_hit(const struct zdesk_view *v, int x, int y) {
  for (unsigned i = 0; i < ZDESK_CARDS; i++)
    if (covers(v->cards[i], x, y))
      return i + 1;
  for (unsigned i = 0; i < ZDESK_BOARDS * ZDESK_COLUMNS; i++)
    if (covers(v->columns[i], x, y))
      return ZDESK_COLUMN_ID + i;
  for (unsigned i = 0; i < ZDESK_BOARDS; i++)
    if (covers(v->boards[i], x, y))
      return ZDESK_BOARD_ID + i;
  return covers(v->root, x, y) ? ZDESK_ROOT : 0;
}
static bool drop_card(Workspace *w, History *h, unsigned selected,
                      unsigned id) {
  unsigned k = id - ZDESK_COLUMN_ID;
  if (id && id <= ZDESK_CARDS) {
    const Card *c = w->cards + id - 1;
    k = c->board * ZDESK_COLUMNS + c->column;
  }
  if (k >= ZDESK_BOARDS * ZDESK_COLUMNS)
    return false;
  struct zdesk_command move = {
      ZDESK_MOVE,
      selected,
      {.board = k / ZDESK_COLUMNS, .column = k % ZDESK_COLUMNS}};
  return zdesk_apply(w, h, &move, 1);
}
bool zdesk_play(struct zdesk_player *p, Workspace *w, History *h,
                struct zdesk_view *v, enum zdesk_event e, int x, int y) {
  int width = v->root.w, height = v->root.h;
  if (!zdesk_layout(w, width, height, v))
    return false;
  unsigned id = zdesk_hit(v, x, y);
  switch (e) {
  case ZDESK_CLICK:
    if (!id || id > ZDESK_CARDS)
      return false;
    p->selected = id;
    break;
  case ZDESK_DRAG: {
    if (!drop_card(w, h, p->selected, id))
      return false;
    break;
  }
  case ZDESK_KEY_UNDO:
    if (!zdesk_undo(w, h))
      return false;
    break;
  case ZDESK_KEY_REDO:
    if (!zdesk_redo(w, h))
      return false;
    break;
  default:
    return false;
  }
  if (p->selected > ZDESK_CARDS ||
      (p->selected && !w->cards[p->selected - 1].present))
    p->selected = 0;
  p->digest = zdesk_digest(w);
  return zdesk_layout(w, width, height, v);
}
