// SPDX-License-Identifier: Apache-2.0
#include "zstr_internal.h"

static bool intersects(zstr_revision r, const void *p, size_t n) {
  return r.rev && overlaps(r.data, r.size, p, n);
}

bool zstr_external(const zstr_world *w, const void *p, size_t n) {
  if (!p || !n || n - 1 > UINTPTR_MAX - (uintptr_t)p ||
      overlaps(w, sizeof *w, p, n))
    return false;
  for (unsigned i = 0; i < ZSTR_SLOTS; i++) {
    const zstr_slot *s = &w->slots[i];
    if (intersects(s->active, p, n) || intersects(s->prev, p, n) ||
        intersects(s->staged, p, n))
      return false;
  }
  return true;
}

static bool valid_buffers(zstr_world *w, const void *data, size_t n,
                          const uint8_t *expected) {
  if (!expected || !data || !n || overlaps(data, n, expected, 32))
    return false;
  zstr_lock(w);
  return zstr_unlock(w, zstr_external(w, data, n) &&
                            zstr_external(w, expected, 32));
}

bool zstr_stage_revision(zstr_world *w, unsigned id, uint64_t rev,
                         const void *data, size_t n,
                         const uint8_t expected[32]) {
  if (!w || id >= ZSTR_SLOTS || !rev || !valid_buffers(w, data, n, expected))
    return false;

  // The producer owns immutable input while hashing outside the frame lock.
  zstr_revision r = {.rev = rev, .data = data, .size = n};
  zstr_hash(data, n, r.content_hash);
  if (memcmp(expected, r.content_hash, 32))
    return false;
  zstr_lock(w);
  zstr_slot *s = &w->slots[id];
  if (s->probation || s->staged.rev || rev != s->active.rev + 1 ||
      !zstr_external(w, data, n))
    return zstr_unlock(w, false);
  s->staged = r;
  return zstr_unlock(w, true);
}

bool zstr_commit_swap(zstr_world *w, unsigned id) {
  if (!w || id >= ZSTR_SLOTS)
    return false;
  zstr_lock(w);
  zstr_slot *s = &w->slots[id];
  if (!s->staged.rev || s->prev.rev)
    return zstr_unlock(w, false);
  s->prev = s->active;
  s->active = s->staged;
  s->staged = (zstr_revision){};
  s->probation = s->prev.rev != 0;
  return zstr_unlock(w, true);
}

static void restore(zstr_world *w, zstr_slot *s) {
  zstr_revision bad = s->active;
  s->active = s->prev;
  s->prev = bad;
  s->probation = false;
  w->stats.rollbacks++;
}

bool zstr_rollback(zstr_world *w, unsigned id) {
  if (!w || id >= ZSTR_SLOTS)
    return false;
  zstr_lock(w);
  zstr_slot *s = &w->slots[id];
  if (!s->probation)
    return zstr_unlock(w, false);
  restore(w, s);
  return zstr_unlock(w, true);
}

void zstr_finish_frame(zstr_world *w, uint64_t faults, zstr_frame *out) {
  for (unsigned i = 0; i < ZSTR_SLOTS; i++) {
    zstr_slot *s = &w->slots[i];
    if (s->probation && ((faults >> i) & 1))
      restore(w, s);
    s->probation = false;
    if (s->prev.rev && !s->prev.borrows) {
      out->released[i] = s->prev.data;
      s->prev = (zstr_revision){};
      w->stats.reclaimed++;
    }
  }
}

static bool issue(zstr_world *w, zstr_borrow b, unsigned *count,
                  zstr_borrow *out) {
  if (w->serial == UINT64_MAX || !zstr_external(w, out, sizeof *out))
    return false;
  for (unsigned i = 0; i < ZSTR_LEASES; i++) {
    if (w->leases[i].ticket)
      continue;
    b.owner = w;
    b.ticket = ++w->serial;
    b.index = i;
    w->leases[i] = b;
    *out = b;
    ++*count;
    return true;
  }
  return false;
}

bool zstr_borrow_begin(zstr_world *w, unsigned id, zstr_borrow *out) {
  if (!w || id >= ZSTR_SLOTS)
    return false;
  zstr_lock(w);
  zstr_revision *r = &w->slots[id].active;
  zstr_borrow b = {.id = id, .rev = r->rev, .data = r->data, .size = r->size};
  return zstr_unlock(w, r->rev && issue(w, b, &r->borrows, out));
}

bool zstr_page_begin(zstr_world *w, unsigned id, zstr_borrow *out) {
  if (!w || id >= ZSTR_PAGES)
    return false;
  zstr_lock(w);
  zstr_page *p = &w->pages[id];
  zstr_borrow b = {.id = id, .page = true};
  return zstr_unlock(w, p->state == ZSTR_RESIDENT &&
                            issue(w, b, &p->borrows, out));
}

static bool matches(zstr_borrow a, zstr_borrow b) {
  return a.ticket && a.ticket == b.ticket && a.owner == b.owner &&
         a.id == b.id && a.page == b.page && a.rev == b.rev &&
         a.data == b.data && a.size == b.size;
}

bool zstr_borrow_end(zstr_world *w, zstr_borrow b) {
  if (!w || b.index >= ZSTR_LEASES)
    return false;
  zstr_lock(w);
  if (!matches(b, w->leases[b.index]))
    return zstr_unlock(w, false);
  if (b.page) {
    w->pages[b.id].borrows--;
  } else {
    zstr_slot *s = &w->slots[b.id];
    zstr_revision *r = s->active.rev == b.rev ? &s->active : &s->prev;
    r->borrows--;
  }
  w->leases[b.index] = (zstr_borrow){};
  return zstr_unlock(w, true);
}
