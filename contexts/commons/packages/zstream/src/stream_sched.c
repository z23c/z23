// SPDX-License-Identifier: Apache-2.0
#include "zstr_internal.h"
#include <math.h>

bool zstr_register_page(zstr_world *w, unsigned id, zstr_bounds b) {
  if (!w || id >= ZSTR_PAGES || !isfinite(b.radius) || b.radius <= 0 ||
      !b.byte_size || b.byte_size > w->limits.max_resident_bytes ||
      b.byte_size > w->limits.max_upload_bytes_per_frame)
    return false;
  for (unsigned j = 0; j < 3; j++)
    if (!isfinite(b.center[j]))
      return false;
  zstr_lock(w);
  if (w->pages[id].bounds.byte_size)
    return zstr_unlock(w, false);
  w->pages[id].bounds = b;
  return zstr_unlock(w, true);
}

bool zstr_pin(zstr_world *w, unsigned id, bool pinned) {
  if (!w || id >= ZSTR_PAGES)
    return false;
  zstr_lock(w);
  zstr_page *p = &w->pages[id];
  if (!p->bounds.byte_size || p->state == ZSTR_EVICTING)
    return zstr_unlock(w, false);
  p->pinned = pinned;
  return zstr_unlock(w, true);
}

static void completed(zstr_world *w, zstr_page *p, bool evict, bool success) {
  if (success && evict) {
    w->stats.evictions++;
    w->stats.resident_bytes -= p->bounds.byte_size;
  } else if (success) {
    w->stats.resident_bytes += p->bounds.byte_size;
  } else {
    w->stats.hitches++;
  }
  if (success == evict) {
    w->stats.reserved_bytes -= p->bounds.byte_size;
    p->state = ZSTR_UNLOADED;
  } else {
    p->state = ZSTR_RESIDENT;
  }
  p->operation = 0;
}

bool zstr_complete(zstr_world *w, zstr_command c, bool success) {
  if (!w || c.owner != w || c.page_id >= ZSTR_PAGES || !c.operation)
    return false;
  zstr_lock(w);
  zstr_page *p = &w->pages[c.page_id];
  if (p->operation != c.operation || p->bounds.byte_size != c.bytes ||
      p->state != (c.evict ? ZSTR_EVICTING : ZSTR_UPLOADING))
    return zstr_unlock(w, false);
  completed(w, p, c.evict, success);
  return zstr_unlock(w, true);
}

static double priority(zstr_camera cam, zstr_bounds b) {
  double distance = 1;
  for (unsigned j = 0; j < 3; j++) {
    double predicted = cam.pos[j] + (double)cam.vel[j] * cam.lookahead_s;
    double delta = b.center[j] - predicted;
    distance += delta * delta;
  }
  return (double)b.radius * b.radius / (distance * (1.0 + b.lod_level));
}

static uint64_t prepare(zstr_world *w, zstr_camera cam, double *scores) {
  uint64_t pending = 0;
  for (unsigned i = 0; i < ZSTR_PAGES; i++) {
    zstr_page *p = &w->pages[i];
    if (!p->bounds.byte_size)
      continue;
    if (p->state == ZSTR_UNLOADED)
      p->state = ZSTR_QUEUED;
    if (p->state == ZSTR_EVICTING)
      pending += p->bounds.byte_size;
    scores[i] = p->pinned ? HUGE_VAL : priority(cam, p->bounds);
  }
  return pending;
}

static unsigned choose(zstr_world *w, const double *scores, bool evict) {
  unsigned best = ZSTR_PAGES;
  uint64_t left = w->limits.max_upload_bytes_per_frame - w->stats.upload_bytes;
  for (unsigned i = 0; i < ZSTR_PAGES; i++) {
    const zstr_page *p = &w->pages[i];
    if (evict) {
      if (p->state != ZSTR_RESIDENT || p->pinned || p->borrows)
        continue;
    } else if (p->state != ZSTR_QUEUED || p->bounds.byte_size > left) {
      continue;
    }
    if (best == ZSTR_PAGES ||
        (evict ? scores[i] < scores[best] : scores[i] > scores[best]))
      best = i;
  }
  return best;
}

static void emit(zstr_world *w, unsigned id, bool evict, zstr_frame *out) {
  zstr_page *p = &w->pages[id];
  p->operation = ++w->serial;
  p->state = evict ? ZSTR_EVICTING : ZSTR_UPLOADING;
  uint64_t bytes = p->bounds.byte_size;
  if (!evict) {
    w->stats.reserved_bytes += bytes;
    w->stats.upload_bytes += bytes;
  }
  out->commands[out->count++] =
      (zstr_command){w, p->operation, bytes, id, evict};
}

void zstr_schedule(zstr_world *w, zstr_camera cam, zstr_frame *out) {
  double scores[ZSTR_PAGES] = {};
  uint64_t pending = prepare(w, cam, scores);
  while (out->count < w->limits.max_ops_per_frame && w->serial < UINT64_MAX) {
    unsigned load = choose(w, scores, false);
    if (load == ZSTR_PAGES)
      break;
    uint64_t free_bytes =
        w->limits.max_resident_bytes - w->stats.reserved_bytes;
    uint64_t need = w->pages[load].bounds.byte_size;
    if (need <= free_bytes) {
      emit(w, load, false, out);
      continue;
    }
    // Pending releases prevent redundant evictions but cannot fund uploads.
    if (need - free_bytes <= pending)
      break;
    unsigned victim = choose(w, scores, true);
    if (victim == ZSTR_PAGES || scores[victim] >= scores[load])
      break;
    emit(w, victim, true, out);
    pending += w->pages[victim].bounds.byte_size;
  }
}
