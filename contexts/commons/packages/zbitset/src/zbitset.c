/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbitset/zbitset.h"

#include <stdbit.h>
#include <string.h>

static uint32_t word_count(uint32_t bits) {
  return bits / 64 + (bits % 64 != 0);
}

static bool ready(const struct zbs_bits *b) {
  return b && b->words && b->bit_cap && b->word_cap >= word_count(b->bit_cap);
}

bool zbs_init(struct zbs_bits *b, uint64_t *words, uint32_t word_cap, uint32_t bit_cap) {
  if (!b) return false;
  *b = (struct zbs_bits){0};
  if (!words || !bit_cap || word_cap < word_count(bit_cap) ||
      (uintmax_t)word_cap * sizeof(*words) > SIZE_MAX) return false;
  memset(words, 0, word_cap * sizeof(*words));
  *b = (struct zbs_bits){words, bit_cap, word_cap};
  return true;
}

static uint64_t bit_mask(uint32_t bit) {
  return UINT64_C(1) << (bit % 64);
}

bool zbs_set(struct zbs_bits *b, uint32_t bit) {
  if (!ready(b) || bit >= b->bit_cap) return false;
  b->words[bit / 64] |= bit_mask(bit);
  return true;
}

bool zbs_clear(struct zbs_bits *b, uint32_t bit) {
  if (!ready(b) || bit >= b->bit_cap) return false;
  b->words[bit / 64] &= ~bit_mask(bit);
  return true;
}

bool zbs_test(const struct zbs_bits *b, uint32_t bit, bool *out_val) {
  if (!out_val) return false;
  *out_val = false;
  if (!ready(b) || bit >= b->bit_cap) return false;
  *out_val = (b->words[bit / 64] & bit_mask(bit)) != 0;
  return true;
}

/* Low bits through the last bit before a positive exclusive endpoint. */
static uint64_t end_mask(uint32_t end) {
  return UINT64_MAX >> (63 - (end - 1) % 64);
}

static bool edit_range(struct zbs_bits *b, uint32_t start, uint32_t len, bool set) {
  if (!ready(b) || start > b->bit_cap || len > b->bit_cap - start) return false;
  if (!len) return true;
  uint32_t end = start + len;
  uint32_t last = (end - 1) / 64;
  uint64_t mask = UINT64_MAX << (start % 64);
  for (uint32_t i = start / 64; i <= last; ++i) {
    if (i == last) mask &= end_mask(end);
    if (set) b->words[i] |= mask;
    else b->words[i] &= ~mask;
    mask = UINT64_MAX;
  }
  return true;
}

bool zbs_set_range(struct zbs_bits *b, uint32_t start, uint32_t len) {
  return edit_range(b, start, len, true);
}

bool zbs_clear_range(struct zbs_bits *b, uint32_t start, uint32_t len) {
  return edit_range(b, start, len, false);
}

bool zbs_count(const struct zbs_bits *b, uint32_t *out_count) {
  if (!out_count) return false;
  *out_count = 0;
  if (!ready(b)) return false;
  uint32_t n = word_count(b->bit_cap);
  uint32_t total = 0;
  for (uint32_t i = 0; i < n; ++i)
    total += stdc_count_ones(b->words[i]);
  *out_count = total;
  return true;
}

bool zbs_next_set(const struct zbs_bits *b, uint32_t from_bit, uint32_t *out_bit,
                  bool *out_found) {
  if (out_bit) *out_bit = 0;
  if (out_found) *out_found = false;
  if (!out_bit || !out_found || !ready(b) || from_bit > b->bit_cap) return false;
  uint32_t n = word_count(b->bit_cap);
  uint64_t mask = UINT64_MAX << (from_bit % 64);
  for (uint32_t i = from_bit / 64; i < n; ++i) {
    uint64_t word = b->words[i] & mask;
    if (word) {
      *out_bit = i * 64 + stdc_trailing_zeros(word);
      *out_found = true;
      break;
    }
    mask = UINT64_MAX;
  }
  return true;
}

static bool compatible(const struct zbs_bits *dst, const struct zbs_bits *a,
                       const struct zbs_bits *b) {
  return ready(dst) && ready(a) && ready(b) &&
         dst->bit_cap == a->bit_cap && a->bit_cap == b->bit_cap;
}

bool zbs_op_and(struct zbs_bits *dst, const struct zbs_bits *a, const struct zbs_bits *b) {
  if (!compatible(dst, a, b)) return false;
  uint32_t n = word_count(dst->bit_cap);
  for (uint32_t i = 0; i < n; ++i)
    dst->words[i] = a->words[i] & b->words[i];
  dst->words[n - 1] &= end_mask(dst->bit_cap);
  return true;
}

bool zbs_op_or(struct zbs_bits *dst, const struct zbs_bits *a, const struct zbs_bits *b) {
  if (!compatible(dst, a, b)) return false;
  uint32_t n = word_count(dst->bit_cap);
  for (uint32_t i = 0; i < n; ++i)
    dst->words[i] = a->words[i] | b->words[i];
  dst->words[n - 1] &= end_mask(dst->bit_cap);
  return true;
}

bool zbs_op_xor(struct zbs_bits *dst, const struct zbs_bits *a, const struct zbs_bits *b) {
  if (!compatible(dst, a, b)) return false;
  uint32_t n = word_count(dst->bit_cap);
  for (uint32_t i = 0; i < n; ++i)
    dst->words[i] = a->words[i] ^ b->words[i];
  dst->words[n - 1] &= end_mask(dst->bit_cap);
  return true;
}

bool zbs_op_andnot(struct zbs_bits *dst, const struct zbs_bits *a, const struct zbs_bits *b) {
  if (!compatible(dst, a, b)) return false;
  uint32_t n = word_count(dst->bit_cap);
  for (uint32_t i = 0; i < n; ++i)
    dst->words[i] = a->words[i] & ~b->words[i];
  dst->words[n - 1] &= end_mask(dst->bit_cap);
  return true;
}

bool zbs_sparse_init(struct zbs_sparse *s, uint32_t *dense, uint32_t *sparse, uint32_t cap) {
  if (!s) return false;
  *s = (struct zbs_sparse){0};
  if (!dense || !sparse || dense == sparse || !cap ||
      (uintmax_t)cap * sizeof(*dense) > SIZE_MAX) return false;
  memset(dense, 0, cap * sizeof(*dense));
  memset(sparse, 0, cap * sizeof(*sparse));
  *s = (struct zbs_sparse){dense, sparse, cap, 0};
  return true;
}

bool zbs_sparse_contains(const struct zbs_sparse *s, uint32_t id, bool *out_present) {
  if (!out_present) return false;
  *out_present = false;
  if (!s || !s->dense || !s->sparse || s->count > s->cap || id >= s->cap) return false;
  uint32_t index = s->sparse[id];
  *out_present = index < s->count && s->dense[index] == id;
  return true;
}

bool zbs_sparse_insert(struct zbs_sparse *s, uint32_t id) {
  bool present;
  if (!zbs_sparse_contains(s, id, &present) || present || s->count == s->cap) return false;
  s->sparse[id] = s->count;
  s->dense[s->count++] = id;
  return true;
}

bool zbs_sparse_remove(struct zbs_sparse *s, uint32_t id) {
  bool present;
  if (!zbs_sparse_contains(s, id, &present) || !present) return false;
  uint32_t index = s->sparse[id];
  uint32_t last = s->dense[--s->count];
  s->dense[index] = last;
  s->sparse[last] = index;
  s->dense[s->count] = 0;
  s->sparse[id] = 0;
  return true;
}
