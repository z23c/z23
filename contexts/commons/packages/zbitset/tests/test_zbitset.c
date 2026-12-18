/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbitset/zbitset.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    digest ^= value & 255;
    digest *= UINT64_C(1099511628211);
    value >>= 8;
  }
}

static void check_scan(const struct zbs_bits *b) {
  uint32_t total = 0;
  for (uint32_t start = 0; start <= b->bit_cap; ++start) {
    uint32_t expected = start;
    while (expected < b->bit_cap) {
      bool on;
      assert(zbs_test(b, expected, &on));
      if (on) break;
      ++expected;
    }
    uint32_t bit = UINT32_MAX;
    bool found = true;
    assert(zbs_next_set(b, start, &bit, &found));
    assert(found == (expected < b->bit_cap));
    assert(bit == (found ? expected : 0));
    total += found && bit == start;
    mix(bit);
  }
  uint32_t count;
  assert(zbs_count(b, &count));
  assert(count == total);
}

static void ranges(void) {
  struct zbs_bits b;
  uint64_t words[4] = {1, 2, 3, 4};
  assert(zbs_init(&b, words, 4, 130));
  for (unsigned i = 0; i < 4; ++i) assert(words[i] == 0);
  check_scan(&b);
  for (uint32_t start = 0; start <= 130; ++start) {
    for (uint32_t end = start; end <= 130; ++end) {
      assert(zbs_set_range(&b, start, end - start));
      for (uint32_t i = 0; i < 130; ++i) {
        bool on;
        assert(zbs_test(&b, i, &on));
        assert(on == (start <= i && i < end));
      }
      assert(words[2] <= 3);
      assert(words[3] == 0);
      assert(zbs_clear_range(&b, start, end - start));
      assert((words[0] | words[1] | words[2]) == 0);
    }
  }
  assert(zbs_set_range(&b, 0, 130));
  assert(zbs_clear_range(&b, 1, 128));
  assert(words[0] == 1 && words[1] == 0 && words[2] == 2);
  check_scan(&b);
  assert(zbs_clear(&b, 129));
  assert(zbs_set(&b, 63));
  assert(words[0] == (UINT64_C(1) << 63) + 1 && words[2] == 0);
  check_scan(&b);
}

typedef bool (*operation)(struct zbs_bits *, const struct zbs_bits *, const struct zbs_bits *);

static void algebra(void) {
  const operation ops[] = {zbs_op_and, zbs_op_or, zbs_op_xor, zbs_op_andnot};
  for (unsigned op = 0; op < 4; ++op) {
    for (unsigned alias = 0; alias < 3; ++alias) {
      uint64_t x[3], y[4], z[3];
      struct zbs_bits a, b, c;
      assert(zbs_init(&a, x, 3, 130));
      assert(zbs_init(&b, y, 4, 130));
      assert(zbs_init(&c, z, 3, 130));
      assert(zbs_set_range(&a, 32, 98));
      assert(zbs_set_range(&b, 0, 65));
      assert(zbs_set(&b, 129));
      struct zbs_bits *targets[] = {&c, &a, &b};
      struct zbs_bits *dst = targets[alias];
      assert(ops[op](dst, &a, &b));
      for (uint32_t i = 0; i < 130; ++i) {
        bool left = i >= 32, right = i < 65 || i == 129;
        bool expected[] = {left && right, left || right, left != right, left && !right};
        bool on;
        assert(zbs_test(dst, i, &on));
        assert(on == expected[op]);
      }
      assert(dst->words[2] <= 3);
      check_scan(dst);
    }
  }
}

static void rejected_bits(void) {
  struct zbs_bits a, b;
  uint64_t x[2] = {5, 6}, y[2];
  assert(!zbs_init(&a, x, 1, UINT32_MAX));
  assert(!a.words && !a.word_cap && !a.bit_cap);
  assert(x[0] == 5);
  assert(!zbs_init(&a, x, 2, 0));
  assert(!zbs_init(&a, NULL, 2, 1));
  uint32_t n = 9;
  assert(!zbs_count(&a, &n));
  assert(n == 0);
  assert(zbs_init(&a, x, 2, 128));
  assert(zbs_init(&b, y, 2, 127));
  y[1] = UINT64_MAX; /* Deliberately contaminate padding before algebra. */
  assert(zbs_op_or(&b, &b, &b));
  assert(y[1] == UINT64_MAX >> 1);
  assert(zbs_set_range(&a, 0, 128));
  assert(zbs_op_and(&a, &a, &a));
  assert(!zbs_op_and(&a, &a, &b));
  assert(!zbs_op_or(&a, &b, &a));
  assert(!zbs_op_xor(&a, &b, &b));
  assert(!zbs_op_andnot(&a, NULL, &b));
  assert(!zbs_clear_range(&a, 127, UINT32_MAX));
  assert(!zbs_set_range(&a, UINT32_MAX, 2));
  assert(!zbs_set(&a, 128));
  assert(!zbs_clear(&a, 128));
  assert(x[0] == UINT64_MAX && x[1] == UINT64_MAX);
  check_scan(&a);
}

static void rejected_outputs(void) {
  struct zbs_bits b;
  uint64_t word;
  assert(zbs_init(&b, &word, 1, 1));
  bool found = true;
  uint32_t bit = 7;
  assert(!zbs_next_set(&b, 2, &bit, &found));
  assert(!found && !bit);
  found = true;
  assert(!zbs_next_set(&b, 0, NULL, &found));
  assert(!found);
  bit = 7;
  assert(!zbs_next_set(&b, 0, &bit, NULL));
  assert(!bit);
  found = true;
  assert(!zbs_test(&b, 1, &found));
  assert(!found);
  assert(!zbs_count(&b, NULL));
  assert(!zbs_test(&b, 0, NULL));
}

enum { capacity = 23 };

static void check_set(const struct zbs_sparse *s, const bool *ref) {
  uint32_t count = 0;
  for (uint32_t id = 0; id < capacity; ++id) {
    bool present;
    assert(zbs_sparse_contains(s, id, &present));
    assert(present == ref[id]);
    count += ref[id];
  }
  assert(s->count == count);
  for (uint32_t i = 0; i < count; ++i) {
    uint32_t id = s->dense[i];
    assert(id < capacity);
    assert(ref[id]);
    assert(s->sparse[id] == i);
    mix(id);
  }
}

static void seeded_set(void) {
  uint32_t dense[capacity], sparse[capacity];
  bool ref[capacity] = {0};
  struct zbs_sparse s;
  assert(zbs_sparse_init(&s, dense, sparse, capacity));
  uint32_t seed = 271;
  for (unsigned step = 0; step < 200; ++step) {
    seed = seed * UINT32_C(1664525) + UINT32_C(1013904223);
    uint32_t id = (seed >> 8) % capacity;
    switch (seed % 3) {
    case 0:
      assert(zbs_sparse_insert(&s, id) == !ref[id]);
      ref[id] = true;
      break;
    case 1:
      assert(zbs_sparse_remove(&s, id) == ref[id]);
      ref[id] = false;
      break;
    default: {
      bool present;
      assert(zbs_sparse_contains(&s, id, &present));
      assert(present == ref[id]);
      break;
    }
    }
    check_set(&s, ref);
  }
}

static void sparse_edges(void) {
  uint32_t dense[3], sparse[3], before[3], indices[3];
  struct zbs_sparse s;
  assert(!zbs_sparse_init(&s, dense, dense, 3));
  assert(!zbs_sparse_init(&s, dense, sparse, 0));
  assert(!s.dense && !s.sparse && !s.count && !s.cap);
  assert(zbs_sparse_init(&s, dense, sparse, 3));
  for (uint32_t i = 0; i < 3; ++i) assert(zbs_sparse_insert(&s, i));
  assert(zbs_sparse_remove(&s, 0));
  assert(dense[0] == 2 && sparse[2] == 0);
  memcpy(before, dense, sizeof dense);
  memcpy(indices, sparse, sizeof sparse);
  assert(!zbs_sparse_insert(&s, 2));
  assert(!zbs_sparse_remove(&s, 0));
  assert(!zbs_sparse_insert(&s, 3));
  assert(!zbs_sparse_remove(&s, 3));
  bool present = true;
  assert(!zbs_sparse_contains(&s, 3, &present));
  assert(!present);
  assert(s.count == 2);
  assert(!memcmp(before, dense, sizeof dense));
  assert(!memcmp(indices, sparse, sizeof sparse));
  assert(zbs_sparse_remove(&s, 1));
  assert(zbs_sparse_remove(&s, 2));
  assert(s.count == 0);
}

int main(void) {
  ranges();
  algebra();
  rejected_bits();
  rejected_outputs();
  seeded_set();
  sparse_edges();
  assert(digest == UINT64_C(0x8d49788cde7ba8dc));
  printf("FNV-1a-64 %016" PRIx64 "\n", digest);
  return 0;
}
