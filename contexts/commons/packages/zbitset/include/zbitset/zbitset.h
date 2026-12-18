/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZBITSET_H
#define ZBITSET_H

#include <stdint.h>

struct zbs_bits {
  uint64_t *words;
  uint32_t bit_cap;
  uint32_t word_cap;
};

struct zbs_sparse {
  uint32_t *dense;
  uint32_t *sparse;
  uint32_t cap;
  uint32_t count;
};

bool zbs_init(struct zbs_bits *b, uint64_t *words, uint32_t word_cap, uint32_t bit_cap);
bool zbs_set(struct zbs_bits *b, uint32_t bit);
bool zbs_clear(struct zbs_bits *b, uint32_t bit);
bool zbs_test(const struct zbs_bits *b, uint32_t bit, bool *out_val);
bool zbs_set_range(struct zbs_bits *b, uint32_t start, uint32_t len);
bool zbs_clear_range(struct zbs_bits *b, uint32_t start, uint32_t len);
bool zbs_count(const struct zbs_bits *b, uint32_t *out_count);
/* Inclusive scan. At bit_cap the scan is empty. */
bool zbs_next_set(const struct zbs_bits *b, uint32_t from_bit, uint32_t *out_bit,
                  bool *out_found);

/* Either input can serve as the destination. */
bool zbs_op_and(struct zbs_bits *dst, const struct zbs_bits *a, const struct zbs_bits *b);
bool zbs_op_or(struct zbs_bits *dst, const struct zbs_bits *a, const struct zbs_bits *b);
bool zbs_op_xor(struct zbs_bits *dst, const struct zbs_bits *a, const struct zbs_bits *b);
bool zbs_op_andnot(struct zbs_bits *dst, const struct zbs_bits *a, const struct zbs_bits *b);

bool zbs_sparse_init(struct zbs_sparse *s, uint32_t *dense, uint32_t *sparse, uint32_t cap);
bool zbs_sparse_insert(struct zbs_sparse *s, uint32_t id);
bool zbs_sparse_remove(struct zbs_sparse *s, uint32_t id);
bool zbs_sparse_contains(const struct zbs_sparse *s, uint32_t id, bool *out_present);

#endif
