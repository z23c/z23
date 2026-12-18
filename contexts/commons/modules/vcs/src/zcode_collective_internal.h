/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Internal shared helpers for strictly advisory collective views. */
#ifndef ZCL_VCS_ZCODE_COLLECTIVE_INTERNAL_H
#define ZCL_VCS_ZCODE_COLLECTIVE_INTERNAL_H

#include "vcs/zcode_collective.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum vcs_zcode_collective_error (*zcl_col_ser_fn)(
    const void *obj, uint8_t *wire);

enum vcs_zcode_collective_error zcl_col_check_disjoint(
    const void *a, size_t a_len, const void *b, size_t b_len);

bool zcl_col_root_nonzero(const uint8_t root[32]);

bool zcl_col_all_roots_nonzero(const uint8_t *const *roots, size_t count);

bool zcl_col_advisory_ok(bool advisory_only, bool may_execute,
                         bool may_accept, bool may_schedule);

enum vcs_zcode_collective_error zcl_col_prep_serialize(
    const void *obj, size_t obj_sz, uint8_t *out, size_t wire_len);

enum vcs_zcode_collective_error zcl_col_prep_parse(
    const uint8_t *wire, size_t wire_len, size_t expect_len,
    const uint8_t magic[8], size_t auth_off, void *out, size_t out_sz);

enum vcs_zcode_collective_error zcl_col_object_root(
    const void *obj, size_t obj_sz, zcl_col_ser_fn ser,
    const char *domain, uint8_t *wire_buf, size_t wire_len, uint8_t out[32]);

uint16_t zcl_col_sort_lower_median_u16(uint16_t *vals, size_t count);

enum vcs_zcode_collective_error zcl_col_sort_unique_roots(
    uint8_t (*roots)[32], size_t count);

enum vcs_zcode_collective_error zcl_col_check_root_list_ordered(
    const uint8_t (*roots)[32], size_t count, size_t cap, bool strict);

#endif /* ZCL_VCS_ZCODE_COLLECTIVE_INTERNAL_H */
