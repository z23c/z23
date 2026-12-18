/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZIQ_INTERNAL_H
#define ZIQ_INTERNAL_H

#include "zimgqual/zimgqual.h"

struct ziq_rect {
    uint32_t x, y, w, h;
};

ziq_status ziq_check_image(const ziq_image *im, size_t *nbytes);
ziq_status ziq_check_roi(const ziq_image *im, const ziq_roi *roi,
                         struct ziq_rect *rect);
ziq_status ziq_match_images(const ziq_image *a, const ziq_image *b);

void ziq_ssim_prepared(const ziq_image *test, const ziq_image *reference,
                       const struct ziq_rect *rect, uint32_t window,
                       double range, ziq_ssim *out);

/* Validate a matched pair, resolve roi, and reject aliasing and non-finite samples. */
ziq_status ziq_prepare(const ziq_image *test, const ziq_image *reference,
                       const ziq_roi *roi, struct ziq_rect *rect, size_t *nbytes);

int ziq_ranges_overlap(const void *a, size_t an, const void *b, size_t bn);

void ziq_sha3_256(const void *bytes, size_t length, uint8_t out[ZIQ_DIGEST_LEN]);

#endif
