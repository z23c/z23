/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZAE_INTERNAL_H
#define ZAE_INTERNAL_H

#include "zautoexpose/zautoexpose.h"

#include <stddef.h>
#include <stdint.h>

enum zcontract_err zae_check_params(const struct zae_params *params);
enum zcontract_err zae_image_bytes(uint32_t width, uint32_t height, size_t *out_bytes);
bool zae_ranges_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
enum zcontract_err zae_scan_rgb(const float *rgb, size_t pixels);
double zae_luma(float r, float g, float b);
int32_t zae_quantize(float value);

#endif
