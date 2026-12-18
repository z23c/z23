/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCM_INTERNAL_H
#define ZCM_INTERNAL_H

#include <zcodemkt/zcodemkt.h>

enum { ZCM_ONE = ZCM_UNITS_PER_CREDIT };

bool zcm_overlap(const void *a, size_t an, const void *b, size_t bn);
bool zcm_external(const struct zcm_book *book, const void *p, size_t bytes);
bool zcm_open(const struct zcm_book *book, uint32_t market_id);
void zcm_market_shares(const struct zcm_market *market, double *q);
long double zcm_quote(const double *q, uint8_t k, double b, uint8_t outcome, double delta);

#endif
