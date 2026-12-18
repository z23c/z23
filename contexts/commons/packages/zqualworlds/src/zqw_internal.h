// SPDX-License-Identifier: Apache-2.0
#ifndef ZQW_INTERNAL_H
#define ZQW_INTERNAL_H
#include "zqualworlds/zqualworlds.h"

bool zqw_render(const struct zqw_frame *frames, struct zqw_report *r);
bool zqw_sim(const struct zqw_frame *frames, struct zqw_resources budget,
             struct zqw_report *r);
double zqw_length(double x, double y);
bool zqw_bounded(double value);
#endif
