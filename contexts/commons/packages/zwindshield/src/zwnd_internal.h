/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWND_INTERNAL_H
#define ZWND_INTERNAL_H

#include "zwindshield/zwindshield.h"

#define ZWND_MAGIC UINT32_C(0x5A574E44)
#define ZWND_PI 3.14159265358979323846

float zwnd_clampf(float v, float lo, float hi);
double zwnd_clampd(double v, double lo, double hi);
float zwnd_cell_opacity(const zwnd_cell *c);

enum zcontract_err zwnd_validate_config(const zwnd_config *cfg);
enum zcontract_err zwnd_validate_input(const zwnd_input *in);
void zwnd_step_weather(zwnd_state *ws, const zwnd_input *in, double dt_s);
void zwnd_step_defrost(zwnd_state *ws, const zwnd_input *in, double dt_s);
void zwnd_step_wipers(zwnd_state *ws, const zwnd_input *in, double dt_s);
void zwnd_update_metrics(zwnd_state *ws);

#endif
