/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCHASSIS_DYNAMICS_H
#define ZCHASSIS_DYNAMICS_H
#include "zchassis/zchassis.h"

bool zc_transmit(const struct zchassis_coupe *c, const struct zchassis_controls *input,
                 struct zchassis_motion *s, double dt);
bool zc_links(const struct zchassis_car *car, const struct zchassis_road *road,
              struct zchassis_state *body, double dt);
#endif
