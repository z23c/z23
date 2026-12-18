/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAW_CHECK_H
#define ZAW_CHECK_H

#include "zagentworld/zagentworld.h"

void zaw_t_req(zaw_request *r, zaw_op op);
zaw_session *zaw_t_fresh(void);
int zaw_t_tx(zaw_session *s);
int zaw_t_cycle(zaw_session *s, double x);
int zaw_check_core(void);
int zaw_check_parity(void);

#endif
