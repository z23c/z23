/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: JSON reply for one autopilot tick, including guardrails,
 *          a recorded lesson, and the verified-impact receipt. */
#ifndef ZCL_NATIVE_CONTRIB_AUTOPILOT_FEEDBACK_H
#define ZCL_NATIVE_CONTRIB_AUTOPILOT_FEEDBACK_H

#include "command/native_contrib_autopilot.h"
#include "kernel/command_registry.h"

int ap_feedback_emit(struct zcl_command_reply *reply, int ticks,
                     const struct zcl_contrib_autopilot_result *result);
void ap_feedback_reset(struct zcl_command_reply *reply);

#endif
