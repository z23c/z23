/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib probe, me, pause, and resume command handlers. */
#ifndef ZCL_NATIVE_CONTRIB_CLI_H
#define ZCL_NATIVE_CONTRIB_CLI_H

#include "kernel/command_registry.h"

void zcl_native_handle_fleet_contrib_probe(const struct zcl_command_request *,
                                           struct zcl_command_reply *);
void zcl_native_handle_fleet_contrib_me(const struct zcl_command_request *,
                                        struct zcl_command_reply *);
void zcl_native_handle_fleet_contrib_pause(const struct zcl_command_request *,
                                           struct zcl_command_reply *);
void zcl_native_handle_fleet_contrib_resume(const struct zcl_command_request *,
                                            struct zcl_command_reply *);

#endif
