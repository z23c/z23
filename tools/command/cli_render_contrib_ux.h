/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Human ASCII cards for the volunteer probe, me, init, next, pause,
 * resume and autopilot documents. Canonical JSON is unchanged. A short
 * buffer, a machine caller, or an unrecognized schema returns 0. */

#ifndef ZCL_CLI_RENDER_CONTRIB_UX_H
#define ZCL_CLI_RENDER_CONTRIB_UX_H

#include <stddef.h>

struct json_value;
struct zcl_cli_render_env;

/* Bytes written, always < cap and NUL-terminated, or 0 when the caller
 * must print the canonical JSON. On 0, out[0] is NUL when out and cap allow. */
size_t zcl_cli_render_contrib_ux(const struct json_value *root,
                                 const char *command_path,
                                 const struct zcl_cli_render_env *env,
                                 char *out, size_t cap);

#endif
