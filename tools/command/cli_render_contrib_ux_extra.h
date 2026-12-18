/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Shared volunteer-card helpers. The autopilot card, the me live-status
 * line, and the init next-step list live in the extra translation unit
 * so the primary renderer stays under its line ceiling. */

#ifndef ZCL_CLI_RENDER_CONTRIB_UX_EXTRA_H
#define ZCL_CLI_RENDER_CONTRIB_UX_EXTRA_H

#include "command/cli_render.h"

struct json_value;

void zcl_cli_ux_san(struct buf *b, const char *s, int keep_nl);
void zcl_cli_ux_render_init_host(struct buf *b, const struct json_value *doc);
void zcl_cli_ux_render_init_next(struct buf *b, const struct json_value *doc);
void zcl_cli_ux_render_me_live(struct buf *b, const struct json_value *doc);
void zcl_cli_ux_render_me_drivers(struct buf *b, const struct json_value *doc);
void zcl_cli_ux_render_autopilot(struct buf *b, const struct json_value *doc);

#endif
