/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: crisp antialiased Inter SemiBold/Medium typography for Redshift UI & LIVE C23 overlay. */
#ifndef SKY_COMBAT_OPENWORLD_REDSHIFT_FONT_H
#define SKY_COMBAT_OPENWORLD_REDSHIFT_FONT_H

#include "raylib.h"
#include <stdbool.h>

void rs_ui_font_init(void);
void rs_ui_font_free(void);
void rs_ui_draw_text(const char *text, float x, float y, float size, Color color, bool bold);
void rs_ui_draw_text_shadow(const char *text, float x, float y, float size, Color color, bool bold);
float rs_ui_measure_text(const char *text, float size, bool bold);

#endif /* SKY_COMBAT_OPENWORLD_REDSHIFT_FONT_H */
