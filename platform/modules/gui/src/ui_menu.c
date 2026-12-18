/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: context menus. A menu is a title-less dialog named "<anchor>_pop":
 * the layout opens it under the anchor, or under the selected row of an
 * anchor table at the pointer; it dims nothing, closes on an outside click or
 * Escape, and every item is a button that fires its action. Screens build a
 * menu with these three calls instead of hand-writing the dialog and items,
 * so every context menu in the program looks and behaves the same. */
#include <stdio.h>
#include <string.h>

#include "gui/ui.h"

void gui_menu_begin(struct gui_tree *t, const char *anchor_id, const char *close_action)
{
    char id[GUI_ID_MAX];
    snprintf(id, sizeof(id), "%.27s_pop", anchor_id ? anchor_id : "");
    gui_dialog(t, id, "", close_action ? close_action : "");
}

void gui_menu_item(struct gui_tree *t, const char *id, const char *label, const char *action, bool enabled)
{
    gui_button(t, id ? id : "", GS_MENU_ITEM, label ? label : "", action ? action : "");
    if (!enabled) gui_flag(t, GUI_F_DISABLED);
}

void gui_menu_end(struct gui_tree *t) { gui_end(t); }
