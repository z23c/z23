/* purpose: Name the fleet scope when a public slug read misses a held page. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "boot_fleet_board_wiki_scope_internal.h"

const char *boot_fleet_wiki_missing_message(struct node_db *ndb,
    enum fleet_wiki_view view, const char *slug, struct db_fleet_board_post *row)
{
    if (view == FLEET_WIKI_VIEW_PUBLIC && slug &&
        db_fleet_board_wiki_read_in(ndb, FLEET_WIKI_VIEW_FLEET, slug, row))
        return "This node has a fleet-only version of this page, but no public version. Read it with scope=fleet.";
    return "no wiki page with that slug is held here";
}
