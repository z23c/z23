/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: The one rule for what counts as a change to persistent-schema code
 *          between two commits. Shared by the dev.ship leaf (tools/command/
 *          native_dev_ship.c) and ship.sh's rollback gate (build/bin/
 *          z23-ship-gate, tools/dev/ship_schema_gate.c), which ship.sh's local
 *          and remote legs both call: a dry run previews the decision the real
 *          run makes. Pure C: no git and no I/O; callers hand it the header's
 *          text and a `git diff -U0` text. */
#ifndef Z23_COMMAND_SHIP_SCHEMA_RULE_H
#define Z23_COMMAND_SHIP_SCHEMA_RULE_H

#include <stdbool.h>
#include <stddef.h>

/* The header whose NODE_DB_SCHEMA_LATEST names the schema version, and the
 * pathspecs whose added lines are read for DDL. */
#define ZCL_SHIP_SCHEMA_HEADER "engine/models/include/models/database.h"
#define ZCL_SHIP_SCHEMA_PATHSPECS                                              \
    {                                                                          \
        "engine/models/src/database*.c",                                       \
        "engine/models/include/models/database*.h",                            \
        "engine/models/src/schema_migration.c",                                 \
        "engine/models/include/models/schema_migration.h",                     \
    }

/* What a candidate that may touch persistent-schema code may do to rollback.
 * The gate's exit codes begin with these. */
enum zcl_ship_schema_verdict {
    ZCL_SHIP_SCHEMA_NONE = 0,   /* no change: rollback stays armed */
    ZCL_SHIP_SCHEMA_REFUSE = 1, /* changed, one-way not accepted: refuse */
    ZCL_SHIP_SCHEMA_ACCEPT = 2, /* changed and accepted: rollback disarmed */
};

/* The digits of the leading `#define NODE_DB_SCHEMA_LATEST <digits>` in the
 * header's text at one commit, into out (24 bytes). False when the text is
 * NULL, holds no such line, or the digits do not fit: an unreadable version
 * is a change, failing closed. */
bool zcl_ship_schema_version(const char *header_text, char out[24]);

/* True when the schema version differs between the header's text at two
 * commits, or cannot be read on either side: an unreadable version is a
 * change, failing closed. */
bool zcl_ship_schema_version_moved(const char *before_header,
                                   const char *after_header);

/* True when an added diff line, without its + marker, creates, alters or
 * drops a table, index, view or trigger, or names user_version, matching
 * case-insensitively with single spaces, unless the line is entirely a C
 * comment: a whole block comment, an unclosed opener, a block-comment body
 * line, or a slash-slash line. Code after a comment on the same line still
 * counts. */
bool zcl_ship_schema_line_is_ddl(const char *line);

/* Adds to the newline list in `files` every file of a `git diff -U0` text
 * that gains such a line, in sorted position, each once. */
void zcl_ship_schema_scan_diff(const char *diff, char *files, size_t cap);

/* Adds `name` to the newline list in sorted position unless present; a list
 * that cannot hold it leaves it out. */
void zcl_ship_schema_list_add(char *files, size_t cap, const char *name);

/* The one-way decision over `changed` files: nothing changed keeps rollback
 * armed; a change is forward-only only when the caller accepted it. */
enum zcl_ship_schema_verdict zcl_ship_schema_decide(size_t changed, bool accept);

#endif /* Z23_COMMAND_SHIP_SCHEMA_RULE_H */
