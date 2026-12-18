/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: compose the bytes a build compiles from an edit document, edits
 * of {find, replace[, line]} applied in order to text the checkout already
 * holds, so an agent sends the change and not the translation unit: shape
 * the document against its bounds, then apply it to the text, refusing the
 * edit whose find occurs anywhere but exactly once where it was asked for.
 * No I/O. */
#ifndef Z23_COMMAND_SOURCE_EDITS_H
#define Z23_COMMAND_SOURCE_EDITS_H

#include <stdbool.h>
#include <stddef.h>

#include "json/json.h"

enum {
    SOURCE_EDITS_MAX_ITEMS = 32,     /* edits one document holds */
    SOURCE_EDIT_FIND_MAX = 4096,     /* bytes of one find */
    SOURCE_EDIT_REPLACE_MAX = 16384, /* bytes of one replace */
    SOURCE_EDITS_LINES = 4,          /* occurrences a refusal names by line */
};

/* Why a document stopped where it did. */
enum source_edits_status {
    SOURCE_EDITS_OK,
    SOURCE_EDITS_SHAPE,     /* not an array of {find, replace[, line]} in bound */
    SOURCE_EDITS_ABSENT,    /* the find occurs nowhere */
    SOURCE_EDITS_AMBIGUOUS, /* the find occurs more than once where it counts */
    SOURCE_EDITS_DRIFT,     /* anchored to a line, the find is not on it */
    SOURCE_EDITS_TOO_LARGE, /* the text would grow past its capacity */
};

struct source_edits_refusal {
    enum source_edits_status status;
    /* The edit at fault, from 0; SIZE_MAX when the document itself is. */
    size_t index;
    /* The line the edit was anchored to, 0 when it was not. */
    size_t anchor;
    /* ABSENT: 0. AMBIGUOUS: how many count. DRIFT: how many times the find
     * occurs in the whole text, 0 when nowhere. */
    size_t occurrences;
    /* 1-based; AMBIGUOUS: the lines the occurrences are on. DRIFT: where
     * the find is now, the retry's line. The first SOURCE_EDITS_LINES of
     * them, a line named once however many occurrences fall on it. */
    size_t lines[SOURCE_EDITS_LINES];
    size_t num_lines;
    /* AMBIGUOUS and DRIFT: occurrences also fall on lines past those named. */
    bool more_lines;
};

/* `edits` is an array of one to SOURCE_EDITS_MAX_ITEMS objects, each holding
 * `find` (a non-empty string of at most SOURCE_EDIT_FIND_MAX bytes) and
 * `replace` (a string of at most SOURCE_EDIT_REPLACE_MAX bytes; required, so
 * an unfinished document deletes nothing, though it may be empty on purpose),
 * and it may hold `line` (an integer of at least 1: the line `find` must be
 * on). Nothing else. */
bool source_edits_shape_ok(const struct json_value *edits,
                           struct source_edits_refusal *refusal);

/* Apply `edits` in order to the `base_len` bytes of `base`, composing into
 * `out` (capacity `cap`, the NUL included; it may be `base` itself). Each
 * find is looked for in the text as it stands when its edit comes due: it
 * must occur exactly once in the whole text, or, when the edit names a line,
 * exactly once starting on that line (a diagnostic's row is such an edit's
 * anchor: its line and line_text). No replace may grow the text past the
 * capacity. True with `*out_len` the composed length and `out`
 * NUL-terminated; false with `refusal` saying which edit stopped it and why
 * (then `out` holds nothing worth reading, and `*out_len` is 0). */
bool source_edits_compose(const char *base, size_t base_len, char *out,
                          size_t cap, size_t *out_len,
                          const struct json_value *edits,
                          struct source_edits_refusal *refusal);

#endif /* Z23_COMMAND_SOURCE_EDITS_H */
