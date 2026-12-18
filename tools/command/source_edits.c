/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: compose replacement bytes from an edit document; the contract is
 * source_edits.h. */

#include "command/source_edits.h"

#include <stdint.h>
#include <string.h>

static void se_refuse(struct source_edits_refusal *r,
                      enum source_edits_status status, size_t index)
{
    r->status = status;
    r->index = index;
}

/* An edit's keys: find and replace as strings, line as a positive integer
 * when it is there, and no other key. */
static bool se_keys_ok(const struct json_value *edit,
                       const struct json_value **find,
                       const struct json_value **replace)
{
    if (!edit || edit->type != JSON_OBJ || edit->num_children < 2 ||
        edit->num_children > 3)
        return false;
    const struct json_value *line = json_get(edit, "line");
    *find = json_get(edit, "find");
    *replace = json_get(edit, "replace");
    if (!*find || !*replace || (*find)->type != JSON_STR ||
        (*replace)->type != JSON_STR)
        return false;
    if (line && (line->type != JSON_INT || line->val.i < 1))
        return false;
    return edit->num_children == 2 || line != NULL;
}

/* One edit is an object of find and replace, both strings, the find non-empty
 * and each within its bound; a third key, if any, is line. */
static bool se_edit_ok(const struct json_value *edit, size_t index,
                       struct source_edits_refusal *r)
{
    const struct json_value *find, *replace;
    size_t find_len, replace_len;
    if (!se_keys_ok(edit, &find, &replace))
        goto bad;
    find_len = strlen(json_get_str(find));
    replace_len = strlen(json_get_str(replace));
    if (find_len == 0 || find_len > SOURCE_EDIT_FIND_MAX ||
        replace_len > SOURCE_EDIT_REPLACE_MAX)
        goto bad;
    return true;
bad:
    se_refuse(r, SOURCE_EDITS_SHAPE, index);
    return false;
}

bool source_edits_shape_ok(const struct json_value *edits,
                           struct source_edits_refusal *r)
{
    *r = (struct source_edits_refusal){0};
    if (!edits || edits->type != JSON_ARR || edits->num_children == 0 ||
        edits->num_children > SOURCE_EDITS_MAX_ITEMS) {
        se_refuse(r, SOURCE_EDITS_SHAPE, SIZE_MAX);
        return false;
    }
    for (size_t i = 0; i < edits->num_children; i++)
        if (!se_edit_ok(&edits->children[i], i, r))
            return false;
    return true;
}

/* The line an edit names, 0 when it names none. */
static size_t se_anchor(const struct json_value *edit)
{
    const struct json_value *line = json_get(edit, "line");
    return line && line->type == JSON_INT ? (size_t)line->val.i : 0;
}

/* The 1-based `line` of the text, as [start, end) up to its newline or the
 * end; false when the text has no such line. */
static bool se_line_range(const char *text, size_t len, size_t line,
                          size_t *start, size_t *end)
{
    size_t s = 0;
    for (size_t l = 1; l < line; l++) {
        const char *nl = memchr(text + s, '\n', len - s);
        if (!nl)
            return false;
        s = (size_t)(nl - text) + 1;
    }
    const char *nl = memchr(text + s, '\n', len - s);
    *start = s;
    *end = nl ? (size_t)(nl - text) : len;
    return true;
}

/* Count the occurrences of `find` that start within [from, to) of the text,
 * leaving the offset of the first in `*first` and the 1-based lines of the
 * first few in `r` (a line named once however many fall on it, more_lines
 * once one past those is seen). The line count runs over the whole text, so
 * a window's lines are the text's. */
static size_t se_locate(const char *text, size_t len, const char *find,
                        size_t find_len, size_t from, size_t to,
                        size_t *first, struct source_edits_refusal *r)
{
    size_t count = 0, line = 1;
    r->occurrences = 0;
    r->num_lines = 0;
    r->more_lines = false;
    for (size_t i = 0; i + find_len <= len;) {
        if (text[i] == find[0] && memcmp(text + i, find, find_len) == 0) {
            if (i >= from && i < to) {
                if (count == 0)
                    *first = i;
                if (r->num_lines == 0 || r->lines[r->num_lines - 1] != line) {
                    if (r->num_lines < SOURCE_EDITS_LINES)
                        r->lines[r->num_lines++] = line;
                    else
                        r->more_lines = true;
                }
                count++;
            }
            for (size_t j = 0; j < find_len; j++)
                line += text[i + j] == '\n';
            i += find_len;
        } else {
            line += text[i] == '\n';
            i++;
        }
    }
    r->occurrences = count;
    return count;
}

/* Where edit `i`'s find is in the text: SOURCE_EDITS_OK with `*at` its
 * offset, or the status of its refusal, `r` saying how the find occurred
 * (and, for a drift, where it is now). */
static enum source_edits_status se_locate_edit(const char *text, size_t len,
                                               const struct json_value *edit,
                                               size_t i, size_t *at,
                                               struct source_edits_refusal *r)
{
    const char *find = json_get_str(json_get(edit, "find"));
    size_t find_len = strlen(find);
    size_t from = 0, to = len;
    r->anchor = se_anchor(edit);
    if (r->anchor && !se_line_range(text, len, r->anchor, &from, &to))
        from = to = len;
    size_t count = se_locate(text, len, find, find_len, from, to, at, r);
    r->index = i;
    if (count == 1)
        return SOURCE_EDITS_OK;
    if (!r->anchor)
        return count == 0 ? SOURCE_EDITS_ABSENT : SOURCE_EDITS_AMBIGUOUS;
    if (count > 1)
        return SOURCE_EDITS_AMBIGUOUS;
    /* Anchored, and not on its line: say where it is now, if anywhere. */
    size_t elsewhere = se_locate(text, len, find, find_len, 0, len, at, r);
    return elsewhere ? SOURCE_EDITS_DRIFT : SOURCE_EDITS_ABSENT;
}

static bool se_args_ok(const char *base, const char *out, size_t cap,
                       size_t base_len, const size_t *out_len)
{
    return base && out && out_len && base_len < cap;
}

bool source_edits_compose(const char *base, size_t base_len, char *out,
                          size_t cap, size_t *out_len,
                          const struct json_value *edits,
                          struct source_edits_refusal *r)
{
    if (out_len)
        *out_len = 0;
    if (!r)
        return false;
    if (!source_edits_shape_ok(edits, r))
        return false;
    if (!se_args_ok(base, out, cap, base_len, out_len)) {
        se_refuse(r, SOURCE_EDITS_TOO_LARGE, SIZE_MAX);
        return false;
    }
    memmove(out, base, base_len);
    size_t len = base_len;
    for (size_t i = 0; i < edits->num_children; i++) {
        const struct json_value *edit = &edits->children[i];
        const char *replace = json_get_str(json_get(edit, "replace"));
        size_t find_len = strlen(json_get_str(json_get(edit, "find")));
        size_t replace_len = strlen(replace);
        size_t at = 0;
        enum source_edits_status found =
            se_locate_edit(out, len, edit, i, &at, r);
        if (found != SOURCE_EDITS_OK) {
            se_refuse(r, found, i);
            return false;
        }
        if (replace_len > find_len && len - find_len + replace_len >= cap) {
            r->occurrences = 0;
            r->num_lines = 0;
            se_refuse(r, SOURCE_EDITS_TOO_LARGE, i);
            return false;
        }
        memmove(out + at + replace_len, out + at + find_len,
                len - at - find_len);
        memcpy(out + at, replace, replace_len);
        len = len - find_len + replace_len;
    }
    out[len] = '\0';
    *out_len = len;
    return true;
}
