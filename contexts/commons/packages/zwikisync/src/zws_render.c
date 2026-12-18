/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zws_internal.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

struct zws_writer {
    char *out;
    size_t cap;
    size_t length;
    bool failed;
};

static void zws_write_raw(struct zws_writer *writer, const char *bytes, size_t count)
{
    if (writer->failed)
        return;
    if (count > SIZE_MAX - writer->length) {
        writer->failed = true;
        return;
    }
    if (writer->out && (writer->length >= writer->cap ||
                        count > writer->cap - writer->length - 1)) {
        writer->failed = true;
        return;
    }
    if (writer->out && count)
        memcpy(writer->out + writer->length, bytes, count);
    writer->length += count;
}

static void zws_writef(struct zws_writer *writer, const char *format, ...)
{
    if (writer->failed)
        return;
    if (writer->out && writer->length >= writer->cap) {
        writer->failed = true;
        return;
    }
    va_list args;
    va_start(args, format);
    int count = writer->out ?
        vsnprintf(writer->out + writer->length, writer->cap - writer->length, format, args) :
        vsnprintf(NULL, 0, format, args);
    va_end(args);
    if (count < 0 || (size_t)count > SIZE_MAX - writer->length) {
        writer->failed = true;
        return;
    }
    if (writer->out && (size_t)count >= writer->cap - writer->length) {
        writer->failed = true;
        return;
    }
    writer->length += (size_t)count;
}

static const char *zws_status_name(enum zws_claim_status status)
{
    if (status == ZWS_CLAIM_FRESH)
        return "FRESH";
    return status == ZWS_CLAIM_STALE ? "STALE" : "BROKEN";
}

static void zws_md_text(struct zws_writer *writer, const char *text)
{
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        unsigned char ch = *p < 0x20 || *p == 0x7f ? (unsigned char)' ' : *p;
        zws_write_raw(writer, (const char *)&ch, 1);
    }
}

static void zws_json_string(struct zws_writer *writer, const char *text)
{
    zws_write_raw(writer, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p == '"' || *p == '\\')
            zws_writef(writer, "\\%c", *p);
        else if (*p < 0x20 || *p == 0x7f)
            zws_writef(writer, "\\u%04x", (unsigned)*p);
        else
            zws_write_raw(writer, (const char *)p, 1);
    }
    zws_write_raw(writer, "\"", 1);
}

static double zws_fill(const struct zws_chapter *chapter)
{
    return chapter->current_loc >= chapter->target_loc ? 1.0 :
           (double)chapter->current_loc / (double)chapter->target_loc;
}

static void zws_md_claim(struct zws_writer *writer, const struct zws_claim *claim)
{
    zws_writef(writer, "- [%s] claim=%" PRIu64 " lines=%" PRIu32 "-%" PRIu32 " ",
               zws_status_name(claim->status), claim->claim_id,
               claim->line_start, claim->line_end);
    zws_md_text(writer, claim->summary);
    zws_write_raw(writer, "\n", 1);
}

static void zws_md_card(struct zws_writer *writer, const struct zws_file_entry *file,
                        const struct zws_chapter *chapter,
                        const struct zws_index *index)
{
    zws_write_raw(writer, "# ", 2);
    zws_md_text(writer, file->path);
    zws_writef(writer, "\nchapter=%" PRIu64 " name=", chapter->chapter_id);
    zws_md_text(writer, chapter->name);
    zws_writef(writer, " progress=%" PRIu64 "/%" PRIu64 " fill_pct=%.17g\n",
               chapter->current_loc, chapter->target_loc, 100.0 * zws_fill(chapter));
    zws_writef(writer, "survival_pct=%.17g churn=%.17g market_fragility_pct=%.17g ",
               100.0 * file->survival_30d, file->mean_churn,
               100.0 * file->market_risk_prob);
    if (file->market_risk_prob == 1.0)
        zws_write_raw(writer, "odds=certain", 12);
    else
        zws_writef(writer, "odds=%.17g",
                   file->market_risk_prob / (1.0 - file->market_risk_prob));
    zws_writef(writer, " open_markets=%" PRIu32 "\nclaims:\n", file->open_markets);
    for (size_t i = 0; i < index->claim_count; ++i) {
        if (index->claims[i].file_id == file->file_id)
            zws_md_claim(writer, &index->claims[i]);
    }
}

static void zws_json_claim(struct zws_writer *writer, const struct zws_claim *claim,
                           bool *first)
{
    zws_write_raw(writer, *first ? "" : ",", *first ? 0 : 1);
    *first = false;
    zws_writef(writer, "{\"claim_id\":%" PRIu64 ",\"line_start\":%" PRIu32
               ",\"line_end\":%" PRIu32 ",\"status\":\"%s\",\"summary\":",
               claim->claim_id, claim->line_start, claim->line_end,
               zws_status_name(claim->status));
    zws_json_string(writer, claim->summary);
    zws_write_raw(writer, "}", 1);
}

static void zws_json_prefix(struct zws_writer *writer,
                            const struct zws_file_entry *file,
                            const struct zws_chapter *chapter)
{
    zws_write_raw(writer, "{\"path\":", 8);
    zws_json_string(writer, file->path);
    zws_writef(writer, ",\"chapter_id\":%" PRIu64 ",\"chapter_name\":",
               chapter->chapter_id);
    zws_json_string(writer, chapter->name);
    zws_writef(writer, ",\"current_loc\":%" PRIu64 ",\"target_loc\":%" PRIu64
               ",\"fill_ratio\":%.17g,\"survival_pct\":%.17g,\"mean_churn\":%.17g"
               ",\"market_risk_prob\":%.17g,\"market_fragility_odds\":",
               chapter->current_loc, chapter->target_loc, zws_fill(chapter),
               100.0 * file->survival_30d, file->mean_churn, file->market_risk_prob);
    if (file->market_risk_prob == 1.0)
        zws_write_raw(writer, "null", 4);
    else
        zws_writef(writer, "%.17g", file->market_risk_prob / (1.0 - file->market_risk_prob));
}

static void zws_json_card(struct zws_writer *writer, const struct zws_file_entry *file,
                          const struct zws_chapter *chapter,
                          const struct zws_index *index)
{
    zws_json_prefix(writer, file, chapter);
    zws_writef(writer, ",\"open_markets\":%" PRIu32 ",\"claims\":[", file->open_markets);
    bool first = true;
    for (size_t i = 0; i < index->claim_count; ++i) {
        if (index->claims[i].file_id == file->file_id)
            zws_json_claim(writer, &index->claims[i], &first);
    }
    zws_write_raw(writer, "]}", 2);
}

static bool zws_render_args(const struct zws_index *index, uint64_t file_id,
                            char *out, size_t cap, size_t *out_len, size_t *out_bytes,
                            const struct zws_file_entry **file,
                            const struct zws_chapter **chapter)
{
    if (!zws_index_validate(index) || !out || !cap || !out_len)
        return false;
    *file = zws_find_file(index, file_id);
    if (!*file)
        return false;
    *chapter = zws_find_chapter(index, (*file)->chapter_id);
    if (!*chapter || !zws_array_bytes(out, 1, cap, out_bytes) ||
        zws_index_aliases(index, out, *out_bytes) ||
        zws_index_aliases(index, out_len, sizeof *out_len) ||
        zws_alias(out, *out_bytes, out_len, sizeof *out_len))
        return false;
    return true;
}

static bool zws_render(const struct zws_index *index, uint64_t file_id,
                       char *out, size_t cap, size_t *out_len, bool json)
{
    size_t out_bytes;
    const struct zws_file_entry *file;
    const struct zws_chapter *chapter;
    if (!zws_render_args(index, file_id, out, cap, out_len, &out_bytes, &file, &chapter))
        return false;
    struct zws_writer sizing = {0};
    if (json)
        zws_json_card(&sizing, file, chapter, index);
    else
        zws_md_card(&sizing, file, chapter, index);
    if (sizing.failed || sizing.length >= cap)
        return false;
    struct zws_writer writer = {.out = out, .cap = cap};
    if (json)
        zws_json_card(&writer, file, chapter, index);
    else
        zws_md_card(&writer, file, chapter, index);
    if (writer.failed || writer.length != sizing.length)
        return false;
    out[writer.length] = '\0';
    *out_len = writer.length;
    return true;
}

bool zws_render_file_card_md(const struct zws_index *index, uint64_t file_id,
                             char *out, size_t cap, size_t *out_len)
{
    return zws_render(index, file_id, out, cap, out_len, false);
}

bool zws_render_file_card_json(const struct zws_index *index, uint64_t file_id,
                               char *out, size_t cap, size_t *out_len)
{
    return zws_render(index, file_id, out, cap, out_len, true);
}
