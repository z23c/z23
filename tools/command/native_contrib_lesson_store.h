/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: persistent JSONL store of verified failure lessons
 * (zcl.contrib_lesson.v1) and the bridge into the landed Top-3
 * guardrail formatter. Each record is struct zcl_contrib_lesson_v1
 * from native_contrib_lesson_memory.h. Symlinks and ".." fail closed.
 * Pure C23, pure ASCII, Win32-portable. The caller owns every buffer. */
#ifndef ZCL_NATIVE_CONTRIB_LESSON_STORE_H
#define ZCL_NATIVE_CONTRIB_LESSON_STORE_H

#include "command/native_contrib_lesson_memory.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_CONTRIB_LESSON_STORE_SCHEMA "zcl.contrib_lesson.v1"
#define ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS 256u

/* Absent file: true and *count_out == 0. Symlink, "..", a control
 * byte, malformed JSON, or an invalid field: false. Blank lines are
 * ignored. The same (area_prefix, lesson_id) keeps the higher hits_7d
 * and, on a tie, the later line. The result is capped at max_lessons
 * and at ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS. */
bool zcl_contrib_lesson_store_load(const char *path,
                                   struct zcl_contrib_lesson_v1 *out_lessons,
                                   size_t max_lessons, size_t *count_out);

/* Upsert by (area_prefix, lesson_id). A repeat adds the incoming
 * hits_7d (1 when that value is 0) and keeps the incoming text. At
 * the record cap the oldest row is dropped. The replacement file is
 * written atomically and ends as mode 0600. */
bool zcl_contrib_lesson_store_record(const char *path,
                                     const struct zcl_contrib_lesson_v1 *lesson);

/* Rows whose area_prefix equals area, ranked through the landed
 * zcl_contrib_lesson_format_top3. No match or an absent file writes
 * "" and *written_out == 0. A short buffer, symlink, or ".." fails
 * and leaves *written_out == 0. now_unix is accepted for the call
 * site and is not a ranking input: the landed lesson has hits_7d. */
bool zcl_contrib_lesson_store_top3_for_area(const char *path, const char *area,
                                            int64_t now_unix, char *out_block,
                                            size_t out_cap, size_t *written_out);

#endif
