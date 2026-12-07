/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private helpers shared by the volunteer telemetry spool. */
#ifndef ZCL_NATIVE_CONTRIB_TELEMETRY_PRIV_H
#define ZCL_NATIVE_CONTRIB_TELEMETRY_PRIV_H

#include "command/native_contrib_telemetry.h"

enum { CTEL_PATH = 1024, CTEL_LINE = 4096, JF_STR = 0, JF_I64 = 1, JF_BOOL = 2 };

struct ctel_jf {
    const char *key;
    int kind;
    const char *str;
    int64_t num;
};

bool ctel_fail(const char *msg);
void ctel_copy(char *dst, size_t cap, const char *src);
int ctel_outcome_kind(const char *s);
int ctel_event_ok(const struct zcl_contrib_telemetry_event *ev);
size_t ctel_jf_emit(const struct ctel_jf *rows, size_t n, char *dst, size_t cap);
size_t ctel_format_event(const struct zcl_contrib_telemetry_event *ev,
                         char *dst, size_t cap);
size_t ctel_format_status(const struct zcl_contrib_live_status *st,
                          char *dst, size_t cap);
bool ctel_odd_path(const char *path);
bool ctel_atomic(const char *path, const char *bytes, size_t n);
bool ctel_parse_pause(const char *line, bool *immediate, char *reason, size_t cap);

#endif
