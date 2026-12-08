/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Shared read-only volunteer-compute helpers for the public API. */
#ifndef ZCL_API_CONTROLLER_CONTRIB_INTERNAL_H
#define ZCL_API_CONTROLLER_CONTRIB_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct json_value;

#define API_CONTRIB_PATH_MAX 4096
#define API_CONTRIB_FILE_MAX (256 * 1024)
#define API_CONTRIB_JOBS_MAX 256
#define API_CONTRIB_ETAG 20

enum api_contrib_load_kind {
    API_CONTRIB_LOAD_EMPTY = 0,
    API_CONTRIB_LOAD_OK = 1,
    API_CONTRIB_LOAD_OOM = 2
};

struct zcl_contrib_job;
struct zcl_contrib_stats_ledger;

typedef bool (*api_contrib_apply_fn)(void *ctx, const char *key,
                                     const char *value);

void api_contrib_verdicts_path(char *dst, size_t cap);
void api_contrib_jobs_path(char *dst, size_t cap);
enum api_contrib_load_kind api_contrib_load(const char *path, char **text,
                                            size_t *len);
bool api_contrib_query_walk(const char *query, api_contrib_apply_fn apply,
                            void *ctx);
bool api_contrib_limit_1_100(const char *text, int *out);
size_t api_contrib_send(uint8_t *response, size_t response_max,
                        const char *status, const struct json_value *body,
                        const char *etag);
size_t api_contrib_reject(uint8_t *response, size_t response_max,
                          const char *message);
size_t api_contrib_serve_stats(const char *query, bool me, uint8_t *response,
                               size_t response_max);
size_t api_serve_contrib_jobs(const char *query, uint8_t *response,
                              size_t response_max);
enum api_contrib_load_kind api_contrib_jobs_snapshot(
    struct zcl_contrib_job **jobs, size_t *count);
enum api_contrib_load_kind api_contrib_ledger_fill(
    struct zcl_contrib_stats_ledger *ledger);
size_t api_serve_contrib_missions(const char *query, uint8_t *response,
                                  size_t response_max);
size_t api_serve_contrib_badge(const char *query, uint8_t *response,
                               size_t response_max);

#endif
