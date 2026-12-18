/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGEOMSTREAM_H
#define ZGEOMSTREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZGS_NO_PARENT UINT64_C(0)
#define ZGS_PRIORITY_FRACTION_BITS 10

enum zgs_status {
    ZGS_OK = 0,
    ZGS_ERR_INVALID,
    ZGS_ERR_NOT_FOUND,
    ZGS_ERR_DUPLICATE,
    ZGS_ERR_CYCLE,
    ZGS_ERR_CAPACITY,
    ZGS_ERR_ALIAS,
    ZGS_ERR_OVERFLOW,
    ZGS_ERR_STATE,
    ZGS_ERR_BUDGET,
    ZGS_ERR_IO,
    ZGS_ERR_DEFERRED
};

enum zgs_page_state {
    ZGS_PAGE_MISSING = 0,
    ZGS_PAGE_READING,
    ZGS_PAGE_DECODING,
    ZGS_PAGE_UPLOAD_READY,
    ZGS_PAGE_UPLOADING,
    ZGS_PAGE_RESIDENT,
    ZGS_PAGE_EVICTING
};

enum zgs_job_state {
    ZGS_JOB_EMPTY = 0,
    ZGS_JOB_READ,
    ZGS_JOB_DECODE,
    ZGS_JOB_UPLOAD,
    ZGS_JOB_UPLOADING
};

enum zgs_io_result {
    ZGS_IO_FAILED = -1,
    ZGS_IO_PENDING = 0,
    ZGS_IO_COMPLETE = 1
};

struct zgs_page_desc {
    uint64_t page_id;
    uint64_t parent_page_id;
    uint64_t compressed_bytes;
    uint64_t uncompressed_vram_bytes;
    double screen_error_metric;
    double center[3];
    double radius;
    bool pinned;
};

struct zgs_page {
    uint64_t page_id;
    uint64_t parent_page_id;
    uint64_t compressed_bytes;
    uint64_t uncompressed_vram_bytes;
    double screen_error_metric;
    double center[3];
    double radius;
    bool pinned;
    uint64_t priority;
    uint64_t fence;
    enum zgs_page_state state;
};

struct zgs_job {
    uint8_t *compressed;
    uint8_t *uncompressed;
    size_t compressed_capacity;
    size_t uncompressed_capacity;
    uint64_t page_id;
    uint64_t fence;
    enum zgs_job_state state;
};

typedef bool (*zgs_read_begin_fn)(void *context, uint64_t page_id,
                                  uint8_t *destination, size_t capacity);
typedef enum zgs_io_result (*zgs_read_poll_fn)(void *context, uint64_t page_id);
typedef bool (*zgs_decompress_fn)(void *context, uint64_t page_id,
                                  const uint8_t *source, size_t source_bytes,
                                  uint8_t *destination, size_t destination_bytes);
typedef bool (*zgs_upload_fn)(void *context, uint64_t page_id,
                              const uint8_t *source, size_t source_bytes,
                              uint64_t fence);
typedef bool (*zgs_retire_fn)(void *context, uint64_t page_id, uint64_t fence);
typedef void (*zgs_release_fn)(void *context, uint64_t page_id);

struct zgs_callbacks {
    void *context;
    zgs_read_begin_fn read_begin;
    zgs_read_poll_fn read_poll;
    zgs_decompress_fn decompress;
    zgs_upload_fn upload;
    zgs_retire_fn retire;
    zgs_release_fn release;
};

struct zgs_view {
    double position[3];
    double velocity[3];
    double projection_scale;
    double prediction_seconds;
    double error_threshold;
};

struct zgs_streamer {
    struct zgs_page *pages;
    size_t page_capacity;
    size_t page_count;
    struct zgs_job *jobs;
    size_t job_capacity;
    struct zgs_callbacks callbacks;
    uint64_t vram_budget_bytes;
    uint64_t active_vram_bytes;
    uint64_t retiring_vram_bytes;
    uint64_t completed_fence;
    uint64_t next_fence;
    uint64_t frame;
    uint64_t uploaded_last_frame;
    uint64_t threshold_priority;
};

enum zgs_status zgs_streamer_init(struct zgs_streamer *streamer,
                                  struct zgs_page *pages, size_t page_capacity,
                                  struct zgs_job *jobs, size_t job_capacity,
                                  uint64_t vram_budget_bytes,
                                  const struct zgs_callbacks *callbacks);
enum zgs_status zgs_register_page(struct zgs_streamer *streamer,
                                  const struct zgs_page_desc *desc);
const struct zgs_page *zgs_find_page(const struct zgs_streamer *streamer,
                                     uint64_t page_id);
enum zgs_status zgs_update_view(struct zgs_streamer *streamer,
                                const struct zgs_view *view);
enum zgs_status zgs_select_pages(const struct zgs_streamer *streamer,
                                 uint64_t *page_ids, size_t capacity,
                                 size_t *selected_count);
enum zgs_status zgs_request_page(struct zgs_streamer *streamer, uint64_t page_id);
enum zgs_status zgs_schedule_budgeted(struct zgs_streamer *streamer, size_t maximum,
                                      uint64_t upload_byte_budget, size_t *started_count);
enum zgs_status zgs_schedule(struct zgs_streamer *streamer, size_t maximum,
                             size_t *started_count);
enum zgs_status zgs_pump(struct zgs_streamer *streamer,
                         uint64_t upload_byte_budget,
                         uint64_t completed_fence);
enum zgs_status zgs_advance_fence(struct zgs_streamer *streamer,
                                  uint64_t completed_fence);
enum zgs_status zgs_set_vram_budget(struct zgs_streamer *streamer,
                                    uint64_t vram_budget_bytes);
uint64_t zgs_residency_digest(const struct zgs_streamer *streamer);
const char *zgs_status_string(enum zgs_status status);

#endif
