/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * peers_census_filter - in-process record of census success endpoints, shared
 * between peers_projection.c (the emitter) and peers_census_filter.c. Not a
 * public API; see peers_census_filter.c for the proof obligation it carries.
 */

#ifndef ZCL_STORAGE_PEERS_CENSUS_FILTER_H
#define ZCL_STORAGE_PEERS_CENSUS_FILTER_H

#include "storage/event_log.h"

#include <stdint.h>

/* Bind the filter to `log` (NULL unbinds). A changed log clears the record
 * and captures the log's current end as the binding base. */
void peers_census_filter_rebind(event_log_t *log);

/* Note a success endpoint. MUST run before that success frame is appended. */
void peers_census_filter_note_success(event_log_t *log, const uint8_t ip[16],
                                      uint16_t port);

/* The binding base offset when no success for (ip, port) was appended through
 * `log` since the binding; UINT64_MAX when that cannot be vouched for (other
 * log, endpoint noted, hash collision, or a full record). */
uint64_t peers_census_filter_unseen_base(event_log_t *log, const uint8_t ip[16],
                                         uint16_t port);

#endif /* ZCL_STORAGE_PEERS_CENSUS_FILTER_H */
