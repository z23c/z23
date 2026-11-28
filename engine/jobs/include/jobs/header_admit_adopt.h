/* purpose: Select a complete heavier local fork for staged adoption. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef ZCL_JOBS_HEADER_ADMIT_ADOPT_H
#define ZCL_JOBS_HEADER_ADMIT_ADOPT_H
#include <stdbool.h>
#include <stdint.h>
#include <sqlite3.h>
struct main_state;
bool header_admit_adopt_heavier_fork(struct main_state *ms, sqlite3 *db,
                                     uint64_t cursor);
uint64_t header_admit_adoption_count(void);
#endif
