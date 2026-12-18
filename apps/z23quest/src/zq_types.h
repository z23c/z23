/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Inspired by Progress Quest, Eric Fredricksen (2002), progressquest.com;
 * pq-cli, Marcin Kurczewski (rr-), github.com/rr-/pq-cli (MIT).
 * Includes material from SRD 5.1 by Wizards of the Coast LLC, licensed CC BY
 * 4.0: https://creativecommons.org/licenses/by/4.0/legalcode . Full attribution
 * and source links: ../ATTRIBUTIONS.md and --credits. UI omits credit text. */
#ifndef ZQ_TYPES_H
#define ZQ_TYPES_H
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "metaverse/character_sheet.h"
#define ZQ_ORDERS 24
#define ZQ_TEXT 160
struct zq_order { char text[ZQ_TEXT]; bool done; };
struct zq_state {
    char hero[CHARACTER_NAME_MAX];
    unsigned xp, count, steer;
    struct zq_order orders[ZQ_ORDERS];
    struct character_sheet sheet;
};
struct zq_scan {
    uint64_t disk_gb;
    unsigned cpu, working, ready, progress[5];
    bool disk_known, repo_known;
    bool lanes_known;
    unsigned lane_count;
    char lane_names[8][ZQ_TEXT];
    char host[ZQ_TEXT];
    char next[ZQ_TEXT];
};
bool zq_derive(struct zq_state *s);
int zq_lock(const char *path);
bool zq_load(const char *path, struct zq_state *s);
bool zq_save(const char *path, const struct zq_state *s);
bool zq_order_add(struct zq_state *s, const char *text, const char *path);
bool zq_complete(struct zq_state *s, const char *text);
bool zq_steer(struct zq_state *s, unsigned choice);
enum zq_view { ZQ_BOARD, ZQ_SHEET, ZQ_BOSS, ZQ_DRIFT, ZQ_PARTY };
unsigned zq_boss_percent(const struct zq_state *s);
unsigned zq_drift(const struct zq_state *s, const struct zq_scan *scan);
const char *zq_boss_name(const struct zq_state *s);
void zq_scan_host(struct zq_scan *s, const char *repo, const char *lanes, bool demo);
void zq_next(struct zq_scan *scan, const struct zq_state *state);
size_t zq_width(const char *text);
void zq_render(FILE *out, const struct zq_state *s, const struct zq_scan *scan,
               const char *path, enum zq_view view);
void zq_report(FILE *out, const struct zq_state *s, const struct zq_scan *scan, bool json);
void zq_json_string(FILE *out, const char *text);
#endif
