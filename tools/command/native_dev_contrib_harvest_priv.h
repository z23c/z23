/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private types shared by the harvest scanner translation units. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_HARVEST_PRIV_H
#define ZCL_NATIVE_DEV_CONTRIB_HARVEST_PRIV_H

#include "command/native_dev_contrib_harvest.h"

struct zcl_hv_acc {
    struct zcl_harvest_card *cards;
    size_t n;
    size_t cap;
    const struct zcl_harvest_options *opt;
    const char *root;
    int min_m;
    int max_m;
    int max_loc;
    char *buf;
    size_t buf_cap;
};

void zcl_hv_emit_complexity(struct zcl_hv_acc *acc, const char *path,
                           const char *name, int m, int start, int end);
void zcl_hv_emit_doc(struct zcl_hv_acc *acc, const char *path, const char *sym,
                     const char *target, int line);
void zcl_hv_emit_posix(struct zcl_hv_acc *acc, const char *path, const char *sym,
                       int line);
void zcl_hv_emit_repro(struct zcl_hv_acc *acc, const char *path, const char *pkg);
int hv_rel_safe(const char *p);
int zcl_hv_target_exists(const struct zcl_hv_acc *acc, const char *rel);
void zcl_hv_scan_repro(struct zcl_hv_acc *acc);
void zcl_hv_scan_functions(struct zcl_hv_acc *acc, const char *path,
                           const char *text, size_t n);
void zcl_hv_scan_posix(struct zcl_hv_acc *acc, const char *path,
                       const char *text, size_t n);
void zcl_hv_scan_docs(struct zcl_hv_acc *acc, const char *path,
                      const char *text, size_t n);
void zcl_hv_sort(struct zcl_harvest_card *cards, size_t n);

#endif
