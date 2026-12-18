/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCFG_H
#define ZCFG_H

#include <stddef.h>
#include <stdint.h>

enum zcg_type { ZCG_INT64 = 1, ZCG_DOUBLE = 2, ZCG_BOOL = 3, ZCG_STR = 4 };

struct zcg_entry {
    char key[32];
    enum zcg_type type;
    int64_t i_val, i_def, i_min, i_max;
    double d_val, d_def, d_min, d_max;
    bool b_val, b_def;
    char s_val[64], s_def[64];
    uint32_t revision;
    bool dirty;
};

struct zcg_store {
    struct zcg_entry *entries;
    uint32_t cap;
    uint32_t count;
    uint32_t global_rev;
};

bool zcg_store_init(struct zcg_store *s, struct zcg_entry *entries, uint32_t cap);
bool zcg_reg_int64(struct zcg_store *s, const char *key, int64_t def, int64_t min_v, int64_t max_v);
bool zcg_reg_double(struct zcg_store *s, const char *key, double def, double min_v, double max_v);
bool zcg_reg_bool(struct zcg_store *s, const char *key, bool def);
bool zcg_reg_str(struct zcg_store *s, const char *key, const char *def);

bool zcg_set_int64(struct zcg_store *s, const char *key, int64_t v);
bool zcg_set_double(struct zcg_store *s, const char *key, double v);
bool zcg_set_bool(struct zcg_store *s, const char *key, bool v);
bool zcg_set_str(struct zcg_store *s, const char *key, const char *v);

bool zcg_get_int64(const struct zcg_store *s, const char *key, int64_t *out);
bool zcg_get_double(const struct zcg_store *s, const char *key, double *out);
bool zcg_get_bool(const struct zcg_store *s, const char *key, bool *out);
bool zcg_get_str(const struct zcg_store *s, const char *key, char *out, size_t cap);

bool zcg_reset_all(struct zcg_store *s);
bool zcg_serialize(const struct zcg_store *s, char *out_buf, size_t out_cap, size_t *out_len);
bool zcg_apply_text(struct zcg_store *s, const char *text, size_t text_len);

#endif
