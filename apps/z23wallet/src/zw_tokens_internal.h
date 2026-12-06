/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZW_TOKENS_INTERNAL_H
#define ZW_TOKENS_INTERNAL_H
#include "zw.h"

struct token_row { char id[65], ticker[33], name[65], amount[24]; };
struct token_output {
    struct token_row token;
    char address[128], outpoint[80], confirmations[16];
    bool baton, protected;
};
struct zw_tokens {
    int64_t height;
    size_t count, noutputs;
    bool legacy, synced;
    struct token_output *outputs;
    struct token_row rows[];
};

bool zw_token_text(const struct json_value *obj, const char *key, char *buf, size_t cap);
enum zw_err zw_legacy_tokens(const struct json_value *v, struct zw_result *out);
void zw_token_output_table(struct gui_tree *tree, const struct zw_model *m);
#endif
