/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * gate_hotswap_service_islands_priv - the seam between
 * gate_hotswap_service_islands.c (row checks and entry points) and
 * gate_hotswap_service_islands_parse.c (fixed-storage violation buffer, text
 * helpers, manifest and pair parsers). NOT a public header: nothing outside
 * tools/lint/lintc/ includes this.
 */
#ifndef ZCL_LINTC_GATE_HSI_PRIV_H
#define ZCL_LINTC_GATE_HSI_PRIV_H

#include <regex.h>
#include <stddef.h>

extern const char k_hsi_gate[];

enum { HSI_ROWS = 4096, HSI_PAIRS = HSI_ROWS, HSI_FILES = 64, HSI_CONTRACTS = 16,
       HSI_CALLS = 64, HSI_LINE = 8192, HSI_FLD = 512, HSI_SRC = 1024,
       HSI_MANIFEST = 1 << 22, HSI_PROBES = 1 << 21, HSI_SHADOW = 1 << 21,
       HSI_BIG = 4096, HSI_CBUF = 1 << 16, HSI_TEXT = 1 << 19, HSI_VBUF = 1 << 19 };

/* Fields borrow the input buffers for the duration of one gate invocation. */
struct hsi_row {
    const char *id, *source, *headers, *contract, *imports, *abi, *schema,
        *wire, *kat, *probe;
};

struct hsi_pair { char *a, *b; };

struct hsi_slot {
    const char *key;
    int hits, last_line;
};

/* At most one distinct key per manifest row (or shadow pair) in each table. */
struct hsi_index { struct hsi_slot slots[2 * HSI_ROWS]; };

struct hsi_vio { char buf[HSI_VBUF]; size_t len; };

struct hsi_env {
    struct hsi_vio v;
    struct hsi_index ids, sources, probes, owners;
    regex_t re_forb, re_inc, re_proj, re_static, re_extern, re_life,
        re_brace, re_srvc, re_fixture;
    int fixture_mode;
    int scanned;
    int eff_first; /* grep -n output joined as "$source:$hits": only the */
    int eff_multi; /* first line carries the prefix; grep -H when >1 file */
};

struct hsi_line_ctx {
    struct hsi_env *env;
    const char *path;   /* file being scanned (state messages) */
    const char *prefix; /* "$source:" prefix for grep -n style messages */
    const regex_t *re;  /* effect regex to apply (state cb ignores it) */
    long ln;
};

#define HSI_V(e, ...) \
    do { if (hsi_vadd(&(e)->v, __VA_ARGS__)) return 2; } while (0)

int hsi_vadd(struct hsi_vio *v, const char *fmt, ...);
int hsi_cpy(char *dst, size_t cap, const char *s);
int hsi_decor(char *dst, size_t cap, const char *pre, const char *s,
              const char *suf);
int hsi_slurp(const char *path, char *buf, size_t cap, size_t *outn);
int hsi_copy_line(char *dst, size_t cap, const char *line, size_t len,
                  const char *path, long ln);
struct hsi_slot *hsi_slot_for(struct hsi_index *index, const char *key);
void hsi_count_probes(struct hsi_index *index, const struct hsi_row *rows,
                      int count, const char *text);
int hsi_parse_manifest(char *b, size_t n, struct hsi_row *rows,
                       int cap, int *count);
int hsi_parse_pairs(char *b, size_t n, const char *marker,
                    struct hsi_pair *out, int cap, int *count);

#endif
