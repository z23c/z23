/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: symbol-present doc-claim drift scanner for harvest cards. */
#include "command/native_dev_contrib_harvest_priv.h"

#include <string.h>

static int hv_tok(const char **p, char *out, size_t cap)
{
    const char *s = *p;
    size_t n = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0' || *s == '#' || *s == '>') return 0;
    while (*s && *s != ' ' && *s != '\t') {
        if (n + 1 >= cap) return 0;
        out[n++] = *s++;
    }
    out[n] = '\0';
    *p = s;
    return n > 0;
}

static int hv_claim_end(const char *p)
{
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '#') {
        while (*p && strncmp(p, "-->", 3) != 0) p++;
    }
    while (*p == ' ' || *p == '\t') p++;
    return strncmp(p, "-->", 3) == 0;
}

static int hv_claim(const char *line, char *sym, size_t sl, char *path, size_t pl)
{
    static const char mark[] = "<!-- claim: symbol-present ";
    const char *p = strstr(line, mark);
    if (!p) return 0;
    p += sizeof mark - 1;
    if (!hv_tok(&p, sym, sl)) return 0;
    if (!hv_tok(&p, path, pl)) return 0;
    return hv_claim_end(p);
}

static void hv_md_line(struct zcl_hv_acc *a, const char *path, const char *s,
                       size_t n, int line)
{
    char buf[512];
    char sym[64];
    char target[240];
    if (n >= sizeof buf) return;
    memcpy(buf, s, n);
    buf[n] = '\0';
    if (!hv_claim(buf, sym, sizeof sym, target, sizeof target)) return;
    if (zcl_hv_target_exists(a, target)) return;
    zcl_hv_emit_doc(a, path, sym, target, line);
}

void zcl_hv_scan_docs(struct zcl_hv_acc *a, const char *path, const char *s, size_t n)
{
    size_t i = 0;
    int line = 1;
    while (i < n) {
        size_t start = i;
        while (i < n && s[i] != '\n') i++;
        hv_md_line(a, path, s + start, i - start, line);
        if (i < n && s[i] == '\n') {
            i++;
            line++;
        }
    }
}
