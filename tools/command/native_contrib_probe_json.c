/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zcl.contrib_probe.v1 JSON for a filled probe result. */
#include "command/native_contrib_probe.h"

#include <stdio.h>
#include <string.h>

struct jw {
    char *p;
    size_t n;
    size_t cap;
    int err;
};

static void jw_raw(struct jw *w, const char *s)
{
    size_t k;
    if (!w || w->err || !s) return;
    k = strlen(s);
    if (w->n + k >= w->cap) {
        w->err = 1;
        return;
    }
    memcpy(w->p + w->n, s, k);
    w->n += k;
    w->p[w->n] = '\0';
}

static void jw_str(struct jw *w, const char *s)
{
    jw_raw(w, "\"");
    if (!s) s = "";
    while (*s) {
        unsigned char c = (unsigned char)*s;
        char one[2];
        if (c == '"' || c == '\\') {
            char e[3];
            e[0] = '\\';
            e[1] = (char)c;
            e[2] = '\0';
            jw_raw(w, e);
        } else if (c < 0x20 || c > 0x7E) {
            char hex[8];
            snprintf(hex, sizeof hex, "\\u%04x", c);
            jw_raw(w, hex);
        } else {
            one[0] = (char)c;
            one[1] = '\0';
            jw_raw(w, one);
        }
        s++;
    }
    jw_raw(w, "\"");
}

static void jw_i64(struct jw *w, int64_t v)
{
    char b[32];
    snprintf(b, sizeof b, "%lld", (long long)v);
    jw_raw(w, b);
}

static void jw_int(struct jw *w, int v)
{
    jw_i64(w, v);
}

static void jw_bool(struct jw *w, int v)
{
    jw_raw(w, v ? "true" : "false");
}

static const char *mode_name(enum zcl_contrib_compute_mode m)
{
    if (m == ZCL_COMPUTE_LOCAL_VERIFY) return "LOCAL_VERIFY";
    return "PATCH_ONLY_OFFLOAD";
}

static void jw_driver(struct jw *w, const struct zcl_contrib_driver_probe *d,
                      int comma)
{
    if (comma) jw_raw(w, ",");
    jw_raw(w, "{\"id\":");
    jw_str(w, d->id);
    jw_raw(w, ",\"installed\":");
    jw_bool(w, d->installed);
    jw_raw(w, ",\"auth_ready\":");
    jw_bool(w, d->auth_ready);
    jw_raw(w, ",\"auth_source\":");
    jw_str(w, d->auth_source);
    jw_raw(w, ",\"resolved_path\":");
    jw_str(w, d->resolved_path);
    jw_raw(w, ",\"version\":");
    jw_str(w, d->version);
    jw_raw(w, ",\"probe_ms\":");
    jw_int(w, d->probe_ms);
    jw_raw(w, "}");
}

static void jw_drivers(struct jw *w, const struct zcl_contrib_probe_result *r)
{
    int n = r->driver_count;
    int i;
    if (n < 0) n = 0;
    if (n > 7) n = 7;
    jw_raw(w, ",\"drivers\":[");
    for (i = 0; i < n; i++) jw_driver(w, &r->drivers[i], i > 0);
    jw_raw(w, "]");
}

bool zcl_contrib_probe_format_json(const struct zcl_contrib_probe_result *res,
                                   char *out, size_t cap)
{
    struct jw w;
    if (!res || !out || cap < 2) return false;
    w.p = out;
    w.n = 0;
    w.cap = cap;
    w.err = 0;
    out[0] = '\0';
    jw_raw(&w, "{\"schema\":\"zcl.contrib_probe.v1\"");
    jw_raw(&w, ",\"probed_at_unix\":");
    jw_i64(&w, res->probed_at_unix);
    jw_raw(&w, ",\"os\":");
    jw_str(&w, res->os);
    jw_raw(&w, ",\"arch\":");
    jw_str(&w, res->arch);
    jw_raw(&w, ",\"cpu_logical_cores\":");
    jw_int(&w, res->cpu_logical_cores);
    jw_raw(&w, ",\"ram_total_mb\":");
    jw_int(&w, res->ram_total_mb);
    jw_raw(&w, ",\"ram_avail_mb\":");
    jw_int(&w, res->ram_avail_mb);
    jw_raw(&w, ",\"disk_free_gb\":");
    jw_int(&w, res->disk_free_gb);
    jw_raw(&w, ",\"c23_compiler_ok\":");
    jw_bool(&w, res->c23_compiler_ok);
    jw_raw(&w, ",\"git_ok\":");
    jw_bool(&w, res->git_ok);
    jw_raw(&w, ",\"make_ok\":");
    jw_bool(&w, res->make_ok);
    jw_raw(&w, ",\"recommended_mode\":");
    jw_str(&w, mode_name(res->recommended_mode));
    jw_raw(&w, ",\"preferred_driver\":");
    jw_str(&w, res->preferred_driver);
    jw_raw(&w, ",\"driver_count\":");
    jw_int(&w, res->driver_count);
    jw_drivers(&w, res);
    jw_raw(&w, "}");
    return !w.err;
}
