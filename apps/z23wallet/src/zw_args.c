/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: command-line option table and parsing (UTF-8 argv). */
#include <stddef.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zw.h"
#include "../../z23android/payment_code.h"

const char *zw_args_help(void)
{
    return "z23-wallet - lightweight Z23 wallet window\n"
           "  zclassic:<address>  open a payment link for review\n"
           "  --datadir=<dir>     node data folder (holds .cookie)\n"
           "  --rpcport=<n>       node RPC port (default: .rpcport, then 18232)\n"
           "  --node=auto|z23|zclassicd|testnet|ironwood-testnet\n"
           "  --node=ironwood-rel2 is a compatibility alias\n"
           "  --faucet=http://host:port (default: http://74.50.74.102:18080)\n"
           "  --backend=auto|win32|x11|cocoa|headless\n"
           "  --size=WxH          window size in logical px (default 1100x720)\n"
           "  --scale=F           headless scale factor\n"
           "  --script=<file>     headless input script\n"
           "  --shot=<png> [--shot-after-ms=N] [--exit-after-shot]\n"
           "  --shot-dir=<dir>    where script shots are written\n"
           "  --qa-frames=N       present N frames then exit 0 (self test)\n"
           "  --bench=<file>      write one key=value bench line\n"
           "  --log=<file>        lifecycle log (no secrets)\n"
           "  --z23=<path>        local Z23 executable for auto-start\n"
           "  --version  --help\n";
}

void zw_copy(char *dst, size_t cap, const char *src)
{
    for (; cap > 1 && *src; cap--) *dst++ = *src++;
    if (cap) *dst = 0;
}

static bool copy_path(char *dst, const char *v, char *err, size_t cap, const char *name)
{
    if (strlen(v) >= ZW_PATH) {
        snprintf(err, cap, "%s is too long", name);
        return false;
    }
    zw_copy(dst, ZW_PATH, v);
    return true;
}

static long size_component(const char *v, char **end)
{
    if (*v < '0' || *v > '9') return 0;
    errno = 0;
    long n = strtol(v, end, 10);
    return errno == ERANGE ? 0 : n;
}

static bool parse_size(const char *v, struct zw_options *o)
{
    char *x;
    long w = size_component(v, &x);
    if (!w) return false;
    if (*x != 'x' && *x != 'X') return false;
    long h = size_component(x + 1, &x);
    if (!h) return false;
    if (*x || w < 320 || h < 240 || w > 7680 || h > 4320) return false;
    o->width = (int32_t)w;
    o->height = (int32_t)h;
    return true;
}

static int enum_choice(const char *v, const char *const *choices, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (choices[i] && !strcmp(v, choices[i])) return (int)i;
    return -1;
}

static bool parse_enum(const char *name, const char *v, struct zw_options *o, char *err, size_t cap)
{
    static const char *const nodes[] = {
        [ZW_PROFILE_AUTO] = "auto", [ZW_PROFILE_Z23] = "z23", [ZW_PROFILE_ZCLASSICD] = "zclassicd",
        [ZW_PROFILE_RELEASE2] = "ironwood-testnet", [ZW_PROFILE_TESTNET] = "testnet",
    };
    static const char *const backends[] = {
        [GUI_BACKEND_AUTO] = "auto", [GUI_BACKEND_WIN32] = "win32", [GUI_BACKEND_X11] = "x11",
        [GUI_BACKEND_COCOA] = "cocoa", [GUI_BACKEND_HEADLESS] = "headless",
    };
    bool node = !strcmp(name, "node");
    const char *choice = node && !strcmp(v, "ironwood-rel2") ? nodes[ZW_PROFILE_RELEASE2] : v;
    int id = node ? enum_choice(choice, nodes, sizeof(nodes) / sizeof(*nodes)) :
                    enum_choice(choice, backends, sizeof(backends) / sizeof(*backends));
    if (id < 0) {
        snprintf(err, cap, "--%s=%s is not a valid choice", name, v);
        return false;
    }
    if (node) o->profile = (enum zw_profile)id;
    else o->backend = (enum gui_backend_kind)id;
    return true;
}

static bool parse_integer(const char *v, long min, long max, long *out)
{
    if (*v < '0' || *v > '9') return false;
    char *end;
    errno = 0;
    long n = strtol(v, &end, 10);
    if (errno == ERANGE || *end || n < min || n > max) return false;
    *out = n;
    return true;
}

static bool parse_scale(const char *v, struct zw_options *o)
{
    if (*v < '0' || *v > '9') return false;
    char *end;
    errno = 0;
    double s = strtod(v, &end);
    if (errno == ERANGE || *end || !isfinite(s) || s < 0.5 || s > 4.0) return false;
    o->scale = (float)s;
    return true;
}

static bool parse_numeric(const char *name, const char *v, struct zw_options *o, char *err, size_t cap, bool *known)
{
    *known = true;
    if (!strcmp(name, "rpcport")) {
        long p;
        if (!parse_integer(v, 1, 65535, &p)) { zw_copy(err, cap, "--rpcport must be 1..65535"); return false; }
        o->rpcport = (uint16_t)p;
        return true;
    }
    if (!strcmp(name, "size")) {
        if (!parse_size(v, o)) { zw_copy(err, cap, "--size must look like 1100x720"); return false; }
        return true;
    }
    if (!strcmp(name, "scale")) {
        if (!parse_scale(v, o)) { zw_copy(err, cap, "--scale must be 0.5..4"); return false; }
        return true;
    }
    long n;
    if (!strcmp(name, "shot-after-ms")) {
        if (!parse_integer(v, 0, INT_MAX, &n)) return false;
        o->shot_after_ms = (int)n;
        return true;
    }
    if (!strcmp(name, "qa-frames")) {
        if (!parse_integer(v, 1, INT_MAX, &n)) return false;
        o->qa_frames = (int)n;
        return true;
    }
    *known = false;
    return false;
}

static const struct { const char *name; size_t off; } k_paths[] = {
    { "datadir", offsetof(struct zw_options, datadir) }, { "script", offsetof(struct zw_options, script) },
    { "shot", offsetof(struct zw_options, shot) }, { "shot-dir", offsetof(struct zw_options, shot_dir) },
    { "bench", offsetof(struct zw_options, bench) }, { "log", offsetof(struct zw_options, log) },
    { "z23", offsetof(struct zw_options, z23) },
};

static bool parse_one(const char *name, const char *v, struct zw_options *o, char *err, size_t cap)
{
    for (size_t i = 0; i < sizeof(k_paths) / sizeof(k_paths[0]); i++)
        if (!strcmp(name, k_paths[i].name)) return copy_path((char *)o + k_paths[i].off, v, err, cap, name);
    if (!strcmp(name, "node") || !strcmp(name, "backend")) return parse_enum(name, v, o, err, cap);
    if (!strcmp(name, "faucet")) {
        if (zw_faucet_parse(v, o)) return true;
        zw_copy(err, cap, "Expected --faucet=http://host:port");
        return false;
    }
    bool known;
    bool ok = parse_numeric(name, v, o, err, cap, &known);
    if (!known) snprintf(err, cap, "unknown option --%s (try --help)", name);
    return ok;
}

static bool take_payment_uri(struct zw_options *o, const char *uri, char *err, size_t cap)
{
    if (o->payment_uri || strlen(uri) > ZAPP_PAY_INPUT_MAX) {
        snprintf(err, cap, "Pass one payment link of at most %d bytes.", ZAPP_PAY_INPUT_MAX);
        return false;
    }
    o->payment_uri = uri;
    return true;
}
bool zw_args_parse(int argc, char **argv, struct zw_options *o, char *err, size_t cap)
{
    memset(o, 0, sizeof(*o));
    o->width = 1100;
    o->height = 720;
    o->scale = 0.0f;
    err[0] = 0;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--version")) { o->version = true; continue; }
        if (!strcmp(a, "--help") || !strcmp(a, "-h")) { o->help = true; continue; }
        if (!strcmp(a, "--exit-after-shot")) { o->exit_after_shot = true; continue; }
        if (!strncmp(a, "zclassic:", 9)) {
            if (!take_payment_uri(o, a, err, cap)) return false;
            continue;
        }
        if (strncmp(a, "--", 2) != 0) { snprintf(err, cap, "unexpected argument %s", a); return false; }
        char name[32];
        const char *eq = strchr(a + 2, '=');
        if (!eq || (size_t)(eq - a - 2) >= sizeof(name)) {
            snprintf(err, cap, "option %s needs --name=value form", a);
            return false;
        }
        memcpy(name, a + 2, (size_t)(eq - a - 2));
        name[eq - a - 2] = 0;
        if (!parse_one(name, eq + 1, o, err, cap)) return false;
    }
    if (o->shot[0] && o->shot_after_ms == 0 && !o->script[0]) o->shot_after_ms = 1500;
    return true;
}
