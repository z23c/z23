/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: `z23 ops mesh terminal serve` — a confined shell served on a
 * loopback port for the PSK device-host tunnel to carry, and `serve
 * --init-key`. `connect` lives in native_mesh_terminal_hub_connect.c. This
 * file owns argv, the key file, the listener and the audit sink. */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "command/native_command.h"
#include "native_mesh_terminal_hub.h"

#include "session/mesh_terminal_hub.h"
#include "session/mesh_terminal_worker.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum hub_mode { HUB_SERVE = 1, HUB_CONNECT = 2, HUB_INIT = 4 };

struct hub_flag {
    const char *name;
    size_t offset;
    unsigned modes;
    uint64_t min, max; /* max == 0 for text and switches */
};

/* The server adds seconds * 1000 to a signed monotonic millisecond
 * timestamp. A 32-bit seconds limit leaves room for that addition. */
static const struct hub_flag hub_flags[] = {
    { "--key_file", offsetof(struct hub_args, key_file), HUB_SERVE | HUB_CONNECT | HUB_INIT, 0, 0 },
    { "--shell", offsetof(struct hub_args, shell), HUB_SERVE, 0, 0 },
    { "--workdir", offsetof(struct hub_args, workdir), HUB_SERVE, 0, 0 },
    { "--audit_file", offsetof(struct hub_args, audit_file), HUB_SERVE, 0, 0 },
    { "--route_input", offsetof(struct hub_args, route_input), HUB_CONNECT, 0, 0 },
    { "--name", offsetof(struct hub_args, name), HUB_CONNECT, 0, 0 },
    { "--exec", offsetof(struct hub_args, exec), HUB_CONNECT, 0, 0 },
    { "--listen_port", offsetof(struct hub_args, listen_port), HUB_SERVE, 0, UINT16_MAX },
    { "--direct_port", offsetof(struct hub_args, direct_port), HUB_CONNECT, 1, UINT16_MAX },
    { "--max_active", offsetof(struct hub_args, max_active), HUB_SERVE, 1, MESH_TERMINAL_HUB_ACTIVE_MAX },
    /* a connection-attempt limit: counted at accept, before authentication */
    { "--max_sessions", offsetof(struct hub_args, max_sessions), HUB_SERVE, 0, UINT32_MAX },
    { "--idle_s", offsetof(struct hub_args, idle_s), HUB_SERVE, 0, UINT32_MAX },
    { "--lifetime_s", offsetof(struct hub_args, lifetime_s), HUB_SERVE, 1, UINT32_MAX },
    { "--max_bytes_in", offsetof(struct hub_args, max_in), HUB_SERVE, 1, UINT64_MAX },
    { "--max_bytes_out", offsetof(struct hub_args, max_out), HUB_SERVE, 1, UINT64_MAX },
    { "--init-key", offsetof(struct hub_args, init_key), HUB_INIT, 0, 0 },
};

static int hub_refuse(int rc, const char *code, const char *why)
{
    fprintf(stderr, "z23: refused: %s: %s\n", code, why);
    return rc;
}

static bool hub_number(const char *text, const struct hub_flag *flag, uint64_t *out)
{
    if (!*text || text[strspn(text, "0123456789")])
        return false;
    errno = 0;
    unsigned long long v = strtoull(text, NULL, 10);
    if (errno || v < flag->min || v > flag->max)
        return false;
    *out = v;
    return true;
}

static const struct hub_flag *hub_find_flag(const char *word, size_t len)
{
    for (size_t i = 0; i < sizeof hub_flags / sizeof hub_flags[0]; i++) {
        if (strlen(hub_flags[i].name) == len && !strncmp(word, hub_flags[i].name, len))
            return &hub_flags[i];
    }
    return NULL;
}

static bool hub_set_flag(const struct hub_flag *flag, const char *value, struct hub_args *out)
{
    if (flag->offset == offsetof(struct hub_args, init_key)) {
        out->init_key = value == NULL;
        return out->init_key;
    }
    if (!value || !*value)
        return false;
    char *field = (char *)out + flag->offset;
    if (flag->max)
        return hub_number(value, flag, (uint64_t *)field);
    *(const char **)field = value;
    return true;
}

static bool hub_bad_flag(const char *name, const char *why)
{
    fprintf(stderr, "z23: refused: INVALID_ARGUMENTS: %s %s\n", name, why);
    return false;
}

static bool hub_bad_value(const struct hub_flag *flag)
{
    if (!flag->max)
        return hub_bad_flag(flag->name, "has the wrong value syntax");
    fprintf(stderr, "z23: refused: INVALID_ARGUMENTS: %s expects a decimal integer from %" PRIu64
                    " to %" PRIu64 "\n", flag->name, flag->min, flag->max);
    return false;
}

static bool hub_parse(const char *const *words, size_t count, size_t from,
                      unsigned mode, struct hub_args *out)
{
    memset(out, 0, sizeof(*out));
    out->max_active = MESH_TERMINAL_HUB_DEFAULT_ACTIVE;
    out->idle_s = 600;
    out->lifetime_s = 3600;
    out->max_in = UINT64_C(16) << 20;
    out->max_out = UINT64_C(1) << 30;
    uint32_t seen = 0;
    static_assert(sizeof hub_flags / sizeof hub_flags[0] <= 32);
    for (size_t i = from; i < count; i++) {
        const char *word = words[i];
        if (!word)
            return hub_bad_flag("argument", "is missing");
        size_t len = strcspn(word, "=");
        const struct hub_flag *flag = hub_find_flag(word, len);
        if (!flag)
            return hub_bad_flag("unrecognized", "hub option");
        if (mode && !(mode & flag->modes))
            return hub_bad_flag(flag->name, "is unavailable for this operation");
        uint32_t bit = UINT32_C(1) << (flag - hub_flags);
        if (seen & bit)
            return hub_bad_flag(flag->name, "was specified more than once");
        if (!hub_set_flag(flag, word[len] ? word + len + 1 : NULL, out))
            return hub_bad_value(flag);
        seen |= bit;
    }
    out->have_direct_port = out->direct_port != 0;
    return true;
}

bool zcl_native_hub_args_parse(const char *const *words, size_t count,
                               size_t from, struct hub_args *out)
{
    return hub_parse(words, count, from, 0, out);
}

static int hub_init_key(const struct hub_args *a)
{
    char fp[MESH_TERMINAL_HUB_FINGERPRINT_HEX + 1], why[96];
    if (!a->key_file)
        return hub_refuse(ZCL_COMMAND_EXIT_INVALID, "INVALID_ARGUMENTS",
                          "usage: z23 ops mesh terminal serve --init-key --key_file=<path>");
    if (!mesh_terminal_hub_key_init(a->key_file, fp, why, sizeof why))
        return hub_refuse(ZCL_COMMAND_EXIT_INVALID, "KEY_FILE_REFUSED", why);
    printf("event=TERMINAL_HUB_KEY_CREATED key_fingerprint=%s path=%s\n", fp, a->key_file);
    return ZCL_COMMAND_EXIT_OK;
}

#if !defined(_WIN32)
#include "platform/private_file.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

bool zcl_native_hub_key_read(const char *path, uint8_t key[], char *why, size_t why_cap)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file)) {
        snprintf(why, why_cap, "cannot open the key as a regular, non-symlink file");
        return false;
    }
    uint64_t size = 0;
    bool ok = platform_private_file_validate_owner_private(&file) &&
              platform_private_file_size(&file, &size) && size == MESH_TERMINAL_HUB_KEY_BYTES &&
              platform_private_file_read_at(&file, key, MESH_TERMINAL_HUB_KEY_BYTES, 0);
    platform_private_file_close(&file);
    if (!ok)
        snprintf(why, why_cap, "the key must be a readable, caller-owned mode 0600 file of 32 bytes");
    return ok;
}

static bool hub_dir_ok(const char *path)
{
    struct stat st;
    return path && path[0] == '/' && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool hub_shell_ok(const char *path)
{
    struct stat st;
    return mesh_terminal_shell_path_valid(MESH_TERMINAL_PLATFORM_NATIVE, path) &&
           stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static int hub_serve_check(const struct hub_args *a, struct mesh_terminal_hub_listen_cfg *cfg)
{
    char why[96];
    const char *blocked = mesh_terminal_confinement_refusal(MESH_TERMINAL_PLATFORM_NATIVE, false);
    if (blocked)
        return hub_refuse(ZCL_COMMAND_EXIT_BLOCKED, "CONFINEMENT_UNAVAILABLE", blocked);
    if (!a->key_file || !a->shell || !a->workdir)
        return hub_refuse(ZCL_COMMAND_EXIT_INVALID, "INVALID_ARGUMENTS",
                          "usage: z23 ops mesh terminal serve --key_file=<path> --shell=<abs path> --workdir=<abs dir> [--listen_port=N]");
    if (!hub_shell_ok(a->shell))
        return hub_refuse(ZCL_COMMAND_EXIT_INVALID, "SHELL_REFUSED", "the shell must be an absolute path to an executable");
    if (!hub_dir_ok(a->workdir))
        return hub_refuse(ZCL_COMMAND_EXIT_INVALID, "WORKDIR_REFUSED", "the workdir must be an existing absolute directory");
    if (!zcl_native_hub_key_read(a->key_file, cfg->serve.key, why, sizeof why))
        return hub_refuse(ZCL_COMMAND_EXIT_INVALID, "KEY_FILE_REFUSED", why);
    return ZCL_COMMAND_EXIT_OK;
}

static int hub_listen(const struct hub_args *a, const struct mesh_terminal_hub_listen_cfg *cfg)
{
    uint16_t port = 0;
    int listener = mesh_terminal_hub_listen((uint16_t)a->listen_port, &port);
    if (listener < 0)
        return hub_refuse(ZCL_COMMAND_EXIT_TRANSIENT, "LISTEN_FAILED", "cannot bind the requested port on 127.0.0.1");
    char fp[MESH_TERMINAL_HUB_FINGERPRINT_HEX + 1];
    mesh_terminal_hub_key_fingerprint(cfg->serve.key, fp);
    fprintf(stderr, "event=TERMINAL_HUB_LISTENING listen_port=%u key_fingerprint=%s\n", (unsigned)port, fp);
    fflush(stderr);
    int result = mesh_terminal_hub_listen_run(listener, cfg);
    if (result == MESH_TERMINAL_HUB_LISTEN_SINK_UNBOUNDED)
        return hub_refuse(ZCL_COMMAND_EXIT_INVALID, "AUDIT_FILE_REFUSED", "the audit sink must allow bounded writes");
    if (result != 0)
        return hub_refuse(ZCL_COMMAND_EXIT_INTERNAL, "LISTENER_FAILED", "cannot run the terminal listener");
    return ZCL_COMMAND_EXIT_OK;
}

static int hub_serve(const struct hub_args *a)
{
    struct mesh_terminal_hub_listen_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    int rc = hub_serve_check(a, &cfg);
    if (rc != ZCL_COMMAND_EXIT_OK)
        return rc;
    cfg.serve.shell_path = a->shell;
    cfg.serve.workdir = a->workdir;
    cfg.serve.max_bytes_in = a->max_in;
    cfg.serve.max_bytes_out = a->max_out;
    cfg.serve.lifetime_seconds = a->lifetime_s;
    cfg.serve.idle_seconds = a->idle_s;
    cfg.serve.stop_fd = -1;
    cfg.max_active = (unsigned)a->max_active;
    cfg.max_sessions = (unsigned)a->max_sessions;
    cfg.audit_fd = a->audit_file ? open(a->audit_file, O_WRONLY | O_APPEND | O_CREAT | O_NONBLOCK | O_CLOEXEC, 0600)
                                 : STDERR_FILENO;
    if (cfg.audit_fd < 0)
        return hub_refuse(ZCL_COMMAND_EXIT_INVALID, "AUDIT_FILE_REFUSED", "cannot open --audit_file for appending");
    rc = hub_listen(a, &cfg);
    if (a->audit_file)
        close(cfg.audit_fd);
    return rc;
}

#else
static int hub_serve(const struct hub_args *a)
{
    (void)a;
    return hub_refuse(ZCL_COMMAND_EXIT_BLOCKED, "PLATFORM_UNSUPPORTED",
                      "the terminal hub needs a POSIX host");
}
#endif

static unsigned hub_serve_mode(const char *const *words, size_t count, size_t from)
{
    for (size_t i = from; i < count; ++i)
        if (words[i] && !strcmp(words[i], "--init-key"))
            return HUB_INIT;
    return HUB_SERVE;
}

static bool hub_try_arm(const char *const *words, size_t count,
                                      size_t consumed, int *rc)
{
    struct hub_args a;
    bool serve = consumed < count && words[consumed] && !strcmp(words[consumed], "serve");
    bool connect = consumed < count && words[consumed] && !strcmp(words[consumed], "connect");
    if (!serve && !connect)
        return false;
    unsigned mode = connect ? HUB_CONNECT : hub_serve_mode(words, count, consumed + 1);
    if (!hub_parse(words, count, consumed + 1, mode, &a))
        *rc = ZCL_COMMAND_EXIT_INVALID;
    else if (connect)
        *rc = zcl_native_hub_connect(&a);
    else
        *rc = a.init_key ? hub_init_key(&a) : hub_serve(&a);
    return true;
}

bool zcl_native_mesh_terminal_hub_try(const char *const *words, size_t count,
                                      size_t consumed, int *rc)
{
    return hub_try_arm(words, count, consumed, rc);
}
