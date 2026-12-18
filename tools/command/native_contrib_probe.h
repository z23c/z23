/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zero-subprocess host inventory and safe driver discovery.
 *          fleet.contrib.probe stays a library until a later slice wires
 *          the command; this header does not touch fleet.def. */
#ifndef ZCL_NATIVE_CONTRIB_PROBE_H
#define ZCL_NATIVE_CONTRIB_PROBE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum zcl_contrib_compute_mode {
    ZCL_COMPUTE_PATCH_ONLY_OFFLOAD = 0,
    ZCL_COMPUTE_LOCAL_VERIFY = 1
};

enum {
    ZCL_CONTRIB_RESOLVE_OK = 0,
    ZCL_CONTRIB_RESOLVE_MISSING = 1,
    ZCL_CONTRIB_RESOLVE_NOT_REGULAR = 2,
    ZCL_CONTRIB_RESOLVE_WORLD_WRITABLE = 3,
    ZCL_CONTRIB_RESOLVE_BAD_ARG = 4
};

/* id is one of codex, claude, grok, opencode, agy, ollama, custom.
 * auth_ready is presence only. auth_source is a short tag, never a secret. */
struct zcl_contrib_driver_probe {
    char id[16];
    bool installed;
    bool auth_ready;
    char auth_source[16];
    char resolved_path[256];
    char version[96];
    int probe_ms;
};

struct zcl_contrib_probe_result {
    int64_t probed_at_unix;
    char os[12];
    char arch[12];
    int cpu_logical_cores;
    int ram_total_mb;
    int ram_avail_mb;
    int disk_free_gb;
    bool c23_compiler_ok;
    bool git_ok;
    bool make_ok;
    enum zcl_contrib_compute_mode recommended_mode;
    char preferred_driver[16];
    int driver_count;
    struct zcl_contrib_driver_probe drivers[7];
};

/* PATCH_ONLY_OFFLOAD when cores < 8, avail RAM < 8192 MiB, or no C23 compiler. */
enum zcl_contrib_compute_mode zcl_contrib_recommend_mode(int cores,
                                                        int avail_ram_mb,
                                                        bool c23_ok);

/* override_path, when non-empty, is the only candidate. Otherwise name is
 * looked up in search_path, or PATH when search_path is NULL. Rejects
 * directories, other non-regular files, and world-writable binaries. */
int zcl_contrib_probe_resolve(const char *name, const char *override_path,
                              const char *search_path, char *out, size_t cap);

/* Fills hardware, tool presence, mode, and driver rows. Version strings stay
 * empty: version probes spawn and are a separate call. */
void zcl_contrib_probe_host(struct zcl_contrib_probe_result *out);

/* Presence only. Stat a config file or directory, or test that an auth
 * environment variable is non-empty. Never opens a credential file and
 * never reads or returns an environment value. installed is the resolved
 * local binary; ollama is ready when that binary is present. */
bool zcl_contrib_probe_auth_present(const char *driver_id, bool installed);

/* argv is {resolved_path, "--version", NULL}. timeout_ms <= 0 selects 1500.
 * version receives printable ASCII only. Returns 0 on a finished probe. */
int zcl_contrib_probe_version(const char *resolved_path, int timeout_ms,
                              char *version, size_t version_cap,
                              int *probe_ms, bool *timed_out);

/* Writes zcl.contrib_probe.v1. Returns false when the buffer is too small. */
bool zcl_contrib_probe_format_json(const struct zcl_contrib_probe_result *res,
                                   char *out, size_t cap);

#endif
