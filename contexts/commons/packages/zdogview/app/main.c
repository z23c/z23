/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zdogview CLI: verify a canonical replay, or render one integer 3D PPM
 * frame. No raylib. File I/O lives here; the library only sees bytes.
 */
#include "zdogview/zdogview.h"

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void zv_err(const char *what, const char *detail)
{
    fprintf(stderr, "zdogview: error: %s%s%s\n", what, detail ? ": " : "",
            detail ? detail : "");
}

static void usage(FILE *out)
{
    fprintf(out,
            "usage:\n"
            "  zdogview verify <replay>\n"
            "  zdogview render <replay> [--tick <n>] --out <file.ppm>\n");
}

#define ZV_MAX_REPLAY_BYTES                                                    \
    (ZDOGVIEW_HEADER_LEN + (size_t)ZDOG_TICK_LIMIT * ZDOG_MAX_PLANES *         \
                               ZDOG_CTL_WIRE_LEN +                             \
     (size_t)ZDOG_STATE_WIRE_MAX)

static uint8_t *read_all(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        zv_err("cannot open replay; check the file path and read permissions", path);
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        zv_err("cannot seek to the end of the replay; use a readable regular file", path);
        fclose(f);
        return NULL;
    }
    const long sz = ftell(f);
    if (sz <= 0 || (unsigned long)sz > ZV_MAX_REPLAY_BYTES) {
        zv_err("replay is empty or exceeds the size limit; choose a complete replay within the supported limit", path);
        fclose(f);
        return NULL;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        zv_err("cannot return to the start of the replay; use a readable regular file", path);
        fclose(f);
        return NULL;
    }
    uint8_t *buf = malloc((size_t)sz);
    if (!buf) {
        zv_err("not enough memory to read the replay; close other programs and try again", path);
        fclose(f);
        return NULL;
    }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        zv_err("could not read the complete replay; check that the file is readable and has not changed", path);
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *len_out = (size_t)sz;
    return buf;
}

static int write_ppm(const char *path, const zdogview_frame *fr)
{
    FILE *f = fopen(path, "wb");
    if (!f) {
        zv_err("cannot create the image; check the output folder and write permissions", strerror(errno));
        return ZDOGVIEW_FAIL;
    }
    if (fprintf(f, "P6\n%u %u\n255\n", ZDOGVIEW_WIDTH, ZDOGVIEW_HEIGHT) < 0 ||
        fwrite(fr->rgb, 1, sizeof(fr->rgb), f) != sizeof(fr->rgb)) {
        zv_err("cannot write the complete image; check available space and write permissions", path);
        fclose(f);
        return ZDOGVIEW_FAIL;
    }
    if (fclose(f) != 0) {
        zv_err("could not finish saving the image; check the output file before using it", path);
        return ZDOGVIEW_FAIL;
    }
    return ZDOGVIEW_OK;
}

static const char *winner_name(uint8_t w)
{
    switch (w) {
    case ZDOG_WINNER_RED:
        return "red";
    case ZDOG_WINNER_BLUE:
        return "blue";
    default:
        return "draw";
    }
}

/* Parse the options that follow the replay path; print the message, set
 * *exit_status and return false when the CLI should exit right away. */
static bool zv_parse_options(int argc, char **argv, const char **out_path,
                             bool *have_tick, uint64_t *tick, int *exit_status)
{
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) {
                zv_err("missing value for", "--out");
                *exit_status = ZDOGVIEW_BAD_ARG;
                return false;
            }
            *out_path = argv[++i];
        } else if (strcmp(argv[i], "--tick") == 0) {
            if (i + 1 >= argc) {
                zv_err("missing value for", "--tick");
                *exit_status = ZDOGVIEW_BAD_ARG;
                return false;
            }
            char *end = NULL;
            *tick = strtoull(argv[++i], &end, 10);
            if (!end || *end) {
                zv_err("--tick needs a non-negative integer", argv[i]);
                *exit_status = ZDOGVIEW_BAD_ARG;
                return false;
            }
            *have_tick = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            usage(stdout);
            *exit_status = 0;
            return false;
        } else {
            zv_err("unknown argument", argv[i]);
            usage(stderr);
            *exit_status = ZDOGVIEW_BAD_ARG;
            return false;
        }
    }
    return true;
}

/* Seek the verified replay to the frame being rendered, write the PPM to
 * out_path, free buf and return the exit status. */
static int zv_render_replay_frame(const char *replay, uint8_t *buf, size_t len,
                                  zdogview_verified *v, const char *out_path,
                                  bool have_tick, uint64_t tick)
{
    if (!out_path) {
        zv_err("missing required argument", "--out");
        free(buf);
        return ZDOGVIEW_BAD_ARG;
    }
    zdog_match m;
    const uint64_t at = have_tick ? tick : v->recorded_ticks;
    const int src = zdogview_seek(buf, len, v, at, &m);
    if (src != ZDOGVIEW_OK) {
        zv_err("seek failed", replay);
        free(buf);
        return src;
    }
    zdogview_frame *fr = malloc(sizeof(*fr));
    if (!fr) {
        zv_err("malloc failed for frame", out_path);
        free(buf);
        return ZDOGVIEW_FAIL;
    }
    zdogview_render_scene(&m, v->seed, v->kills, v->num_kills, fr);
    const int wrc = write_ppm(out_path, fr);
    free(fr);
    free(buf);
    return wrc;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        usage(stderr);
        return ZDOGVIEW_BAD_ARG;
    }
    const char *cmd = argv[1];
    const char *replay = argv[2];
    const char *out_path = NULL;
    bool have_tick = false;
    uint64_t tick = 0;
    int exit_status = 0;

    if (!zv_parse_options(argc, argv, &out_path, &have_tick, &tick,
                          &exit_status))
        return exit_status;

    size_t len = 0;
    uint8_t *buf = read_all(replay, &len);
    if (!buf)
        return ZDOGVIEW_FAIL;

    zdogview_verified v;
    const int rc = zdogview_verify(buf, len, &v);
    if (rc != ZDOGVIEW_OK) {
        fprintf(stderr, "zdogview: replay=MISMATCH %s\n",
                v.reason ? v.reason : "unknown");
        free(buf);
        return rc;
    }

    if (strcmp(cmd, "verify") == 0) {
        printf("verified replay=%s ticks=%llu score=%u-%u winner=%s "
               "state_fnv=%016llx\n",
               replay, (unsigned long long)v.recorded_ticks, v.final_m.score[0],
               v.final_m.score[1], winner_name(v.final_m.winner),
               (unsigned long long)zdog_state_checksum(&v.final_m));
        free(buf);
        return ZDOGVIEW_OK;
    }
    if (strcmp(cmd, "render") == 0)
        return zv_render_replay_frame(replay, buf, len, &v, out_path,
                                      have_tick, tick);

    zv_err("unknown command (verify|render)", cmd);
    usage(stderr);
    free(buf);
    return ZDOGVIEW_BAD_ARG;
}
