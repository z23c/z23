/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Expose the frozen game module build and print its JSON receipt. */
#include "devloop_game_module_build.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static size_t default_jobs(void)
{
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpus < 1)
        return 1;
    return cpus < 8 ? (size_t)cpus : 8;
}

static bool parse_jobs(const char *text, size_t *jobs)
{
    if (text[0] < '0' || text[0] > '9')
        return false;
    char *end;
    errno = 0;
    uintmax_t n = strtoumax(text, &end, 10);
    if (errno || *end || !n || n > SIZE_MAX)
        return false;
    *jobs = (size_t)n;
    return true;
}

static bool has_suffix(const char *path, const char *suffix)
{
    size_t n = strlen(path), tail = strlen(suffix);
    return n > tail && strcmp(path + n - tail, suffix) == 0;
}

struct cli_options {
    struct zcl_game_module_options build;
    const char *publish_dir;
    bool daemon;
    bool target_set;
};

static bool parse_flag(const char *arg, struct cli_options *cli)
{
    if (strncmp(arg, "--plan=", 7) == 0)
        cli->build.plan = arg + 7;
    else if (strncmp(arg, "--out=", 6) == 0)
        cli->build.out = arg + 6;
    else if (strncmp(arg, "--cache-dir=", 12) == 0)
        cli->build.cache_dir = arg + 12;
    else if (strncmp(arg, "--publish-dir=", 14) == 0)
        cli->publish_dir = arg + 14;
    else if (strcmp(arg, "--daemon") == 0)
        cli->daemon = true;
    else if (strcmp(arg, "--target=win64") == 0) {
        cli->build.win64 = true;
        cli->target_set = true;
    } else if (strcmp(arg, "--target=linux") == 0) {
        cli->build.win64 = false;
        cli->target_set = true;
    } else if (strcmp(arg, "--pch") == 0)
        cli->build.pch = true;
    else if (strncmp(arg, "--jobs=", 7) != 0 || !parse_jobs(arg + 7, &cli->build.jobs))
        return false;
    return true;
}

static bool parse_options(int argc, char **argv, struct cli_options *cli)
{
    int i = 1;
    for (; i < argc && argv[i][0] == '-'; i++) {
        if (strcmp(argv[i], "--") == 0) {
            i++;
            break;
        }
        if (!parse_flag(argv[i], cli))
            return false;
    }
    cli->build.sources = argv + i;
    cli->build.source_count = (size_t)(argc - i);
    if (cli->daemon)
        return cli->build.source_count == 0 && !cli->build.out && !cli->target_set;
    for (; i < argc; i++)
        if (!has_suffix(argv[i], ".c"))
            return false;
    return !cli->publish_dir && cli->build.source_count > 0;
}

static void print_json_string(const char *text)
{
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p < 0x20)
            printf("\\u%04x", (unsigned)*p);
        else {
            if (*p == '"' || *p == '\\')
                putchar('\\');
            putchar(*p);
        }
    }
    putchar('"');
}

static void print_receipt(const struct zcl_game_module_options *options,
                          const struct zcl_game_module_receipt *receipt)
{
    fputs("{\"schema\":\"zcl.game_module_build.v1\",\"ok\":true,\"so_path\":", stdout);
    print_json_string(options->out);
    printf(",\"image_sha3\":\"%s\",\"sources\":%zu,\"cache_hits\":%zu,"
           "\"cache_misses\":%zu,\"compile_us\":%" PRId64 ",\"link_us\":%" PRId64
           ",\"total_us\":%" PRId64 ",\"make_invocations\":%zu,"
           "\"make_invocations_scope\":\"builder\",\"target\":\"%s\",\"pch_hit\":%s}\n",
           receipt->image_sha3, options->source_count, receipt->cache_hits,
           receipt->cache_misses, receipt->compile_us, receipt->link_us, receipt->total_us,
           receipt->make_invocations, options->win64 ? "win64" : "linux",
           receipt->pch_hit ? "true" : "false");
}

static int usage(void)
{
    fputs("usage: z23-game-module-build [--plan=PATH] --out=PATH.so|PATH.dll --cache-dir=DIR"
          " [--target=linux|win64] [--jobs=N] [--pch] [--] src1.c [src2.c ...]\n"
          "   or: z23-game-module-build --daemon [--plan=PATH] --cache-dir=DIR"
          " --publish-dir=DIR [--pch] [--jobs=N]\n", stderr);
    return 2;
}

static int run_daemon_cli(const struct cli_options *cli)
{
    if (!*cli->build.plan || !cli->build.cache_dir || !*cli->build.cache_dir ||
        !cli->publish_dir || !*cli->publish_dir)
        return usage();
    struct zcl_game_module_daemon_options dopt = {
        .plan = cli->build.plan,
        .cache_dir = cli->build.cache_dir,
        .publish_dir = cli->publish_dir,
        .jobs = cli->build.jobs,
        .pch = cli->build.pch,
    };
    return zcl_game_module_daemon_run(&dopt);
}

int main(int argc, char **argv)
{
    struct cli_options cli = {
        .build = {
            .plan = "build/skycombat/openworld-module-plan.txt",
            .jobs = default_jobs(),
        },
    };
    if (!parse_options(argc, argv, &cli))
        return usage();
    if (cli.daemon)
        return run_daemon_cli(&cli);
    if (!*cli.build.plan || !cli.build.out ||
        !has_suffix(cli.build.out, cli.build.win64 ? ".dll" : ".so") ||
        !cli.build.cache_dir || !*cli.build.cache_dir)
        return usage();
    struct zcl_game_module_receipt receipt = {0};
    if (!zcl_game_module_build(&cli.build, &receipt))
        return 1;
    print_receipt(&cli.build, &receipt);
    return fflush(stdout) == 0 ? 0 : 1;
}
