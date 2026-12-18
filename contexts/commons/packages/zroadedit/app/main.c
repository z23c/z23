/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zroadedit/zroadedit.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    APP_NODES = 256, APP_SEGMENTS = 512, APP_HISTORY = 128,
    MAX_WORDS = 10, MAX_LINE = 512, APP_DIAGNOSTICS = 64
};

typedef struct {
    zre_id ids[MAX_WORDS];
    double numbers[MAX_WORDS];
    zre_template kind;
} arguments;

static const char *const templates[] = {
    "residential", "arterial", "highway", "ramp"
};

static const char *const issues[] = {
    [ZRE_SELF_LOOP] = "self_loop",
    [ZRE_UNKNOWN_NODE] = "unknown_node",
    [ZRE_DUPLICATE_SEGMENT] = "duplicate_segment",
    [ZRE_BAD_GEOMETRY] = "bad_geometry",
    [ZRE_TURN_RADIUS] = "turn_radius",
    [ZRE_GRADE] = "grade",
    [ZRE_ACUTE_ANGLE] = "acute_angle"
};

static bool read_id(const char *word, zre_id *id)
{
    char *end;
    if (*word < '0' || *word > '9')
        return false;
    errno = 0;
    uintmax_t value = strtoumax(word, &end, 10);
    if (errno || *end || !value || value > UINT64_MAX)
        return false;
    *id = (zre_id)value;
    return true;
}

static bool read_number(const char *word, double *number)
{
    char *end;
    errno = 0;
    *number = strtod(word, &end);
    return !errno && end != word && !*end;
}

static bool read_template(const char *word, zre_template *kind)
{
    for (size_t i = 0; i < sizeof templates / sizeof templates[0]; ++i) {
        if (!strcmp(templates[i], word)) {
            *kind = (zre_template)i;
            return true;
        }
    }
    return false;
}

static bool read_value(char format, const char *word, arguments *args, size_t i)
{
    switch (format) {
    case 'i': return read_id(word, &args->ids[i]);
    case 'n': return read_number(word, &args->numbers[i]);
    case 't': return read_template(word, &args->kind);
    default: return false;
    }
}

static bool parse(const char *format, char *words[], size_t count, arguments *args)
{
    if (strlen(format) != count)
        return false;
    for (size_t i = 0; i < count; ++i)
        if (!read_value(format[i], words[i], args, i))
            return false;
    return true;
}

static zre_vec vec(const arguments *args, size_t i)
{
    return (zre_vec){args->numbers[i], args->numbers[i+1], args->numbers[i+2]};
}

static bool add_node(zre_network *net, const arguments *args)
{
    zre_id id;
    if (!zre_add_node(net, vec(args, 0), &id))
        return false;
    printf("node %" PRIu64 "\n", id);
    return true;
}

static bool connect(zre_network *net, const arguments *args)
{
    zre_id id;
    if (!zre_connect(net, args->ids[0], args->ids[1], vec(args, 3), vec(args, 6), args->kind, &id))
        return false;
    printf("segment %" PRIu64 "\n", id);
    return true;
}

static bool split(zre_network *net, const arguments *args)
{
    zre_id mid, a, b;
    if (!zre_split_segment(net, args->ids[0], args->numbers[1], &mid, &a, &b))
        return false;
    printf("node %" PRIu64 " segments %" PRIu64 " %" PRIu64 "\n", mid, a, b);
    return true;
}

static bool move(zre_network *net, const arguments *args)
{
    return zre_move_node(net, args->ids[0], vec(args, 1));
}

static bool bend(zre_network *net, const arguments *args)
{
    return zre_set_tangents(net, args->ids[0], vec(args, 1), vec(args, 4));
}

static bool set_template(zre_network *net, const arguments *args)
{
    return zre_set_template(net, args->ids[0], args->kind);
}

static bool delete_segment(zre_network *net, const arguments *args)
{
    return zre_delete_segment(net, args->ids[0]);
}

static bool roundabout(zre_network *net, const arguments *args)
{
    double value = args->numbers[1];
    return (value == 0 || value == 1) && zre_set_roundabout(net, args->ids[0], value == 1);
}

static bool undo(zre_network *net, const arguments *args)
{
    (void)args;
    return zre_undo(net);
}

static bool redo(zre_network *net, const arguments *args)
{
    (void)args;
    return zre_redo(net);
}

static bool validate(zre_network *net, const arguments *args)
{
    (void)args;
    zre_report report;
    zre_diagnostic diagnostics[APP_DIAGNOSTICS];
    if (!zre_validate(net, &report, diagnostics, APP_DIAGNOSTICS))
        return false;
    printf("%s length_m=%.6f lane_km=%.6f junctions=%zu issues=%zu digest=%016" PRIx64 "\n",
           report.valid ? "valid" : "invalid", report.centerline_length_m,
           report.lane_km, report.junction_count, report.diagnostic_count, report.digest);
    for (size_t i = 0; i < report.diagnostic_count && i < APP_DIAGNOSTICS; ++i) {
        const zre_diagnostic *d = &diagnostics[i];
        printf("%s node=%" PRIu64 " segment=%" PRIu64 " other=%" PRIu64 "\n",
               issues[d->issue], d->node_id, d->seg_id, d->other_seg_id);
    }
    return true;
}

static void help(void)
{
    puts("node x y z\nconnect start end template tx0 ty0 tz0 tx1 ty1 tz1\n"
         "move node x y z\nbend segment tx0 ty0 tz0 tx1 ty1 tz1\nsplit segment t\n"
         "template segment template\ndelete segment\nroundabout node 0|1\n"
         "undo\nredo\nvalidate\nhelp\nquit\n"
         "Templates: residential, arterial, highway, ramp");
}

static bool execute(zre_network *net, char *words[], size_t count)
{
    static const struct {
        const char *name, *format;
        bool (*run)(zre_network *, const arguments *);
    } actions[] = {
        {"node", "nnn", add_node}, {"connect", "iitnnnnnn", connect},
        {"move", "innn", move}, {"bend", "innnnnn", bend}, {"split", "in", split},
        {"template", "it", set_template}, {"delete", "i", delete_segment},
        {"roundabout", "in", roundabout}, {"undo", "", undo}, {"redo", "", redo},
        {"validate", "", validate},
    };
    for (size_t i = 0; i < sizeof actions / sizeof actions[0]; ++i) {
        if (!strcmp(words[0], actions[i].name)) {
            arguments args = {0};
            return parse(actions[i].format, words+1, count-1, &args) && actions[i].run(net, &args);
        }
    }
    return false;
}

static size_t tokenize(char *line, char *words[])
{
    size_t count = 0;
    for (char *word = strtok(line, " \t\r\n"); word; word = strtok(nullptr, " \t\r\n")) {
        if (count == MAX_WORDS)
            return MAX_WORDS + 1;
        words[count++] = word;
    }
    return count;
}

static bool line_complete(const char *line)
{
    if (strchr(line, '\n') || feof(stdin))
        return true;
    int ch;
    do {
        ch = getchar();
    } while (ch != '\n' && ch != EOF);
    return false;
}

int main(void)
{
    static zre_node nodes[APP_NODES];
    static zre_segment segments[APP_SEGMENTS];
    static zre_history_entry history[APP_HISTORY];
    zre_network net;
    if (!zre_init(&net, nodes, APP_NODES, segments, APP_SEGMENTS, history, APP_HISTORY))
        return 1;
    char line[MAX_LINE];
    while (fgets(line, sizeof line, stdin)) {
        if (!line_complete(line)) {
            puts("error line_too_long");
            continue;
        }
        char *words[MAX_WORDS];
        size_t count = tokenize(line, words);
        if (!count)
            continue;
        if (count == 1 && !strcmp(words[0], "quit"))
            break;
        if (count == 1 && !strcmp(words[0], "help"))
            help();
        else if (count > MAX_WORDS || !execute(&net, words, count))
            puts("error rejected");
        fflush(stdout);
    }
    return ferror(stdin) || ferror(stdout) ? 1 : 0;
}
