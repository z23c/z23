/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrigedit/zrigedit.h"

#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_ARGS = 8, LINE_CAPACITY = 512 };

static void show_rig(const zrg_rig *rig)
{
    for (size_t i = 0; i < rig->bone_count; ++i) {
        const zrg_bone *bone = &rig->bones[i];
        const float *pos = bone->local_pos;
        const float *quat = bone->local_quat_xyzw;
        printf("%zu %.*s parent=%" PRId32 " mirror=%" PRId32 "\n",
               i, (int)sizeof bone->name, bone->name,
               bone->parent_index, bone->mirror_partner_index);
        printf("  position=(%.6g %.6g %.6g) quaternion=(%.6g %.6g %.6g %.6g)\n",
               (double)pos[0], (double)pos[1], (double)pos[2],
               (double)quat[0], (double)quat[1], (double)quat[2], (double)quat[3]);
        printf("  limits(rad) swing=(%.6g %.6g) twist=[%.6g %.6g]\n",
               (double)bone->swing_limit_rad[0], (double)bone->swing_limit_rad[1],
               (double)bone->twist_min_rad, (double)bone->twist_max_rad);
    }
}

static void print_status(const char *command, zrg_status status)
{
    printf("%s: %s\n", command, zrg_status_string(status));
}

static void validate_rig(const zrg_rig *rig)
{
    zrg_validation_report report = {0};
    print_status("validate", zrg_validate(rig, &report));
    printf("  hierarchy=%zu rest=%zu limits=%zu weights=%zu symmetry=%zu "
           "max_symmetry_error_m=%.6g\n",
           report.hierarchy_errors, report.rest_errors, report.limit_errors,
           report.weight_errors, report.symmetry_errors, report.max_symmetry_err_m);
}

static void normalize_rig(zrg_history *history)
{
    zrg_weight_report report = {0};
    zrg_status status = zrg_normalize_weights(history, &report);
    print_status("normalize", status);
    if (status == ZRG_OK) {
        printf("  repaired_vertices=%zu max_before_drift=%.6g\n",
               report.repaired_vertices, report.max_before_drift);
    }
}

static bool parse_index(const char *arg, uint32_t *index)
{
    if (*arg < '0' || *arg > '9') {
        return false;
    }
    char *end;
    errno = 0;
    uintmax_t value = strtoumax(arg, &end, 10);
    if (*end != '\0' || errno == ERANGE || value > UINT32_MAX) {
        return false;
    }
    *index = (uint32_t)value;
    return true;
}

static bool parse_numbers(char *const args[], float numbers[], size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        char *end;
        errno = 0;
        numbers[i] = strtof(args[i], &end);
        if (end == args[i] || *end != '\0' || errno == ERANGE || !isfinite(numbers[i])) {
            return false;
        }
    }
    return true;
}

static bool edit_rest(zrg_history *history, char *const args[])
{
    uint32_t bone;
    float values[7];
    if (!parse_index(args[0], &bone) || !parse_numbers(args + 1, values, 7)) {
        return false;
    }
    print_status("rest", zrg_set_bone_rest(history, bone, values, values + 3));
    return true;
}

static bool edit_limits(zrg_history *history, char *const args[])
{
    uint32_t bone;
    float values[4];
    if (!parse_index(args[0], &bone) || !parse_numbers(args + 1, values, 4)) {
        return false;
    }
    print_status("limits", zrg_set_joint_limits(history, bone, values, values[2], values[3]));
    return true;
}

static bool edit_parent(zrg_history *history, char *const args[])
{
    uint32_t bone;
    uint32_t parent;
    if (!parse_index(args[0], &bone) || !parse_index(args[1], &parent)) {
        return false;
    }
    print_status("reparent", zrg_reparent_bone(history, bone, parent));
    return true;
}

static bool edit_mirror(zrg_history *history, char *const args[], size_t count)
{
    uint32_t sources[MAX_ARGS];
    for (size_t i = 0; i < count; ++i) {
        if (!parse_index(args[i], &sources[i])) {
            return false;
        }
    }
    print_status("mirror", zrg_mirror_side(history, sources, count));
    return true;
}

typedef enum {
    SHOW, REST, LIMITS, REPARENT, MIRROR, NORMALIZE, VALIDATE, UNDO, REDO, HELP, QUIT
} command_kind;

static const struct {
    const char *name;
    const char *params;
    size_t min_args;
    size_t max_args;
} commands[] = {
    [SHOW] = {"show", "", 0, 0},
    [REST] = {"rest", " BONE X Y Z QX QY QZ QW", 8, 8},
    [LIMITS] = {"limits", " BONE SWING_X SWING_Y TWIST_MIN TWIST_MAX", 5, 5},
    [REPARENT] = {"reparent", " BONE PARENT", 2, 2},
    [MIRROR] = {"mirror", " BONE [BONE ...]", 1, MAX_ARGS},
    [NORMALIZE] = {"normalize", "", 0, 0},
    [VALIDATE] = {"validate", "", 0, 0},
    [UNDO] = {"undo", "", 0, 0},
    [REDO] = {"redo", "", 0, 0},
    [HELP] = {"help", "", 0, 0},
    [QUIT] = {"quit", "", 0, 0},
};

static void show_help(void)
{
    puts("BONE and PARENT are the indices displayed by show. Joint limits are in radians.");
    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; ++i) {
        printf("%s%s\n", commands[i].name, commands[i].params);
    }
}

static bool apply_command(command_kind command, zrg_history *history, const zrg_rig *rig,
                          char *const args[], size_t count)
{
    switch (command) {
    case SHOW:
        show_rig(rig);
        break;
    case REST:
        return edit_rest(history, args);
    case LIMITS:
        return edit_limits(history, args);
    case REPARENT:
        return edit_parent(history, args);
    case MIRROR:
        return edit_mirror(history, args, count);
    case NORMALIZE:
        normalize_rig(history);
        break;
    case VALIDATE:
        validate_rig(rig);
        break;
    case UNDO:
        print_status("undo", zrg_undo(history));
        break;
    case REDO:
        print_status("redo", zrg_redo(history));
        break;
    case HELP:
        show_help();
        break;
    case QUIT:
        break;
    }
    return true;
}

static bool dispatch(zrg_history *history, const zrg_rig *rig, char *line)
{
    const char *delimiters = " \t\v\f\r";
    const char *command = strtok(line, delimiters);
    if (!command) {
        return true;
    }

    char *args[MAX_ARGS];
    size_t count = 0;
    for (char *arg = strtok(NULL, delimiters); arg; arg = strtok(NULL, delimiters)) {
        if (count == MAX_ARGS) {
            puts("Too many arguments. Type help for commands.");
            return true;
        }
        args[count++] = arg;
    }

    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; ++i) {
        if (strcmp(command, commands[i].name) != 0) {
            continue;
        }
        if (count < commands[i].min_args || count > commands[i].max_args ||
            !apply_command((command_kind)i, history, rig, args, count)) {
            printf("usage: %s%s\n", command, commands[i].params);
            return true;
        }
        return i != QUIT;
    }
    puts("Unknown command. Type help for commands.");
    return true;
}

static bool read_line(char line[LINE_CAPACITY])
{
    for (;;) {
        size_t length = 0;
        bool invalid = false;
        int byte;
        while ((byte = getchar()) != '\n' && byte != EOF) {
            if (byte == 0 || length == LINE_CAPACITY - 1) {
                invalid = true;
            } else {
                line[length++] = (char)byte;
            }
        }
        if (ferror(stdin)) {
            return false;
        }
        if (!invalid && (length > 0 || byte == '\n')) {
            line[length] = '\0';
            return true;
        }
        if (invalid) {
            puts("Command line is too long or contains a NUL byte.");
        }
        if (byte == EOF) {
            return false;
        }
        fflush(stdout);
    }
}

int main(void)
{
    zrg_bone bones[] = {
        {.bone_id = 0, .parent_index = ZRG_NO_BONE, .name = "root",
         .local_quat_xyzw = {0, 0, 0, 1}, .mirror_partner_index = ZRG_NO_BONE},
        {.bone_id = 1, .parent_index = 0, .name = "upper.L", .local_pos = {0.25f, 0.4f, 0},
         .local_quat_xyzw = {0, 0, 0, 1}, .swing_limit_rad = {0.8f, 1.2f},
         .twist_min_rad = -0.5f, .twist_max_rad = 0.5f, .mirror_partner_index = 2},
        {.bone_id = 2, .parent_index = 0, .name = "upper.R", .local_pos = {-0.25f, 0.4f, 0},
         .local_quat_xyzw = {0, 0, 0, 1}, .swing_limit_rad = {0.8f, 1.2f},
         .twist_min_rad = -0.5f, .twist_max_rad = 0.5f, .mirror_partner_index = 1},
        {.bone_id = 3, .parent_index = 1, .name = "lower.L", .local_pos = {0.3f, 0, 0},
         .local_quat_xyzw = {0, 0, 0, 1}, .swing_limit_rad = {0.1f, 1.4f},
         .twist_min_rad = -0.2f, .twist_max_rad = 0.2f, .mirror_partner_index = 4},
        {.bone_id = 4, .parent_index = 2, .name = "lower.R", .local_pos = {-0.3f, 0, 0},
         .local_quat_xyzw = {0, 0, 0, 1}, .swing_limit_rad = {0.1f, 1.4f},
         .twist_min_rad = -0.2f, .twist_max_rad = 0.2f, .mirror_partner_index = 3},
    };
    zrg_vert_weights vertices[] = {
        {.bone_idx = {1, 3}, .weight = {0.75f, 0.25f}},
        {.bone_idx = {2, 4}, .weight = {0.50f, 0.22f}},
    };
    zrg_rig rig = {
        .bones = bones, .bone_count = sizeof bones / sizeof bones[0],
        .vertices = vertices, .vertex_count = sizeof vertices / sizeof vertices[0],
    };
    alignas(max_align_t) unsigned char history_buffer[16384];
    zrg_history history;
    zrg_status status = zrg_history_init(&history, &rig, history_buffer, sizeof history_buffer);
    if (status != ZRG_OK) {
        fprintf(stderr, "Could not initialize rig history: %s\n", zrg_status_string(status));
        return EXIT_FAILURE;
    }

    puts("Demo rig. Type help for commands.");
    show_rig(&rig);
    char line[LINE_CAPACITY];
    fflush(stdout);
    while (read_line(line) && dispatch(&history, &rig, line)) {
        fflush(stdout);
    }
    if (ferror(stdin)) {
        fputs("Could not read a command from standard input.\n", stderr);
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
