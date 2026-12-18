/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Write a required GUI test artifact, including in an empty test checkout. */
#ifndef Z23_TEST_GUI_GOLDEN_PNG_H
#define Z23_TEST_GUI_GOLDEN_PNG_H

#include <errno.h>
#include <stdio.h>
#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#endif
#include "gui/window.h"

static inline bool golden_directory(const char *dir)
{
#ifdef _WIN32
    int rc = _mkdir(dir);
#else
    int rc = mkdir(dir, 0700);
#endif
    return rc == 0 || errno == EEXIST;
}

static inline bool golden_write_png(const struct gui_cpu_frame *frame, const char *dir,
                                    const char *path)
{
    if (golden_directory("build/test-artifacts") && golden_directory(dir) &&
        gui_frame_write_png(frame, path)) return true;
    fprintf(stderr, "Cannot write golden artifact %s\n", path);
    return false;
}

#endif
