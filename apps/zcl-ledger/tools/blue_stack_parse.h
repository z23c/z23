/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef BLUE_STACK_PARSE_H
#define BLUE_STACK_PARSE_H
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static bool stack_decimal(const char *text, unsigned *value, char **end) {
    if (*text < '0' || *text > '9') return false;
    errno = 0;
    unsigned long parsed = strtoul(text, end, 10);
    if (errno == ERANGE || *end == text || parsed > UINT_MAX) return false;
    *value = (unsigned)parsed;
    return true;
}

static bool stack_usage_number(const char *text, unsigned *value) {
    char *end;
    if (!stack_decimal(text, value, &end)) return false;
    return *end == '\0' || strchr("\t \n\r", *end) != NULL;
}

static bool stack_reserve_candidate(const char *line) {
    line += strspn(line, " \t");
    if (strncmp(line, "STACK_SIZE", 10) != 0) return false;
    return line[10] == '=' || strchr(" \t\r\n", line[10]) != NULL;
}

static bool stack_line_complete(const char *line, FILE *file) {
    return strchr(line, '\n') != NULL || feof(file);
}

/* A reserve declaration is decimal followed by a semicolon and whitespace. */
static bool stack_reserve_line(const char *line, unsigned *value) {
    line += strspn(line, " \t");
    if (strncmp(line, "STACK_SIZE", 10) != 0) return false;
    line += 10;
    line += strspn(line, " \t");
    if (*line++ != '=') return false;
    line += strspn(line, " \t");
    char *end;
    if (!stack_decimal(line, value, &end)) return false;
    end += strspn(end, " \t");
    if (*end++ != ';') return false;
    return end[strspn(end, " \t\r\n")] == '\0';
}
#endif
