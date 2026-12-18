/* Copyright 2026 Rhett Creighton - MIT License */

#include "commons/demo.h"

#include <stdio.h>

int main(int argc, char **argv)
{
    const char *input = argc > 1
        ? argv[1] : "{\"name\":\"commons\",\"count\":3}";
    char summary[256];
    if (!commons_demo_render(input, summary, sizeof(summary))) {
        fputs("Could not read the Commons input. Pass a JSON object with a name "
              "(1-63 bytes) and a whole-number count from 0 to 4294967295, "
              "for example: '{\"name\":\"commons\",\"count\":3}'.\n", stderr);
        return 1;
    }
    puts(summary);
    return 0;
}
