/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "../tests/shaders.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct shader_fixture vertex = {0}, fragment = {0};
    if (!fixture_vertex(&vertex) || !fixture_fragment(&fragment)) {
        fputs("Could not build the shader modules.\n", stderr);
        return 1;
    }
    if (!fixture_read(&vertex) || !fixture_read(&fragment)) {
        fputs("Could not validate and disassemble the shader modules.\n", stderr);
        return 1;
    }
    if (printf("Vertex shader\n%s\nFragment shader\n%s\nDigest %016" PRIx64 "\n",
               vertex.text, fragment.text, fixture_digest(&vertex, &fragment)) < 0)
        return 1;
    return fflush(stdout) == EOF;
}
