/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#define _POSIX_C_SOURCE 200809L
#define main stack_tool_main
#ifdef SHIELDED_STACK_TEST
#include "../tools/blue_shielded_stack_check.c"
#define record_frame record
#define stack_frames frames
#define read_stack_reserve stack_reserve
#else
#include "../tools/blue_stack_check.c"
#endif
#undef main
#undef NDEBUG
#include <assert.h>
#include <unistd.h>

static void check_frame(const char *number, bool valid) {
    char line[512];
    stack_frames usage = {0};
    assert(snprintf(line, sizeof line, "file.c:1:1:answer_command\t%s\n",
        number) > 0);
    assert(record_frame(line, &usage) == valid);
    memset(&usage, 0, sizeof usage);
    assert(snprintf(line, sizeof line, "file.c:1:1:untracked\t%s\n",
        number) > 0);
    assert(record_frame(line, &usage) == valid);
}

static void check_invalid(void) {
    static const char *const bad[] = {
        "-1", "+1", "99999999999999999999999", "123junk", "",
        " 1", "\t1", "4294967296", "-0000000000000000000000"
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        unsigned value = 0;
        char declaration[512];
        check_frame(bad[i], false);
        assert(snprintf(declaration, sizeof declaration,
            " STACK_SIZE = %s;\n", bad[i]) > 0);
        if (bad[i][0] != ' ' && bad[i][0] != '\t')
            assert(!stack_reserve_line(declaration, &value));
    }
}

static void check_reserve_reader(void) {
    char path[] = "/tmp/blue-stack-reserve-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *file = fdopen(fd, "w");
    assert(file);
    assert(fputs("/* STACK_SIZE reserve */\n STACK_SIZE = 2048;\n"
        " . += STACK_SIZE;\n", file) >= 0);
    assert(fclose(file) == 0);
    unsigned reserve = 0;
    assert(read_stack_reserve(path, &reserve) && reserve == 2048);
    file = fopen(path, "w");
    assert(file);
    assert(fputs("STACK_SIZE = 2048;", file) >= 0);
    for (unsigned i = 0; i < 600; ++i) assert(fputc(' ', file) != EOF);
    assert(fputs("junk\n", file) >= 0);
    assert(fclose(file) == 0);
    assert(!read_stack_reserve(path, &reserve));
    assert(unlink(path) == 0);
}

int main(void) {
    check_invalid();
    check_reserve_reader();
    check_frame("0\tstatic", true);
    check_frame("123 static", true);
    check_frame("123\r", true);
    unsigned value = 0;
    assert(stack_usage_number("123", &value) && value == 123);
    assert(stack_reserve_line(" STACK_SIZE = 2048;\n", &value));
    assert(value == 2048);
    assert(!stack_reserve_line("STACK_SIZE = 2048junk;", &value));
    assert(!stack_reserve_line("STACK_SIZE = 2048; junk", &value));
    puts("stack parser regressions passed");
    return 0;
}
