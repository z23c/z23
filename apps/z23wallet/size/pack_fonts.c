/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Build the wallet's lossless LZ4 block from the pinned SIL OFL 1.1 Inter
 * fonts. Both complete TrueType files share the compression dictionary. */
#include <stdio.h>
#include "../../../platform/modules/gui/src/font_block.h"
#include "../../../vendor/typography/inter_medium_ascii.inc"
#include "../../../vendor/typography/inter_semibold_ascii.inc"

enum { MEDIUM = sizeof(g_zcl_inter_medium_ascii), TOTAL = MEDIUM + sizeof(g_zcl_inter_semibold_ascii) };
static uint8_t input[TOTAL], verified[TOTAL], packed[TOTAL + TOTAL / 255 + 16];
static size_t head[65536], previous[TOTAL], used;

static size_t bucket(size_t i)
{
    return (input[i] * 251u * 251u + input[i + 1] * 251u + input[i + 2]) & 65535u;
}

static size_t best_match(size_t pos, size_t *back)
{
    size_t best = 0, link = head[bucket(pos)];
    for (size_t walk = 0; link && walk < 256; walk++) {
        size_t candidate = link - 1, n = 0;
        if (pos - candidate > 65535) break;
        while (n < TOTAL - pos - 5 && input[pos + n] == input[candidate + n]) n++;
        if (n > best) { best = n; *back = pos - candidate; }
        link = previous[candidate];
    }
    return best >= 4 ? best : 0;
}

static void extra(size_t length)
{
    if (length < 15) return;
    length -= 15;
    while (length >= 255) { packed[used++] = 255; length -= 255; }
    packed[used++] = (uint8_t)length;
}

static bool sequence(size_t start, size_t pos, size_t back, size_t match)
{
    size_t literals = pos - start, length = match ? match - 4 : 0;
    /* Conservative bound for the token, both extensions, offset and literals. */
    if (literals + literals / 255 + length / 255 + 6 > sizeof(packed) - used) return false;
    packed[used++] = (uint8_t)(((literals < 15 ? literals : 15) << 4) | (length < 15 ? length : 15));
    extra(literals);
    memcpy(packed + used, input + start, literals);
    used += literals;
    if (match) {
        packed[used++] = (uint8_t)back;
        packed[used++] = (uint8_t)(back >> 8);
        extra(length);
    }
    return true;
}

static bool pack(void)
{
    size_t pos = 0, start = 0;
    while (pos + 12 <= TOTAL) {
        size_t back = 0, match = best_match(pos, &back);
        if (match && !sequence(start, pos, back, match)) return false;
        size_t next = pos + (match ? match : 1);
        while (pos < next) {
            size_t h = bucket(pos);
            previous[pos] = head[h];
            head[h] = ++pos;
        }
        if (match) start = pos;
    }
    return sequence(start, TOTAL, 0, 0);
}

int main(void)
{
    memcpy(input, g_zcl_inter_medium_ascii, MEDIUM);
    memcpy(input + MEDIUM, g_zcl_inter_semibold_ascii, TOTAL - MEDIUM);
    if (!pack() || !font_block_decode(packed, used, verified, TOTAL) || memcmp(input, verified, TOTAL)) {
        fputs("Wallet font bytes did not round-trip.\n", stderr);
        return 1;
    }
    puts("/* Inter Project Authors. SIL Open Font License 1.1 (vendor/typography/LICENSE.inter). */");
    printf("enum { GUI_FONT_MEDIUM_BYTES = %d, GUI_FONT_BYTES = %d };\n", MEDIUM, TOTAL);
    puts("static const unsigned char gui_font_block[] = {");
    for (size_t i = 0; i < used; i++) printf("0x%02x,%s", packed[i], i % 16 == 15 ? "\n" : "");
    puts("};");
    return fflush(stdout) || ferror(stdout);
}
