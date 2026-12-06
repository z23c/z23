/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Build a Huffman-coded LZ4 block from the pinned SIL OFL 1.1 Inter fonts.
 * Both complete TrueType files share the compression dictionary. */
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

enum { HUFFMAN_NODES = 2 * FONT_SYMBOLS - 1 };
static uint8_t stream[(sizeof(packed) * FONT_CODE_BITS + 7) / 8];
static uint8_t restored[sizeof(packed)];
static size_t stream_bits;
static uint16_t counts[FONT_CODE_BITS];
static uint8_t symbols[FONT_SYMBOLS];

/* Node order breaks ties so equivalent builds emit identical codes. */
static unsigned take_lightest(size_t *weights, unsigned end, size_t *weight)
{
    unsigned best = end;
    for (unsigned i = 0; i < end; i++) {
        if (weights[i] && (best == end || weights[i] < weights[best])) best = i;
    }
    *weight = weights[best];
    weights[best] = 0;
    return best;
}

static bool huffman_lengths(uint8_t *lengths)
{
    size_t weights[HUFFMAN_NODES];
    unsigned parent[HUFFMAN_NODES - 1];
    for (unsigned i = 0; i < FONT_SYMBOLS; i++) weights[i] = 1;
    for (size_t i = 0; i < used; i++) weights[packed[i]]++;
    for (unsigned i = FONT_SYMBOLS; i < HUFFMAN_NODES; i++) {
        size_t left, right;
        parent[take_lightest(weights, i, &left)] = i;
        parent[take_lightest(weights, i, &right)] = i;
        weights[i] = left + right;
    }
    for (unsigned i = 0; i < FONT_SYMBOLS; i++) {
        unsigned depth = 0;
        for (unsigned node = i; node < HUFFMAN_NODES - 1; node = parent[node]) depth++;
        if (depth > FONT_CODE_BITS) return false;
        lengths[i] = (uint8_t)depth;
    }
    return true;
}

static void huffman_codes(const uint8_t *lengths, uint16_t *codes)
{
    unsigned code = 0, index = 0;
    for (unsigned length = 1; length <= FONT_CODE_BITS; length++) {
        code <<= 1;
        for (unsigned i = 0; i < FONT_SYMBOLS; i++) {
            if (lengths[i] != length) continue;
            symbols[index++] = (uint8_t)i;
            codes[i] = (uint16_t)code++;
            counts[length - 1]++;
        }
    }
}

static bool huffman_pack(void)
{
    uint8_t lengths[FONT_SYMBOLS];
    uint16_t codes[FONT_SYMBOLS];
    if (!huffman_lengths(lengths)) return false;
    huffman_codes(lengths, codes);
    for (size_t i = 0; i < used; i++) {
        unsigned symbol = packed[i];
        for (unsigned shift = lengths[symbol]; shift > 0; shift--) {
            unsigned bit = (codes[symbol] >> (shift - 1)) & 1u;
            stream[stream_bits / 8] |= (uint8_t)(bit << (7 - stream_bits % 8));
            stream_bits++;
        }
    }
    return true;
}

static void pack_write_bytes(const char *name, const uint8_t *bytes, size_t size)
{
    printf("static const uint8_t %s[] = {\n", name);
    for (size_t i = 0; i < size; i++) printf("0x%02x,%s", bytes[i], i % 16 == 15 ? "\n" : "");
    puts("};");
}

static void write_font(void)
{
    puts("/* Inter Project Authors. SIL Open Font License 1.1 (vendor/typography/LICENSE.inter). */");
    printf("enum { GUI_FONT_MEDIUM_BYTES = %d, GUI_FONT_BYTES = %d,\n"
           "       GUI_FONT_LZ4_BYTES = %zu, GUI_FONT_STREAM_BITS = %zu };\n",
           MEDIUM, TOTAL, used, stream_bits);
    puts("static const uint16_t gui_font_counts[FONT_CODE_BITS] = {");
    for (unsigned i = 0; i < FONT_CODE_BITS; i++) printf("%u,", (unsigned)counts[i]);
    puts("};");
    pack_write_bytes("gui_font_symbols", symbols, sizeof(symbols));
    pack_write_bytes("gui_font_stream", stream, (stream_bits + 7) / 8);
}

int main(void)
{
    memcpy(input, g_zcl_inter_medium_ascii, MEDIUM);
    memcpy(input + MEDIUM, g_zcl_inter_semibold_ascii, TOTAL - MEDIUM);
    if (!pack() || !huffman_pack() ||
        !font_huffman_decode(stream, stream_bits, counts, symbols, restored, used) ||
        !font_block_decode(restored, used, verified, TOTAL) || memcmp(input, verified, TOTAL)) {
        fputs("Wallet font bytes did not round-trip.\n", stderr);
        return 1;
    }
    write_font();
    return fflush(stdout) || ferror(stdout);
}
