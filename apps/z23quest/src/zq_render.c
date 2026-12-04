/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zq_types.h"
#include <string.h>

/* Deliberate terminal policy: emoji pictographs occupy two cells, box drawing
 * and text symbols one. No locale dependency; no variation selectors emitted. */
static unsigned decode(const unsigned char **p)
{
    unsigned c = *(*p)++;
    unsigned n = 0;
    if (c >= 240 && c <= 244) { c &= 7; n = 3; }
    else if (c >= 224 && c <= 239) { c &= 15; n = 2; }
    else if (c >= 194 && c <= 223) { c &= 31; n = 1; }
    else if (c >= 128) return 0xfffd;
    static const unsigned minimum[] = {0,128,2048,65536};
    unsigned min = minimum[n];
    while (n--) {
        if ((**p & 192) != 128) return 0xfffd;
        c = (c << 6) | (*(*p)++ & 63);
    }
    if (c < min || c > 0x10ffff) return 0xfffd;
    return c;
}
static unsigned cells(unsigned c)
{
    return c >= 0x1f000 || c == 0x23f3 ? 2 : 1;
}
static bool safe_glyph(unsigned c)
{
    if (c >= 32 && c <= 126) return true;
    if (c >= 0x2550 && c <= 0x256c) return true;
    static const unsigned symbols[] = {0x26a0,0x2694,0xb7,0x1f5fa,0x1f3af,0x25b6,
        0x2605,0x1f4ca,0x1f916,0x2022,0x2588,0x2591,0x23f3,0x1f4be};
    for (unsigned i = 0; i < sizeof symbols / sizeof symbols[0]; ++i)
        if (symbols[i] == c) return true;
    return false;
}
size_t zq_width(const char *text)
{
    const unsigned char *p = (const unsigned char *)text;
    size_t width = 0;
    while (*p) width += cells(decode(&p));
    return width;
}
static void field(FILE *out, const char *text, unsigned width)
{
    const unsigned char *p = (const unsigned char *)text;
    unsigned used = 0;
    while (*p) {
        const unsigned char *start = p;
        unsigned c = decode(&p);
        bool safe = safe_glyph(c);
        unsigned w = safe ? cells(c) : 1;
        if (used + w > width) break;
        if (safe) fwrite(start, 1, (size_t)(p - start), out);
        else fputc('?', out);
        used += w;
    }
    while (used++ < width) fputc(' ', out);
}
static void rule(FILE *out, const char *left, const char *mid, const char *right)
{
    fputs(left, out);
    for (unsigned i = 0; i < 78; ++i) fputs(i == 38 && mid ? mid : "═", out);
    fprintf(out, "%s\n", right);
}
static void line(FILE *out, const char *text)
{
    fputs("║", out); field(out, text, 78); fputs("║\n", out);
}
static void pair(FILE *out, const char *left, const char *right)
{
    fputs("║", out); field(out, left, 38); fputs("║", out);
    field(out, right, 39); fputs("║\n", out);
}
static void bar(char *out, size_t cap, unsigned percent, unsigned n)
{
    size_t at = 0;
    at += (size_t)snprintf(out, cap, "[");
    for (unsigned i = 0; i < n; ++i)
        at += (size_t)snprintf(out + at, cap - at, "%s", i * 100 < percent * n ? "█" : "░");
    (void)snprintf(out + at, cap - at, "] %u%%", percent);
}
static unsigned active_orders(const struct zq_state *s)
{
    unsigned n = 0;
    for (unsigned i = 0; i < s->count; ++i) n += !s->orders[i].done;
    return n;
}
unsigned zq_boss_percent(const struct zq_state *s)
{
    unsigned done = s->count - active_orders(s);
    return s->count ? done * 100 / s->count : 0;
}
unsigned zq_drift(const struct zq_state *s, const struct zq_scan *scan)
{
    unsigned active = active_orders(s);
    unsigned extra = (active ? active - 1 : 0) + (scan->working ? scan->working - 1 : 0);
    return extra >= 5 ? 100 : extra * 20;
}
const char *zq_boss_name(const struct zq_state *s)
{
    for (unsigned i = 0; i < s->count; ++i)
        if (!s->orders[i].done) return s->orders[i].text;
    return "LAUNCH NEW z23.sh CITADEL";
}
static void orders(FILE *out, const struct zq_state *s, bool done)
{
    char text[256];
    unsigned count = 0;
    for (unsigned i = 0; i < s->count; ++i) if (s->orders[i].done == done) {
        snprintf(text, sizeof text, " %s %s", done ? "[X]" : "[>]", s->orders[i].text);
        line(out, text); ++count;
    }
    if (!count) line(out, done ? " No completed local deeds yet." : " No active local orders.");
}
static void sheet(FILE *out, const struct zq_state *s)
{
    char text[256], right[256], root[65];
    line(out, " CHARACTER SHEET");
    snprintf(right, sizeof right, " Hero: %s", s->hero);
    pair(out, "           /\\", right);
    pair(out, "      ____/  \\____", " Class: C23 Sovereign");
    snprintf(right, sizeof right, " Level: %u", 1 + s->xp / 100);
    pair(out, "     /    /\\    \\", right);
    snprintf(right, sizeof right, " XP: %u (local)", s->xp);
    pair(out, "    | Z  /__\\  23 |", right);
    pair(out, "     \\    ||    /", " Gear: toolkit / harness / guard");
    pair(out, "      \\___||___/", "");
    pair(out, " Ability              Score / Mod", " Ability              Score / Mod");
    for (unsigned i = 0; i < 3; ++i) {
        unsigned j = i + 3;
        snprintf(text, sizeof text, " %-20s %2u / %+d", character_attribute_name((enum character_attribute)i), s->sheet.attribute[i], s->sheet.modifier[i]);
        snprintf(right, sizeof right, " %-20s %2u / %+d", character_attribute_name((enum character_attribute)j), s->sheet.attribute[j], s->sheet.modifier[j]);
        pair(out, text, right);
    }
    line(out, " Equipped Z23 Gear: [ C23 toolkit ] [ Test harness ] [ Disk guard ]");
    line(out, " IDENTITY ROOT");
    for (unsigned i = 0; i < 32; ++i) snprintf(root + i * 2, 3, "%02x", s->sheet.id.root[i]);
    line(out, root);
    line(out, " Completed Deeds");
    orders(out, s, true);
    line(out, " Active Orders");
    orders(out, s, false);
}
static void board(FILE *out, const struct zq_state *s, const struct zq_scan *scan)
{
    static const char *const areas[] = {"z23.sh", "Post-quantum", "Apple M4", "Native C23 apps", "Test fixtures"};
    char left[256], right[256], meter[128];
    pair(out, " SOURCE INDICATORS", " LOCAL ORDERS");
    unsigned order = 0;
    for (unsigned i = 0; i < 6; ++i) {
        left[0] = right[0] = 0;
        if (i < 5) {
            if (scan->repo_known && scan->progress[i] <= 100) {
                bar(meter, sizeof meter, scan->progress[i], 8);
                snprintf(left, sizeof left, " %-15s %s", areas[i], meter);
            } else snprintf(left, sizeof left, " %-15s unknown", areas[i]);
        }
        while (order < s->count && s->orders[order].done) ++order;
        if (order < s->count) snprintf(right, sizeof right, " [>] %s", s->orders[order++].text);
        pair(out, left, right);
    }
    pair(out, " File presence / fixture coverage", " Use --sheet for all orders and deeds");
    line(out, " HOST OBSERVATIONS");
    snprintf(left, sizeof left, " CPUs %u | lanes %u dirty / %u clean", scan->cpu, scan->working, scan->ready);
    line(out, left);
    if (scan->disk_known) snprintf(left, sizeof left, " Disk %llu GiB free | display guard %s", (unsigned long long)scan->disk_gb, scan->disk_gb >= 60 ? "OK" : "LOW");
    else snprintf(left, sizeof left, " Disk free space unknown");
    line(out, left);
    line(out, " NEXT RECOMMENDATION / manual action");
    line(out, scan->next);
}
static const char *last_deed(const struct zq_state *s)
{
    for (unsigned i = 0; i < s->count; ++i)
        if (s->orders[i].done) return s->orders[i].text;
    return "No completed local deeds yet";
}
static void boss(FILE *out, const struct zq_state *s, const struct zq_scan *scan)
{
    char text[256], meter[128];
    line(out, " BOSS RAID                              .--------.");
    line(out, "                                      /  []  []  \\");
    line(out, "                                     |    /\\    |");
    line(out, "                                      \\  ====  /");
    line(out, "                                       '------'");
    line(out, zq_boss_name(s));
    bar(meter, sizeof meter, 100 - zq_boss_percent(s), 36);
    snprintf(text, sizeof text, " BOSS HP %s", meter); line(out, text);
    snprintf(text, sizeof text, " Local checklist completion: %u%%", zq_boss_percent(s)); line(out, text);
    snprintf(text, sizeof text, " Last hit: %s", last_deed(s)); line(out, text);
    snprintf(text, sizeof text, " Next final blow: %s", scan->next); line(out, text);
    snprintf(text, sizeof text, " Party: %u dirty / %u clean lanes | CPUs %u", scan->working, scan->ready, scan->cpu); line(out, text);
    snprintf(text, sizeof text, " Host: %s", scan->host); line(out, text);
    line(out, " Recent loot / Completed Deeds");
    orders(out, s, true);
}
static void drift(FILE *out, const struct zq_state *s, const struct zq_scan *scan)
{
    char text[256], meter[128];
    line(out, " ANTI-DRIFT CROSSROADS");
    line(out, zq_drift(s, scan) ? " ⚠ DRIFT RADAR" : " DRIFT: 0% ON TARGET");
    line(out, "                                    N");
    line(out, "                                 W -+- E");
    line(out, "                                    S");
    bar(meter, sizeof meter, zq_drift(s, scan), 36);
    snprintf(text, sizeof text, " LOCAL DRIFT %s", meter); line(out, text);
    snprintf(text, sizeof text, " Main Boss HP: %u%% | %s", 100 - zq_boss_percent(s), zq_boss_name(s)); line(out, text);
    snprintf(text, sizeof text, " Active local orders %u | observed dirty lanes %u", active_orders(s), scan->working); line(out, text);
    line(out, " Heuristic: +20 points per extra active order or dirty lane beyond one.");
    snprintf(text, sizeof text, " Selected steering door: %u", s->steer); line(out, text);
    line(out, " [1] focus main boss    [2] finish current lane    [3] review backlog");
    line(out, " Choose with --steer 1, --steer 2 or --steer 3; watch accepts 1/2/3.");
}
static void party(FILE *out, const struct zq_state *s, const struct zq_scan *scan)
{
    char text[256];
    line(out, " FLEET PARTY & LOOT / observed lane directories");
    line(out, "       /\\            /\\            /\\");
    line(out, "      (oo)          (oo)          (oo)");
    line(out, "      /||\\          /||\\          /||\\");
    if (!scan->lanes_known) line(out, " Lane observations unavailable.");
    else {
        snprintf(text, sizeof text, " Dirty %u | clean %u | displayed %u", scan->working, scan->ready, scan->lane_count); line(out, text);
        for (unsigned i = 0; i < scan->lane_count && i < 8; ++i) {
            snprintf(text, sizeof text, " [%u] %s", i + 1, scan->lane_names[i]); line(out, text);
        }
        if (!scan->lane_count) line(out, " No observed lanes.");
    }
    snprintf(text, sizeof text, " Host: %s | CPU cores: %u", scan->host, scan->cpu); line(out, text);
    if (scan->disk_known) snprintf(text, sizeof text, " Disk guard: %s | %llu GiB free", scan->disk_gb >= 60 ? "OK" : "LOW", (unsigned long long)scan->disk_gb);
    else snprintf(text, sizeof text, " Disk: unknown");
    line(out, text);
    line(out, " Equipped Z23 Gear: C23 toolkit / Test harness / Disk guard");
    line(out, " Recent loot / Completed Deeds");
    orders(out, s, true);
}
void zq_render(FILE *out, const struct zq_state *s, const struct zq_scan *scan,
               const char *path, enum zq_view view)
{
    char text[512], meter[160];
    unsigned level = 1 + s->xp / 100;
    rule(out, "╔", NULL, "╗");
    snprintf(text, sizeof text, " Z23 QUEST | %s | Level %u | Local XP %u", s->hero, level, s->xp);
    line(out, text);
    line(out, " --boss --drift --party --sheet | --watch: q exits; drift: 1/2/3 steer");
    rule(out, "╠", view == ZQ_BOARD ? "╦" : NULL, "╣");
    switch (view) {
    case ZQ_SHEET: sheet(out, s); break;
    case ZQ_BOSS: boss(out, s, scan); break;
    case ZQ_DRIFT: drift(out, s, scan); break;
    case ZQ_PARTY: party(out, s, scan); break;
    default: board(out, s, scan); break;
    }
    rule(out, "╠", view == ZQ_BOARD ? "╩" : NULL, "╣");
    bar(meter, sizeof meter, s->xp % 100, 30);
    snprintf(text, sizeof text, " LOCAL XP %s  Level %u -> %u", meter, level, level + 1); line(out, text);
    snprintf(text, sizeof text, " Saved locally: %s", path); line(out, text);
    line(out, " Local progress and host observations; native acceptance needs receipts.");
    rule(out, "╚", NULL, "╝");
}
