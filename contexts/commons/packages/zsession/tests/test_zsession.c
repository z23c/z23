/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zsession/zsession.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static bool check(bool condition, const char *label)
{
    if (!condition)
        fprintf(stderr, "zsession: %s failed\n", label);
    return condition;
}

static bool lobby_game(void)
{
    struct zsession_lobby lobby;
    size_t host, guest;
    if (!check(zsession_init(&lobby, 2, 50) && zsession_join(&lobby, 42, &host) &&
               zsession_join(&lobby, 73, &guest), "lobby setup"))
        return false;
    if (!check(!zsession_countdown(&lobby, host, 80, 20) &&
               zsession_ready(&lobby, host, true) && zsession_ready(&lobby, guest, true) &&
               zsession_countdown(&lobby, host, 80, 20), "countdown readiness"))
        return false;
    zsession_tick(&lobby, 99);
    if (!check(lobby.state == ZSESSION_COUNTDOWN, "countdown still running"))
        return false;
    zsession_tick(&lobby, 100);
    return check(lobby.state == ZSESSION_IN_GAME && zsession_close(&lobby, host) &&
                 lobby.state == ZSESSION_CLOSED, "game starts and host closes");
}

static bool lobby_reconnect(void)
{
    struct zsession_lobby lobby;
    size_t host, guest, recovered = 99;
    if (!check(zsession_init(&lobby, 2, 50) && zsession_join(&lobby, 42, &host) &&
               zsession_join(&lobby, 73, &guest) &&
               zsession_disconnect(&lobby, host, 12345, 100) &&
               lobby.host_slot == guest, "disconnect transfers host"))
        return false;
    if (!check(!zsession_reconnect(&lobby, 42, 12344, 101, &recovered) &&
               !zsession_reconnect(&lobby, 73, 12345, 101, &recovered) &&
               !zsession_reconnect(&lobby, 42, 12345, 150, &recovered) &&
               recovered == 99, "reject forged, misbound and expired tokens"))
        return false;
    return check(zsession_reconnect(&lobby, 42, 12345, 149, &recovered) &&
                 recovered == host && lobby.host_slot == guest &&
                 !zsession_reconnect(&lobby, 42, 12345, 149, &recovered),
                 "single-use token reclaims exact slot");
}

static bool lobby_expiry(void)
{
    struct zsession_lobby lobby;
    size_t host, guest, slot;
    if (!check(zsession_init(&lobby, 2, 5) && zsession_join(&lobby, 1, &host) &&
               zsession_join(&lobby, 2, &guest) &&
               zsession_disconnect(&lobby, guest, 31337, 100) &&
               !zsession_join(&lobby, 3, &slot), "disconnected slot stays reserved"))
        return false;
    zsession_tick(&lobby, 105);
    return check(zsession_join(&lobby, 3, &slot) && slot == guest &&
                 !zsession_kick(&lobby, guest, host) && zsession_kick(&lobby, host, guest) &&
                 zsession_leave(&lobby, host) && lobby.host_slot == lobby.capacity,
                 "expiry frees slot and host can kick");
}

/* Full-house cases: every slot 0..255 is in play. */
enum { FULL_HOUSE = 256 };

static size_t reserved(const struct zsession_lobby *lobby)
{
    size_t count = 0;
    for (size_t i = 0; i < lobby->capacity; ++i)
        count += lobby->slots[i].player_id != 0;
    return count;
}

/* `player` cannot join: every slot stays reserved and *slot is untouched. */
static bool join_refused(struct zsession_lobby *lobby, uint64_t player)
{
    size_t slot = 99;
    return !zsession_join(lobby, player, &slot) && slot == 99 && reserved(lobby) == FULL_HOUSE;
}

/* Player i + 1 takes slot i. */
static bool fill_house(struct zsession_lobby *lobby, uint64_t grace_ms)
{
    if (!check(zsession_init(lobby, FULL_HOUSE, grace_ms) && lobby->host_slot == FULL_HOUSE,
               "init a 256-slot lobby without a host"))
        return false;
    for (size_t i = 0; i < FULL_HOUSE; ++i) {
        size_t slot = FULL_HOUSE;
        if (!check(zsession_join(lobby, i + 1, &slot) && slot == i &&
                   lobby->slots[i].player_id == i + 1 && lobby->slots[i].connected,
                   "256 players take slots 0..255"))
            return false;
    }
    return check(lobby->host_slot == 0, "first of 256 players hosts");
}

/* Slots of one parity disconnect at `now`, each with its own token. */
static bool disconnect_band(struct zsession_lobby *lobby, size_t parity, uint64_t now)
{
    for (size_t i = parity; i < FULL_HOUSE; i += 2) {
        if (!check(zsession_disconnect(lobby, i, 0x1000 + i, now) && !lobby->slots[i].connected,
                   "players disconnect with distinct tokens"))
            return false;
    }
    return true;
}

/* Everyone disconnects at 100 under a 500 ms grace, which outlasts every
 * timestamp below, so no token can look expired merely by the clock. */
static bool empty_house(struct zsession_lobby *lobby)
{
    if (!fill_house(lobby, 500) || !disconnect_band(lobby, 0, 100) || !disconnect_band(lobby, 1, 100))
        return false;
    return check(lobby->host_slot == FULL_HOUSE && join_refused(lobby, FULL_HOUSE + 1),
                 "all 256 slots stay reserved without a host");
}

static bool lobby_full_house(void)
{
    struct zsession_lobby lobby, oversized;
    size_t slot = 0;
    if (!fill_house(&lobby, 50) ||
        !check(join_refused(&lobby, FULL_HOUSE), "duplicate identity rejected"))
        return false;
    if (!check(!zsession_init(&oversized, FULL_HOUSE + 1, 50), "capacity above 256 is refused"))
        return false;
    if (!check(join_refused(&lobby, FULL_HOUSE + 1), "257th player rejected"))
        return false;
    if (!check(!zsession_kick(&lobby, 0, FULL_HOUSE) && zsession_kick(&lobby, 0, FULL_HOUSE - 1) &&
               zsession_join(&lobby, FULL_HOUSE + 1, &slot) && slot == FULL_HOUSE - 1,
               "freed slot 255 admits the next player"))
        return false;
    return check(zsession_close(&lobby, 0) && lobby.state == ZSESSION_CLOSED &&
                 reserved(&lobby) == 0 && lobby.host_slot == FULL_HOUSE,
                 "host closes a 256-player lobby");
}

static bool lobby_countdown_full(void)
{
    struct zsession_lobby lobby;
    if (!fill_house(&lobby, 50))
        return false;
    for (size_t i = 0; i + 1 < FULL_HOUSE; ++i)
        if (!check(zsession_ready(&lobby, i, true), "255 players ready up"))
            return false;
    if (!check(!zsession_countdown(&lobby, 0, 300, 20), "countdown waits for slot 255"))
        return false;
    if (!check(zsession_ready(&lobby, FULL_HOUSE - 1, true) &&
               zsession_countdown(&lobby, 0, 300, 20), "256 ready players start the countdown"))
        return false;
    zsession_tick(&lobby, 319);
    if (!check(lobby.state == ZSESSION_COUNTDOWN, "countdown holds one tick early"))
        return false;
    zsession_tick(&lobby, 320);
    return check(lobby.state == ZSESSION_IN_GAME, "game starts with 256 players");
}

static bool lobby_reconnect_last_slot(void)
{
    const uint64_t token = 0x1000 + FULL_HOUSE - 1;
    struct zsession_lobby lobby;
    size_t slot = 99;
    if (!empty_house(&lobby))
        return false;
    if (!check(!zsession_reconnect(&lobby, FULL_HOUSE, token + 1, 149, &slot) &&
               !zsession_reconnect(&lobby, FULL_HOUSE - 1, token, 149, &slot) &&
               !zsession_reconnect(&lobby, FULL_HOUSE, token, 600, &slot),
               "forged, misbound and expired tokens rejected at slot 255"))
        return false;
    if (!check(zsession_reconnect(&lobby, FULL_HOUSE, token, 149, &slot) &&
               slot == FULL_HOUSE - 1 && lobby.slots[slot].player_id == FULL_HOUSE &&
               lobby.slots[slot].connected && lobby.host_slot == slot,
               "token recovers slot 255 and takes host"))
        return false;
    return check(!zsession_reconnect(&lobby, FULL_HOUSE, token, 149, &slot) &&
                 reserved(&lobby) == FULL_HOUSE, "recovery consumes the token");
}

/* Odd slots disconnect at 100, even slots at 120; grace is 50 ms. */
static bool lobby_expiry_full(void)
{
    const uint64_t late = FULL_HOUSE * 3 / 2 + 1;
    struct zsession_lobby lobby;
    size_t slot = 0;
    if (!fill_house(&lobby, 50) || !disconnect_band(&lobby, 1, 100))
        return false;
    if (!check(!zsession_disconnect(&lobby, FULL_HOUSE - 2, 0x1000 + FULL_HOUSE - 1, 120) &&
               lobby.slots[FULL_HOUSE - 2].connected, "a token in flight cannot be reused"))
        return false;
    if (!disconnect_band(&lobby, 0, 120))
        return false;
    zsession_tick(&lobby, 149);
    if (!check(join_refused(&lobby, FULL_HOUSE + 1), "nothing expires before the grace"))
        return false;
    zsession_tick(&lobby, 150);
    for (size_t i = 0; i < FULL_HOUSE / 2; ++i)
        if (!check(zsession_join(&lobby, FULL_HOUSE + 1 + i, &slot) && slot == 2 * i + 1,
                   "exactly the 128 slots past grace expire"))
            return false;
    zsession_tick(&lobby, 169);
    if (!check(join_refused(&lobby, late), "later band holds until its own grace"))
        return false;
    zsession_tick(&lobby, 170);
    return check(reserved(&lobby) == FULL_HOUSE / 2 &&
                 zsession_join(&lobby, late, &slot) && slot == 0,
                 "second band expires and frees slot 0");
}

static bool matchmaking(void)
{
    const struct zsession_waiter queue[] = {
        {1, 100, 20}, {2, 101, 50}, {3, 103, 40}, {4, 104, 30},
        {5, 102, 51}, {6, 90, 1}, {7, 120, 1}
    };
    struct zsession_match match;
    size_t count = sizeof queue / sizeof *queue;
    if (!check(zsession_matchmake(queue, count, 2, 50, 4, &match) &&
               match.teams[0][0] == 1 && match.teams[0][1] == 4 &&
               match.teams[1][0] == 2 && match.teams[1][1] == 3, "balanced teams"))
        return false;
    return check(!zsession_matchmake(queue, count, 2, 50, 3, &match) &&
                 !zsession_matchmake(queue, count, 2, 40, 4, &match),
                 "reject inadmissible skill and latency");
}

/* Roster index j holds skills 2j + 1 and 2j + 2, split across the teams. */
static bool pair_split(uint64_t a, uint64_t b, size_t j)
{
    return (a == 2 * j + 1 && b == 2 * j + 2) || (a == 2 * j + 2 && b == 2 * j + 1);
}

static bool matchmaking_full(void)
{
    struct zsession_waiter queue[FULL_HOUSE + 1];
    struct zsession_match match;
    uint64_t total[2] = {0};
    /* Newest first, so the sort reverses the whole queue. Skill equals ID.
     * The 257th waiter trails and must never be read. */
    for (size_t i = 0; i < FULL_HOUSE; ++i)
        queue[i] = (struct zsession_waiter){FULL_HOUSE - i, FULL_HOUSE - i, 10};
    queue[FULL_HOUSE] = (struct zsession_waiter){FULL_HOUSE + 1, FULL_HOUSE + 1, 10};
    if (!check(!zsession_matchmake(queue, FULL_HOUSE + 1, 128, 50, 255, &match) &&
               !zsession_matchmake(queue, FULL_HOUSE, 129, 50, 255, &match) &&
               !zsession_matchmake(queue, FULL_HOUSE, 128, 50, 254, &match),
               "reject 257 waiters, 129-a-side teams and a tight skill cap"))
        return false;
    if (!check(zsession_matchmake(queue, FULL_HOUSE, 128, 50, 255, &match), "match 256 players"))
        return false;
    for (size_t j = 0; j < FULL_HOUSE / 2; ++j) {
        total[0] += match.teams[0][j];
        total[1] += match.teams[1][j];
        if (!check(pair_split(match.teams[0][j], match.teams[1][j], j), "adjacent skills split"))
            return false;
    }
    /* (1 + ... + 256) / 2 */
    return check(total[0] == 16448 && total[1] == 16448 &&
                 match.teams[0][FULL_HOUSE / 2 - 1] == FULL_HOUSE,
                 "128 vs 128 teams balance; team 0 takes the top seed on a tie");
}

static bool voice_reorder(void)
{
    struct zsession_voice_slot slots[5];
    struct zsession_voice_jitter_buf buffer;
    int16_t first[ZSESSION_VOICE_FRAME_SAMPLES] = {111}, second[ZSESSION_VOICE_FRAME_SAMPLES] = {222};
    int16_t out[ZSESSION_VOICE_FRAME_SAMPLES];
    if (!check(zsession_voice_jitter_init(&buffer, slots, 2, 5, 20000) &&
               zsession_voice_jitter_insert(&buffer, 0, 10, second) &&
               zsession_voice_jitter_pop(&buffer, out) == ZSESSION_VOICE_WAIT &&
               zsession_voice_jitter_insert(&buffer, UINT32_MAX, 11, first) &&
               !zsession_voice_jitter_insert(&buffer, 0, 12, first), "prefill, wrap and duplicate"))
        return false;
    return check(zsession_voice_jitter_pop(&buffer, out) == ZSESSION_VOICE_FRAME && out[0] == 111 &&
                 zsession_voice_jitter_pop(&buffer, out) == ZSESSION_VOICE_FRAME && out[0] == 222 &&
                 !zsession_voice_jitter_insert(&buffer, UINT32_MAX, 13, first),
                 "play in order and reject replay");
}

static bool voice_loss(void)
{
    struct zsession_voice_slot slots[4];
    struct zsession_voice_jitter_buf buffer;
    int16_t frame[ZSESSION_VOICE_FRAME_SAMPLES], out[ZSESSION_VOICE_FRAME_SAMPLES];
    for (size_t i = 0; i < ZSESSION_VOICE_FRAME_SAMPLES; ++i)
        frame[i] = -16000;
    if (!check(zsession_voice_jitter_init(&buffer, slots, 2, 4, 20000) &&
               zsession_voice_jitter_insert(&buffer, 5, 0, frame) &&
               zsession_voice_jitter_insert(&buffer, 8, 60000, frame), "queue around two losses"))
        return false;
    return check(zsession_voice_jitter_pop(&buffer, out) == ZSESSION_VOICE_FRAME &&
                 zsession_voice_jitter_pop(&buffer, out) == ZSESSION_VOICE_CONCEALED &&
                 out[0] == -16000 && out[80] == -7949 && out[159] == 0 &&
                 zsession_voice_jitter_pop(&buffer, out) == ZSESSION_VOICE_CONCEALED && out[0] == 0 &&
                 zsession_voice_jitter_pop(&buffer, out) == ZSESSION_VOICE_FRAME, "fade, silence and recovery");
}

static bool voice_jump(void)
{
    struct zsession_voice_slot slots[4];
    struct zsession_voice_jitter_buf buffer;
    int16_t old[ZSESSION_VOICE_FRAME_SAMPLES] = {1}, frame[ZSESSION_VOICE_FRAME_SAMPLES] = {2};
    if (!check(zsession_voice_jitter_init(&buffer, slots, 2, 4, 1000) &&
               zsession_voice_jitter_insert(&buffer, 10, 0, old) &&
               zsession_voice_jitter_insert(&buffer, 14, 4000, frame) &&
               zsession_voice_jitter_insert(&buffer, 15, 5000, frame),
               "recover from a forward jump before playout"))
        return false;
    return check(zsession_voice_jitter_pop(&buffer, old) == ZSESSION_VOICE_FRAME && old[0] == 2,
                 "playout resumes at new sequence");
}

static bool voice_adapts(void)
{
    struct zsession_voice_slot slots[4];
    struct zsession_voice_jitter_buf buffer;
    int16_t frame[ZSESSION_VOICE_FRAME_SAMPLES] = {0};
    if (!check(zsession_voice_jitter_init(&buffer, slots, 1, 4, 1000) &&
               zsession_voice_jitter_insert(&buffer, 0, 0, frame) &&
               zsession_voice_jitter_pop(&buffer, frame) == ZSESSION_VOICE_FRAME, "start at minimum depth"))
        return false;
    if (!check(zsession_voice_jitter_insert(&buffer, 1, 81000, frame) &&
               buffer.jitter_us == 5000 && buffer.target_depth == 4 &&
               zsession_voice_jitter_pop(&buffer, frame) == ZSESSION_VOICE_WAIT &&
               buffer.playout_depth == 2, "delay grows after timing spike"))
        return false;
    for (uint32_t seq = 2; seq < 128; ++seq) {
        (void)zsession_voice_jitter_pop(&buffer, frame);
        if (!check(zsession_voice_jitter_insert(&buffer, seq, 80000 + 1000 * seq, frame),
                   "steady arrivals fit ring"))
            return false;
    }
    return check(buffer.target_depth == 1 && buffer.playout_depth == 1,
                 "steady arrivals restore minimum depth");
}

/* 1 kHz at 8 kHz sample rate, rounded to integer PCM. */
static const int16_t sine[] = {0, 11314, 16000, 11314, 0, -11314, -16000, -11314};

static bool voice_codec(void)
{
    uint64_t signal = 0, noise = 0;
    for (size_t i = 0; i < ZSESSION_VOICE_FRAME_SAMPLES; ++i) {
        int32_t sample = sine[i % 8];
        int32_t error = sample - zsession_voice_ulaw_decode(zsession_voice_ulaw_encode((int16_t)sample));
        signal += (uint64_t)(sample * sample);
        noise += (uint64_t)(error * error);
    }
    if (!check(noise * 2500 < signal, "codec RMS distortion below 2%"))
        return false;
    for (unsigned code = 0; code < 256; ++code) {
        unsigned expected = code == 0x7f ? 0xff : code;
        if (!check(zsession_voice_ulaw_encode(zsession_voice_ulaw_decode((uint8_t)code)) == expected,
                   "all G.711 reconstruction values round trip"))
            return false;
    }
    return check(zsession_voice_ulaw_encode(-1) == 0x7f && zsession_voice_ulaw_encode(0) == 0xff &&
                 zsession_voice_ulaw_decode(0) == -32124 && zsession_voice_ulaw_decode(0x80) == 32124,
                 "G.711 reference values");
}

static bool voice_mix(void)
{
    int16_t a[ZSESSION_VOICE_FRAME_SAMPLES] = {25000, -28000};
    int16_t b[ZSESSION_VOICE_FRAME_SAMPLES] = {25000, -28000};
    int16_t stereo[ZSESSION_VOICE_FRAME_SAMPLES * 2];
    struct zsession_voice_source sources[] = {{a, 32768, 8192}, {b, 32768, 0}};
    return check(zsession_voice_mix(sources, 2, stereo) && stereo[0] == INT16_MAX &&
                 stereo[1] == 6250 && stereo[2] == INT16_MIN && stereo[3] == -7000,
                 "spatial gains and saturation");
}

/* Every source carries the same frame: `first` then `second` per half. */
static void fill_mix(int16_t pcm[][ZSESSION_VOICE_FRAME_SAMPLES], int16_t first, int16_t second)
{
    for (size_t j = 0; j < FULL_HOUSE; ++j)
        for (size_t i = 0; i < ZSESSION_VOICE_FRAME_SAMPLES; ++i)
            pcm[j][i] = i < ZSESSION_VOICE_FRAME_SAMPLES / 2 ? first : second;
}

static bool voice_mix_full(void)
{
    static int16_t pcm[FULL_HOUSE][ZSESSION_VOICE_FRAME_SAMPLES];
    static struct zsession_voice_source sources[FULL_HOUSE + 1];
    int16_t stereo[ZSESSION_VOICE_FRAME_SAMPLES * 2];
    const size_t half = ZSESSION_VOICE_FRAME_SAMPLES / 2;
    for (size_t j = 0; j < FULL_HOUSE; ++j)
        sources[j] = (struct zsession_voice_source){pcm[j], 32768, 16384};
    sources[FULL_HOUSE].pcm = pcm[0];
    if (!check(!zsession_voice_mix(sources, FULL_HOUSE + 1, stereo), "reject 257 sources"))
        return false;
    fill_mix(pcm, 100, 103);
    if (!check(zsession_voice_mix(sources, FULL_HOUSE, stereo) && stereo[0] == 25600 &&
               stereo[1] == 12800 && stereo[2 * half] == 26368 && stereo[2 * half + 1] == 13184,
               "256 sources mix exactly at half right gain"))
        return false;
    fill_mix(pcm, INT16_MAX, INT16_MIN);
    return check(zsession_voice_mix(sources, FULL_HOUSE, stereo) && stereo[0] == INT16_MAX &&
                 stereo[1] == INT16_MAX && stereo[2 * half] == INT16_MIN &&
                 stereo[2 * half + 1] == INT16_MIN,
                 "full-scale sum saturates instead of wrapping");
}

static bool save_container(void)
{
    uint8_t save[40] = {0};
    const uint8_t data[] = {1, 2, 3};
    size_t len;
    struct zpersist_view view;
    if (!check(zpersist_pack(save, sizeof save, &len, 1, data, sizeof data) &&
               len == 23 && memcmp(save, "ZSAV\1\0\0\0\3\0\0\0", 12) == 0 &&
               zpersist_unpack(save, len, &view) && view.version == 1 &&
               view.payload_len == 3 && memcmp(view.payload, data, 3) == 0,
               "save wire round trip"))
        return false;
    if (!check(!zpersist_unpack(save, len + 1, &view) &&
               !zpersist_unpack(save, len - 1, &view), "strict save length"))
        return false;
    save[22] ^= 1;
    if (!check(!zpersist_unpack(save, len, &view), "reject corrupted payload"))
        return false;
    save[22] ^= 1;
    save[4] ^= 2;
    return check(!zpersist_unpack(save, len, &view), "reject corrupted version");
}

static bool add_byte(uint8_t *data, size_t *len, size_t cap)
{
    if (*len == cap)
        return false;
    data[(*len)++] = 9;
    return true;
}

static bool replace_byte(uint8_t *data, size_t *len, size_t cap)
{
    if (*len != 2 || cap < *len)
        return false;
    data[0] = 7;
    return true;
}

static bool save_migration(void)
{
    uint8_t save[40] = {0}, original[40], scratch[20];
    size_t len, result = 111;
    const uint8_t data[] = {1};
    const struct zpersist_step entries[] = {{1, 2, add_byte}, {2, 3, replace_byte}};
    const struct zpersist_plan plan = {entries, scratch, sizeof scratch};
    if (!check(zpersist_pack(save, sizeof save, &len, 1, data, sizeof data),
               "pack starting version"))
        return false;
    memcpy(original, save, sizeof original);
    if (!check(!zpersist_migrate(save, len, sizeof save, &result, 3, &plan, 1) &&
               result == 111 && memcmp(save, original, sizeof save) == 0,
               "missing bridge leaves full buffer untouched"))
        return false;
    if (!check(!zpersist_migrate(save, len, len, &result, 3, &plan, 2) &&
               result == 111 && memcmp(save, original, sizeof save) == 0,
               "capacity failure rolls back"))
        return false;
    struct zpersist_view view;
    return check(zpersist_migrate(save, len, sizeof save, &result, 3, &plan, 2) &&
                 zpersist_unpack(save, result, &view) && view.version == 3 &&
                 view.payload_len == 2 && view.payload[0] == 7 && view.payload[1] == 9,
                 "migrate through both schema hops");
}

static bool liveops_ranks(const struct zliveops_report *report)
{
    return report->grade == ZLIVEOPS_HEALTHY && report->frame_us.p50 == 50 &&
           report->frame_us.p95 == 95 && report->frame_us.p99 == 99 &&
           report->rtt_us.p50 == 100 && report->rtt_us.p95 == 190 && report->rtt_us.p99 == 198;
}

static bool liveops(void)
{
    struct zliveops_sample samples[100];
    uint32_t scratch[100];
    struct zliveops_window window;
    struct zliveops_report report;
    const struct zliveops_slo healthy = {{50, 95, 99}, {100, 190, 198}, 0, 0};
    const struct zliveops_slo critical = {{60, 100, 110}, {120, 200, 220}, 3, 1};
    if (!check(zliveops_init(&window, samples, 100), "init LiveOps"))
        return false;
    for (uint32_t i = 100; i > 0; --i)
        zliveops_record(&window, (struct zliveops_sample){i, i * 2, 0, 0});
    if (!check(zliveops_measure(&window, &healthy, &critical, scratch, 100, &report) &&
               liveops_ranks(&report), "exact nearest-rank frame and RTT percentiles"))
        return false;
    zliveops_record(&window, (struct zliveops_sample){100, 200, 2, 1});
    if (!check(zliveops_measure(&window, &healthy, &critical, scratch, 100, &report) &&
               report.grade == ZLIVEOPS_DEGRADED && report.errors == 2 &&
               report.disconnects == 1, "degraded grade and events"))
        return false;
    zliveops_record(&window, (struct zliveops_sample){99, 198, 2, 1});
    return check(zliveops_measure(&window, &healthy, &critical, scratch, 100, &report) &&
                 report.grade == ZLIVEOPS_CRITICAL && report.errors == 4 &&
                 report.disconnects == 2, "critical grade after sustained failures");
}

static int64_t benchmark_now(void)
{
#ifdef TIME_UTC
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) != TIME_UTC)
        return -1;
    return (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
#else
    clock_t now = clock();
    if (now == (clock_t)-1)
        return -1;
    return (int64_t)(now / CLOCKS_PER_SEC) * 1000000 +
           (int64_t)(now % CLOCKS_PER_SEC) * 1000000 / CLOCKS_PER_SEC;
#endif
}

static bool benchmark_output(const char *label, int64_t start, uint64_t digest)
{
    int64_t end = benchmark_now();
    if (end < start)
        return false;
    int64_t us = end - start;
    return printf("%s: %lld.%03lld ms (digest %llu)\n", label, (long long)(us / 1000),
                  (long long)(us % 1000), (unsigned long long)digest) >= 0;
}

static bool benchmark_jitter(void)
{
    struct zsession_voice_slot slots[4];
    struct zsession_voice_jitter_buf buffer;
    int16_t in[ZSESSION_VOICE_FRAME_SAMPLES] = {0}, out[ZSESSION_VOICE_FRAME_SAMPLES];
    int64_t start = benchmark_now();
    uint64_t digest = 0;
    if (!zsession_voice_jitter_init(&buffer, slots, 1, 4, 20000) ||
        start < 0)
        return false;
    for (uint32_t i = 0; i < 10000; ++i) {
        in[0] = (int16_t)i;
        if (!zsession_voice_jitter_insert(&buffer, i, i * 20000ULL, in) ||
            zsession_voice_jitter_pop(&buffer, out) != ZSESSION_VOICE_FRAME)
            return false;
        digest += (uint16_t)out[0];
    }
    return benchmark_output("10,000 jitter insert/pop pairs", start, digest);
}

static bool benchmark_codec(void)
{
    uint8_t encoded[ZSESSION_VOICE_FRAME_SAMPLES];
    int64_t start = benchmark_now();
    uint64_t digest = 0;
    if (start < 0)
        return false;
    for (size_t i = 0; i < 10000; ++i) {
        for (size_t j = 0; j < ZSESSION_VOICE_FRAME_SAMPLES; ++j)
            encoded[j] = zsession_voice_ulaw_encode((int16_t)(sine[(i + j) % 8] + (int32_t)(i % 256)));
        for (size_t j = 0; j < ZSESSION_VOICE_FRAME_SAMPLES; ++j)
            digest += (uint16_t)zsession_voice_ulaw_decode(encoded[j]);
    }
    return benchmark_output("10,000 G.711 frame encode/decode pairs", start, digest);
}

int main(void)
{
    bool (*const tests[])(void) = {
        lobby_game, lobby_reconnect, lobby_expiry, lobby_full_house, lobby_countdown_full,
        lobby_reconnect_last_slot, lobby_expiry_full, matchmaking, matchmaking_full,
        voice_reorder, voice_loss, voice_jump, voice_adapts, voice_codec, voice_mix,
        voice_mix_full, save_container, save_migration, liveops, benchmark_jitter,
        benchmark_codec
    };
    for (size_t i = 0; i < sizeof tests / sizeof *tests; ++i) {
        if (!tests[i]())
            return 1;
    }
    return puts("zsession tests passed") < 0 || fflush(stdout) != 0;
}
