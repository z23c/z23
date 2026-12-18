/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zsession/zsession.h"

#include <string.h>

bool zsession_init(struct zsession_lobby *lobby, size_t capacity, uint64_t grace_ms)
{
    if (!lobby || !capacity || capacity > ZSESSION_MAX_PLAYERS || !grace_ms)
        return false;
    *lobby = (struct zsession_lobby){
        .capacity = capacity, .grace_ms = grace_ms, .host_slot = capacity
    };
    return true;
}

static bool connected(const struct zsession_lobby *lobby, size_t slot)
{
    return lobby && lobby->state != ZSESSION_CLOSED &&
           slot < lobby->capacity && lobby->slots[slot].connected;
}

static bool is_host(const struct zsession_lobby *lobby, size_t slot)
{
    return connected(lobby, slot) && lobby->host_slot == slot;
}

static void elect_host(struct zsession_lobby *lobby)
{
    for (size_t i = 0; i < lobby->capacity; ++i) {
        if (lobby->slots[i].connected) {
            lobby->host_slot = i;
            return;
        }
    }
    lobby->host_slot = lobby->capacity;
}

static void cancel_countdown(struct zsession_lobby *lobby)
{
    if (lobby->state == ZSESSION_COUNTDOWN)
        lobby->state = ZSESSION_OPEN;
}

bool zsession_join(struct zsession_lobby *lobby, uint64_t player_id, size_t *slot)
{
    if (!lobby || !slot || !player_id || lobby->state != ZSESSION_OPEN)
        return false;
    size_t vacant = lobby->capacity;
    for (size_t i = 0; i < lobby->capacity; ++i) {
        if (lobby->slots[i].player_id == player_id)
            return false;
        if (!lobby->slots[i].player_id && vacant == lobby->capacity)
            vacant = i;
    }
    if (vacant == lobby->capacity)
        return false;
    lobby->slots[vacant] = (struct zsession_slot){.player_id = player_id, .connected = true};
    if (lobby->host_slot == lobby->capacity)
        lobby->host_slot = vacant;
    *slot = vacant;
    return true;
}

bool zsession_leave(struct zsession_lobby *lobby, size_t slot)
{
    if (!connected(lobby, slot))
        return false;
    lobby->slots[slot] = (struct zsession_slot){0};
    cancel_countdown(lobby);
    if (lobby->host_slot == slot)
        elect_host(lobby);
    return true;
}

bool zsession_ready(struct zsession_lobby *lobby, size_t slot, bool ready)
{
    if (!connected(lobby, slot) || lobby->state == ZSESSION_IN_GAME)
        return false;
    lobby->slots[slot].ready = ready;
    if (!ready)
        cancel_countdown(lobby);
    return true;
}

bool zsession_kick(struct zsession_lobby *lobby, size_t host, size_t slot)
{
    if (!is_host(lobby, host) || slot >= lobby->capacity || slot == host ||
        !lobby->slots[slot].player_id)
        return false;
    lobby->slots[slot] = (struct zsession_slot){0};
    cancel_countdown(lobby);
    return true;
}

bool zsession_countdown(struct zsession_lobby *lobby, size_t host,
                        uint64_t now_ms, uint64_t duration_ms)
{
    if (!is_host(lobby, host) || lobby->state != ZSESSION_OPEN)
        return false;
    for (size_t i = 0; i < lobby->capacity; ++i) {
        const struct zsession_slot *slot = &lobby->slots[i];
        if (slot->player_id && !slot->ready)
            return false;
    }
    lobby->countdown_start = now_ms;
    lobby->countdown_ms = duration_ms;
    lobby->state = ZSESSION_COUNTDOWN;
    return true;
}

bool zsession_close(struct zsession_lobby *lobby, size_t host)
{
    if (!is_host(lobby, host))
        return false;
    memset(lobby->slots, 0, sizeof lobby->slots);
    lobby->host_slot = lobby->capacity;
    lobby->state = ZSESSION_CLOSED;
    return true;
}

static bool elapsed(uint64_t now, uint64_t start, uint64_t duration)
{
    return now >= start && now - start >= duration;
}

void zsession_tick(struct zsession_lobby *lobby, uint64_t now_ms)
{
    for (size_t i = 0; i < lobby->capacity; ++i) {
        struct zsession_slot *slot = &lobby->slots[i];
        if (slot->token && elapsed(now_ms, slot->disconnected_at, lobby->grace_ms))
            *slot = (struct zsession_slot){0};
    }
    if (lobby->state == ZSESSION_COUNTDOWN &&
        elapsed(now_ms, lobby->countdown_start, lobby->countdown_ms))
        lobby->state = ZSESSION_IN_GAME;
}

bool zsession_disconnect(struct zsession_lobby *lobby, size_t slot,
                         uint64_t token, uint64_t now_ms)
{
    if (!connected(lobby, slot) || !token)
        return false;
    for (size_t i = 0; i < lobby->capacity; ++i) {
        if (lobby->slots[i].token == token)
            return false;
    }
    struct zsession_slot *player = &lobby->slots[slot];
    player->connected = false;
    player->ready = false;
    player->token = token;
    player->disconnected_at = now_ms;
    cancel_countdown(lobby);
    if (lobby->host_slot == slot)
        elect_host(lobby);
    return true;
}

bool zsession_reconnect(struct zsession_lobby *lobby, uint64_t player_id,
                        uint64_t token, uint64_t now_ms, size_t *slot)
{
    if (!lobby || !slot || !token || lobby->state == ZSESSION_CLOSED)
        return false;
    for (size_t i = 0; i < lobby->capacity; ++i) {
        struct zsession_slot *player = &lobby->slots[i];
        if (player->player_id != player_id || player->token != token)
            continue;
        if (now_ms < player->disconnected_at ||
            elapsed(now_ms, player->disconnected_at, lobby->grace_ms))
            return false;
        player->connected = true;
        player->token = 0;
        player->disconnected_at = 0;
        if (lobby->host_slot == lobby->capacity)
            lobby->host_slot = i;
        *slot = i;
        return true;
    }
    return false;
}

static bool waiter_before(struct zsession_waiter a, struct zsession_waiter b)
{
    if (a.skill != b.skill)
        return a.skill < b.skill;
    return a.player_id < b.player_id;
}

static size_t filter_queue(const struct zsession_waiter *queue, size_t count,
                           uint32_t max_latency, struct zsession_waiter *sorted)
{
    size_t n = 0;
    for (size_t i = 0; i < count; ++i) {
        struct zsession_waiter player = queue[i];
        if (player.latency_ms > max_latency)
            continue;
        size_t j = n++;
        while (j && waiter_before(player, sorted[j - 1])) {
            sorted[j] = sorted[j - 1];
            --j;
        }
        sorted[j] = player;
    }
    return n;
}

static void balance_teams(const struct zsession_waiter *players,
                          size_t team_size, struct zsession_match *match)
{
    uint64_t total[2] = {0};
    for (size_t i = team_size; i > 0; --i) {
        struct zsession_waiter low = players[2 * i - 2];
        struct zsession_waiter high = players[2 * i - 1];
        size_t heavier = total[0] > total[1] ? 0 : 1;
        match->teams[heavier][i - 1] = low.player_id;
        match->teams[1 - heavier][i - 1] = high.player_id;
        total[heavier] += low.skill;
        total[1 - heavier] += high.skill;
    }
}

bool zsession_matchmake(const struct zsession_waiter *queue, size_t count,
                        size_t team_size, uint32_t max_latency_ms,
                        uint32_t max_skill_gap, struct zsession_match *match)
{
    if (!queue || !match || !team_size || team_size > ZSESSION_MAX_PLAYERS / 2 ||
        count > ZSESSION_MAX_PLAYERS)
        return false;
    struct zsession_waiter sorted[ZSESSION_MAX_PLAYERS];
    size_t n = filter_queue(queue, count, max_latency_ms, sorted);
    size_t needed = 2 * team_size;
    if (n < needed)
        return false;
    size_t best = 0;
    uint32_t gap = sorted[needed - 1].skill - sorted[0].skill;
    for (size_t i = 1; i <= n - needed; ++i) {
        uint32_t spread = sorted[i + needed - 1].skill - sorted[i].skill;
        if (spread < gap) {
            best = i;
            gap = spread;
        }
    }
    if (gap > max_skill_gap)
        return false;
    *match = (struct zsession_match){0};
    balance_teams(&sorted[best], team_size, match);
    return true;
}

bool zsession_voice_jitter_init(struct zsession_voice_jitter_buf *buffer, struct zsession_voice_slot *slots,
                        size_t min_depth, size_t max_depth, uint32_t period_us)
{
    if (!buffer || !slots || !min_depth || min_depth > max_depth ||
        max_depth > ZSESSION_VOICE_MAX_DEPTH || !period_us)
        return false;
    memset(slots, 0, max_depth * sizeof *slots);
    *buffer = (struct zsession_voice_jitter_buf){
        .slots = slots, .min_depth = min_depth, .max_depth = max_depth,
        .target_depth = min_depth, .period_us = period_us
    };
    return true;
}

static void update_jitter(struct zsession_voice_jitter_buf *buffer, uint32_t seq, uint64_t now)
{
    uint32_t advance = seq - buffer->newest_seq;
    if (!advance || advance >= 0x80000000U)
        return;
    uint64_t expected = (uint64_t)advance * buffer->period_us;
    uint64_t actual = now - buffer->newest_arrival_us;
    uint64_t error = actual > expected ? actual - expected : expected - actual;
    if (error > UINT32_MAX)
        error = UINT32_MAX;
    uint64_t previous = buffer->jitter_us;
    if (error >= previous)
        buffer->jitter_us += (uint32_t)((error - previous + 15) / 16);
    else
        buffer->jitter_us -= (uint32_t)((previous - error + 15) / 16);
    uint64_t padding = ((uint64_t)buffer->jitter_us + buffer->period_us - 1) /
                       buffer->period_us;
    uint64_t target = buffer->min_depth + padding;
    buffer->target_depth = target > buffer->max_depth ? buffer->max_depth : (size_t)target;
    buffer->newest_seq = seq;
    buffer->newest_arrival_us = now;
}

static bool position_frame(struct zsession_voice_jitter_buf *buffer, uint32_t seq)
{
    uint32_t offset = seq - buffer->next_seq;
    if (offset < buffer->max_depth)
        return true;
    if (offset < 0x80000000U) {
        memset(buffer->slots, 0, buffer->max_depth * sizeof *buffer->slots);
        buffer->head = 0;
        buffer->span = 0;
        buffer->next_seq = seq;
        return true;
    }
    uint32_t back = buffer->next_seq - seq;
    if (buffer->started || back >= buffer->max_depth ||
        back + buffer->span > buffer->max_depth)
        return false;
    buffer->head = (buffer->head + buffer->max_depth - back) % buffer->max_depth;
    buffer->next_seq = seq;
    buffer->span += back;
    return true;
}

bool zsession_voice_jitter_insert(struct zsession_voice_jitter_buf *buffer, uint32_t seq,
                          uint64_t arrival_us, const int16_t *pcm)
{
    if (!buffer || !pcm)
        return false;
    if (!buffer->primed) {
        buffer->next_seq = seq;
        buffer->newest_seq = seq;
        buffer->newest_arrival_us = arrival_us;
        buffer->primed = true;
    }
    if (arrival_us < buffer->newest_arrival_us || !position_frame(buffer, seq))
        return false;
    size_t offset = seq - buffer->next_seq;
    struct zsession_voice_slot *slot = &buffer->slots[(buffer->head + offset) % buffer->max_depth];
    if (slot->occupied)
        return false;
    memcpy(slot->pcm, pcm, sizeof slot->pcm);
    slot->occupied = true;
    if (offset >= buffer->span)
        buffer->span = offset + 1;
    update_jitter(buffer, seq, arrival_us);
    return true;
}

static void conceal(struct zsession_voice_jitter_buf *buffer, int16_t *pcm)
{
    int32_t last = buffer->last_sample;
    for (int32_t i = 0; i < ZSESSION_VOICE_FRAME_SAMPLES; ++i)
        pcm[i] = (int16_t)(last * (ZSESSION_VOICE_FRAME_SAMPLES - 1 - i) /
                           (ZSESSION_VOICE_FRAME_SAMPLES - 1));
    buffer->last_sample = 0;
}

static void advance_voice(struct zsession_voice_jitter_buf *buffer)
{
    buffer->slots[buffer->head].occupied = false;
    if (buffer->span)
        --buffer->span;
    ++buffer->next_seq;
    buffer->head = (buffer->head + 1) % buffer->max_depth;
}

static bool voice_due(struct zsession_voice_jitter_buf *buffer)
{
    if (!buffer->started) {
        if (buffer->span < buffer->target_depth)
            return false;
        buffer->started = true;
        buffer->playout_depth = buffer->target_depth;
    } else if (buffer->target_depth > buffer->playout_depth) {
        ++buffer->playout_depth;
        return false;
    } else if (buffer->target_depth < buffer->playout_depth) {
        if (buffer->span > buffer->target_depth)
            advance_voice(buffer);
        --buffer->playout_depth;
    }
    return true;
}

enum zsession_voice_playout zsession_voice_jitter_pop(struct zsession_voice_jitter_buf *buffer, int16_t *pcm)
{
    if (!buffer || !pcm || !buffer->primed || !voice_due(buffer))
        return ZSESSION_VOICE_WAIT;

    struct zsession_voice_slot *slot = &buffer->slots[buffer->head];
    enum zsession_voice_playout result = ZSESSION_VOICE_CONCEALED;
    if (slot->occupied) {
        memcpy(pcm, slot->pcm, sizeof slot->pcm);
        buffer->last_sample = pcm[ZSESSION_VOICE_FRAME_SAMPLES - 1];
        result = ZSESSION_VOICE_FRAME;
    } else {
        conceal(buffer, pcm);
    }
    advance_voice(buffer);
    return result;
}

uint8_t zsession_voice_ulaw_encode(int16_t pcm)
{
    int32_t magnitude = pcm;
    unsigned mask = 0xff;
    if (magnitude < 0) {
        /* The negative half is offset by one on the 14-bit G.711 grid. */
        magnitude = -magnitude - 1;
        mask = 0x7f;
    }
    magnitude = magnitude / 4 + 33;
    if (magnitude > 8191)
        magnitude = 8191;
    unsigned segment = 0;
    for (unsigned limit = 64; (unsigned)magnitude >= limit; limit *= 2)
        ++segment;
    unsigned mantissa = ((unsigned)magnitude >> (segment + 1)) & 15;
    return (uint8_t)((segment * 16 + mantissa) ^ mask);
}

int16_t zsession_voice_ulaw_decode(uint8_t code)
{
    unsigned bits = code ^ 0xffu;
    int32_t biased = (int32_t)((bits & 15u) * 8u + 132u);
    biased *= 1 << ((bits >> 4) & 7u);
    return (int16_t)((bits & 0x80u) ? 132 - biased : biased - 132);
}

static int16_t mix_sample(int64_t sum)
{
    sum /= 32768;
    if (sum > INT16_MAX)
        return INT16_MAX;
    if (sum < INT16_MIN)
        return INT16_MIN;
    return (int16_t)sum;
}

bool zsession_voice_mix(const struct zsession_voice_source *sources, size_t count, int16_t *stereo)
{
    if ((!sources && count) || !stereo || count > ZSESSION_MAX_PLAYERS)
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (!sources[i].pcm || sources[i].left_q15 > 32768 || sources[i].right_q15 > 32768)
            return false;
    }
    for (size_t i = 0; i < ZSESSION_VOICE_FRAME_SAMPLES; ++i) {
        int64_t left = 0, right = 0;
        for (size_t j = 0; j < count; ++j) {
            int64_t sample = sources[j].pcm[i];
            left += sample * sources[j].left_q15;
            right += sample * sources[j].right_q15;
        }
        stereo[2 * i] = mix_sample(left);
        stereo[2 * i + 1] = mix_sample(right);
    }
    return true;
}

static uint64_t read_le(const uint8_t *data, size_t width)
{
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i)
        value |= (uint64_t)data[i] << (8 * i);
    return value;
}

static void write_le(uint8_t *data, size_t width, uint64_t value)
{
    for (size_t i = 0; i < width; ++i)
        data[i] = (uint8_t)(value >> (8 * i));
}

static uint64_t fnv1a(uint64_t hash, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        hash = (hash ^ data[i]) * 1099511628211ULL;
    return hash;
}

static uint64_t save_checksum(const uint8_t *header, size_t payload_len)
{
    uint64_t hash = fnv1a(14695981039346656037ULL, header, 12);
    return fnv1a(hash, header + ZPERSIST_HEADER_SIZE, payload_len);
}

static const uint8_t save_magic[] = {0x5a, 0x53, 0x41, 0x56};

bool zpersist_pack(uint8_t *out, size_t cap, size_t *out_len,
                   uint32_t version, const uint8_t *payload, size_t payload_len)
{
    if (!out || !out_len || !version || (!payload && payload_len) ||
        cap < ZPERSIST_HEADER_SIZE || payload_len > UINT32_MAX ||
        payload_len > cap - ZPERSIST_HEADER_SIZE)
        return false;
    if (payload_len)
        memmove(out + ZPERSIST_HEADER_SIZE, payload, payload_len);
    memcpy(out, save_magic, sizeof save_magic);
    write_le(out + 4, 4, version);
    write_le(out + 8, 4, payload_len);
    write_le(out + 12, 8, save_checksum(out, payload_len));
    *out_len = ZPERSIST_HEADER_SIZE + payload_len;
    return true;
}

bool zpersist_unpack(const uint8_t *in, size_t in_len, struct zpersist_view *view)
{
    if (!in || !view || in_len < ZPERSIST_HEADER_SIZE ||
        memcmp(in, save_magic, sizeof save_magic) != 0)
        return false;
    uint32_t version = (uint32_t)read_le(in + 4, 4);
    uint32_t payload_len = (uint32_t)read_le(in + 8, 4);
    if (!version || in_len - ZPERSIST_HEADER_SIZE != payload_len ||
        read_le(in + 12, 8) != save_checksum(in, payload_len))
        return false;
    *view = (struct zpersist_view){version, payload_len, in + ZPERSIST_HEADER_SIZE};
    return true;
}

static const struct zpersist_step *migration_step(const struct zpersist_plan *plan,
                                                 size_t count, uint32_t version)
{
    const struct zpersist_step *next = NULL;
    for (size_t i = 0; i < count; ++i) {
        if (plan->entries[i].from_version == version) {
            if (next)
                return NULL;
            next = &plan->entries[i];
        }
    }
    return next;
}

static bool migrate_payload(const struct zpersist_plan *plan, size_t count, size_t cap,
                            struct zpersist_view view, uint32_t target, size_t *result)
{
    size_t len = view.payload_len;
    memcpy(plan->scratch, view.payload, len);
    while (view.version < target) {
        const struct zpersist_step *step = migration_step(plan, count, view.version);
        if (!step || !step->transform || step->to_version <= view.version ||
            step->to_version > target || !step->transform(plan->scratch, &len, cap) ||
            len > cap || len > UINT32_MAX)
            return false;
        view.version = step->to_version;
    }
    *result = len;
    return true;
}

bool zpersist_migrate(uint8_t *buf, size_t len, size_t cap, size_t *out_len,
                      uint32_t target_ver, const struct zpersist_plan *steps,
                      size_t step_count)
{
    struct zpersist_view view;
    if (!out_len || len > cap || !zpersist_unpack(buf, len, &view) ||
        target_ver < view.version)
        return false;
    if (target_ver == view.version) {
        *out_len = len;
        return true;
    }
    if (!steps || !steps->entries || !steps->scratch || steps->scratch_cap < view.payload_len)
        return false;
    size_t payload_cap = cap - ZPERSIST_HEADER_SIZE;
    if (payload_cap > steps->scratch_cap)
        payload_cap = steps->scratch_cap;
    size_t result;
    if (!migrate_payload(steps, step_count, payload_cap, view, target_ver, &result))
        return false;
    return zpersist_pack(buf, cap, out_len, target_ver, steps->scratch, result);
}

bool zliveops_init(struct zliveops_window *window, struct zliveops_sample *samples,
                   size_t capacity)
{
    if (!window || !samples || !capacity || capacity > UINT32_MAX ||
        capacity > SIZE_MAX / sizeof *samples)
        return false;
    *window = (struct zliveops_window){.samples = samples, .capacity = capacity};
    return true;
}

void zliveops_record(struct zliveops_window *window, struct zliveops_sample sample)
{
    if (window->count == window->capacity) {
        window->errors -= window->samples[window->next].errors;
        window->disconnects -= window->samples[window->next].disconnects;
    } else {
        ++window->count;
    }
    window->samples[window->next] = sample;
    window->next = (window->next + 1) % window->capacity;
    window->errors += sample.errors;
    window->disconnects += sample.disconnects;
}

static size_t nearest_rank(size_t count, unsigned percentile)
{
    return (size_t)(((uint64_t)count * percentile + 99) / 100 - 1);
}

static void sift_down(uint32_t *values, size_t root, size_t count)
{
    while (root < count / 2) {
        size_t child = root * 2 + 1;
        if (child + 1 < count && values[child] < values[child + 1])
            ++child;
        if (values[root] >= values[child])
            break;
        uint32_t swap = values[root];
        values[root] = values[child];
        values[child] = swap;
        root = child;
    }
}

static struct zliveops_percentiles percentiles(const struct zliveops_window *window,
                                              uint32_t *values, bool rtt)
{
    size_t n = window->count;
    for (size_t i = 0; i < n; ++i)
        values[i] = rtt ? window->samples[i].rtt_us : window->samples[i].frame_us;
    for (size_t i = n / 2; i > 0; --i)
        sift_down(values, i - 1, n);
    for (size_t end = n - 1; end > 0; --end) {
        uint32_t max = values[0];
        values[0] = values[end];
        values[end] = max;
        sift_down(values, 0, end);
    }
    return (struct zliveops_percentiles){
        values[nearest_rank(n, 50)], values[nearest_rank(n, 95)], values[nearest_rank(n, 99)]
    };
}

static bool within(struct zliveops_percentiles value, struct zliveops_percentiles limit)
{
    return value.p50 <= limit.p50 && value.p95 <= limit.p95 && value.p99 <= limit.p99;
}

static bool meets_slo(struct zliveops_report report, const struct zliveops_slo *limit)
{
    return within(report.frame_us, limit->frame_us) && within(report.rtt_us, limit->rtt_us) &&
           report.errors <= limit->errors && report.disconnects <= limit->disconnects;
}

bool zliveops_measure(const struct zliveops_window *window,
                      const struct zliveops_slo *healthy, const struct zliveops_slo *critical,
                      uint32_t *scratch, size_t scratch_count, struct zliveops_report *report)
{
    if (!window || !healthy || !critical || !scratch || !report ||
        !window->count || scratch_count < window->count)
        return false;
    if (!within(healthy->frame_us, critical->frame_us) ||
        !within(healthy->rtt_us, critical->rtt_us) ||
        healthy->errors > critical->errors || healthy->disconnects > critical->disconnects)
        return false;
    struct zliveops_report result = {
        .frame_us = percentiles(window, scratch, false),
        .rtt_us = percentiles(window, scratch, true),
        .errors = window->errors,
        .disconnects = window->disconnects
    };
    if (!meets_slo(result, critical))
        result.grade = ZLIVEOPS_CRITICAL;
    else if (!meets_slo(result, healthy))
        result.grade = ZLIVEOPS_DEGRADED;
    *report = result;
    return true;
}
