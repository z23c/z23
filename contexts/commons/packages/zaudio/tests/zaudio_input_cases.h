/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: input edge and replay cases, included by test_zaudio.c. */

static void test_input_edges_and_axes(void)
{
    zinput_state state;
    expect(!zinput_init(NULL), "null input init rejected");
    expect(zinput_init(&state), "input init");
    expect(!zinput_bind_key(&state, ZINPUT_MAX_ACTIONS, 1),
           "action id bounds");
    expect(!zinput_bind_key(&state, 0, ZINPUT_MAX_KEYS), "key id bounds");
    expect(zinput_bind_key(&state, 0, 42), "bind digital action");
    zinput_begin_frame(&state);
    expect(zinput_feed_key(&state, 42, true), "feed key down");
    expect(zinput_down(&state, 0), "digital down");
    expect(zinput_pressed(&state, 0), "digital rising edge");
    expect(!zinput_released(&state, 0), "no release on rising frame");
    zinput_begin_frame(&state);
    expect(zinput_down(&state, 0) && !zinput_pressed(&state, 0),
           "held key has no new rising edge");
    zinput_begin_frame(&state);
    expect(zinput_feed_key(&state, 42, false), "feed key up");
    expect(!zinput_down(&state, 0), "digital up");
    expect(zinput_released(&state, 0), "digital falling edge");
    zinput_begin_frame(&state);
    expect(!zinput_released(&state, 0), "falling edge lasts one frame");
    expect(!zinput_feed_key(&state, ZINPUT_MAX_KEYS, true),
           "feed key bounds");

    expect(zinput_bind_axis(&state, 1, 3, 0.2f, 2.0f), "bind analog action");
    expect(zinput_feed_axis(&state, 3, 0.1f), "feed inside deadzone");
    expect(zinput_axis(&state, 1) == 0.0f, "deadzone returns zero");
    expect(zinput_feed_axis(&state, 3, 0.3f), "feed above deadzone");
    expect(fabsf(zinput_axis(&state, 1) - 0.25f) < 1.0e-6f,
           "deadzone rescaling and gain");
    expect(zinput_feed_axis(&state, 3, 2.0f), "feed high axis");
    expect(zinput_axis(&state, 1) == 1.0f, "positive axis clamp");
    expect(zinput_feed_axis(&state, 3, -2.0f), "feed negative axis");
    expect(zinput_axis(&state, 1) == -1.0f, "negative axis clamp");
    expect(!zinput_feed_axis(&state, 3, NAN), "axis NaN rejected");
    expect(zinput_axis(&state, 1) == -1.0f, "rejected axis preserves value");
    expect(!zinput_feed_axis(&state, 3, INFINITY), "axis infinity rejected");
    expect(!zinput_feed_axis(&state, ZINPUT_MAX_AXES, 0.0f),
           "axis id bounds");
    expect(!zinput_bind_axis(&state, 1, 3, NAN, 1.0f),
           "binding NaN deadzone rejected");
    expect(!zinput_bind_axis(&state, 1, 3, 1.1f, 1.0f),
           "binding excessive deadzone rejected");
    expect(!zinput_bind_axis(&state, 1, 3, 0.1f, INFINITY),
           "binding infinite scale rejected");
    expect(zinput_axis(&state, ZINPUT_MAX_ACTIONS) == 0.0f,
           "invalid action axis is zero");
    expect(!zinput_bind_axis(&state, 2, 4, 1.0f, 1.0f),
           "deadzone of 1.0 rejected");
    expect(zinput_axis(&state, 2) == 0.0f,
           "rejected full deadzone leaves action unbound");
    expect(zinput_bind_axis(&state, 2, 4, 0.5f, 0.0f),
           "bind zero scale");
    expect(zinput_feed_axis(&state, 4, FLT_MAX), "feed extreme axis");
    expect(zinput_axis(&state, 2) == 0.0f && !isnan(zinput_axis(&state, 2)),
           "extreme axis with zero scale is zero");
    expect(zinput_feed_axis(&state, 4, -FLT_MAX), "feed negative extreme axis");
    expect(zinput_axis(&state, 2) == 0.0f,
           "negative extreme axis with zero scale is zero");
}

static void test_input_recording(void)
{
    zinput_state original;
    struct zinput_frame frames[4], replay_frames[4];
    zinput_recorder log, replay_log;
    bool downs[4], pressed[4], released[4];
    float axes[4];
    expect(zinput_init(&original), "recording input init");
    expect(zinput_bind_key(&original, 0, 9), "recording key binding");
    expect(zinput_bind_axis(&original, 1, 2, 0.0f, 1.0f),
           "recording axis binding");
    expect(zinput_recorder_init(&log, frames, 4), "recorder init");
    for (uint64_t tick = 1; tick <= 4; tick++) {
        zinput_begin_frame(&original);
        expect(zinput_feed_key(&original, 9, tick == 2 || tick == 3),
               "record digital tick");
        expect(zinput_feed_axis(&original, 2, (float)tick / 4.0f),
               "record analog tick");
        expect(zinput_record_frame(&log, tick, &original), "record frame");
        downs[tick - 1] = zinput_down(&original, 0);
        pressed[tick - 1] = zinput_pressed(&original, 0);
        released[tick - 1] = zinput_released(&original, 0);
        axes[tick - 1] = zinput_axis(&original, 1);
    }
    expect(log.count == 4, "all frames recorded");
    uint64_t checksum = zinput_log_checksum(&log);
    expect(checksum != 0, "nonempty log checksum");

    zinput_state replay;
    expect(zinput_init(&replay), "replay input init");
    expect(zinput_bind_key(&replay, 0, 9), "replay key binding");
    expect(zinput_bind_axis(&replay, 1, 2, 0.0f, 1.0f),
           "replay axis binding");
    expect(zinput_recorder_init(&replay_log, replay_frames, 4),
           "replay recorder init");
    for (uint64_t tick = 1; tick <= 4; tick++) {
        size_t index = (size_t)(tick - 1);
        expect(zinput_replay_tick(&log, tick, &replay), "replay recorded tick");
        expect(zinput_down(&replay, 0) == downs[index], "replay digital down");
        expect(zinput_pressed(&replay, 0) == pressed[index],
               "replay rising edge exactly");
        expect(zinput_released(&replay, 0) == released[index],
               "replay falling edge exactly");
        expect(zinput_axis(&replay, 1) == axes[index], "replay analog exactly");
        expect(zinput_record_frame(&replay_log, tick, &replay),
               "record replayed frame");
    }
    expect(zinput_log_checksum(&replay_log) == checksum,
           "record-replay checksum identical");
    expect(zinput_replay_tick(&log, 2, &replay), "random-access replay tick");
    expect(zinput_pressed(&replay, 0) == pressed[1] &&
           zinput_down(&replay, 0) == downs[1],
           "random-access replay preserves edge history");
    expect(!zinput_replay_tick(&log, 5, &replay), "missing replay tick rejected");

    struct zinput_frame one_frame[1];
    zinput_recorder full;
    expect(!zinput_recorder_init(NULL, one_frame, 1), "null recorder rejected");
    expect(!zinput_recorder_init(&full, NULL, 1), "null event array rejected");
    expect(!zinput_recorder_init(&full, one_frame, 0), "zero capacity rejected");
    expect(zinput_recorder_init(&full, one_frame, 1), "small recorder init");
    expect(zinput_record_frame(&full, 10, &original), "small recorder first tick");
    expect(!zinput_record_frame(&full, 11, &original), "recorder capacity enforced");
    expect(!zinput_record_frame(&full, 10, &original), "full log still rejects tick");
    expect(full.count == 1 && one_frame[0].tick == 10,
           "full recorder overflow keeps the stored frame");
    expect(zinput_log_checksum(NULL) == 0, "null log checksum");

    {
        struct zinput_frame stored[2];
        struct zinput_frame snapshot;
        zinput_recorder open;
        zinput_state mutated;
        expect(zinput_init(&mutated), "duplicate-tick input init");
        expect(zinput_bind_key(&mutated, 0, 9), "duplicate-tick binding");
        expect(zinput_recorder_init(&open, stored, 2), "non-full recorder init");
        expect(zinput_record_frame(&open, 3, &original), "first unique tick");
        snapshot = stored[0];
        expect(zinput_feed_key(&mutated, 9, true), "mutate after record");
        expect(!zinput_record_frame(&open, 3, &mutated),
               "duplicate tick rejected while recorder is not full");
        expect(open.count == 1, "duplicate tick leaves count intact");
        expect(memcmp(&stored[0], &snapshot, sizeof(snapshot)) == 0,
               "duplicate tick leaves stored frame intact");
        expect(zinput_record_frame(&open, 4, &original), "later tick accepted");
        snapshot = stored[1];
        expect(!zinput_record_frame(&open, 4, &mutated),
               "overflow rejects another tick");
        expect(open.count == 2, "overflow leaves count intact");
        expect(memcmp(&stored[1], &snapshot, sizeof(snapshot)) == 0,
               "overflow leaves stored frame intact");
    }
}
