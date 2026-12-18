/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZLOGIC_H
#define ZLOGIC_H

#include <stddef.h>
#include <stdint.h>

enum { ZLG_MAX_NETS = 128, ZLG_MAX_GATES = 128 };
enum zlg_val { ZLG_0, ZLG_1, ZLG_X, ZLG_Z };
enum zlg_kind {
    ZLG_NOT, ZLG_AND, ZLG_OR, ZLG_XOR, ZLG_NAND, ZLG_NOR,
    ZLG_MUX2, ZLG_BUF_TRI, ZLG_DFF
};
enum zlg_status {
    ZLG_OK, ZLG_ERR_ARGUMENT, ZLG_ERR_QUEUE, ZLG_ERR_TRACE,
    ZLG_ERR_TIME, ZLG_ERR_EVENT_LIMIT
};

/* MUX2: data0, data1, select. BUF_TRI: data, enable. DFF: data, clock, reset. */
struct zlg_gate {
    enum zlg_kind kind;
    uint16_t a, b, c, out;
    uint64_t delay_ps;
};

struct zlg_trace_entry {
    uint64_t time_ps;
    uint16_t net_id;
    enum zlg_val value;
};

struct zlg_event {
    struct zlg_trace_entry change;
    uint64_t seq;
};

struct zlg_circuit {
    size_t net_count;
    const struct zlg_gate *gates;
    size_t gate_count;
    const struct zlg_trace_entry *inputs;
    size_t input_count;
};

struct zlg_result {
    enum zlg_val nets[ZLG_MAX_NETS];
    size_t trace_count;
    uint64_t events;
};

/* Distinct caller buffers. Initial net state X. Times in picoseconds. */
enum zlg_status zlg_run(const struct zlg_circuit *circuit,
                        struct zlg_event *queue, size_t queue_capacity,
                        struct zlg_trace_entry *trace, size_t trace_capacity,
                        uint64_t max_events, struct zlg_result *result);

#endif
