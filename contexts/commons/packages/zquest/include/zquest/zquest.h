/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZQUEST_H
#define ZQUEST_H

#include <stdint.h>

enum {
    ZQUEST_OBJECTIVES = 32, ZQUEST_NODES = 64, ZQUEST_CHOICES = 128,
    ZECON_ACCOUNTS = 16, ZECON_ASSETS = 8, ZECON_ORDERS = 32
};

typedef struct {
    uint32_t event, goal, prerequisites, required_flags;
} zquest_objective;

typedef struct {
    unsigned from, to;
    uint32_t prerequisites, required_flags, forbidden_flags, set_flags, clear_flags;
} zquest_choice;

typedef struct {
    unsigned objectives, nodes, choices;
    zquest_objective objective[ZQUEST_OBJECTIVES];
    zquest_choice choice[ZQUEST_CHOICES];
} zquest_graph;

typedef struct {
    unsigned node;
    uint32_t flags, completed, count[ZQUEST_OBJECTIVES];
} zquest_state;

bool zquest_validate(const zquest_graph *graph);
/* Bit mask of objectives that advanced. */
uint32_t zquest_emit_event(const zquest_graph *graph, zquest_state *state,
                           uint32_t event, uint32_t amount);
bool zquest_choose(const zquest_graph *graph, zquest_state *state, unsigned choice);

typedef struct {
    uint64_t balance[ZECON_ACCOUNTS][ZECON_ASSETS];
    uint64_t reserved[ZECON_ACCOUNTS][ZECON_ASSETS];
    uint64_t debits[ZECON_ASSETS], credits[ZECON_ASSETS];
} zecon_ledger;

typedef struct {
    unsigned account, item, currency;
    uint32_t capacity;
    uint64_t base, step;
} zecon_shop;

typedef enum { ZECON_BUY, ZECON_SELL } zecon_side;

typedef struct {
    unsigned account;
    zecon_side side;
    uint32_t quantity;
    uint64_t price;
} zecon_order;

typedef struct {
    unsigned item, currency, count;
    zecon_order orders[ZECON_ORDERS];
} zecon_book;

bool zecon_transfer(zecon_ledger *ledger, unsigned from, unsigned to,
                    unsigned asset, uint64_t amount);
bool zecon_quote(const zecon_ledger *ledger, const zecon_shop *shop,
                 zecon_side side, uint32_t quantity, uint64_t *total);
bool zecon_trade(zecon_ledger *ledger, const zecon_shop *shop, unsigned customer,
                 zecon_side side, uint32_t quantity);
bool zecon_place(zecon_ledger *ledger, zecon_book *book, zecon_order order);
bool zecon_cancel(zecon_ledger *ledger, zecon_book *book, unsigned index);

/* Open-world gameplay core. All storage is caller-owned; initialize with the
   matching init function or zero bytes. Mutators return false and change
   nothing when they refuse. */
enum {
    ZQST_QUESTS = 128, ZQST_STEPS = 4,
    ZQST_NODES = 64, ZQST_CHOICES = 4, ZQST_END = 0xffff,
    ZQST_ZONES = 32,
    ZQST_ITEMS = 64, ZQST_BAG = 64, ZQST_EQUIP_SLOTS = 5
};

/* Quest DAG */

typedef enum {
    ZQST_LOCKED, ZQST_AVAILABLE, ZQST_ACTIVE, ZQST_COMPLETED, ZQST_FAILED
} zqst_quest_status;

typedef struct {
    uint64_t prerequisites[2]; /* bit q: quest q must be completed */
    uint32_t required[ZQST_STEPS], progress[ZQST_STEPS];
    uint32_t steps;
    zqst_quest_status status;
} zqst_quest;

typedef struct {
    uint32_t count;
    zqst_quest quest[ZQST_QUESTS];
} zqst_quests;

/* New quests start AVAILABLE. Their index is written to id. */
bool zqst_quest_add(zqst_quests *log, const uint32_t *required, uint32_t steps,
                    uint32_t *id);
/* Refuses cycles, duplicates and quests that have already started. */
bool zqst_quest_require(zqst_quests *log, uint32_t quest, uint32_t prerequisite);
bool zqst_quest_start(zqst_quests *log, uint32_t quest);
/* Counts saturate. Filling every step completes the quest and unlocks others. */
bool zqst_quest_progress(zqst_quests *log, uint32_t quest, uint32_t step,
                         uint32_t amount);
bool zqst_quest_fail(zqst_quests *log, uint32_t quest);

/* Branching dialogue */

typedef struct {
    uint64_t required_flags, forbidden_flags, set_flags;
    uint32_t next; /* node index, or ZQST_END */
} zqst_choice;

typedef struct {
    uint32_t text_id, choices;
    zqst_choice choice[ZQST_CHOICES];
} zqst_node;

typedef struct {
    uint32_t count;
    zqst_node node[ZQST_NODES];
} zqst_dialogue;

bool zqst_dialogue_valid(const zqst_dialogue *graph);
/* Bit i is set when choice i of the node is offered under these flags. */
uint32_t zqst_dialogue_visible(const zqst_dialogue *graph, uint32_t node,
                               uint64_t flags);
bool zqst_dialogue_choose(const zqst_dialogue *graph, uint32_t *node,
                          uint64_t *flags, uint32_t choice);

/* Trigger volumes */

typedef enum { ZQST_BOX, ZQST_SPHERE } zqst_shape;
typedef enum { ZQST_ENTER, ZQST_STAY, ZQST_EXIT } zqst_edge;

typedef struct {
    zqst_shape shape;
    uint32_t tag; /* host meaning: door, lane, table, runway */
    float center[3];
    float half[3]; /* box half extents */
    float radius;  /* sphere */
} zqst_zone;

typedef struct {
    uint32_t count;
    zqst_zone zone[ZQST_ZONES];
} zqst_zones;

/* One per tracked entity; bit z records that it was inside zone z. */
typedef struct {
    uint32_t inside;
} zqst_tracker;

typedef struct {
    uint32_t zone, tag;
    zqst_edge edge;
} zqst_event;

bool zqst_zone_add(zqst_zones *zones, const zqst_zone *zone, uint32_t *id);
/* events holds ZQST_ZONES entries. Order follows zone index. */
bool zqst_zones_update(const zqst_zones *zones, zqst_tracker *tracker,
                       const float position[3], zqst_event *events,
                       uint32_t *count);

/* Inventory and equipment */

typedef enum {
    ZQST_HEAD, ZQST_BODY, ZQST_RIGHT_HAND, ZQST_LEFT_HAND, ZQST_VEHICLE_KEY
} zqst_equip_slot;

typedef struct {
    uint32_t id; /* nonzero */
    uint32_t max_stack, weight;
    uint32_t slots; /* bit s: may be equipped in zqst_equip_slot s */
} zqst_item;

typedef struct {
    uint32_t item, count; /* count zero means empty */
} zqst_stack;

typedef struct {
    uint32_t items, bag_size;
    uint64_t weight_limit; /* covers bag and equipped items */
    zqst_item item[ZQST_ITEMS];
    zqst_stack bag[ZQST_BAG];
    uint32_t equipped[ZQST_EQUIP_SLOTS]; /* item id, zero when empty */
} zqst_inventory;

bool zqst_inventory_init(zqst_inventory *inv, uint32_t bag_size,
                         uint64_t weight_limit);
bool zqst_item_define(zqst_inventory *inv, zqst_item item);
uint64_t zqst_inventory_weight(const zqst_inventory *inv);
/* Bag only; equipped items are not counted. */
uint64_t zqst_inventory_count(const zqst_inventory *inv, uint32_t item);
bool zqst_inventory_add(zqst_inventory *inv, uint32_t item, uint32_t count);
bool zqst_inventory_remove(zqst_inventory *inv, uint32_t item, uint32_t count);
/* Moves count units from a bag slot into the first empty slot. */
bool zqst_inventory_split(zqst_inventory *inv, uint32_t from, uint32_t count);
/* Moves as many units as fit onto a stack of the same item. */
bool zqst_inventory_merge(zqst_inventory *inv, uint32_t from, uint32_t to);
/* A previously equipped item returns to the bag, or nothing changes. */
bool zqst_equip(zqst_inventory *inv, uint32_t from, zqst_equip_slot slot);
bool zqst_unequip(zqst_inventory *inv, zqst_equip_slot slot);

/* FNV-1a-64 state fingerprint over a fixed little-endian field order. It
   detects divergence, not tampering. Either argument may be null. */
uint64_t zqst_digest(const zqst_quests *log, const zqst_inventory *inv);

#endif
