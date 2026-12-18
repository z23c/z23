/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Deterministic integer routing and canonical empirical evidence. */
#include "session/model_capability.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include <limits.h>
#include <string.h>

static bool text_valid(const char *s, size_t n, bool empty)
{
    if (!s || (!empty && !s[0])) return false;
    for (size_t i=0; i<n; ++i) {
        unsigned char c=(unsigned char)s[i];
        if (!c) return true;
        if (c<32 || c>126) return false;
    }
    return false;
}
static bool policy_valid(const struct zcl_model_router_policy *p)
{
    return p && p->stall_quarantine_min_runs > 0 && p->stall_quarantine_pct > 0 &&
        p->stall_quarantine_pct <= 100 && p->max_fp_pct <= 100;
}
bool zcl_model_key_valid(const struct zcl_model_key *k)
{
    return k && text_valid(k->family, sizeof(k->family), false) &&
        text_valid(k->model_id, sizeof(k->model_id), false) &&
        text_valid(k->adapter_id, sizeof(k->adapter_id), true) &&
        k->effort >= ZCL_MODEL_EFFORT_LOW && k->effort <= ZCL_MODEL_EFFORT_XHIGH &&
        k->task_class >= ZCL_MODEL_TASK_BUILD && k->task_class <= ZCL_MODEL_TASK_REPRO &&
        k->loc_band >= ZCL_MODEL_LOC_SMALL && k->loc_band <= ZCL_MODEL_LOC_LARGE;
}
enum zcl_model_loc_band zcl_model_context_band_from_lines(uint64_t lines)
{
    if (lines <= 500u) return ZCL_MODEL_LOC_SMALL;
    if (lines <= 4000u) return ZCL_MODEL_LOC_MEDIUM;
    return ZCL_MODEL_LOC_LARGE;
}
static int key_compare(const struct zcl_model_key *a, const struct zcl_model_key *b)
{
    int c = strcmp(a->model_id, b->model_id);
    if (c) return c;
    if (a->effort != b->effort) return a->effort < b->effort ? -1 : 1;
    c = strcmp(a->family, b->family);
    if (c) return c;
    if (a->task_class != b->task_class) return a->task_class < b->task_class ? -1 : 1;
    if (a->loc_band != b->loc_band) return a->loc_band < b->loc_band ? -1 : 1;
    return strcmp(a->adapter_id, b->adapter_id);
}
static bool profile_valid(const struct zcl_model_profile *p)
{
    uint64_t outcomes;
    if (!p || !zcl_model_key_valid(&p->key)) return false;
    outcomes = (uint64_t)p->passes + p->fails + p->stalls;
    if (p->runs != (outcomes > UINT32_MAX ? UINT32_MAX : outcomes)) return false;
    if (p->accepted_total > p->passes || p->priced_runs > p->runs) return false;
    return p->priced_runs > 0 || p->cost_micro_usd_total == 0;
}
static bool pair_valid(const struct zcl_model_pair_stat *p)
{
    return text_valid(p->author_family, 24, false) && text_valid(p->auditor_family, 24, false);
}
static bool profiles_valid(const struct zcl_model_table *t)
{
    for (size_t i=0; i<t->profile_count; ++i) {
        if (!profile_valid(&t->profiles[i])) return false;
        for (size_t j=0; j<i; ++j)
            if (!key_compare(&t->profiles[i].key, &t->profiles[j].key)) return false;
    }
    return true;
}
static bool pairs_valid(const struct zcl_model_table *t)
{
    for (size_t i=0; i<t->pair_count; ++i) {
        if (!pair_valid(&t->pairs[i])) return false;
        for (size_t j=0; j<i; ++j)
            if (!strcmp(t->pairs[i].author_family,t->pairs[j].author_family) &&
                !strcmp(t->pairs[i].auditor_family,t->pairs[j].auditor_family)) return false;
    }
    return true;
}
static bool table_valid(const struct zcl_model_table *t)
{
    if (!t || t->profile_count > ZCL_MODEL_MAX_PROFILES || t->pair_count > ZCL_MODEL_MAX_PAIRS) return false;
    return profiles_valid(t) && pairs_valid(t);
}
static uint32_t sat_add(uint32_t a, uint32_t b)
{
    return UINT32_MAX-a < b ? UINT32_MAX : a+b;
}
static uint64_t sat_add_u64(uint64_t a, uint64_t b)
{
    return UINT64_MAX-a < b ? UINT64_MAX : a+b;
}
void zcl_model_table_init(struct zcl_model_table *t)
{
    if (t) memset(t, 0, sizeof(*t));
}
static bool receipt_valid(const struct zcl_model_receipt *r)
{
    if (!r || !zcl_model_key_valid(&r->key)) return false;
    if (r->outcome < ZCL_MODEL_OUTCOME_PASS || r->outcome > ZCL_MODEL_OUTCOME_STALL) return false;
    if (!text_valid(r->target_family, 24, true)) return false;
    if (r->target_family[0] && r->key.task_class != ZCL_MODEL_TASK_AUDIT) return false;
    if (r->accepted_work && r->outcome != ZCL_MODEL_OUTCOME_PASS) return false;
    return r->cost_known || r->cost_micro_usd == 0;
}
static size_t profile_find(const struct zcl_model_table *t, const struct zcl_model_key *k)
{
    for (size_t i=0; i<t->profile_count; ++i)
        if (!key_compare(&t->profiles[i].key,k)) return i;
    return t->profile_count;
}
static size_t pair_find(const struct zcl_model_table *t, const char *author, const char *auditor)
{
    for (size_t i=0; i<t->pair_count; ++i)
        if (!strcmp(t->pairs[i].author_family,author) && !strcmp(t->pairs[i].auditor_family,auditor)) return i;
    return t->pair_count;
}
static void update_profile(struct zcl_model_profile *p, const struct zcl_model_router_policy *pol, const struct zcl_model_receipt *r)
{
    bool first = p->passes == 0 && p->fails == 0;
    p->runs=sat_add(p->runs,1);
    if (r->outcome == ZCL_MODEL_OUTCOME_PASS) p->passes=sat_add(p->passes,1);
    if (r->outcome == ZCL_MODEL_OUTCOME_FAIL) p->fails=sat_add(p->fails,1);
    if (r->outcome == ZCL_MODEL_OUTCOME_STALL) p->stalls=sat_add(p->stalls,1);
    else p->ewma_ms=first ? r->elapsed_ms : (uint32_t)(((uint64_t)p->ewma_ms*3+r->elapsed_ms)/4);
    p->tp_total=sat_add(p->tp_total,r->tp_findings);
    p->fp_total=sat_add(p->fp_total,r->fp_findings);
    p->escaped_total=sat_add(p->escaped_total,r->escaped_defects);
    if (r->accepted_work) p->accepted_total=sat_add(p->accepted_total,1);
    if (r->cost_known) {
        p->priced_runs=sat_add(p->priced_runs,1);
        p->cost_micro_usd_total=sat_add_u64(p->cost_micro_usd_total,r->cost_micro_usd);
    }
    if (p->probe_credits) --p->probe_credits;
    if (!p->probe_credits && p->stalls > 0 && p->stalls >= pol->stall_quarantine_min_runs &&
        (uint64_t)p->stalls*100 >= (uint64_t)p->runs*pol->stall_quarantine_pct) p->quarantined=true;
}
static bool record_capacity(const struct zcl_model_table *t, size_t pi, size_t qi, bool paired)
{
    if (pi==t->profile_count && pi==ZCL_MODEL_MAX_PROFILES) return false;
    return !paired || qi!=t->pair_count || qi!=ZCL_MODEL_MAX_PAIRS;
}
bool zcl_model_table_record(struct zcl_model_table *t, const struct zcl_model_router_policy *pol, const struct zcl_model_receipt *r)
{
    size_t pi, qi;
    if (!policy_valid(pol) || !receipt_valid(r) || !table_valid(t)) return false;
    pi=profile_find(t,&r->key);
    qi=r->target_family[0] ? pair_find(t,r->target_family,r->key.family) : t->pair_count;
    if (!record_capacity(t,pi,qi,r->target_family[0]!=0)) return false;
    if (pi==t->profile_count) {
        memset(&t->profiles[pi],0,sizeof(t->profiles[pi]));
        t->profiles[pi].key=r->key;
        ++t->profile_count;
    }
    update_profile(&t->profiles[pi],pol,r);
    if (!r->target_family[0]) return true;
    if (qi==t->pair_count) {
        memset(&t->pairs[qi],0,sizeof(t->pairs[qi]));
        memcpy(t->pairs[qi].author_family,r->target_family,24);
        memcpy(t->pairs[qi].auditor_family,r->key.family,24);
        ++t->pair_count;
    }
    t->pairs[qi].audits=sat_add(t->pairs[qi].audits,1);
    t->pairs[qi].catches=sat_add(t->pairs[qi].catches,r->tp_findings);
    t->pairs[qi].escapes=sat_add(t->pairs[qi].escapes,r->escaped_defects);
    return true;
}
bool zcl_model_table_clear_quarantine(struct zcl_model_table *t, const struct zcl_model_key *k, uint8_t credits)
{
    size_t i;
    if (!table_valid(t) || !zcl_model_key_valid(k) || !credits) return false;
    i=profile_find(t,k);
    if (i==t->profile_count || !t->profiles[i].quarantined) return false;
    t->profiles[i].quarantined=false;
    t->profiles[i].probe_credits=credits;
    return true;
}
int32_t zcl_model_profile_score(const struct zcl_model_profile *p, const struct zcl_model_router_policy *pol)
{
    uint64_t findings;
    int64_t score;
    if (!policy_valid(pol) || !profile_valid(p) || p->quarantined) return INT32_MIN;
    findings=(uint64_t)p->tp_total+p->fp_total;
    if (findings && (uint64_t)p->fp_total*100 > findings*pol->max_fp_pct) return INT32_MIN;
    if (!p->runs) return 0;
    /* Per-mille pass/stall terms, bounded latency; defect penalties dominate speed. */
    score=(int64_t)((uint64_t)p->passes*1000/p->runs)-(int64_t)((uint64_t)p->stalls*1500/p->runs);
    score-=(int64_t)p->escaped_total*100;
    score+=(int64_t)p->tp_total*100/p->runs;
    if (findings) score-=(int64_t)((uint64_t)p->fp_total*500/findings);
    score-=p->ewma_ms/1000 > 100 ? 100 : p->ewma_ms/1000;
    if (score>=INT32_MAX) return INT32_MAX;
    return score <= INT32_MIN ? INT32_MIN+1 : (int32_t)score;
}
bool zcl_model_profile_cost_qualified(const struct zcl_model_profile *p, const struct zcl_model_router_policy *pol)
{
    if (zcl_model_profile_score(p, pol) == INT32_MIN) return false;
    return p->runs > 0 && p->runs >= pol->explore_min_runs &&
        p->priced_runs == p->runs && p->cost_micro_usd_total > 0 &&
        p->accepted_total >= 1;
}
uint64_t zcl_model_profile_milli_accepted_per_usd(const struct zcl_model_profile *p)
{
    if (!profile_valid(p) || p->runs == 0 || p->priced_runs != p->runs ||
        p->cost_micro_usd_total == 0 || p->accepted_total == 0)
        return 0;
    /* UINT32_MAX * 10^9 = 4.294967295e18 < UINT64_MAX (1.8446744e19), so no overflow. */
    return ((uint64_t)p->accepted_total * UINT64_C(1000000000)) / p->cost_micro_usd_total;
}
static bool eligible(const struct zcl_model_profile *p, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude)
{
    return p->key.task_class==task && p->key.loc_band==loc &&
        (task!=ZCL_MODEL_TASK_AUDIT || !pol->require_cross_family_audit ||
         !exclude || !exclude[0] || strcmp(exclude,p->key.family)) &&
        zcl_model_profile_score(p,pol)!=INT32_MIN;
}
static int64_t route_score(const struct zcl_model_table *t, const struct zcl_model_profile *p, const struct zcl_model_router_policy *pol, const char *author)
{
    int64_t score=zcl_model_profile_score(p,pol);
    if (p->key.task_class==ZCL_MODEL_TASK_AUDIT && author && author[0]) {
        size_t i=pair_find(t,author,p->key.family);
        if (i<t->pair_count && t->pairs[i].audits) {
            const struct zcl_model_pair_stat *q=&t->pairs[i];
            score+=(int64_t)((uint64_t)q->catches*100/q->audits);
            score-=(int64_t)((uint64_t)q->escapes*100/q->audits);
        }
    }
    return score;
}
static bool should_explore(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude, uint64_t seq)
{
    bool proven=false, unproven=false;
    for (size_t i=0;i<t->profile_count;++i) {
        if (!eligible(&t->profiles[i],pol,task,loc,exclude)) continue;
        if (t->profiles[i].runs>=pol->explore_min_runs) proven=true;
        else unproven=true;
    }
    return unproven && (seq%4==0 || !proven);
}
static bool candidate_better(const struct zcl_model_profile *p, const struct zcl_model_profile *best, int64_t score, int64_t best_score, bool exploring)
{
    if (!best) return true;
    if (exploring && p->runs!=best->runs) return p->runs<best->runs;
    if (!exploring && score!=best_score) return score>best_score;
    return key_compare(&p->key,&best->key)<0;
}
static const struct zcl_model_profile *choose_profile(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude, bool exploring)
{
    const struct zcl_model_profile *best=NULL;
    int64_t best_score=INT64_MIN;
    for (size_t i=0;i<t->profile_count;++i) {
        const struct zcl_model_profile *p=&t->profiles[i];
        int64_t score;
        if (!eligible(p,pol,task,loc,exclude)) continue;
        if (exploring && p->runs>=pol->explore_min_runs) continue;
        score=route_score(t,p,pol,exclude);
        if (candidate_better(p,best,score,best_score,exploring)) {
            best=p;
            best_score=score;
        }
    }
    return best;
}
static const struct zcl_model_profile *choose_probe(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude)
{
    const struct zcl_model_profile *best=NULL;
    /* Recovery credits precede normal scoring and are consumed by receipts only. */
    for (size_t i=0;i<t->profile_count;++i) {
        const struct zcl_model_profile *p=&t->profiles[i];
        if (!p->probe_credits || !eligible(p,pol,task,loc,exclude)) continue;
        if (candidate_better(p,best,0,0,true)) best=p;
    }
    return best;
}
static bool route_request_valid(const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude)
{
    if (task<ZCL_MODEL_TASK_BUILD || task>ZCL_MODEL_TASK_REPRO || loc<ZCL_MODEL_LOC_SMALL || loc>ZCL_MODEL_LOC_LARGE) return false;
    if (exclude && !text_valid(exclude,24,true)) return false;
    return task!=ZCL_MODEL_TASK_AUDIT || !pol->require_cross_family_audit ||
        (exclude && exclude[0]);
}
bool zcl_model_route_select(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude, uint64_t seq, struct zcl_model_key *out, bool *explore)
{
    const struct zcl_model_profile *best;
    bool exploring;
    if (!out || !explore || !table_valid(t) || !policy_valid(pol)) return false;
    if (!route_request_valid(pol,task,loc,exclude)) return false;
    best=choose_probe(t,pol,task,loc,exclude);
    exploring=best!=NULL;
    if (!best) {
        exploring=should_explore(t,pol,task,loc,exclude,seq);
        best=choose_profile(t,pol,task,loc,exclude,exploring);
    }
    if (!best) return false;
    *out=best->key;
    *explore=exploring;
    return true;
}
static bool should_explore_v2(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude, uint64_t seq)
{
    bool proven=false, unproven=false;
    for (size_t i=0; i<t->profile_count; ++i) {
        const struct zcl_model_profile *p=&t->profiles[i];
        if (!eligible(p,pol,task,loc,exclude)) continue;
        if (zcl_model_profile_cost_qualified(p,pol)) proven=true;
        else if (p->runs < pol->explore_min_runs) unproven=true;
    }
    return unproven && (seq%4==0 || !proven);
}
static bool candidate_better_v2(const struct zcl_model_profile *p, const struct zcl_model_profile *best, uint64_t milli, uint64_t best_milli, int64_t score, int64_t best_score)
{
    if (!best) return true;
    if (milli != best_milli) return milli > best_milli;
    if (score != best_score) return score > best_score;
    return key_compare(&p->key, &best->key) < 0;
}
static const struct zcl_model_profile *choose_profile_v2(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude)
{
    const struct zcl_model_profile *best=NULL;
    uint64_t best_milli=0;
    int64_t best_score=INT64_MIN;
    for (size_t i=0; i<t->profile_count; ++i) {
        const struct zcl_model_profile *p=&t->profiles[i];
        uint64_t milli;
        int64_t score;
        if (!eligible(p,pol,task,loc,exclude) || !zcl_model_profile_cost_qualified(p,pol)) continue;
        milli=zcl_model_profile_milli_accepted_per_usd(p);
        score=route_score(t,p,pol,exclude);
        if (candidate_better_v2(p,best,milli,best_milli,score,best_score)) {
            best=p;
            best_milli=milli;
            best_score=score;
        }
    }
    return best;
}
bool zcl_model_route_select_v2(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude, uint64_t seq, struct zcl_model_key *out, bool *explore)
{
    const struct zcl_model_profile *best;
    bool exploring;
    if (!out || !explore || !table_valid(t) || !policy_valid(pol)) return false;
    if (!route_request_valid(pol,task,loc,exclude)) return false;
    best=choose_probe(t,pol,task,loc,exclude);
    exploring=best!=NULL;
    if (!best) {
        exploring=should_explore_v2(t,pol,task,loc,exclude,seq);
        best=exploring ? choose_profile(t,pol,task,loc,exclude,true)
                       : choose_profile_v2(t,pol,task,loc,exclude);
    }
    if (!best) return false;
    *out=best->key;
    *explore=exploring;
    return true;
}

static bool profile_has_v2_fields(const struct zcl_model_profile *p)
{
    return p->key.adapter_id[0] != '\0' || p->accepted_total != 0 ||
        p->priced_runs != 0 || p->cost_micro_usd_total != 0;
}
static bool table_has_v2_fields(const struct zcl_model_table *t)
{
    const size_t n = t->profile_count < ZCL_MODEL_MAX_PROFILES
        ? t->profile_count : ZCL_MODEL_MAX_PROFILES;
    for (size_t i=0; i<n; ++i)
        if (profile_has_v2_fields(&t->profiles[i])) return true;
    return false;
}
bool zcl_model_profile_encode(const struct zcl_model_profile *p, uint8_t *out, size_t capacity, size_t *written)
{
    uint8_t wire[ZCL_MODEL_PROFILE_WIRE_BYTES]={0};
    uint32_t counters[8];
    if (!out || !written || capacity<sizeof(wire) || !profile_valid(p) || profile_has_v2_fields(p)) return false;
    wire[0]=1;
    memcpy(wire+1,p->key.family,strlen(p->key.family));
    memcpy(wire+25,p->key.model_id,strlen(p->key.model_id));
    wire[57]=(uint8_t)p->key.effort;
    wire[58]=(uint8_t)p->key.task_class;
    wire[59]=(uint8_t)p->key.loc_band;
    counters[0]=p->runs; counters[1]=p->passes; counters[2]=p->fails; counters[3]=p->stalls;
    counters[4]=p->tp_total; counters[5]=p->fp_total; counters[6]=p->escaped_total; counters[7]=p->ewma_ms;
    for (size_t i=0;i<8;++i) zcl_write_u32_le(wire+60+4*i,counters[i]);
    wire[92]=p->quarantined ? 1 : 0;
    wire[93]=p->probe_credits;
    memcpy(out,wire,sizeof(wire));
    *written=sizeof(wire);
    return true;
}
bool zcl_model_profile_v2_encode(const struct zcl_model_profile *p, uint8_t *out, size_t capacity, size_t *written)
{
    uint8_t wire[ZCL_MODEL_PROFILE_V2_WIRE_BYTES]={0};
    uint32_t counters[10];
    if (!out || !written || capacity<sizeof(wire) || !profile_valid(p)) return false;
    wire[0]=2;
    memcpy(wire+1,p->key.family,strlen(p->key.family));
    memcpy(wire+25,p->key.model_id,strlen(p->key.model_id));
    memcpy(wire+57,p->key.adapter_id,strlen(p->key.adapter_id));
    wire[81]=(uint8_t)p->key.effort;
    wire[82]=(uint8_t)p->key.task_class;
    wire[83]=(uint8_t)p->key.loc_band;
    counters[0]=p->runs; counters[1]=p->passes; counters[2]=p->fails; counters[3]=p->stalls;
    counters[4]=p->tp_total; counters[5]=p->fp_total; counters[6]=p->escaped_total; counters[7]=p->ewma_ms;
    counters[8]=p->accepted_total; counters[9]=p->priced_runs;
    for (size_t i=0;i<10;++i) zcl_write_u32_le(wire+84+4*i,counters[i]);
    zcl_write_u64_le(wire+124,p->cost_micro_usd_total);
    wire[132]=p->quarantined ? 1 : 0;
    wire[133]=p->probe_credits;
    memcpy(out,wire,sizeof(wire));
    *written=sizeof(wire);
    return true;
}
bool zcl_model_profile_v2_decode(struct zcl_model_profile *out, const uint8_t *wire, size_t len)
{
    struct zcl_model_profile p={0};
    uint8_t canonical[ZCL_MODEL_PROFILE_V2_WIRE_BYTES];
    size_t written=0;
    if (!out || !wire || len!=sizeof(canonical) || wire[0]!=2 || wire[132]>1) return false;
    memcpy(p.key.family,wire+1,24); memcpy(p.key.model_id,wire+25,32);
    memcpy(p.key.adapter_id,wire+57,24);
    p.key.effort=(enum zcl_model_effort)wire[81];
    p.key.task_class=(enum zcl_model_task_class)wire[82];
    p.key.loc_band=(enum zcl_model_loc_band)wire[83];
    p.runs=zcl_read_u32_le(wire+84); p.passes=zcl_read_u32_le(wire+88);
    p.fails=zcl_read_u32_le(wire+92); p.stalls=zcl_read_u32_le(wire+96);
    p.tp_total=zcl_read_u32_le(wire+100); p.fp_total=zcl_read_u32_le(wire+104);
    p.escaped_total=zcl_read_u32_le(wire+108); p.ewma_ms=zcl_read_u32_le(wire+112);
    p.accepted_total=zcl_read_u32_le(wire+116); p.priced_runs=zcl_read_u32_le(wire+120);
    p.cost_micro_usd_total=zcl_read_u64_le(wire+124);
    p.quarantined=wire[132]!=0; p.probe_credits=wire[133];
    if (!zcl_model_profile_v2_encode(&p,canonical,sizeof(canonical),&written) || memcmp(canonical,wire,len)) return false;
    *out=p;
    return true;
}
bool zcl_model_profile_decode(struct zcl_model_profile *out, const uint8_t *wire, size_t len)
{
    struct zcl_model_profile p={0};
    uint8_t canonical[ZCL_MODEL_PROFILE_WIRE_BYTES];
    size_t written=0;
    if (!out || !wire) return false;
    if (len==ZCL_MODEL_PROFILE_V2_WIRE_BYTES && wire[0]==2)
        return zcl_model_profile_v2_decode(out,wire,len);
    if (len!=sizeof(canonical) || wire[0]!=1 || wire[92]>1) return false;
    memcpy(p.key.family,wire+1,24); memcpy(p.key.model_id,wire+25,32);
    p.key.effort=(enum zcl_model_effort)wire[57]; p.key.task_class=(enum zcl_model_task_class)wire[58]; p.key.loc_band=(enum zcl_model_loc_band)wire[59];
    p.runs=zcl_read_u32_le(wire+60); p.passes=zcl_read_u32_le(wire+64);
    p.fails=zcl_read_u32_le(wire+68); p.stalls=zcl_read_u32_le(wire+72);
    p.tp_total=zcl_read_u32_le(wire+76); p.fp_total=zcl_read_u32_le(wire+80);
    p.escaped_total=zcl_read_u32_le(wire+84); p.ewma_ms=zcl_read_u32_le(wire+88);
    p.quarantined=wire[92]!=0; p.probe_credits=wire[93];
    if (!zcl_model_profile_encode(&p,canonical,sizeof(canonical),&written) || memcmp(canonical,wire,len)) return false;
    *out=p;
    return true;
}
static int pair_compare(const struct zcl_model_pair_stat *a, const struct zcl_model_pair_stat *b)
{
    int c=strcmp(a->author_family,b->author_family);
    return c ? c : strcmp(a->auditor_family,b->auditor_family);
}
static void digest_profiles(struct sha3_256_ctx *ctx, const struct zcl_model_table *t, bool v2)
{
    size_t order[ZCL_MODEL_MAX_PROFILES];
    uint8_t wire[ZCL_MODEL_PROFILE_V2_WIRE_BYTES];
    for (size_t i=0;i<t->profile_count;++i) {
        size_t j=i;
        while (j && key_compare(&t->profiles[i].key,&t->profiles[order[j-1]].key)<0) { order[j]=order[j-1]; --j; }
        order[j]=i;
    }
    for (size_t i=0;i<t->profile_count;++i) {
        size_t written=0;
        bool encoded=v2
            ? zcl_model_profile_v2_encode(&t->profiles[order[i]],wire,sizeof(wire),&written)
            : zcl_model_profile_encode(&t->profiles[order[i]],wire,sizeof(wire),&written);
        if (encoded) sha3_256_write(ctx,wire,written);
    }
}
static void digest_pairs(struct sha3_256_ctx *ctx, const struct zcl_model_table *t)
{
    size_t order[ZCL_MODEL_MAX_PAIRS];
    for (size_t i=0;i<t->pair_count;++i) {
        size_t j=i;
        while (j && pair_compare(&t->pairs[i],&t->pairs[order[j-1]])<0) { order[j]=order[j-1]; --j; }
        order[j]=i;
    }
    for (size_t i=0;i<t->pair_count;++i) {
        const struct zcl_model_pair_stat *p=&t->pairs[order[i]];
        uint8_t wire[60]={0};
        memcpy(wire,p->author_family,strlen(p->author_family));
        memcpy(wire+24,p->auditor_family,strlen(p->auditor_family));
        zcl_write_u32_le(wire+48,p->audits); zcl_write_u32_le(wire+52,p->catches); zcl_write_u32_le(wire+56,p->escapes);
        sha3_256_write(ctx,wire,sizeof(wire));
    }
}
static bool table_digest_impl(const struct zcl_model_table *t, bool v2, uint8_t out[32])
{
    struct sha3_256_ctx ctx;
    uint8_t counts[8];
    static const uint8_t domain_v1[]="z23.model.capability.v1";
    static const uint8_t domain_v2[]="z23.model.capability.v2";
    if (!out || !table_valid(t)) return false;
    zcl_write_u32_le(counts,(uint32_t)t->profile_count); zcl_write_u32_le(counts+4,(uint32_t)t->pair_count);
    sha3_256_init(&ctx);
    if (v2) sha3_256_write(&ctx,domain_v2,sizeof(domain_v2));
    else sha3_256_write(&ctx,domain_v1,sizeof(domain_v1));
    sha3_256_write(&ctx,counts,sizeof(counts));
    digest_profiles(&ctx,t,v2); digest_pairs(&ctx,t); sha3_256_finalize(&ctx,out);
    return true;
}
bool zcl_model_table_digest(const struct zcl_model_table *t, uint8_t out[32])
{
    if (!out || !table_valid(t)) return false;
    return table_digest_impl(t, table_has_v2_fields(t), out);
}
bool zcl_model_table_digest_v2(const struct zcl_model_table *t, uint8_t out[32])
{
    return table_digest_impl(t, true, out);
}
static bool policy_v2_valid(const struct zcl_model_policy_v2 *policy)
{
    return policy && zcl_model_key_valid(&policy->selected_key) &&
        policy_valid(&policy->router_policy) &&
        policy->context_band >= ZCL_MODEL_LOC_SMALL &&
        policy->context_band <= ZCL_MODEL_LOC_LARGE;
}
bool zcl_model_policy_v2_encode(const struct zcl_model_policy_v2 *policy, uint8_t *out, size_t capacity, size_t *written)
{
    uint8_t wire[ZCL_MODEL_POLICY_V2_WIRE_BYTES]={0};
    if (!out || !written || capacity<sizeof(wire) || !policy_v2_valid(policy)) return false;
    wire[0]=2;
    memcpy(wire+1,policy->selected_key.family,strlen(policy->selected_key.family));
    memcpy(wire+25,policy->selected_key.model_id,strlen(policy->selected_key.model_id));
    memcpy(wire+57,policy->selected_key.adapter_id,strlen(policy->selected_key.adapter_id));
    wire[81]=(uint8_t)policy->selected_key.effort;
    wire[82]=(uint8_t)policy->selected_key.task_class;
    wire[83]=(uint8_t)policy->selected_key.loc_band;
    zcl_write_u32_le(wire+84,policy->router_policy.stall_quarantine_min_runs);
    zcl_write_u32_le(wire+88,policy->router_policy.stall_quarantine_pct);
    zcl_write_u32_le(wire+92,policy->router_policy.explore_min_runs);
    zcl_write_u32_le(wire+96,policy->router_policy.max_fp_pct);
    wire[100]=policy->router_policy.require_cross_family_audit ? 1 : 0;
    wire[101]=policy->explore ? 1 : 0;
    wire[102]=(uint8_t)policy->context_band;
    zcl_write_u64_le(wire+104,policy->max_cost_micro_usd);
    memcpy(wire+112,policy->table_digest,32);
    memcpy(out,wire,sizeof(wire));
    *written=sizeof(wire);
    return true;
}
bool zcl_model_policy_v2_decode(struct zcl_model_policy_v2 *out, const uint8_t *wire, size_t len)
{
    struct zcl_model_policy_v2 p={0};
    uint8_t canonical[ZCL_MODEL_POLICY_V2_WIRE_BYTES];
    size_t written=0;
    if (!out || !wire || len!=sizeof(canonical) || wire[0]!=2 || wire[100]>1 || wire[101]>1) return false;
    memcpy(p.selected_key.family,wire+1,24);
    memcpy(p.selected_key.model_id,wire+25,32);
    memcpy(p.selected_key.adapter_id,wire+57,24);
    p.selected_key.effort=(enum zcl_model_effort)wire[81];
    p.selected_key.task_class=(enum zcl_model_task_class)wire[82];
    p.selected_key.loc_band=(enum zcl_model_loc_band)wire[83];
    p.router_policy.stall_quarantine_min_runs=zcl_read_u32_le(wire+84);
    p.router_policy.stall_quarantine_pct=zcl_read_u32_le(wire+88);
    p.router_policy.explore_min_runs=zcl_read_u32_le(wire+92);
    p.router_policy.max_fp_pct=zcl_read_u32_le(wire+96);
    p.router_policy.require_cross_family_audit=wire[100]!=0;
    p.explore=wire[101]!=0;
    p.context_band=(enum zcl_model_loc_band)wire[102];
    p.max_cost_micro_usd=zcl_read_u64_le(wire+104);
    memcpy(p.table_digest,wire+112,32);
    if (!zcl_model_policy_v2_encode(&p,canonical,sizeof(canonical),&written) || memcmp(canonical,wire,len)) return false;
    *out=p;
    return true;
}
bool zcl_model_policy_v2_root(const struct zcl_model_policy_v2 *policy, uint8_t out[32])
{
    struct sha3_256_ctx ctx;
    uint8_t wire[ZCL_MODEL_POLICY_V2_WIRE_BYTES];
    size_t written=0;
    static const uint8_t domain[]="z23.model.policy.v2";
    if (!out || !zcl_model_policy_v2_encode(policy,wire,sizeof(wire),&written)) return false;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx,domain,sizeof(domain));
    sha3_256_write(&ctx,wire,written);
    sha3_256_finalize(&ctx,out);
    return true;
}
