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
        k->effort >= ZCL_MODEL_EFFORT_LOW && k->effort <= ZCL_MODEL_EFFORT_XHIGH &&
        k->task_class >= ZCL_MODEL_TASK_BUILD && k->task_class <= ZCL_MODEL_TASK_REPRO &&
        k->loc_band >= ZCL_MODEL_LOC_SMALL && k->loc_band <= ZCL_MODEL_LOC_LARGE;
}
static int key_compare(const struct zcl_model_key *a, const struct zcl_model_key *b)
{
    int c = strcmp(a->model_id, b->model_id);
    if (c) return c;
    if (a->effort != b->effort) return a->effort < b->effort ? -1 : 1;
    c = strcmp(a->family, b->family);
    if (c) return c;
    if (a->task_class != b->task_class) return a->task_class < b->task_class ? -1 : 1;
    return (a->loc_band > b->loc_band) - (a->loc_band < b->loc_band);
}
static bool profile_valid(const struct zcl_model_profile *p)
{
    uint64_t outcomes;
    if (!p || !zcl_model_key_valid(&p->key)) return false;
    outcomes = (uint64_t)p->passes + p->fails + p->stalls;
    return p->runs == (outcomes > UINT32_MAX ? UINT32_MAX : outcomes);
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
void zcl_model_table_init(struct zcl_model_table *t)
{
    if (t) memset(t, 0, sizeof(*t));
}
static bool receipt_valid(const struct zcl_model_receipt *r)
{
    return r && zcl_model_key_valid(&r->key) &&
        r->outcome >= ZCL_MODEL_OUTCOME_PASS && r->outcome <= ZCL_MODEL_OUTCOME_STALL &&
        text_valid(r->target_family, 24, true) &&
        (!r->target_family[0] || r->key.task_class == ZCL_MODEL_TASK_AUDIT);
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

bool zcl_model_profile_encode(const struct zcl_model_profile *p, uint8_t *out, size_t capacity, size_t *written)
{
    uint8_t wire[ZCL_MODEL_PROFILE_WIRE_BYTES]={0};
    uint32_t counters[8];
    if (!out || !written || capacity<sizeof(wire) || !profile_valid(p)) return false;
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
bool zcl_model_profile_decode(struct zcl_model_profile *out, const uint8_t *wire, size_t len)
{
    struct zcl_model_profile p={0};
    uint8_t canonical[ZCL_MODEL_PROFILE_WIRE_BYTES];
    size_t written;
    if (!out || !wire || len!=sizeof(canonical) || wire[0]!=1 || wire[92]>1) return false;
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
static void digest_profiles(struct sha3_256_ctx *ctx, const struct zcl_model_table *t)
{
    size_t order[ZCL_MODEL_MAX_PROFILES];
    uint8_t wire[ZCL_MODEL_PROFILE_WIRE_BYTES];
    for (size_t i=0;i<t->profile_count;++i) {
        size_t j=i;
        while (j && key_compare(&t->profiles[i].key,&t->profiles[order[j-1]].key)<0) { order[j]=order[j-1]; --j; }
        order[j]=i;
    }
    for (size_t i=0;i<t->profile_count;++i) {
        size_t written=0;
        bool encoded=zcl_model_profile_encode(&t->profiles[order[i]],wire,sizeof(wire),&written);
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
bool zcl_model_table_digest(const struct zcl_model_table *t, uint8_t out[32])
{
    struct sha3_256_ctx ctx;
    uint8_t counts[8];
    static const uint8_t domain[]="z23.model.capability.v1";
    if (!out || !table_valid(t)) return false;
    zcl_write_u32_le(counts,(uint32_t)t->profile_count); zcl_write_u32_le(counts+4,(uint32_t)t->pair_count);
    sha3_256_init(&ctx); sha3_256_write(&ctx,domain,sizeof(domain)); sha3_256_write(&ctx,counts,sizeof(counts));
    digest_profiles(&ctx,t); digest_pairs(&ctx,t); sha3_256_finalize(&ctx,out);
    return true;
}
