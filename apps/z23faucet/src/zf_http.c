/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zf.h"

#include <stdarg.h>
#include <string.h>

enum { ZF_HTTP_HEADER_CAP = 8192, ZF_HTTP_BODY_CAP = 1024, ZF_HTTP_READ_MS = 4000 };

int64_t zf_service_now(const struct zf_service *service)
{
    int64_t wall = zf_wall_now(), ms = zf_monotonic_ms();
    if (ms < service->monotonic_start) return wall;
    int64_t elapsed = (ms - service->monotonic_start) / 1000;
    if (elapsed > INT64_MAX - service->time_start) return INT64_MAX;
    int64_t monotonic_wall = service->time_start + elapsed;
    return wall > monotonic_wall ? wall : monotonic_wall;
}

bool zf_service_running(void *context)
{
    struct zf_service *service = context;
    if (service->expiry.destroyed) return false;
    int64_t now = zf_service_now(service);
    if (zf_expiry_expired(&service->expiry, now)) {
        bool saved = zf_expiry_self_destruct(&service->expiry, now, service->rpc.auth,
                                             sizeof(service->rpc.auth));
        if (!saved) service->state_error = true;
        fputs(saved ? "Faucet expired. Credentials cleared and tombstone saved.\n" :
                      "Faucet expired. Credentials cleared, but the tombstone could not be saved.\n", stderr);
        return false;
    }
    return !service->stop || !*service->stop;
}

static const char zf_page_style[] =
    "<!doctype html><html lang=en><meta charset=utf-8>"
    "<meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>Z23 Public Testnet Faucet</title><style>"
    ":root{color-scheme:dark;font:16px system-ui,sans-serif;background:#10151d;color:#edf2f7}"
    "*{box-sizing:border-box}body{margin:0}main{max-width:48rem;margin:0 auto;padding:3rem 1.25rem}"
    "header{display:flex;gap:1rem;align-items:center;justify-content:space-between;flex-wrap:wrap}"
    "h1{font-size:clamp(1.65rem,5vw,2.45rem);margin:.25rem 0;letter-spacing:-.04em}"
    "h2{font-size:1.15rem;margin-top:0}section{border:1px solid #304052;border-radius:.8rem;"
    "background:#19212d;padding:1.25rem;margin:1.1rem 0}"
    ".badge{padding:.35rem .75rem;border-radius:2rem;background:#374251;color:#fff;font-size:.85rem}"
    ".live{background:#17483b;color:#a6f4d6}.muted,dt{color:#b1c0d1}"
    "#countdown{font:600 clamp(1.1rem,4vw,1.65rem) ui-monospace,monospace;color:#9feacc}"
    "dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(7rem,1fr));gap:.85rem;margin:1rem 0 0}"
    "dd{margin:.25rem 0;font-variant-numeric:tabular-nums}label{display:block;margin-bottom:.5rem}"
    "input,button{padding:.7rem .85rem;border:1px solid #516779;border-radius:.45rem;font:inherit}"
    "input{width:100%;background:#121923;color:#fff}button{background:#9feacc;color:#12241e;"
    "font-weight:650;cursor:pointer;margin-top:.65rem}button:disabled{opacity:.55;cursor:wait}"
    ":focus-visible{outline:2px solid #f4cf80;outline-offset:3px}"
    "#message{min-height:1.5em;margin:.8rem 0 0;overflow-wrap:anywhere}"
    "ul{padding:0;margin:0;list-style:none}li{padding:.65rem 0;border-top:1px solid #304052}"
    "code{display:block;color:#b3eae3;overflow-wrap:anywhere;margin-top:.25rem;user-select:all}"
    "</style><main><header><h1>Z23 Public Testnet Faucet</h1>"
    "<span class=badge id=badge role=status>Connecting</span></header>"
    "<section aria-label='Faucet status'><div class=muted>Self-destruct countdown</div>"
    "<div id=countdown>Loading</div><dl>"
    "<div><dt>Chain</dt><dd id=chain>—</dd></div><div><dt>Height</dt><dd id=blocks>—</dd></div>"
    "<div><dt>Peers</dt><dd id=peers>—</dd></div><div><dt>Balance</dt><dd id=balance>—</dd></div>"
    "<div><dt>Drip size</dt><dd id=drip>—</dd></div></dl></section>"
    "<section><form id=form><label for=address>Testnet address</label>"
    "<input id=address name=address placeholder='tm… or ztestsapling1…' maxlength=96 required "
    "autocomplete=off autocapitalize=off spellcheck=false>"
    "<button id=request disabled>Request Testnet ZCT</button></form><p id=message role=status></p></section>"
    "<section><h2>Recent drips</h2><ul id=recent><li class=muted>No drips yet.</li></ul></section></main>";

static const char zf_page_script[] =
    "<script>'use strict';const el=id=>document.getElementById(id);"
    "let until=null,live=false,sending=false,loading=false;"
    "const zct=n=>new Intl.NumberFormat(undefined,{maximumFractionDigits:8}).format(n)+' ZCT';"
    "const put=(id,text)=>{el(id).textContent=text};"
    "function tick(){if(until!==null){const n=Math.max(0,Math.ceil((until-performance.now())/1000));"
    "const p=x=>String(x).padStart(2,'0');put('countdown',n?Math.floor(n/86400)+'d '+"
    "p(Math.floor(n/3600)%24)+'h '+p(Math.floor(n/60)%60)+'m '+p(n%60)+'s remaining':'EXPIRED');"
    "if(!n){live=false;put('badge','Expired');el('badge').classList.remove('live')}}"
    "el('request').disabled=!live||sending}"
    "function recent(drips){const rows=drips.map(d=>{const li=document.createElement('li');"
    "li.textContent=zct(d.amount_zct)+' · '+new Date(d.at_unix*1000).toLocaleString();"
    "const code=document.createElement('code');code.textContent=d.txid;code.title='Select and copy transaction ID';"
    "li.append(code);return li});if(!rows.length){const empty=document.createElement('li');"
    "empty.textContent='No drips yet.';empty.className='muted';rows.push(empty)}el('recent').replaceChildren(...rows)}"
    "async function refresh(){if(loading)return;loading=true;try{const r=await fetch('/status',{cache:'no-store'});"
    "if(!r.ok)throw Error();const s=await r.json();until=performance.now()+s.remaining_sec*1000;"
    "live=s.ok&&!s.destroyed&&s.remaining_sec>0;put('badge',live?'Online':s.destroyed?'Expired':'Unavailable');"
    "el('badge').classList.toggle('live',live);put('chain',s.chain||'—');"
    "put('blocks',s.ok?s.blocks:'—');put('peers',s.ok?s.peers:'—');"
    "put('balance',s.ok?zct(s.balance_zct):'—');put('drip',zct(s.drip_zct));recent(s.recent_drips);"
    "}catch{live=false;put('badge','Unavailable');el('badge').classList.remove('live')}finally{loading=false;tick()}}"
    "el('form').addEventListener('submit',async e=>{e.preventDefault();if(!live||sending)return;"
    "sending=true;tick();put('message','Requesting testnet ZCT…');try{const r=await fetch('/drip',"
    "{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address:el('address').value})});"
    "const d=await r.json();put('message',r.ok?'Sent. Transaction ID: '+d.txid:"
    "d.error+(d.retry_after_sec?' Retry in '+d.retry_after_sec+' seconds.':''));"
    "}catch{put('message','The faucet connection closed before it confirmed the request.')}"
    "finally{sending=false;tick();refresh()}});refresh();setInterval(refresh,10000);setInterval(tick,250);</script></html>";

struct zf_http_request {
    char method[8], path[32], body[ZF_HTTP_BODY_CAP + 1];
    struct zf_http_headers headers;
    bool cross_site, has_host;
};

static bool zf_http_token(const char *text, size_t len)
{
    static const char tokens[] = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    if (!len) return false;
    for (size_t i = 0; i < len; ++i) {
        if (!text[i] || !strchr(tokens, text[i])) return false;
    }
    return true;
}

static bool zf_http_field(const char *line, size_t len, struct zf_json *name, struct zf_json *value)
{
    const char *colon = memchr(line, ':', len), *end = line + len;
    if (!colon || !zf_http_token(line, (size_t)(colon - line))) return false;
    const char *start = colon + 1;
    for (const char *p = start; p < end; ++p) {
        unsigned char ch = (unsigned char)*p;
        if ((ch < 32 && ch != '\t') || ch == 127) return false;
    }
    while (start < end && (*start == ' ' || *start == '\t')) ++start;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) --end;
    *name = (struct zf_json){line, (size_t)(colon - line)};
    *value = (struct zf_json){start, (size_t)(end - start)};
    return true;
}

static bool zf_http_length(struct zf_json value, struct zf_http_headers *headers)
{
    char number[32];
    uint64_t length;
    if (headers->has_length || !zf_copy(number, sizeof(number), value.data, value.len) ||
        !zf_parse_u64(number, SIZE_MAX, &length)) return false;
    headers->length = (size_t)length;
    headers->has_length = true;
    return true;
}

static bool zf_http_framing(struct zf_json name, struct zf_json value, struct zf_http_headers *headers)
{
    if (zf_ascii_equal(name.data, name.len, "transfer-encoding")) return false;
    if (zf_ascii_equal(name.data, name.len, "content-length")) return zf_http_length(value, headers);
    return true;
}

bool zf_http_header(const char *line, size_t len, struct zf_http_headers *headers)
{
    struct zf_json name, value;
    return zf_http_field(line, len, &name, &value) && zf_http_framing(name, value, headers);
}

static int zf_form_nibble(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

static bool zf_form_octet(const char **cursor, char *out)
{
    const char *p = *cursor;
    if (*p == '%') {
        if (!p[1] || !p[2]) return false;
        int high = zf_form_nibble(p[1]), low = zf_form_nibble(p[2]);
        if (high < 0 || low < 0 || !(high || low)) return false;
        *out = (char)(high * 16 + low);
        *cursor += 3;
        return true;
    }
    if (*p == '&') return false;
    *out = *p == '+' ? ' ' : *p;
    ++*cursor;
    return true;
}

bool zf_http_extract_address(const char *body, char *out, size_t cap)
{
    if (*body != 'a') return zf_json_find_string(body, "address", out, cap);
    if (strncmp(body, "address=", 8) || !cap) return false;
    const char *p = body + 8;
    size_t len = 0;
    while (*p) {
        if (len == cap - 1 || !zf_form_octet(&p, out + len)) return false;
        ++len;
    }
    out[len] = '\0';
    return len > 0;
}

static bool zf_request_header(struct zf_http_request *req, const char *line, size_t len)
{
    struct zf_json name, value;
    if (!zf_http_field(line, len, &name, &value) || !zf_http_framing(name, value, &req->headers)) return false;
    if (zf_ascii_equal(name.data, name.len, "host")) {
        if (req->has_host || !value.len) return false;
        req->has_host = true;
    }
    if (zf_ascii_equal(name.data, name.len, "sec-fetch-site") &&
        !zf_json_equals(value, "same-origin") && !zf_json_equals(value, "none")) req->cross_site = true;
    return !zf_ascii_equal(name.data, name.len, "expect");
}

static bool zf_request_line(struct zf_http_request *req, const char *buf, size_t len)
{
    char line[64], version[9], extra;
    if (!zf_copy(line, sizeof(line), buf, len)) return false;
    return sscanf(line, "%7s %31s %8s %c", req->method, req->path, version, &extra) == 3 &&
           !strcmp(version, "HTTP/1.1") && req->path[0] == '/' &&
           zf_http_token(req->method, strlen(req->method));
}

static bool zf_request_headers(struct zf_http_request *req, const char *buf, const char *end)
{
    const char *line = strstr(buf, "\r\n");
    if (!line || !zf_request_line(req, buf, (size_t)(line - buf))) return false;
    while (line < end) {
        const char *start = line + 2;
        line = strstr(start, "\r\n");
        if (!line || !zf_request_header(req, start, (size_t)(line - start))) return false;
    }
    return line == end && req->has_host;
}

static const char *zf_request_read_headers(struct zf_service *service, zf_socket client, char *buf,
                                           size_t *used, int64_t deadline)
{
    while (*used < ZF_HTTP_HEADER_CAP) {
        int n = zf_socket_recv(client, buf + *used, ZF_HTTP_HEADER_CAP - *used, deadline,
                               zf_service_running, service);
        if (n <= 0 || memchr(buf + *used, '\0', (size_t)n)) return NULL;
        *used += (size_t)n;
        buf[*used] = '\0';
        const char *end = strstr(buf, "\r\n\r\n");
        if (end) return end;
    }
    return NULL;
}

static bool zf_request_read_body(struct zf_service *service, zf_socket client, struct zf_http_request *req,
                                 const char *body, size_t used, int64_t deadline)
{
    size_t length = req->headers.length;
    if (length > ZF_HTTP_BODY_CAP || used > length) return false;
    memcpy(req->body, body, used);
    while (used < length) {
        int n = zf_socket_recv(client, req->body + used, length - used, deadline, zf_service_running, service);
        if (n <= 0 || memchr(req->body + used, '\0', (size_t)n)) return false;
        used += (size_t)n;
    }
    req->body[used] = '\0';
    return true;
}

static bool zf_request_read(struct zf_service *service, zf_socket client, struct zf_http_request *req)
{
    char buf[ZF_HTTP_HEADER_CAP + 1];
    size_t used = 0;
    int64_t deadline = zf_monotonic_ms() + ZF_HTTP_READ_MS;
    const char *end = zf_request_read_headers(service, client, buf, &used, deadline);
    return end && zf_request_headers(req, buf, end) &&
           zf_request_read_body(service, client, req, end + 4, used - (size_t)(end + 4 - buf), deadline);
}

static const char *zf_http_reason(int code)
{
    switch (code) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 410: return "Gone";
    case 429: return "Too Many Requests";
    default: return "Service Unavailable";
    }
}

static void zf_http_reply(zf_socket client, int code, const char *type, const char *body,
                          const char *tail, const char *extra)
{
    char header[768];
    size_t len = strlen(body), rest = tail ? strlen(tail) : 0;
    int n = snprintf(header, sizeof(header), "HTTP/1.1 %d %s\r\nContent-Type: %s; charset=utf-8\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\nCache-Control: no-store\r\n"
                     "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
                     "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; "
                     "script-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; "
                     "frame-ancestors 'none'; base-uri 'none'\r\n%s\r\n",
                     code, zf_http_reason(code), type, len + rest, extra ? extra : "");
    int64_t deadline = zf_monotonic_ms() + 1000;
    if (n > 0 && (size_t)n < sizeof(header) &&
        zf_socket_send(client, header, (size_t)n, deadline, NULL, NULL) &&
        zf_socket_send(client, body, len, deadline, NULL, NULL) && rest)
        zf_socket_send(client, tail, rest, deadline, NULL, NULL);
}

static void zf_http_error(zf_socket client, int status, const char *error, const char *extra)
{
    char escaped[512], body[560];
    if (!error || !zf_json_escape(error, escaped, sizeof(escaped))) strcpy(escaped, "Request failed.");
    snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"%s\"}", escaped);
    zf_http_reply(client, status, "application/json", body, NULL, extra);
}

struct zf_status_buffer { char text[8192]; size_t used; };

static bool zf_status_append(struct zf_status_buffer *buffer, const char *format, ...)
{
    size_t room = sizeof(buffer->text) - buffer->used;
    va_list args;
    va_start(args, format);
    int n = vsnprintf(buffer->text + buffer->used, room, format, args);
    va_end(args);
    if (n < 0 || (size_t)n >= room) return false;
    buffer->used += (size_t)n;
    return true;
}

static bool zf_status_recent(struct zf_status_buffer *buffer, const struct zf_rate *rate)
{
    for (size_t i = 0; i < rate->recent_count; ++i) {
        size_t position = (rate->recent_next + ZF_RECENT_DRIPS - 1 - i) % ZF_RECENT_DRIPS;
        const struct zf_drip *drip = &rate->recent[position];
        char zct[32];
        zf_format_amount(drip->amount, zct);
        if (!zf_status_append(buffer, "%s{\"txid\":\"%s\",\"amount_zct\":%s,\"at_unix\":%" PRId64 "}",
                              i ? "," : "", drip->txid, zct, drip->at)) return false;
    }
    return zf_status_append(buffer, "]}");
}

static const char *zf_json_bool_word(bool value)
{
    return value ? "true" : "false";
}

static bool zf_status_json(struct zf_status_buffer *buffer, const struct zf_service *service)
{
    const struct zf_expiry *ex = &service->expiry;
    const struct zf_node *node = &service->node;
    char balance[32], drip[32], countdown[32];
    int64_t remaining = zf_expiry_remaining(ex, zf_service_now(service));
    zf_expiry_format_countdown(remaining, countdown, sizeof(countdown));
    zf_format_amount(node->balance, balance);
    zf_format_amount(service->drip, drip);
    const char *chain = zf_chain_is_safe_testnet(node->chain) ? node->chain : "";
    return zf_status_append(buffer, "{\"ok\":%s,\"chain\":\"%s\",\"blocks\":%" PRId64 ",\"peers\":%" PRId64
                            ",\"balance_zct\":%s,\"drip_zct\":%s,\"launch_unix\":%" PRId64
                            ",\"expires_unix\":%" PRId64 ",\"remaining_sec\":%" PRId64
                            ",\"countdown\":\"%s\",\"destroyed\":%s,\"recent_drips\":[",
                            zf_json_bool_word(node->ok && remaining > 0 && !service->state_error),
                            chain, node->blocks, node->peers, balance, drip, ex->launch_unix,
                            ex->expires_unix, remaining, countdown, zf_json_bool_word(ex->destroyed)) &&
           zf_status_recent(buffer, &service->rate);
}

static void zf_status_route(struct zf_service *service, zf_socket client)
{
    if (zf_monotonic_ms() >= service->next_probe_ms && zf_service_running(service)) {
        const char *error;
        zf_rpc_probe_chain(&service->rpc, &service->node, &error);
        service->next_probe_ms = zf_monotonic_ms() + 10000;
    }
    zf_service_running(service);
    struct zf_status_buffer body = {0};
    if (!zf_status_json(&body, service)) zf_http_error(client, 503, "Status is unavailable.", NULL);
    else zf_http_reply(client, 200, "application/json", body.text, NULL, NULL);
}

static void zf_retry_response(zf_socket client, int64_t retry)
{
    char body[160], header[48];
    snprintf(header, sizeof(header), "Retry-After: %" PRId64 "\r\n", retry);
    snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"Drip rate limit reached.\","
             "\"retry_after_sec\":%" PRId64 "}", retry);
    zf_http_reply(client, 429, "application/json", body, NULL, header);
}

static bool zf_http_active(struct zf_service *service, zf_socket client)
{
    bool running = zf_service_running(service);
    if (service->expiry.destroyed) zf_http_error(client, 410, "The faucet has expired.", NULL);
    return running;
}

static void zf_rate_failure(struct zf_service *service)
{
    service->state_error = true;
    fputs("Faucet rate state could not be saved. Payouts have been disabled.\n", stderr);
}

static void zf_drip_send(struct zf_service *service, zf_socket client, const char *address,
                         const char *ip, int64_t now)
{
    if (!zf_rate_record(&service->rate, address, ip, service->drip, "", now)) {
        zf_rate_failure(service);
        zf_http_error(client, 503, "Faucet rate state is unavailable.", NULL);
        return;
    }
    char txid[ZF_TXID_CAP];
    const char *error;
    enum zf_send_result result = zf_rpc_drip(&service->rpc, address, service->drip, txid, &error);
    if (!zf_rate_finish(&service->rate, result, txid, zf_service_now(service))) zf_rate_failure(service);
    if (!zf_http_active(service, client)) return;
    service->next_probe_ms = 0;
    if (result != ZF_SEND_OK) {
        zf_http_error(client, 503, error, NULL);
        return;
    }
    char body[128];
    snprintf(body, sizeof(body), "{\"ok\":true,\"txid\":\"%s\"}", txid);
    zf_http_reply(client, 200, "application/json", body, NULL, NULL);
}

static void zf_drip_route(struct zf_service *service, zf_socket client, const struct zf_http_request *req,
                          const char *ip)
{
    if (!zf_http_active(service, client)) return;
    if (req->cross_site) {
        zf_http_error(client, 403, "Cross-site drip requests are refused.", NULL);
        return;
    }
    char address[ZF_ADDRESS_CAP];
    if (!zf_http_extract_address(req->body, address, sizeof(address)) ||
        zf_addr_classify(address) == ZF_ADDR_INVALID) {
        zf_http_error(client, 400, "Enter a transparent or Sapling testnet address.", NULL);
        return;
    }
    if (service->state_error) {
        zf_http_error(client, 503, "Faucet rate state is unavailable.", NULL);
        return;
    }
    int64_t now = zf_service_now(service);
    int64_t retry = zf_rate_check(&service->rate, address, ip, service->drip, now);
    if (retry) zf_retry_response(client, retry);
    else zf_drip_send(service, client, address, ip, now);
}

static void zf_route(struct zf_service *service, zf_socket client, const char *ip)
{
    struct zf_http_request req = {0};
    if (!zf_request_read(service, client, &req)) {
        if (zf_http_active(service, client)) zf_http_error(client, 400, "Invalid HTTP request.", NULL);
        return;
    }
    bool drip = !strcmp(req.path, "/drip");
    bool status = !strcmp(req.path, "/status");
    bool root = !strcmp(req.path, "/");
    if (!drip && !status && !root) {
        zf_http_error(client, 404, "Page not found.", NULL);
    } else if (strcmp(req.method, drip ? "POST" : "GET")) {
        zf_http_error(client, 405, "Method not allowed.", drip ? "Allow: POST\r\n" : "Allow: GET\r\n");
    } else if (drip) {
        zf_drip_route(service, client, &req, ip);
    } else if (status) {
        zf_status_route(service, client);
    } else {
        zf_http_reply(client, 200, "text/html", zf_page_style, zf_page_script, NULL);
    }
}

static bool zf_peer_ip(const struct sockaddr_storage *storage, char ip[ZF_IP_CAP])
{
    if (storage->ss_family == AF_INET) {
        struct sockaddr_in v4;
        memcpy(&v4, storage, sizeof(v4));
        return inet_ntop(AF_INET, &v4.sin_addr, ip, ZF_IP_CAP) != NULL;
    }
    if (storage->ss_family != AF_INET6) return false;
    struct sockaddr_in6 v6;
    memcpy(&v6, storage, sizeof(v6));
    if (IN6_IS_ADDR_V4MAPPED(&v6.sin6_addr))
        return inet_ntop(AF_INET, v6.sin6_addr.s6_addr + 12, ip, ZF_IP_CAP) != NULL;
    return inet_ntop(AF_INET6, &v6.sin6_addr, ip, ZF_IP_CAP) != NULL;
}

static zf_socket zf_http_listener(const char *host, uint16_t port)
{
    struct zf_endpoint ep;
    if (!zf_endpoint_parse(&ep, host, port)) return ZF_BAD_SOCKET;
    zf_socket sock = zf_socket_open(ep.address.ss_family);
    if (sock == ZF_BAD_SOCKET) return sock;
#ifdef _WIN32
    int option = SO_EXCLUSIVEADDRUSE;
#else
    int option = SO_REUSEADDR;
#endif
    int enabled = 1;
    if (!setsockopt(sock, SOL_SOCKET, option, (const char *)&enabled, sizeof(enabled)) &&
        !bind(sock, (const struct sockaddr *)&ep.address, ep.size) && !listen(sock, SOMAXCONN)) return sock;
    zf_socket_close(sock);
    return ZF_BAD_SOCKET;
}

static void zf_http_accept(struct zf_service *service, zf_socket listener)
{
    struct sockaddr_storage peer;
    socklen_t size = sizeof(peer);
    zf_socket client = accept(listener, (struct sockaddr *)&peer, &size);
    if (client == ZF_BAD_SOCKET) return;
    char ip[ZF_IP_CAP];
    if (zf_socket_nonblocking(client) && zf_peer_ip(&peer, ip)) zf_route(service, client, ip);
    zf_socket_close(client);
}

bool zf_http_serve(struct zf_service *service, const char *bind_host, uint16_t port)
{
    zf_socket listener = zf_http_listener(bind_host, port);
    if (listener == ZF_BAD_SOCKET) {
        fputs("Could not open the faucet HTTP listener. Check --bind and --port.\n", stderr);
        return false;
    }
    printf("Z23 Faucet serving %s port %u on %s.\n", bind_host, (unsigned)port, service->node.chain);
    fflush(stdout);
    bool ok = true;
    while (zf_service_running(service)) {
        int ready = zf_socket_wait(listener, false, zf_monotonic_ms() + 1000, zf_service_running, service);
        if (ready > 0) zf_http_accept(service, listener);
        if (ready < 0) {
            ok = !zf_service_running(service);
            break;
        }
    }
    zf_socket_close(listener);
    if (!ok) fputs("Faucet listener stopped after a socket error.\n", stderr);
    return ok;
}
