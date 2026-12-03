/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: RFC 3986 absolute-URI parser (see the header). */
#include "zurl/zurl.h"

#include <string.h>

static bool is_alpha(unsigned char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
static bool is_digit(unsigned char c) { return c >= '0' && c <= '9'; }
static bool is_hex(unsigned char c) {
  return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static bool is_unreserved(unsigned char c) {
  return is_alpha(c) || is_digit(c) || c == '-' || c == '.' ||
         c == '_' || c == '~';
}
static bool is_sub_delim(unsigned char c) {
  return c == '!' || c == '$' || c == '&' || c == '\'' || c == '(' ||
         c == ')' || c == '*' || c == '+' || c == ',' || c == ';' ||
         c == '=';
}

/* A percent-encoding run at text[i] (must start with '%'). */
static bool pct_ok(const char *text, size_t len, size_t i) {
  return i < len && len - i >= 3 && is_hex((unsigned char)text[i + 1]) &&
         is_hex((unsigned char)text[i + 2]);
}

/* Validate a run of pchar-ish characters over [i, end): unreserved,
 * pct-encoded, sub-delims, plus the caller's extra allowed set.
 * Returns the advanced index, or SIZE_MAX on a bad byte. */
static size_t scan_chars(const char *text, size_t i, size_t end,
                         const char *extra) {
  while (i < end) {
    unsigned char c = (unsigned char)text[i];
    if (c == '%') {
      if (!pct_ok(text, end, i))
        return SIZE_MAX;
      i += 3;
      continue;
    }
    if (is_unreserved(c) || is_sub_delim(c) ||
        (c != 0 && extra && strchr(extra, c))) {
      i++;
      continue;
    }
    return SIZE_MAX;
  }
  return i;
}

static void zero(zurl *out) { memset(out, 0, sizeof(*out)); }

/* scheme ":" — advances *i past the colon. */
static bool parse_scheme(const char *text, size_t len, zurl *out, size_t *i) {
  if (!is_alpha((unsigned char)text[0]))
    return false;
  size_t k = 1;
  while (k < len &&
         (is_alpha((unsigned char)text[k]) ||
          is_digit((unsigned char)text[k]) || text[k] == '+' ||
          text[k] == '-' || text[k] == '.'))
    k++;
  if (k >= len || text[k] != ':')
    return false;
  out->scheme = (zurl_span){0, k};
  *i = k + 1; /* past ':' */
  return true;
}

static bool parse_ipv4(const char *text, size_t host_start, size_t host_end);

/* RFC 3986 IPvFuture: v 1*HEXDIG "." 1*(unreserved / sub-delims / ":"). */
static bool ipvfuture_tail(const char *text, size_t i, size_t end) {
  if (i == end) return false;
  for (; i < end; i++) {
    unsigned char c = (unsigned char)text[i];
    if (!is_unreserved(c) && !is_sub_delim(c) && c != ':') return false;
  }
  return true;
}

static bool ipvfuture(const char *text, size_t i, size_t end) {
  if (i == end || (text[i] != 'v' && text[i] != 'V')) return false;
  size_t start = ++i;
  while (i < end && is_hex((unsigned char)text[i])) i++;
  return i != start && i < end && text[i] == '.' &&
         ipvfuture_tail(text, i + 1, end);
}

/* Count 16-bit groups, allowing one :: and a final dotted IPv4 address. */
static bool ipv6_ipv4(const char *text, size_t start, size_t end) {
  if (!parse_ipv4(text, start, end)) return false;
  for (size_t k = start; k < end; k++)
    if (text[k] == '0' && (k == start || text[k - 1] == '.') &&
        k + 1 < end && is_digit((unsigned char)text[k + 1])) return false;
  return true;
}

static bool ipv6_group(const char *text, size_t start, size_t end,
                       unsigned *groups) {
  size_t n = end - start;
  if (memchr(text + start, '.', n)) {
    if (!ipv6_ipv4(text, start, end)) return false;
    *groups += 2;
    return true;
  }
  if (n == 0 || n > 4) return false;
  for (size_t k = start; k < end; k++)
    if (!is_hex((unsigned char)text[k])) return false;
  (*groups)++;
  return true;
}

static bool ipv6_separator(const char *text, size_t *i, size_t end,
                           bool *compressed) {
  (*i)++;
  if (*i == end) return false;
  if (text[*i] == ':') {
    if (*compressed) return false;
    *compressed = true;
    (*i)++;
  }
  return true;
}

static bool ipv6_prefix(const char *text, size_t *i, size_t end,
                        bool *compressed) {
  if (*i == end) return false;
  if (text[*i] == ':') {
    if (end - *i < 2 || text[*i + 1] != ':') return false;
    *compressed = true;
    *i += 2;
  }
  return true;
}

static bool ipv6(const char *text, size_t i, size_t end) {
  unsigned groups = 0;
  bool compressed = false;
  if (!ipv6_prefix(text, &i, end, &compressed)) return false;
  while (i < end) {
    size_t start = i;
    while (i < end && text[i] != ':') i++;
    bool dotted = memchr(text + start, '.', i - start) != NULL;
    if ((dotted && i != end) || !ipv6_group(text, start, i, &groups) ||
        groups > 8) return false;
    if (i == end) break;
    if (!ipv6_separator(text, &i, end, &compressed)) return false;
  }
  return compressed ? groups < 8 : groups == 8;
}

/* Bracketed IP literal at host_start: sets the host end and any port span. */
static bool parse_ip_literal(const char *text, size_t host_start,
                             size_t auth_end, zurl *out, size_t *host_end,
                             bool *has_port, zurl_span *port_span) {
  const char *close = memchr(text + host_start, ']', auth_end - host_start);
  if (!close)
    return false;
  *host_end = (size_t)(close - text) + 1;
  out->host_is_ip_literal = true;
  if (!ipv6(text, host_start + 1, *host_end - 1) &&
      !ipvfuture(text, host_start + 1, *host_end - 1)) return false;
  if (*host_end < auth_end && text[*host_end] == ':') {
    *has_port = true;
    *port_span = (zurl_span){*host_end + 1, auth_end - *host_end - 1};
  } else if (*host_end != auth_end) {
    return false;
  }
  return true;
}

/* Digits and dots only: exactly 4 octets 0..255. */
static bool parse_ipv4(const char *text, size_t host_start, size_t host_end) {
  unsigned octets = 0;
  size_t k = host_start;
  while (k < host_end) {
    size_t d0 = k;
    unsigned v = 0;
    while (k < host_end && is_digit((unsigned char)text[k])) {
      v = v * 10 + (unsigned)(text[k] - '0');
      if (v > 255 || k - d0 >= 3)
        return false;
      k++;
    }
    if (k == d0)
      return false; /* empty octet */
    octets++;
    if (k < host_end && text[k] == '.') {
      k++;
      if (k == host_end) return false;
    }
  }
  return octets == 4;
}

/* reg-name or IPv4 host with an optional ":port". */
static bool parse_named_host(const char *text, size_t host_start,
                             size_t auth_end, zurl *out, size_t *host_end,
                             bool *has_port, zurl_span *port_span) {
  /* port is after the last ':' if that ':' is single (reg-names
   * contain no ':'; any ':' here starts the port) */
  for (size_t k = host_start; k < auth_end; k++)
    if (text[k] == ':') {
      if (*has_port)
        return false; /* second colon */
      *has_port = true;
      *port_span = (zurl_span){k + 1, auth_end - k - 1};
      *host_end = k;
    }
  if (*host_end == host_start)
    return false; /* empty host */
  bool maybe4 = true;
  for (size_t k = host_start; k < *host_end; k++)
    if (!is_digit((unsigned char)text[k]) && text[k] != '.')
      maybe4 = false;
  if (maybe4) {
    if (!parse_ipv4(text, host_start, *host_end))
      return false;
    out->host_is_ipv4 = true;
    return true;
  }
  return scan_chars(text, host_start, *host_end, NULL) != SIZE_MAX;
}

static bool parse_port(const char *text, zurl_span port_span, zurl *out) {
  out->has_port = true;
  unsigned v = 0;
  for (size_t k = port_span.off; k < port_span.off + port_span.len; k++) {
    if (!is_digit((unsigned char)text[k]))
      return false;
    v = v * 10 + (unsigned)(text[k] - '0');
    if (v > 65535)
      return false;
  }
  out->port = (uint16_t)v;
  return true;
}

/* "//" authority: userinfo, host and port. *i starts past the "//" and ends
 * at the end of the authority. */
static bool parse_authority(const char *text, size_t len, zurl *out,
                            size_t *i) {
  out->has_authority = true;
  size_t auth_start = *i;
  /* authority ends at '/', '?', '#', or end */
  while (*i < len && text[*i] != '/' && text[*i] != '?' && text[*i] != '#')
    (*i)++;
  size_t auth_end = *i;

  /* userinfo: everything before the last '@' (an '@' in userinfo
   * would need pct-encoding; take the last so hosts may not hide).
   * An empty authority (e.g. "file:///path") is grammar-legal and
   * yields an empty host span with no userinfo or port. */
  size_t host_start = auth_start;
  for (size_t k = auth_start; k < auth_end; k++)
    if (text[k] == '@')
      host_start = k + 1;
  if (host_start != auth_start) {
    out->has_userinfo = true;
    out->userinfo = (zurl_span){auth_start, host_start - auth_start - 1};
    if (scan_chars(text, auth_start, host_start - 1, ":") == SIZE_MAX)
      return false;
  }

  /* host [":" port] */
  size_t host_end = auth_end;
  bool has_port = false;
  zurl_span port_span = {0, 0};
  if (host_start == auth_end) {
    /* empty authority: nothing more to parse */
  } else if (text[host_start] == '[') {
    if (!parse_ip_literal(text, host_start, auth_end, out, &host_end,
                          &has_port, &port_span))
      return false;
  } else if (!parse_named_host(text, host_start, auth_end, out, &host_end,
                               &has_port, &port_span)) {
    return false;
  }
  out->host = (zurl_span){host_start, host_end - host_start};
  return !has_port || parse_port(text, port_span, out);
}

/* The optional "?query" and "#fragment" from offset i; the whole input must
 * be consumed. */
static bool parse_query_fragment(const char *text, size_t len, size_t i,
                                 zurl *out) {
  if (i < len && text[i] == '?') {
    out->has_query = true;
    size_t qs = ++i;
    while (i < len && text[i] != '#')
      i++;
    out->query = (zurl_span){qs, i - qs};
    if (scan_chars(text, qs, i, ":@/?") == SIZE_MAX)
      return false;
  }
  if (i < len && text[i] == '#') {
    out->has_fragment = true;
    size_t fs = ++i;
    out->fragment = (zurl_span){fs, len - fs};
    if (scan_chars(text, fs, len, ":@/?") == SIZE_MAX)
      return false;
    i = len; /* fragment runs to end of input */
  }
  return i == len;
}

/* path, then the optional query and fragment. */
static bool parse_path_query_fragment(const char *text, size_t len,
                                      size_t path_start, zurl *out) {
  /* path: up to '?', '#', or end */
  size_t path_end = path_start;
  while (path_end < len && text[path_end] != '?' && text[path_end] != '#')
    path_end++;
  out->path = (zurl_span){path_start, path_end - path_start};
  /* path characters: pchar + '/' */
  if (scan_chars(text, path_start, path_end, ":@/") == SIZE_MAX)
    return false;
  /* without an authority the path cannot begin with "//" */
  if (!out->has_authority && out->path.len >= 2 &&
      text[path_start] == '/' && text[path_start + 1] == '/')
    return false;

  return parse_query_fragment(text, len, path_end, out);
}

static bool parse_uri(const char *text, size_t len, zurl *out) {
  if (!out)
    return false;
  zero(out);
  if (!text || len == 0)
    return false;

  size_t i = 0;
  if (!parse_scheme(text, len, out, &i))
    return false;

  /* hier part: authority form or a bare path */
  if (len - i >= 2 && text[i] == '/' && text[i + 1] == '/') {
    i += 2;
    if (!parse_authority(text, len, out, &i))
      return false;
  }
  return parse_path_query_fragment(text, len, i, out);
}

bool zurl_parse_n(const char *text, size_t len, zurl *out) {
  if (!out)
    return false;
  zero(out);
  zurl parsed;
  if (!parse_uri(text, len, &parsed))
    return false;
  *out = parsed;
  return true;
}

bool zurl_parse(const char *text, zurl *out) {
  if (!text) {
    if (out)
      zero(out);
    return false;
  }
  return zurl_parse_n(text, strlen(text), out);
}

size_t zurl_copy(const char *text, const zurl_span *span, char *out,
                 size_t cap) {
  if (!text || !span || span->len > SIZE_MAX - span->off)
    return SIZE_MAX;
  if (out && cap) {
    size_t n = span->len < cap ? span->len : cap;
    if (n) memmove(out, text + span->off, n);
  }
  return span->len;
}

bool zurl_scheme_is(const zurl *u, const char *text,
                    const char *lower) {
  if (!u || !text || !lower)
    return false;
  size_t n = strlen(lower);
  if (u->scheme.len != n)
    return false;
  for (size_t k = 0; k < n; k++) {
    char c = text[u->scheme.off + k];
    if (c >= 'A' && c <= 'Z')
      c = (char)(c - 'A' + 'a');
    if (c != lower[k])
      return false;
  }
  return true;
}
