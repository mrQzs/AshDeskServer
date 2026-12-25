#include "ash_http_account.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#define HTTP_WORKERS          8u
#define HTTP_QUEUE_CAP        256u
#define HTTP_MAX_HEADER_BYTES 16384u
#define HTTP_IO_TIMEOUT_MS    10000u
#define HTTP_REQUEST_DEADLINE_MS 30000u
#define JSON_MAX_DEPTH        16u
#define JSON_MAX_NODES        16384u

/* ---------------- HTTP Server State ---------------- */

struct ash_http_account_s {
    ash_http_account_cfg_t cfg;
    char                   terms_url[512];
    char                   privacy_url[512];

    ash_sock_t             listen_fd;
    uint16_t               bound_port;

    ash_mutex_t            q_mu;
    ash_cond_t             q_cond;
    ash_sock_t             q_socks[HTTP_QUEUE_CAP];
    ash_ep_t               q_peers[HTTP_QUEUE_CAP];
    uint32_t               q_head;
    uint32_t               q_tail;
    uint32_t               q_count;
    bool                   stopping;

    ash_thread_t           accept_thread;
    ash_thread_t           worker_threads[HTTP_WORKERS];
    bool                   accept_started;
    uint32_t               workers_started;
};

/* ---------------- Dynamic byte buffer ---------------- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    bool   oom;
} hbuf_t;

static void hbuf_reserve(hbuf_t *b, size_t extra) {
    if (b->oom) return;
    if (extra > (SIZE_MAX - b->len - 1u)) {
        b->oom = true;
        return;
    }
    size_t need = b->len + extra + 1u;
    if (need <= b->cap) return;
    size_t ncap = (b->cap == 0u) ? 1024u : b->cap;
    while (ncap < need) {
        if (ncap > (SIZE_MAX / 2u)) {
            b->oom = true;
            return;
        }
        ncap *= 2u;
    }
    char *np = (char *)realloc(b->data, ncap);
    if (np == NULL) {
        b->oom = true;
        return;
    }
    b->data = np;
    b->cap = ncap;
}

static void hbuf_append(hbuf_t *b, const char *s, size_t n) {
    if (b->oom) return;
    hbuf_reserve(b, n);
    if (b->oom) return;
    if (n > 0u) memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void hbuf_puts(hbuf_t *b, const char *s) {
    if (s != NULL) hbuf_append(b, s, strlen(s));
}

static void hbuf_put_u64(hbuf_t *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    if (n > 0) hbuf_append(b, tmp, (size_t)n);
}

static void hbuf_put_json_str(hbuf_t *b, const char *s) {
    static const char k_hex[] = "0123456789abcdef";
    hbuf_append(b, "\"", 1u);
    if (s != NULL) {
        for (size_t i = 0u; s[i] != '\0'; ++i) {
            uint8_t c = (uint8_t)s[i];
            if (c == '"') {
                hbuf_append(b, "\\\"", 2u);
            } else if (c == '\\') {
                hbuf_append(b, "\\\\", 2u);
            } else if (c == '\b') {
                hbuf_append(b, "\\b", 2u);
            } else if (c == '\f') {
                hbuf_append(b, "\\f", 2u);
            } else if (c == '\n') {
                hbuf_append(b, "\\n", 2u);
            } else if (c == '\r') {
                hbuf_append(b, "\\r", 2u);
            } else if (c == '\t') {
                hbuf_append(b, "\\t", 2u);
            } else if (c < 0x20u) {
                char esc[6] = { '\\', 'u', '0', '0', k_hex[(c >> 4u) & 0x0Fu], k_hex[c & 0x0Fu] };
                hbuf_append(b, esc, 6u);
            } else {
                char ch = (char)c;
                hbuf_append(b, &ch, 1u);
            }
        }
    }
    hbuf_append(b, "\"", 1u);
}

static void hbuf_put_b64(hbuf_t *b, const uint8_t *raw, size_t raw_len) {
    if ((raw == NULL) || (raw_len == 0u)) {
        hbuf_puts(b, "\"\"");
        return;
    }
    size_t cap = ((raw_len + 2u) / 3u) * 4u + 4u;
    char *tmp = (char *)malloc(cap);
    if (tmp == NULL) {
        b->oom = true;
        return;
    }
    size_t enc = ash_base64_encode(raw, raw_len, true, tmp, cap);
    if (enc == 0u) {
        free(tmp);
        b->oom = true;
        return;
    }
    hbuf_append(b, "\"", 1u);
    hbuf_append(b, tmp, enc);
    hbuf_append(b, "\"", 1u);
    free(tmp);
}

static void hbuf_free(hbuf_t *b) {
    if (b->data != NULL) {
        ash_secure_zero(b->data, b->len);
        free(b->data);
        b->data = NULL;
    }
    b->len = 0u;
    b->cap = 0u;
}

/* ---------------- Base64 variable-length decoder ---------------- */

static int b64_val(uint8_t c) {
    if ((c >= 'A') && (c <= 'Z')) return (int)(c - 'A');
    if ((c >= 'a') && (c <= 'z')) return (int)(c - 'a') + 26;
    if ((c >= '0') && (c <= '9')) return (int)(c - '0') + 52;
    if ((c == '+') || (c == '-')) return 62;
    if ((c == '/') || (c == '_')) return 63;
    return -1;
}

bool ash_http_base64_decode(const char *str, uint8_t *out, size_t cap, size_t *out_len) {
    if ((str == NULL) || (out_len == NULL)) return false;
    size_t slen = strlen(str);
    if (slen == 0u) {
        *out_len = 0u;
        return true;
    }
    while ((slen > 0u) && (str[slen - 1u] == '=')) {
        --slen;
    }
    if ((slen % 4u) == 1u) return false;

    size_t expected = (slen / 4u) * 3u;
    size_t rem = slen % 4u;
    if (rem == 2u) expected += 1u;
    else if (rem == 3u) expected += 2u;
    if ((expected > cap) || ((expected > 0u) && (out == NULL))) return false;

    size_t i = 0u;
    size_t o = 0u;
    while (i + 4u <= slen) {
        int v0 = b64_val((uint8_t)str[i]);
        int v1 = b64_val((uint8_t)str[i + 1u]);
        int v2 = b64_val((uint8_t)str[i + 2u]);
        int v3 = b64_val((uint8_t)str[i + 3u]);
        if ((v0 < 0) || (v1 < 0) || (v2 < 0) || (v3 < 0)) return false;
        uint32_t word = ((uint32_t)v0 << 18u) | ((uint32_t)v1 << 12u) |
                        ((uint32_t)v2 << 6u) | (uint32_t)v3;
        out[o++] = (uint8_t)((word >> 16u) & 0xFFu);
        out[o++] = (uint8_t)((word >> 8u) & 0xFFu);
        out[o++] = (uint8_t)(word & 0xFFu);
        i += 4u;
    }
    if (rem == 2u) {
        int v0 = b64_val((uint8_t)str[i]);
        int v1 = b64_val((uint8_t)str[i + 1u]);
        if ((v0 < 0) || (v1 < 0)) return false;
        out[o++] = (uint8_t)(((uint32_t)v0 << 2u) | ((uint32_t)v1 >> 4u));
    } else if (rem == 3u) {
        int v0 = b64_val((uint8_t)str[i]);
        int v1 = b64_val((uint8_t)str[i + 1u]);
        int v2 = b64_val((uint8_t)str[i + 2u]);
        if ((v0 < 0) || (v1 < 0) || (v2 < 0)) return false;
        uint32_t word = ((uint32_t)v0 << 10u) | ((uint32_t)v1 << 4u) | ((uint32_t)v2 >> 2u);
        out[o++] = (uint8_t)((word >> 8u) & 0xFFu);
        out[o++] = (uint8_t)(word & 0xFFu);
    }
    *out_len = o;
    return true;
}

/* ---------------- Strict C17 JSON parser (index-based arena) ---------------- */

typedef enum {
    J_NULL = 0,
    J_BOOL = 1,
    J_NUM  = 2,
    J_STR  = 3,
    J_ARR  = 4,
    J_OBJ  = 5
} jtype_t;

typedef struct {
    jtype_t  type;
    bool     bval;
    bool     is_neg;
    bool     has_frac;
    uint64_t uval;
    int64_t  ival;
    size_t   str_off;
    size_t   key_off;
    size_t   first_child;
    size_t   next_sibling;
} jval_t;

typedef struct {
    const char *src;
    size_t      len;
    size_t      pos;
    jval_t     *nodes;
    size_t      node_cnt;
    size_t      node_cap;
    char       *str_arena;
    size_t      str_len;
    size_t      str_cap;
} jdoc_t;

static void jdoc_free(jdoc_t *d) {
    if (d->nodes != NULL) {
        free(d->nodes);
        d->nodes = NULL;
    }
    if (d->str_arena != NULL) {
        ash_secure_zero(d->str_arena, d->str_len);
        free(d->str_arena);
        d->str_arena = NULL;
    }
}

static size_t jdoc_alloc_node(jdoc_t *d, jtype_t t) {
    if (d->node_cnt >= JSON_MAX_NODES) return SIZE_MAX;
    if (d->node_cnt >= d->node_cap) {
        size_t ncap = (d->node_cap == 0u) ? 128u : (d->node_cap * 2u);
        if (ncap > JSON_MAX_NODES) ncap = JSON_MAX_NODES;
        jval_t *np = (jval_t *)realloc(d->nodes, ncap * sizeof(jval_t));
        if (np == NULL) return SIZE_MAX;
        d->nodes = np;
        d->node_cap = ncap;
    }
    size_t idx = d->node_cnt++;
    jval_t *v = &d->nodes[idx];
    memset(v, 0, sizeof(*v));
    v->type = t;
    v->first_child = SIZE_MAX;
    v->next_sibling = SIZE_MAX;
    return idx;
}

static void jskip_ws(jdoc_t *d) {
    while (d->pos < d->len) {
        char c = d->src[d->pos];
        if ((c == ' ') || (c == '\t') || (c == '\r') || (c == '\n')) {
            d->pos++;
        } else {
            break;
        }
    }
}

static int hex_digit(char c) {
    if ((c >= '0') && (c <= '9')) return (int)(c - '0');
    if ((c >= 'a') && (c <= 'f')) return (int)(c - 'a') + 10;
    if ((c >= 'A') && (c <= 'F')) return (int)(c - 'A') + 10;
    return -1;
}

static bool jparse_hex4(jdoc_t *d, uint32_t *out) {
    if (d->pos + 4u > d->len) return false;
    uint32_t v = 0u;
    for (size_t i = 0u; i < 4u; ++i) {
        int h = hex_digit(d->src[d->pos++]);
        if (h < 0) return false;
        v = (v << 4u) | (uint32_t)h;
    }
    *out = v;
    return true;
}

static bool jarena_push_char(jdoc_t *d, char c) {
    if (d->str_len + 2u > d->str_cap) {
        size_t ncap = (d->str_cap == 0u) ? 4096u : (d->str_cap * 2u);
        while (ncap < d->str_len + 2u) ncap *= 2u;
        char *np = (char *)realloc(d->str_arena, ncap);
        if (np == NULL) return false;
        d->str_arena = np;
        d->str_cap = ncap;
    }
    d->str_arena[d->str_len++] = c;
    return true;
}

static bool jarena_push_utf8(jdoc_t *d, uint32_t cp) {
    if (cp == 0u) return false;
    if (cp <= 0x7Fu) {
        return jarena_push_char(d, (char)cp);
    }
    if (cp <= 0x7FFu) {
        return jarena_push_char(d, (char)(0xC0u | (cp >> 6u))) &&
               jarena_push_char(d, (char)(0x80u | (cp & 0x3Fu)));
    }
    if (cp <= 0xFFFFu) {
        return jarena_push_char(d, (char)(0xE0u | (cp >> 12u))) &&
               jarena_push_char(d, (char)(0x80u | ((cp >> 6u) & 0x3Fu))) &&
               jarena_push_char(d, (char)(0x80u | (cp & 0x3Fu)));
    }
    if (cp <= 0x10FFFFu) {
        return jarena_push_char(d, (char)(0xF0u | (cp >> 18u))) &&
               jarena_push_char(d, (char)(0x80u | ((cp >> 12u) & 0x3Fu))) &&
               jarena_push_char(d, (char)(0x80u | ((cp >> 6u) & 0x3Fu))) &&
               jarena_push_char(d, (char)(0x80u | (cp & 0x3Fu)));
    }
    return false;
}

static bool jparse_string_raw(jdoc_t *d, size_t *out_offset) {
    if ((d->pos >= d->len) || (d->src[d->pos] != '"')) return false;
    d->pos++;
    size_t start_off = d->str_len;

    while (d->pos < d->len) {
        uint8_t c = (uint8_t)d->src[d->pos++];
        if (c == '"') {
            if (!jarena_push_char(d, '\0')) return false;
            *out_offset = start_off;
            return true;
        }
        if (c < 0x20u) return false;
        if (c == '\\') {
            if (d->pos >= d->len) return false;
            char esc = d->src[d->pos++];
            if (esc == '"') {
                if (!jarena_push_char(d, '"')) return false;
            } else if (esc == '\\') {
                if (!jarena_push_char(d, '\\')) return false;
            } else if (esc == '/') {
                if (!jarena_push_char(d, '/')) return false;
            } else if (esc == 'b') {
                if (!jarena_push_char(d, '\b')) return false;
            } else if (esc == 'f') {
                if (!jarena_push_char(d, '\f')) return false;
            } else if (esc == 'n') {
                if (!jarena_push_char(d, '\n')) return false;
            } else if (esc == 'r') {
                if (!jarena_push_char(d, '\r')) return false;
            } else if (esc == 't') {
                if (!jarena_push_char(d, '\t')) return false;
            } else if (esc == 'u') {
                uint32_t cp = 0u;
                if (!jparse_hex4(d, &cp)) return false;
                if ((cp >= 0xD800u) && (cp <= 0xDBFFu)) {
                    if ((d->pos + 2u > d->len) || (d->src[d->pos] != '\\') || (d->src[d->pos + 1u] != 'u')) {
                        return false;
                    }
                    d->pos += 2u;
                    uint32_t lo = 0u;
                    if (!jparse_hex4(d, &lo) || (lo < 0xDC00u) || (lo > 0xDFFFu)) return false;
                    cp = 0x10000u + (((cp - 0xD800u) << 10u) | (lo - 0xDC00u));
                } else if ((cp >= 0xDC00u) && (cp <= 0xDFFFu)) {
                    return false;
                }
                if (!jarena_push_utf8(d, cp)) return false;
            } else {
                return false;
            }
        } else {
            if (!jarena_push_char(d, (char)c)) return false;
        }
    }
    return false;
}

static size_t jparse_value(jdoc_t *d, uint32_t depth);

static size_t jparse_number(jdoc_t *d) {
    bool neg = false;
    if ((d->pos < d->len) && (d->src[d->pos] == '-')) {
        neg = true;
        d->pos++;
    }
    if ((d->pos >= d->len) || (d->src[d->pos] < '0') || (d->src[d->pos] > '9')) return SIZE_MAX;

    uint64_t uv = 0ULL;
    if (d->src[d->pos] == '0') {
        d->pos++;
        if ((d->pos < d->len) && (d->src[d->pos] >= '0') && (d->src[d->pos] <= '9')) return SIZE_MAX;
    } else {
        while ((d->pos < d->len) && (d->src[d->pos] >= '0') && (d->src[d->pos] <= '9')) {
            uint64_t dig = (uint64_t)(uint8_t)(d->src[d->pos++] - '0');
            if (uv > ((UINT64_MAX - dig) / 10ULL)) return SIZE_MAX;
            uv = (uv * 10ULL) + dig;
        }
    }

    bool has_frac = false;
    if ((d->pos < d->len) && (d->src[d->pos] == '.')) {
        has_frac = true;
        d->pos++;
        if ((d->pos >= d->len) || (d->src[d->pos] < '0') || (d->src[d->pos] > '9')) return SIZE_MAX;
        while ((d->pos < d->len) && (d->src[d->pos] >= '0') && (d->src[d->pos] <= '9')) d->pos++;
    }
    if ((d->pos < d->len) && ((d->src[d->pos] == 'e') || (d->src[d->pos] == 'E'))) {
        has_frac = true;
        d->pos++;
        if ((d->pos < d->len) && ((d->src[d->pos] == '+') || (d->src[d->pos] == '-'))) d->pos++;
        if ((d->pos >= d->len) || (d->src[d->pos] < '0') || (d->src[d->pos] > '9')) return SIZE_MAX;
        while ((d->pos < d->len) && (d->src[d->pos] >= '0') && (d->src[d->pos] <= '9')) d->pos++;
    }

    size_t idx = jdoc_alloc_node(d, J_NUM);
    if (idx == SIZE_MAX) return SIZE_MAX;
    jval_t *v = &d->nodes[idx];
    v->is_neg = neg;
    v->has_frac = has_frac;
    v->uval = uv;
    if (!has_frac) {
        if (neg) {
            v->ival = (uv <= (uint64_t)INT64_MAX) ? -(int64_t)uv
                    : (uv == ((uint64_t)INT64_MAX + 1ULL)) ? INT64_MIN : 0;
        } else {
            v->ival = (uv <= (uint64_t)INT64_MAX) ? (int64_t)uv : INT64_MAX;
        }
    }
    return idx;
}

static size_t jparse_value(jdoc_t *d, uint32_t depth) {
    if (depth > JSON_MAX_DEPTH) return SIZE_MAX;
    jskip_ws(d);
    if (d->pos >= d->len) return SIZE_MAX;
    char ch = d->src[d->pos];

    if (ch == '"') {
        size_t off = 0u;
        if (!jparse_string_raw(d, &off)) return SIZE_MAX;
        size_t idx = jdoc_alloc_node(d, J_STR);
        if (idx == SIZE_MAX) return SIZE_MAX;
        d->nodes[idx].str_off = off;
        return idx;
    }

    if (ch == '{') {
        d->pos++;
        size_t obj_idx = jdoc_alloc_node(d, J_OBJ);
        if (obj_idx == SIZE_MAX) return SIZE_MAX;
        jskip_ws(d);
        if ((d->pos < d->len) && (d->src[d->pos] == '}')) {
            d->pos++;
            return obj_idx;
        }
        size_t tail_idx = SIZE_MAX;
        for (;;) {
            jskip_ws(d);
            size_t key_off = 0u;
            if (!jparse_string_raw(d, &key_off)) return SIZE_MAX;
            jskip_ws(d);
            if ((d->pos >= d->len) || (d->src[d->pos] != ':')) return SIZE_MAX;
            d->pos++;
            size_t child_idx = jparse_value(d, depth + 1u);
            if (child_idx == SIZE_MAX) return SIZE_MAX;
            d->nodes[child_idx].key_off = key_off;
            if (tail_idx == SIZE_MAX) {
                d->nodes[obj_idx].first_child = child_idx;
            } else {
                d->nodes[tail_idx].next_sibling = child_idx;
            }
            tail_idx = child_idx;
            jskip_ws(d);
            if (d->pos >= d->len) return SIZE_MAX;
            if (d->src[d->pos] == '}') {
                d->pos++;
                return obj_idx;
            }
            if (d->src[d->pos] != ',') return SIZE_MAX;
            d->pos++;
        }
    }

    if (ch == '[') {
        d->pos++;
        size_t arr_idx = jdoc_alloc_node(d, J_ARR);
        if (arr_idx == SIZE_MAX) return SIZE_MAX;
        jskip_ws(d);
        if ((d->pos < d->len) && (d->src[d->pos] == ']')) {
            d->pos++;
            return arr_idx;
        }
        size_t tail_idx = SIZE_MAX;
        for (;;) {
            size_t child_idx = jparse_value(d, depth + 1u);
            if (child_idx == SIZE_MAX) return SIZE_MAX;
            if (tail_idx == SIZE_MAX) {
                d->nodes[arr_idx].first_child = child_idx;
            } else {
                d->nodes[tail_idx].next_sibling = child_idx;
            }
            tail_idx = child_idx;
            jskip_ws(d);
            if (d->pos >= d->len) return SIZE_MAX;
            if (d->src[d->pos] == ']') {
                d->pos++;
                return arr_idx;
            }
            if (d->src[d->pos] != ',') return SIZE_MAX;
            d->pos++;
        }
    }

    if ((ch == 't') && (d->pos + 4u <= d->len) && (memcmp(d->src + d->pos, "true", 4u) == 0)) {
        d->pos += 4u;
        size_t idx = jdoc_alloc_node(d, J_BOOL);
        if (idx == SIZE_MAX) return SIZE_MAX;
        d->nodes[idx].bval = true;
        return idx;
    }
    if ((ch == 'f') && (d->pos + 5u <= d->len) && (memcmp(d->src + d->pos, "false", 5u) == 0)) {
        d->pos += 5u;
        size_t idx = jdoc_alloc_node(d, J_BOOL);
        if (idx == SIZE_MAX) return SIZE_MAX;
        d->nodes[idx].bval = false;
        return idx;
    }
    if ((ch == 'n') && (d->pos + 4u <= d->len) && (memcmp(d->src + d->pos, "null", 4u) == 0)) {
        d->pos += 4u;
        return jdoc_alloc_node(d, J_NULL);
    }
    if ((ch == '-') || ((ch >= '0') && (ch <= '9'))) {
        return jparse_number(d);
    }
    return SIZE_MAX;
}

static bool jdoc_parse(jdoc_t *d, const char *src, size_t len) {
    memset(d, 0, sizeof(*d));
    if ((src == NULL) || (len == 0u)) return false;
    d->src = src;
    d->len = len;
    size_t root = jparse_value(d, 0u);
    if (root == SIZE_MAX) {
        jdoc_free(d);
        return false;
    }
    jskip_ws(d);
    if (d->pos != d->len) {
        jdoc_free(d);
        return false;
    }
    return true;
}

static size_t jobj_get(const jdoc_t *d, size_t obj_idx, const char *key) {
    if ((d == NULL) || (d->nodes == NULL) || (obj_idx == SIZE_MAX) ||
        (obj_idx >= d->node_cnt) || (d->nodes[obj_idx].type != J_OBJ)) {
        return SIZE_MAX;
    }
    size_t cur = d->nodes[obj_idx].first_child;
    while (cur != SIZE_MAX) {
        if (strcmp(d->str_arena + d->nodes[cur].key_off, key) == 0) return cur;
        cur = d->nodes[cur].next_sibling;
    }
    return SIZE_MAX;
}

static const char *jobj_get_str(const jdoc_t *d, size_t obj_idx, const char *key) {
    if ((d == NULL) || (d->nodes == NULL)) return NULL;
    size_t idx = jobj_get(d, obj_idx, key);
    if ((idx == SIZE_MAX) || (d->nodes[idx].type != J_STR)) return NULL;
    return d->str_arena + d->nodes[idx].str_off;
}

static bool jobj_get_bool(const jdoc_t *d, size_t obj_idx, const char *key, bool def_val) {
    size_t idx = jobj_get(d, obj_idx, key);
    if ((idx == SIZE_MAX) || (d->nodes[idx].type != J_BOOL)) return def_val;
    return d->nodes[idx].bval;
}

static bool jobj_get_u64(const jdoc_t *d, size_t obj_idx, const char *key, uint64_t *out) {
    size_t idx = jobj_get(d, obj_idx, key);
    if ((idx == SIZE_MAX) || (d->nodes[idx].type != J_NUM) ||
        d->nodes[idx].is_neg || d->nodes[idx].has_frac) {
        return false;
    }
    *out = d->nodes[idx].uval;
    return true;
}

static bool jobj_get_u32(const jdoc_t *d, size_t obj_idx, const char *key, uint32_t *out) {
    uint64_t v = 0ULL;
    if (!jobj_get_u64(d, obj_idx, key, &v) || (v > UINT32_MAX)) return false;
    *out = (uint32_t)v;
    return true;
}

/* ---------------- HTTP parsing & response helpers ---------------- */

static uint8_t ascii_lower(uint8_t c) {
    if ((c >= 'A') && (c <= 'Z')) return (uint8_t)(c + ('a' - 'A'));
    return c;
}

static bool ascii_ci_eq(const char *a, const char *b) {
    if ((a == NULL) || (b == NULL)) return false;
    while ((*a != '\0') && (*b != '\0')) {
        if (ascii_lower((uint8_t)*a) != ascii_lower((uint8_t)*b)) return false;
        ++a;
        ++b;
    }
    return (*a == '\0') && (*b == '\0');
}

static bool ascii_ci_contains(const char *hay, const char *needle) {
    if ((hay == NULL) || (needle == NULL) || (*needle == '\0')) return false;
    size_t nlen = strlen(needle);
    for (size_t i = 0u; hay[i] != '\0'; ++i) {
        size_t j = 0u;
        while ((j < nlen) && (hay[i + j] != '\0') &&
               (ascii_lower((uint8_t)hay[i + j]) == ascii_lower((uint8_t)needle[j]))) {
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

static bool sock_send_all(ash_sock_t s, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t off = 0u;
    while (off < len) {
        size_t rem = len - off;
        if (rem > 65536u) rem = 65536u;
#ifdef _WIN32
        int wr = send(s, p + off, (int)rem, 0);
#else
        ssize_t wr = send(s, p + off, rem, 0);
#endif
        if (wr <= 0) {
#ifndef _WIN32
            if ((wr < 0) && (errno == EINTR)) continue;
#endif
            return false;
        }
        off += (size_t)wr;
    }
    return true;
}

static void send_http_response_ex(ash_sock_t s,
                                  int status_code,
                                  const char *reason,
                                  const char *content_type,
                                  const char *extra_hdrs,
                                  const char *body,
                                  size_t body_len) {
    char hdr[768];
    int n = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "%s"
        "Connection: close\r\n"
        "\r\n",
        status_code, reason, content_type, body_len,
        (extra_hdrs != NULL) ? extra_hdrs : "");
    if ((n > 0) && ((size_t)n < sizeof(hdr))) {
        (void)sock_send_all(s, hdr, (size_t)n);
        if ((body_len > 0u) && (body != NULL)) {
            (void)sock_send_all(s, body, body_len);
        }
    }
}

static void send_http_response(ash_sock_t s,
                               int status_code,
                               const char *reason,
                               const char *content_type,
                               const char *body,
                               size_t body_len) {
    send_http_response_ex(s, status_code, reason, content_type, NULL, body, body_len);
}

static void send_json_ok_ex(ash_sock_t s, const char *extra_hdrs, const hbuf_t *body) {
    if (body->oom) {
        static const char k_oom[] = "{\"error\":\"storage_error\",\"message\":\"Out of memory\"}";
        send_http_response(s, 500, "Internal Server Error", "application/json; charset=utf-8",
                           k_oom, sizeof(k_oom) - 1u);
        return;
    }
    send_http_response_ex(s, 200, "OK", "application/json; charset=utf-8", extra_hdrs,
                          (body->data != NULL) ? body->data : "{}",
                          (body->data != NULL) ? body->len : 2u);
}

static void send_json_ok(ash_sock_t s, const hbuf_t *body) {
    send_json_ok_ex(s, NULL, body);
}

static void send_json_error(ash_sock_t s,
                            int status_code,
                            const char *reason,
                            const char *err_code,
                            const char *msg,
                            const ash_acc_err_detail_t *detail) {
    hbuf_t b;
    memset(&b, 0, sizeof(b));
    hbuf_puts(&b, "{\"error\":");
    hbuf_put_json_str(&b, err_code);
    hbuf_puts(&b, ",\"message\":");
    hbuf_put_json_str(&b, msg);
    if ((detail != NULL) && (detail->remaining_attempts >= 0)) {
        hbuf_puts(&b, ",\"remaining_attempts\":");
        hbuf_put_u64(&b, (uint64_t)detail->remaining_attempts);
    }
    if ((detail != NULL) && (detail->retry_after_sec > 0u)) {
        hbuf_puts(&b, ",\"retry_after_sec\":");
        hbuf_put_u64(&b, (uint64_t)detail->retry_after_sec);
    }
    hbuf_puts(&b, "}");
    if (!b.oom && (b.data != NULL)) {
        send_http_response(s, status_code, reason, "application/json; charset=utf-8", b.data, b.len);
    }
    hbuf_free(&b);
}

static void send_acc_error(ash_sock_t s, ash_acc_err_t err, const ash_acc_err_detail_t *detail) {
    switch (err) {
    case ASH_ACC_ERR_INVALID_EMAIL:
        send_json_error(s, 400, "Bad Request", "invalid_email", "Invalid email address", detail);
        break;
    case ASH_ACC_ERR_INVALID_KDF:
        send_json_error(s, 400, "Bad Request", "invalid_kdf_params", "Invalid KDF parameters", detail);
        break;
    case ASH_ACC_ERR_OTP_INVALID:
        send_json_error(s, 400, "Bad Request", "otp_invalid", "Invalid verification code", detail);
        break;
    case ASH_ACC_ERR_OTP_EXPIRED:
        send_json_error(s, 400, "Bad Request", "otp_expired", "Verification code expired", detail);
        break;
    case ASH_ACC_ERR_RESET_TICKET_INVALID:
        send_json_error(s, 400, "Bad Request", "reset_ticket_invalid", "Reset ticket invalid or expired", detail);
        break;
    case ASH_ACC_ERR_CANNOT_REMOVE_CURRENT_DEVICE:
        send_json_error(s, 400, "Bad Request", "cannot_remove_current_device", "Cannot remove current device", detail);
        break;
    case ASH_ACC_ERR_INVALID_CREDENTIALS:
        send_json_error(s, 401, "Unauthorized", "invalid_credentials", "Invalid email or password", detail);
        break;
    case ASH_ACC_ERR_CURRENT_PASSWORD_WRONG:
        send_json_error(s, 401, "Unauthorized", "current_password_wrong", "Wrong current password", detail);
        break;
    case ASH_ACC_ERR_PROOF_INVALID:
        send_json_error(s, 401, "Unauthorized", "proof_invalid", "Invalid secrets proof", detail);
        break;
    case ASH_ACC_ERR_WRONG_PASSWORD:
        send_json_error(s, 401, "Unauthorized", "wrong_password", "Wrong account password", detail);
        break;
    case ASH_ACC_ERR_TOKEN_EXPIRED:
        send_json_error(s, 401, "Unauthorized", "token_expired", "Access token expired", detail);
        break;
    case ASH_ACC_ERR_SESSION_REVOKED:
        send_json_error(s, 401, "Unauthorized", "session_revoked", "Session revoked", detail);
        break;
    case ASH_ACC_ERR_DEVICE_REVOKED:
        send_json_error(s, 401, "Unauthorized", "device_revoked", "Device removed", detail);
        break;
    case ASH_ACC_ERR_UNAUTHORIZED:
        send_json_error(s, 401, "Unauthorized", "unauthorized", "Unauthorized", detail);
        break;
    case ASH_ACC_ERR_DEVICE_NOT_FOUND:
        send_json_error(s, 404, "Not Found", "device_not_found", "Device not found", detail);
        break;
    case ASH_ACC_ERR_NOT_FOUND:
        send_json_error(s, 404, "Not Found", "not_found", "Not found", detail);
        break;
    case ASH_ACC_ERR_EMAIL_EXISTS:
        send_json_error(s, 409, "Conflict", "email_exists", "Email already registered", detail);
        break;
    case ASH_ACC_ERR_TOO_MANY_DEVICES:
        send_json_error(s, 409, "Conflict", "too_many_devices", "Maximum 32 devices reached", detail);
        break;
    case ASH_ACC_ERR_QUOTA_EXCEEDED:
        send_json_error(s, 409, "Conflict", "quota_exceeded", "Sync item quota exceeded", detail);
        break;
    case ASH_ACC_ERR_INVALID_VERSION:
        send_json_error(s, 400, "Bad Request", "invalid_version", "Invalid record version", detail);
        break;
    case ASH_ACC_ERR_RATE_LIMITED:
        send_json_error(s, 429, "Too Many Requests", "rate_limited", "Too many requests", detail);
        break;
    case ASH_ACC_ERR_MAIL_UNAVAILABLE:
        send_json_error(s, 503, "Service Unavailable", "mail_unavailable", "Verification email delivery unavailable", detail);
        break;
    case ASH_ACC_ERR_STORAGE:
        send_json_error(s, 500, "Internal Server Error", "storage_error", "Storage failure", detail);
        break;
    default:
        send_json_error(s, 400, "Bad Request", "invalid_request", "Invalid request", detail);
        break;
    }
}

static bool ep_is_loopback(const ash_ep_t *ep) {
    if (ep == NULL) return false;
    if (ep->fam == 4u) {
        return ep->ip[0] == 127u;
    }
    if (ep->fam == 6u) {
        for (size_t i = 0u; i < 15u; ++i) {
            if (ep->ip[i] != 0u) return false;
        }
        return ep->ip[15] == 1u;
    }
    return false;
}

static void ep_ip_only_str(const ash_ep_t *ep, char *out, size_t cap) {
    if ((out == NULL) || (cap == 0u)) return;
    if ((ep == NULL) || ((ep->fam != 4u) && (ep->fam != 6u))) {
        snprintf(out, cap, "0.0.0.0");
        return;
    }
    char tmp[64] = "0.0.0.0";
    inet_ntop((ep->fam == 4u) ? AF_INET : AF_INET6, ep->ip, tmp, (socklen_t)sizeof(tmp));
    snprintf(out, cap, "%s", tmp);
}

static bool is_trusted_proxy_ep(const ash_ep_t *ep, const ash_ep_t *trusted_proxy, bool trust_loopback) {
    if (ep == NULL) return false;
    if (trust_loopback && ep_is_loopback(ep)) return true;
    if ((trusted_proxy != NULL) && (trusted_proxy->fam != 0u) && ash_ep_same_ip(ep, trusted_proxy)) return true;
    return false;
}

void ash_http_account_resolve_client_ip(const ash_ep_t *peer,
                                        const ash_ep_t *trusted_proxy,
                                        bool trust_loopback,
                                        const char *xff,
                                        const char *xreal,
                                        char *out,
                                        size_t cap) {
    if ((out == NULL) || (cap == 0u)) return;
    bool trusted = is_trusted_proxy_ep(peer, trusted_proxy, trust_loopback);

    if (trusted) {
        /* Only the hop the nearest proxy appended to the right of X-Forwarded-For is trustworthy; everything to its
         * left, and X-Real-IP unless the proxy overwrote it, is whatever the client sent. */
        if ((xff != NULL) && (xff[0] != '\0')) {
            size_t xlen = strlen(xff);
            size_t end = xlen;
            ash_ep_t fallback_ep;
            bool has_fallback = false;
            while (end > 0u) {
                size_t comma = end;
                while ((comma > 0u) && (xff[comma - 1u] != ',')) {
                    --comma;
                }
                size_t s = comma;
                size_t e = end;
                while ((s < e) && (xff[s] == ' ')) ++s;
                while ((e > s) && (xff[e - 1u] == ' ')) --e;
                size_t tlen = e - s;
                char ip_buf[64];
                ash_ep_t parsed;
                if ((tlen == 0u) || (tlen >= sizeof(ip_buf))) break;
                memcpy(ip_buf, xff + s, tlen);
                ip_buf[tlen] = '\0';
                if (!ash_ep_parse(ip_buf, 1u, &parsed)) break;
                if (!is_trusted_proxy_ep(&parsed, trusted_proxy, trust_loopback)) {
                    ep_ip_only_str(&parsed, out, cap);
                    return;
                }
                fallback_ep = parsed;
                has_fallback = true;
                if (comma == 0u) break;
                end = comma - 1u;
            }
            if (has_fallback) {
                ep_ip_only_str(&fallback_ep, out, cap);
                return;
            }
        }

        if ((xreal != NULL) && (xreal[0] != '\0')) {
            const char *xr = xreal;
            while (*xr == ' ') ++xr;
            size_t rlen = strlen(xr);
            while ((rlen > 0u) && (xr[rlen - 1u] == ' ')) --rlen;
            if ((rlen > 0u) && (rlen < 64u)) {
                char ip_buf[64];
                memcpy(ip_buf, xr, rlen);
                ip_buf[rlen] = '\0';
                ash_ep_t parsed;
                if (ash_ep_parse(ip_buf, 1u, &parsed)) {
                    ep_ip_only_str(&parsed, out, cap);
                    return;
                }
            }
        }
    }
    ep_ip_only_str(peer, out, cap);
}

static bool url_decode_segment(const char *src, char *out, size_t cap) {
    if ((src == NULL) || (out == NULL) || (cap == 0u)) return false;
    size_t o = 0u;
    for (size_t i = 0u; src[i] != '\0'; ++i) {
        if (o + 1u >= cap) return false;
        if (src[i] == '%') {
            int h1 = hex_digit(src[i + 1u]);
            int h2 = (h1 >= 0) ? hex_digit(src[i + 2u]) : -1;
            if ((h1 < 0) || (h2 < 0)) return false;
            uint8_t b = (uint8_t)(((uint32_t)h1 << 4u) | (uint32_t)h2);
            if ((b < 0x20u) || (b == 0x7Fu)) return false;
            out[o++] = (char)b;
            i += 2u;
        } else {
            uint8_t b = (uint8_t)src[i];
            if ((b < 0x20u) || (b == 0x7Fu)) return false;
            out[o++] = (char)b;
        }
    }
    out[o] = '\0';
    return o > 0u;
}

/* ---------------- Shared JSON field extraction ---------------- */

static bool extract_kdf(const jdoc_t *d, size_t kdf_obj, ash_acc_kdf_t *out) {
    if ((kdf_obj == SIZE_MAX) || (d->nodes[kdf_obj].type != J_OBJ)) return false;
    const char *alg = jobj_get_str(d, kdf_obj, "alg");
    const char *salt_b64 = jobj_get_str(d, kdf_obj, "salt");
    if ((alg == NULL) || !ascii_ci_eq(alg, "argon2id") || (salt_b64 == NULL)) return false;
    if (!ash_base64_decode_exact(salt_b64, out->salt, ASH_ACC_KDF_SALT_LEN)) return false;

    uint32_t m = 0u, t = 0u, p = 0u;
    if (!jobj_get_u32(d, kdf_obj, "m", &m) && !jobj_get_u32(d, kdf_obj, "m_kib", &m)) return false;
    if (!jobj_get_u32(d, kdf_obj, "t", &t) || !jobj_get_u32(d, kdf_obj, "p", &p)) return false;
    out->alg = ASH_ACC_KDF_ALG_ARGON2ID;
    out->m_kib = m;
    out->t = t;
    out->p = p;
    return true;
}

static bool extract_device(const jdoc_t *d, size_t dev_obj, ash_acc_device_input_t *out) {
    memset(out, 0, sizeof(*out));
    if ((dev_obj == SIZE_MAX) || (d->nodes[dev_obj].type != J_OBJ)) return false;
    const char *id   = jobj_get_str(d, dev_obj, "device_id");
    const char *name = jobj_get_str(d, dev_obj, "device_name");
    const char *code = jobj_get_str(d, dev_obj, "device_code");
    const char *plat = jobj_get_str(d, dev_obj, "platform");
    if ((id == NULL) || (strlen(id) >= sizeof(out->device_id)) ||
        (name == NULL) || (strlen(name) >= sizeof(out->device_name))) {
        return false;
    }
    snprintf(out->device_id, sizeof(out->device_id), "%s", id);
    snprintf(out->device_name, sizeof(out->device_name), "%s", name);
    if (code != NULL) {
        if (strlen(code) >= sizeof(out->device_code)) return false;
        snprintf(out->device_code, sizeof(out->device_code), "%s", code);
    }
    if (plat != NULL) {
        if (strlen(plat) >= sizeof(out->platform)) return false;
        snprintf(out->platform, sizeof(out->platform), "%s", plat);
    }
    return true;
}

static void append_auth_json(hbuf_t *b, const ash_acc_auth_result_t *r) {
    hbuf_puts(b, "{\"account_id\":");
    hbuf_put_json_str(b, r->account_id);
    hbuf_puts(b, ",\"email\":");
    hbuf_put_json_str(b, r->email);
    hbuf_puts(b, ",\"cfg_key_epoch\":");
    hbuf_put_u64(b, r->cfg_key_epoch);
    hbuf_puts(b, ",\"cfg_key_envelope\":");
    hbuf_put_b64(b, r->cfg_env, r->cfg_env_len);
    hbuf_puts(b, ",\"access_token\":");
    hbuf_put_json_str(b, r->access_token);
    hbuf_puts(b, ",\"refresh_token\":");
    hbuf_put_json_str(b, r->refresh_token);
    hbuf_puts(b, ",\"session_id\":");
    hbuf_put_json_str(b, r->session_id);
    hbuf_puts(b, "}");
}

static bool query_get_u64(const char *query, const char *key, uint64_t *out) {
    if ((query == NULL) || (key == NULL) || (out == NULL)) return false;
    size_t klen = strlen(key);
    const char *p = query;
    while (*p != '\0') {
        const char *amp = strchr(p, '&');
        size_t seg_len = (amp != NULL) ? (size_t)(amp - p) : strlen(p);
        if ((seg_len > klen + 1u) && (strncmp(p, key, klen) == 0) && (p[klen] == '=')) {
            const char *val = p + klen + 1u;
            size_t vlen = seg_len - klen - 1u;
            uint64_t acc = 0ULL;
            for (size_t i = 0u; i < vlen; ++i) {
                if ((val[i] < '0') || (val[i] > '9')) return false;
                uint64_t dig = (uint64_t)(uint8_t)(val[i] - '0');
                if (acc > ((UINT64_MAX - dig) / 10ULL)) return false;
                acc = (acc * 10ULL) + dig;
            }
            *out = acc;
            return true;
        }
        if (amp == NULL) break;
        p = amp + 1;
    }
    return false;
}

static void append_sync_dev_view_json(hbuf_t *b, const ash_sync_dev_view_t *v) {
    char hex_id[33];
    ash_hex_encode(v->record_id, ASH_ACC_ID_BYTES, hex_id);
    hbuf_puts(b, "{\"record_id\":");
    hbuf_put_json_str(b, hex_id);
    hbuf_puts(b, ",\"key_epoch\":");
    hbuf_put_u64(b, v->key_epoch);
    hbuf_puts(b, ",\"version\":");
    hbuf_put_u64(b, v->version);
    hbuf_puts(b, ",\"sync_seq\":");
    hbuf_put_u64(b, v->sync_seq);
    hbuf_puts(b, ",\"deleted\":");
    hbuf_puts(b, v->deleted ? "true" : "false");
    hbuf_puts(b, ",\"updated_at_ms\":");
    hbuf_put_u64(b, v->updated_at_ms);
    hbuf_puts(b, ",\"updated_by_device\":");
    hbuf_put_json_str(b, v->updated_by_device);
    hbuf_puts(b, ",\"ciphertext_b64\":");
    hbuf_put_b64(b, v->ct, v->ct_len);
    hbuf_puts(b, "}");
}

static void append_sync_sec_view_json(hbuf_t *b, const ash_sync_sec_view_t *v) {
    char hex_id[33];
    ash_hex_encode(v->secret_id, ASH_ACC_ID_BYTES, hex_id);
    hbuf_puts(b, "{\"secret_id\":");
    hbuf_put_json_str(b, hex_id);
    hbuf_puts(b, ",\"key_epoch\":");
    hbuf_put_u64(b, v->sec_key_epoch);
    hbuf_puts(b, ",\"version\":");
    hbuf_put_u64(b, v->version);
    hbuf_puts(b, ",\"sync_seq\":");
    hbuf_put_u64(b, v->sync_seq);
    hbuf_puts(b, ",\"deleted\":");
    hbuf_puts(b, v->deleted ? "true" : "false");
    hbuf_puts(b, ",\"updated_at_ms\":");
    hbuf_put_u64(b, v->updated_at_ms);
    hbuf_puts(b, ",\"updated_by_device\":");
    hbuf_put_json_str(b, v->updated_by_device);
    hbuf_puts(b, ",\"ciphertext_b64\":");
    hbuf_put_b64(b, v->ct, v->ct_len);
    hbuf_puts(b, "}");
}

static void append_sync_cfg_view_json(hbuf_t *b, const ash_sync_cfg_view_t *v) {
    hbuf_puts(b, "{\"cfg_key_epoch\":");
    hbuf_put_u64(b, v->cfg_key_epoch);
    hbuf_puts(b, ",\"version\":");
    hbuf_put_u64(b, v->version);
    hbuf_puts(b, ",\"schema_version\":");
    hbuf_put_u64(b, v->schema_version);
    hbuf_puts(b, ",\"updated_at_ms\":");
    hbuf_put_u64(b, v->updated_at_ms);
    hbuf_puts(b, ",\"updated_by_device\":");
    hbuf_put_json_str(b, v->updated_by_device);
    hbuf_puts(b, ",\"updated_by_device_name\":");
    hbuf_put_json_str(b, v->updated_by_device_name);
    hbuf_puts(b, ",\"cfg_key_envelope\":");
    hbuf_put_b64(b, v->cfg_env, v->cfg_env_len);
    hbuf_puts(b, ",\"ciphertext_b64\":");
    hbuf_put_b64(b, v->ct, v->ct_len);
    hbuf_puts(b, "}");
}

static void copy_jstr(const jdoc_t *d, size_t obj_idx, const char *key, char *out, size_t cap) {
    if ((out == NULL) || (cap == 0u)) return;
    out[0] = '\0';
    const char *s = jobj_get_str(d, obj_idx, key);
    if (s != NULL) {
        snprintf(out, cap, "%s", s);
    }
}

static void audit_acc_reason(const ash_http_account_t *srv,
                             const char *reason,
                             const char *client_ip,
                             const char *account,
                             const char *device) {
    if ((srv != NULL) && (srv->cfg.audit_log != NULL)) {
        ash_audit_log_auth_fail(srv->cfg.audit_log, "account_http", reason,
                                client_ip, account, device);
    }
}

static const char *acc_err_audit_reason(ash_acc_err_t err) {
    switch (err) {
    case ASH_ACC_ERR_INVALID_CREDENTIALS:    return "invalid_credentials";
    case ASH_ACC_ERR_CURRENT_PASSWORD_WRONG: return "current_password_wrong";
    case ASH_ACC_ERR_WRONG_PASSWORD:         return "wrong_password";
    case ASH_ACC_ERR_OTP_INVALID:            return "otp_invalid";
    case ASH_ACC_ERR_OTP_EXPIRED:            return "otp_expired";
    case ASH_ACC_ERR_RESET_TICKET_INVALID:   return "reset_ticket_invalid";
    case ASH_ACC_ERR_PROOF_INVALID:          return "proof_invalid";
    case ASH_ACC_ERR_TOKEN_EXPIRED:          return "token_expired";
    case ASH_ACC_ERR_SESSION_REVOKED:        return "session_revoked";
    case ASH_ACC_ERR_DEVICE_REVOKED:         return "device_revoked";
    case ASH_ACC_ERR_UNAUTHORIZED:           return "unauthorized";
    case ASH_ACC_ERR_RATE_LIMITED:           return "rate_limited";
    default:                                 return NULL;
    }
}

static void audit_acc_err(const ash_http_account_t *srv,
                          ash_acc_err_t err,
                          const char *client_ip,
                          const char *account,
                          const char *device) {
    const char *reason = acc_err_audit_reason(err);
    if (reason != NULL) {
        audit_acc_reason(srv, reason, client_ip, account, device);
    }
}

/* ---------------- Route Dispatch ---------------- */

static void handle_account_request(ash_http_account_t *srv,
                                   ash_sock_t sock,
                                   const char *method,
                                   const char *path,
                                   const char *query,
                                   const char *client_ip,
                                   const char *bearer,
                                   bool has_if_match,
                                   uint64_t if_match_ver,
                                   const char *body,
                                   size_t body_len) {
    if ((strcmp(method, "GET") == 0) && (strcmp(path, "/api/v1/sync/secrets/envelope") == 0)) {
        ash_sync_sec_env_view_t *env = (ash_sync_sec_env_view_t *)calloc(1u, sizeof(*env));
        if (env == NULL) {
            send_json_error(sock, 500, "Internal Server Error", "storage_error", "Out of memory", NULL);
            return;
        }
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_get_secrets_envelope(srv->cfg.acc_svc, bearer, env, &detail);
        if (err == ASH_ACC_ERR_NOT_FOUND) {
            hbuf_t b = { 0 };
            hbuf_puts(&b, "{\"error\":\"not_configured\",\"configured\":false,\"current_sec_key_epoch\":");
            hbuf_put_u64(&b, env->sec_key_epoch);
            hbuf_puts(&b, "}");
            free(env);
            if (!b.oom && (b.data != NULL)) {
                send_http_response(sock, 404, "Not Found", "application/json; charset=utf-8", b.data, b.len);
            }
            hbuf_free(&b);
            return;
        }
        if (err != ASH_ACC_OK) {
            free(env);
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"configured\":true,\"sec_key_epoch\":");
        hbuf_put_u64(&b, env->sec_key_epoch);
        hbuf_puts(&b, ",\"kdf\":{\"alg\":\"argon2id\",\"salt\":");
        hbuf_put_b64(&b, env->kdf.salt, ASH_ACC_KDF_SALT_LEN);
        hbuf_puts(&b, ",\"m\":");
        hbuf_put_u64(&b, env->kdf.m_kib);
        hbuf_puts(&b, ",\"m_kib\":");
        hbuf_put_u64(&b, env->kdf.m_kib);
        hbuf_puts(&b, ",\"t\":");
        hbuf_put_u64(&b, env->kdf.t);
        hbuf_puts(&b, ",\"p\":");
        hbuf_put_u64(&b, env->kdf.p);
        hbuf_puts(&b, ",\"ver\":1},\"passphrase_envelope\":");
        hbuf_put_b64(&b, env->pass_env, env->pass_env_len);
        hbuf_puts(&b, ",\"recovery_envelope\":");
        hbuf_put_b64(&b, env->rec_env, env->rec_env_len);
        hbuf_puts(&b, "}");
        free(env);
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if ((strcmp(method, "PUT") == 0) && (strcmp(path, "/api/v1/sync/secrets/envelope") == 0)) {
        jdoc_t sdoc = { 0 };
        if ((body_len == 0u) || !jdoc_parse(&sdoc, body, body_len) || (sdoc.nodes[0].type != J_OBJ)) {
            jdoc_free(&sdoc);
            send_json_error(sock, 400, "Bad Request", "invalid_json", "Malformed JSON body", NULL);
            return;
        }
        uint32_t new_epoch = 0u, exp_epoch = 0u;
        bool has_exp_epoch = jobj_get_u32(&sdoc, 0u, "expected_epoch", &exp_epoch);
        const char *pass_b64  = jobj_get_str(&sdoc, 0u, "passphrase_envelope");
        const char *rec_b64   = jobj_get_str(&sdoc, 0u, "recovery_envelope");
        const char *ver_b64   = jobj_get_str(&sdoc, 0u, "new_sec_proof_verifier");
        const char *old_k_b64 = jobj_get_str(&sdoc, 0u, "old_sec_proof_key");
        const char *hmac_b64  = jobj_get_str(&sdoc, 0u, "sec_proof_hmac");

        ash_acc_kdf_t kdf = { 0 };
        uint8_t pass_env[ASH_ACC_ENV_MAX], rec_env[ASH_ACC_ENV_MAX];
        size_t pass_len = 0u, rec_len = 0u;
        uint8_t new_ver[ASH_ACC_VERIFIER_LEN], old_key[ASH_ACC_VERIFIER_LEN], proof_hmac[ASH_ACC_VERIFIER_LEN];
        bool has_old_proof = false;

        bool ok = jobj_get_u32(&sdoc, 0u, "sec_key_epoch", &new_epoch) &&
                  extract_kdf(&sdoc, jobj_get(&sdoc, 0u, "kdf"), &kdf) &&
                  (pass_b64 != NULL) && ash_http_base64_decode(pass_b64, pass_env, sizeof(pass_env), &pass_len) && (pass_len > 0u) &&
                  (rec_b64 != NULL) && ash_http_base64_decode(rec_b64, rec_env, sizeof(rec_env), &rec_len) && (rec_len > 0u) &&
                  (ver_b64 != NULL) && ash_base64_decode_exact(ver_b64, new_ver, sizeof(new_ver));

        bool bad_proof_fmt = false;
        if (ok && ((old_k_b64 != NULL) || (hmac_b64 != NULL))) {
            if ((old_k_b64 != NULL) && (hmac_b64 != NULL) &&
                ash_base64_decode_exact(old_k_b64, old_key, sizeof(old_key)) &&
                ash_base64_decode_exact(hmac_b64, proof_hmac, sizeof(proof_hmac))) {
                has_old_proof = true;
            } else {
                bad_proof_fmt = true;
            }
        }

        ash_sync_sec_rotate_item_t *ritems = NULL;
        uint8_t **rct_bufs = NULL;
        size_t rcnt = 0u;
        size_t items_idx = jobj_get(&sdoc, 0u, "items");
        if (ok && (items_idx != SIZE_MAX)) {
            if (sdoc.nodes[items_idx].type != J_ARR) {
                ok = false;
            } else {
                size_t cur_it = sdoc.nodes[items_idx].first_child;
                while (cur_it != SIZE_MAX) {
                    rcnt++;
                    cur_it = sdoc.nodes[cur_it].next_sibling;
                }
                if (ok && (rcnt > 0u)) {
                    ritems   = (ash_sync_sec_rotate_item_t *)calloc(rcnt, sizeof(*ritems));
                    rct_bufs = (uint8_t **)calloc(rcnt, sizeof(uint8_t *));
                    if ((ritems == NULL) || (rct_bufs == NULL)) {
                        ok = false;
                    } else {
                        size_t idx = 0u;
                        cur_it = sdoc.nodes[items_idx].first_child;
                        while ((cur_it != SIZE_MAX) && ok) {
                            if (sdoc.nodes[cur_it].type != J_OBJ) { ok = false; break; }
                            const char *sid_hex = jobj_get_str(&sdoc, cur_it, "secret_id");
                            const char *ct_b64  = jobj_get_str(&sdoc, cur_it, "ciphertext_b64");
                            rct_bufs[idx] = (uint8_t *)malloc(ASH_SYNC_SEC_CT_MAX);
                            size_t rct_len = 0u;
                            if ((rct_bufs[idx] == NULL) || (sid_hex == NULL) || (strlen(sid_hex) != 32u) ||
                                !ash_hex_decode(sid_hex, ritems[idx].secret_id, ASH_ACC_ID_BYTES) ||
                                (ct_b64 == NULL) || !ash_http_base64_decode(ct_b64, rct_bufs[idx], ASH_SYNC_SEC_CT_MAX, &rct_len) ||
                                (rct_len == 0u)) {
                                ok = false;
                                break;
                            }
                            if (!jobj_get_u32(&sdoc, cur_it, "key_epoch", &ritems[idx].key_epoch)) {
                                ok = false;
                                break;
                            }
                            (void)jobj_get_u64(&sdoc, cur_it, "base_version", &ritems[idx].base_version);
                            ritems[idx].deleted = jobj_get_bool(&sdoc, cur_it, "deleted", false);
                            ritems[idx].ct_len  = (uint16_t)rct_len;
                            ritems[idx].ct      = rct_bufs[idx];
                            idx++;
                            cur_it = sdoc.nodes[cur_it].next_sibling;
                        }
                    }
                }
            }
        }
        jdoc_free(&sdoc);

        ash_acc_err_detail_t detail = { 0 };
        uint32_t out_epoch = 0u;
        ash_acc_err_t err = (ok && !bad_proof_fmt)
            ? ash_account_put_secrets_envelope(srv->cfg.acc_svc, bearer, new_epoch, has_exp_epoch, exp_epoch,
                                               &kdf, pass_env, (uint16_t)pass_len, rec_env, (uint16_t)rec_len,
                                               new_ver, has_old_proof, old_key, proof_hmac,
                                               ritems, rcnt, &out_epoch, &detail)
            : ASH_ACC_ERR_INVALID_ARG;

        if (rct_bufs != NULL) {
            for (size_t i = 0u; i < rcnt; ++i) {
                if (rct_bufs[i] != NULL) {
                    ash_secure_zero(rct_bufs[i], ASH_SYNC_SEC_CT_MAX);
                    free(rct_bufs[i]);
                }
            }
            free(rct_bufs);
        }
        free(ritems);
        ash_secure_zero(old_key, sizeof(old_key));
        ash_secure_zero(proof_hmac, sizeof(proof_hmac));

        if (bad_proof_fmt) {
            audit_acc_reason(srv, "proof_invalid", client_ip, NULL, NULL);
            send_json_error(sock, 401, "Unauthorized", "proof_invalid", "Invalid secrets proof", NULL);
            return;
        }
        if (!ok) {
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Missing or invalid fields", NULL);
            return;
        }
        if (err == ASH_ACC_ERR_CONFLICT) {
            hbuf_t b = { 0 };
            hbuf_puts(&b, "{\"error\":\"epoch_mismatch\",\"message\":\"Secrets key epoch mismatch\",\"current_sec_key_epoch\":");
            hbuf_put_u64(&b, out_epoch);
            hbuf_puts(&b, "}");
            if (!b.oom && (b.data != NULL)) {
                send_http_response(sock, 409, "Conflict", "application/json; charset=utf-8", b.data, b.len);
            }
            hbuf_free(&b);
            return;
        }
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"sec_key_epoch\":");
        hbuf_put_u64(&b, out_epoch);
        hbuf_puts(&b, "}");
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if ((strcmp(method, "DELETE") == 0) && (strcmp(path, "/api/v1/sync/secrets") == 0)) {
        jdoc_t sdoc = { 0 };
        if ((body_len == 0u) || !jdoc_parse(&sdoc, body, body_len) || (sdoc.nodes[0].type != J_OBJ)) {
            jdoc_free(&sdoc);
            audit_acc_reason(srv, "wrong_password", client_ip, NULL, NULL);
            send_json_error(sock, 401, "Unauthorized", "wrong_password", "Account password required", NULL);
            return;
        }
        const char *ver_b64 = jobj_get_str(&sdoc, 0u, "auth_verifier");
        uint8_t verifier[ASH_ACC_VERIFIER_LEN];
        bool ok = (ver_b64 != NULL) && ash_base64_decode_exact(ver_b64, verifier, sizeof(verifier));
        jdoc_free(&sdoc);
        if (!ok) {
            ash_secure_zero(verifier, sizeof(verifier));
            audit_acc_reason(srv, "wrong_password", client_ip, NULL, NULL);
            send_json_error(sock, 401, "Unauthorized", "wrong_password", "Wrong account password", NULL);
            return;
        }
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_clear_secrets(srv->cfg.acc_svc, client_ip, bearer, verifier, &detail);
        ash_secure_zero(verifier, sizeof(verifier));
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        static const char k_ok[] = "{\"ok\":true}";
        send_http_response(sock, 200, "OK", "application/json; charset=utf-8", k_ok, sizeof(k_ok) - 1u);
        return;
    }

    if ((strcmp(method, "GET") == 0) && (strcmp(path, "/api/v1/sync/secrets") == 0)) {
        uint64_t since_seq = 0ULL;
        uint64_t lim64 = 256ULL;
        (void)query_get_u64(query, "since_seq", &since_seq);
        (void)query_get_u64(query, "limit", &lim64);
        if (lim64 == 0ULL) lim64 = 1ULL;
        if (lim64 > 256ULL) lim64 = 256ULL;
        uint32_t lim = (uint32_t)lim64;

        ash_sync_sec_view_t *items = (ash_sync_sec_view_t *)calloc(lim, sizeof(ash_sync_sec_view_t));
        if (items == NULL) {
            send_json_error(sock, 500, "Internal Server Error", "storage_error", "Out of memory", NULL);
            return;
        }
        uint32_t sec_epoch = 0u;
        uint64_t srv_seq = 0ULL, min_ret_seq = 0ULL;
        bool has_more = false;
        size_t cnt = 0u;
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_pull_secrets(srv->cfg.acc_svc, bearer, since_seq, lim,
                                                     &sec_epoch, &srv_seq, &min_ret_seq, &has_more,
                                                     items, lim, &cnt, &detail);
        if (err == ASH_ACC_ERR_GONE) {
            free(items);
            hbuf_t b = { 0 };
            hbuf_puts(&b, "{\"error\":\"cursor_expired\",\"message\":\"Sync cursor expired\",\"min_retained_seq\":");
            hbuf_put_u64(&b, min_ret_seq);
            hbuf_puts(&b, "}");
            if (!b.oom && (b.data != NULL)) {
                send_http_response(sock, 410, "Gone", "application/json; charset=utf-8", b.data, b.len);
            }
            hbuf_free(&b);
            return;
        }
        if (err != ASH_ACC_OK) {
            free(items);
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"sec_key_epoch\":");
        hbuf_put_u64(&b, sec_epoch);
        hbuf_puts(&b, ",\"server_seq\":");
        hbuf_put_u64(&b, srv_seq);
        hbuf_puts(&b, ",\"min_retained_seq\":");
        hbuf_put_u64(&b, min_ret_seq);
        hbuf_puts(&b, ",\"has_more\":");
        hbuf_puts(&b, has_more ? "true" : "false");
        hbuf_puts(&b, ",\"items\":[");
        for (size_t i = 0u; i < cnt; ++i) {
            if (i > 0u) hbuf_puts(&b, ",");
            append_sync_sec_view_json(&b, &items[i]);
        }
        hbuf_puts(&b, "]}");
        free(items);
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    static const char k_sync_sec_pfx[] = "/api/v1/sync/secrets/";
    if ((strcmp(method, "PUT") == 0) && (strncmp(path, k_sync_sec_pfx, sizeof(k_sync_sec_pfx) - 1u) == 0)) {
        const char *hex_str = path + (sizeof(k_sync_sec_pfx) - 1u);
        uint8_t sec_id[ASH_ACC_ID_BYTES];
        if ((strlen(hex_str) != 32u) || !ash_hex_decode(hex_str, sec_id, sizeof(sec_id))) {
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Invalid secret_id", NULL);
            return;
        }
        jdoc_t sdoc = { 0 };
        if ((body_len == 0u) || !jdoc_parse(&sdoc, body, body_len) || (sdoc.nodes[0].type != J_OBJ)) {
            jdoc_free(&sdoc);
            send_json_error(sock, 400, "Bad Request", "invalid_json", "Malformed JSON body", NULL);
            return;
        }
        uint64_t base_ver = 0ULL;
        uint32_t key_epoch = 0u;
        const char *mut_id = jobj_get_str(&sdoc, 0u, "client_mutation_id");
        const char *ct_b64 = jobj_get_str(&sdoc, 0u, "ciphertext_b64");
        bool deleted = jobj_get_bool(&sdoc, 0u, "deleted", false);
        uint8_t *ct_raw = (uint8_t *)malloc(ASH_SYNC_SEC_CT_MAX);
        size_t ct_len = 0u;
        bool parse_ok = (ct_raw != NULL) &&
                        jobj_get_u64(&sdoc, 0u, "base_version", &base_ver) &&
                        jobj_get_u32(&sdoc, 0u, "key_epoch", &key_epoch) &&
                        (mut_id != NULL) && (ct_b64 != NULL) &&
                        ash_http_base64_decode(ct_b64, ct_raw, ASH_SYNC_SEC_CT_MAX, &ct_len) &&
                        (ct_len > 0u);
        char mut_copy[ASH_SYNC_CLIENT_MUT_MAX] = { 0 };
        if (parse_ok && (strlen(mut_id) < sizeof(mut_copy))) {
            snprintf(mut_copy, sizeof(mut_copy), "%s", mut_id);
        } else {
            parse_ok = false;
        }
        jdoc_free(&sdoc);
        if (!parse_ok) {
            free(ct_raw);
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Missing or invalid fields", NULL);
            return;
        }

        ash_sync_sec_put_result_t *res = (ash_sync_sec_put_result_t *)calloc(1u, sizeof(*res));
        if (res == NULL) {
            free(ct_raw);
            send_json_error(sock, 500, "Internal Server Error", "storage_error", "Out of memory", NULL);
            return;
        }
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_put_secret(srv->cfg.acc_svc, bearer, sec_id, base_ver,
                                                   has_if_match, if_match_ver, mut_copy, key_epoch,
                                                   deleted, ct_raw, (uint16_t)ct_len, res, &detail);
        free(ct_raw);
        if (err == ASH_ACC_ERR_CONFLICT) {
            hbuf_t b = { 0 };
            if (res->conflict_kind == ASH_SYNC_CONFLICT_EPOCH) {
                hbuf_puts(&b, "{\"error\":\"epoch_mismatch\",\"message\":\"Secrets key epoch mismatch\",\"current_sec_epoch\":");
                hbuf_put_u64(&b, res->current_sec_epoch);
                hbuf_puts(&b, "}");
            } else {
                hbuf_puts(&b, "{\"error\":\"version_mismatch\",\"message\":\"Version conflict\"");
                if (res->has_server_record) {
                    hbuf_puts(&b, ",\"server_record\":");
                    append_sync_sec_view_json(&b, &res->server_record);
                }
                hbuf_puts(&b, "}");
            }
            free(res);
            if (!b.oom && (b.data != NULL)) {
                send_http_response(sock, 409, "Conflict", "application/json; charset=utf-8", b.data, b.len);
            }
            hbuf_free(&b);
            return;
        }
        if (err != ASH_ACC_OK) {
            free(res);
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }

        char etag[64];
        snprintf(etag, sizeof(etag), "ETag: \"v%llu\"\r\n", (unsigned long long)res->version);
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"version\":");
        hbuf_put_u64(&b, res->version);
        hbuf_puts(&b, ",\"sync_seq\":");
        hbuf_put_u64(&b, res->sync_seq);
        hbuf_puts(&b, "}");
        free(res);
        send_json_ok_ex(sock, etag, &b);
        hbuf_free(&b);
        return;
    }
    if ((strcmp(method, "GET") == 0) && (strcmp(path, "/api/v1/sync/devices") == 0)) {
        uint64_t since_seq = 0ULL;
        uint64_t lim64 = 256ULL;
        (void)query_get_u64(query, "since_seq", &since_seq);
        (void)query_get_u64(query, "limit", &lim64);
        if (lim64 == 0ULL) lim64 = 1ULL;
        if (lim64 > 256ULL) lim64 = 256ULL;
        uint32_t lim = (uint32_t)lim64;

        ash_sync_dev_view_t *items = (ash_sync_dev_view_t *)calloc(lim, sizeof(ash_sync_dev_view_t));
        if (items == NULL) {
            send_json_error(sock, 500, "Internal Server Error", "storage_error", "Out of memory", NULL);
            return;
        }
        uint32_t cfg_epoch = 0u;
        uint8_t cfg_env[ASH_ACC_ENV_MAX];
        uint16_t cfg_env_len = 0u;
        uint64_t srv_seq = 0ULL, min_ret_seq = 0ULL;
        bool has_more = false;
        size_t cnt = 0u;
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_pull_devices(srv->cfg.acc_svc, bearer, since_seq, lim,
                                                     &cfg_epoch, cfg_env, &cfg_env_len,
                                                     &srv_seq, &min_ret_seq, &has_more,
                                                     items, lim, &cnt, &detail);
        if (err == ASH_ACC_ERR_GONE) {
            free(items);
            hbuf_t b = { 0 };
            hbuf_puts(&b, "{\"error\":\"cursor_expired\",\"message\":\"Sync cursor expired\",\"min_retained_seq\":");
            hbuf_put_u64(&b, min_ret_seq);
            hbuf_puts(&b, "}");
            if (!b.oom && (b.data != NULL)) {
                send_http_response(sock, 410, "Gone", "application/json; charset=utf-8", b.data, b.len);
            }
            hbuf_free(&b);
            return;
        }
        if (err != ASH_ACC_OK) {
            free(items);
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"cfg_key_epoch\":");
        hbuf_put_u64(&b, cfg_epoch);
        hbuf_puts(&b, ",\"cfg_key_envelope\":");
        hbuf_put_b64(&b, cfg_env, cfg_env_len);
        hbuf_puts(&b, ",\"server_seq\":");
        hbuf_put_u64(&b, srv_seq);
        hbuf_puts(&b, ",\"min_retained_seq\":");
        hbuf_put_u64(&b, min_ret_seq);
        hbuf_puts(&b, ",\"has_more\":");
        hbuf_puts(&b, has_more ? "true" : "false");
        hbuf_puts(&b, ",\"items\":[");
        for (size_t i = 0u; i < cnt; ++i) {
            if (i > 0u) hbuf_puts(&b, ",");
            append_sync_dev_view_json(&b, &items[i]);
        }
        hbuf_puts(&b, "]}");
        free(items);
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    static const char k_sync_dev_pfx[] = "/api/v1/sync/devices/";
    if ((strcmp(method, "PUT") == 0) && (strncmp(path, k_sync_dev_pfx, sizeof(k_sync_dev_pfx) - 1u) == 0)) {
        const char *hex_str = path + (sizeof(k_sync_dev_pfx) - 1u);
        uint8_t rec_id[ASH_ACC_ID_BYTES];
        if ((strlen(hex_str) != 32u) || !ash_hex_decode(hex_str, rec_id, sizeof(rec_id))) {
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Invalid record_id", NULL);
            return;
        }
        jdoc_t sdoc = { 0 };
        if ((body_len == 0u) || !jdoc_parse(&sdoc, body, body_len) || (sdoc.nodes[0].type != J_OBJ)) {
            jdoc_free(&sdoc);
            send_json_error(sock, 400, "Bad Request", "invalid_json", "Malformed JSON body", NULL);
            return;
        }
        uint64_t base_ver = 0ULL;
        uint32_t key_epoch = 0u;
        const char *mut_id = jobj_get_str(&sdoc, 0u, "client_mutation_id");
        const char *ct_b64 = jobj_get_str(&sdoc, 0u, "ciphertext_b64");
        bool deleted = jobj_get_bool(&sdoc, 0u, "deleted", false);
        uint8_t *ct_raw = (uint8_t *)malloc(ASH_SYNC_DEV_CT_MAX);
        size_t ct_len = 0u;
        bool parse_ok = (ct_raw != NULL) &&
                        jobj_get_u64(&sdoc, 0u, "base_version", &base_ver) &&
                        jobj_get_u32(&sdoc, 0u, "key_epoch", &key_epoch) &&
                        (mut_id != NULL) && (ct_b64 != NULL) &&
                        ash_http_base64_decode(ct_b64, ct_raw, ASH_SYNC_DEV_CT_MAX, &ct_len) &&
                        (ct_len > 0u);
        char mut_copy[ASH_SYNC_CLIENT_MUT_MAX] = { 0 };
        if (parse_ok && (strlen(mut_id) < sizeof(mut_copy))) {
            snprintf(mut_copy, sizeof(mut_copy), "%s", mut_id);
        } else {
            parse_ok = false;
        }
        jdoc_free(&sdoc);
        if (!parse_ok) {
            free(ct_raw);
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Missing or invalid fields", NULL);
            return;
        }

        ash_sync_dev_put_result_t *res = (ash_sync_dev_put_result_t *)calloc(1u, sizeof(*res));
        if (res == NULL) {
            free(ct_raw);
            send_json_error(sock, 500, "Internal Server Error", "storage_error", "Out of memory", NULL);
            return;
        }
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_put_device(srv->cfg.acc_svc, bearer, rec_id, base_ver,
                                                   has_if_match, if_match_ver, mut_copy, key_epoch,
                                                   deleted, ct_raw, (uint16_t)ct_len, res, &detail);
        free(ct_raw);
        if (err == ASH_ACC_ERR_CONFLICT) {
            hbuf_t b = { 0 };
            if (res->conflict_kind == ASH_SYNC_CONFLICT_EPOCH) {
                hbuf_puts(&b, "{\"error\":\"epoch_mismatch\",\"message\":\"Key epoch changed\",\"current_cfg_epoch\":");
                hbuf_put_u64(&b, res->current_cfg_epoch);
                hbuf_puts(&b, ",\"cfg_key_envelope\":");
                hbuf_put_b64(&b, res->cfg_env, res->cfg_env_len);
                hbuf_puts(&b, "}");
            } else {
                hbuf_puts(&b, "{\"error\":\"version_mismatch\",\"message\":\"Version conflict\"");
                if (res->has_server_record) {
                    hbuf_puts(&b, ",\"server_record\":");
                    append_sync_dev_view_json(&b, &res->server_record);
                }
                hbuf_puts(&b, "}");
            }
            free(res);
            if (!b.oom && (b.data != NULL)) {
                send_http_response(sock, 409, "Conflict", "application/json; charset=utf-8", b.data, b.len);
            }
            hbuf_free(&b);
            return;
        }
        if (err != ASH_ACC_OK) {
            free(res);
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }

        char etag[64];
        snprintf(etag, sizeof(etag), "ETag: \"v%llu\"\r\n", (unsigned long long)res->version);
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"version\":");
        hbuf_put_u64(&b, res->version);
        hbuf_puts(&b, ",\"sync_seq\":");
        hbuf_put_u64(&b, res->sync_seq);
        hbuf_puts(&b, "}");
        free(res);
        send_json_ok_ex(sock, etag, &b);
        hbuf_free(&b);
        return;
    }

    if ((strcmp(method, "GET") == 0) &&
        ((strcmp(path, "/api/v1/sync/settings/basic") == 0) ||
         (strcmp(path, "/api/v1/sync/settings/advanced") == 0))) {
        bool is_adv = (strcmp(path, "/api/v1/sync/settings/advanced") == 0);
        ash_sync_cfg_view_t *view = (ash_sync_cfg_view_t *)calloc(1u, sizeof(*view));
        if (view == NULL) {
            send_json_error(sock, 500, "Internal Server Error", "storage_error", "Out of memory", NULL);
            return;
        }
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_get_settings(srv->cfg.acc_svc, bearer, is_adv, view, &detail);
        if (err == ASH_ACC_ERR_NOT_FOUND) {
            hbuf_t b = { 0 };
            hbuf_puts(&b, "{\"error\":\"not_found\",\"message\":\"Settings category not initialized\",\"cfg_key_epoch\":");
            hbuf_put_u64(&b, view->cfg_key_epoch);
            hbuf_puts(&b, ",\"cfg_key_envelope\":");
            hbuf_put_b64(&b, view->cfg_env, view->cfg_env_len);
            hbuf_puts(&b, "}");
            free(view);
            if (!b.oom && (b.data != NULL)) {
                send_http_response(sock, 404, "Not Found", "application/json; charset=utf-8", b.data, b.len);
            }
            hbuf_free(&b);
            return;
        }
        if (err != ASH_ACC_OK) {
            free(view);
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        char etag[64];
        snprintf(etag, sizeof(etag), "ETag: \"v%llu\"\r\n", (unsigned long long)view->version);
        hbuf_t b = { 0 };
        append_sync_cfg_view_json(&b, view);
        free(view);
        send_json_ok_ex(sock, etag, &b);
        hbuf_free(&b);
        return;
    }

    if ((strcmp(method, "PUT") == 0) &&
        ((strcmp(path, "/api/v1/sync/settings/basic") == 0) ||
         (strcmp(path, "/api/v1/sync/settings/advanced") == 0))) {
        bool is_adv = (strcmp(path, "/api/v1/sync/settings/advanced") == 0);
        jdoc_t sdoc = { 0 };
        if ((body_len == 0u) || !jdoc_parse(&sdoc, body, body_len) || (sdoc.nodes[0].type != J_OBJ)) {
            jdoc_free(&sdoc);
            send_json_error(sock, 400, "Bad Request", "invalid_json", "Malformed JSON body", NULL);
            return;
        }
        uint64_t base_ver = 0ULL;
        uint32_t cfg_epoch = 0u;
        uint32_t schema_u32 = 1u;
        bool schema_ok = (jobj_get(&sdoc, 0u, "schema_version") == SIZE_MAX) ||
                         (jobj_get_u32(&sdoc, 0u, "schema_version", &schema_u32) && (schema_u32 <= 65535u));
        const char *mut_id = jobj_get_str(&sdoc, 0u, "client_mutation_id");
        const char *ct_b64 = jobj_get_str(&sdoc, 0u, "ciphertext_b64");
        uint8_t *ct_raw = (uint8_t *)malloc(ASH_SYNC_CFG_CT_MAX);
        size_t ct_len = 0u;
        bool parse_ok = (ct_raw != NULL) &&
                        schema_ok &&
                        jobj_get_u64(&sdoc, 0u, "base_version", &base_ver) &&
                        jobj_get_u32(&sdoc, 0u, "cfg_key_epoch", &cfg_epoch) &&
                        (mut_id != NULL) && (ct_b64 != NULL) &&
                        ash_http_base64_decode(ct_b64, ct_raw, ASH_SYNC_CFG_CT_MAX, &ct_len) &&
                        (ct_len > 0u);
        char mut_copy[ASH_SYNC_CLIENT_MUT_MAX] = { 0 };
        if (parse_ok && (strlen(mut_id) < sizeof(mut_copy))) {
            snprintf(mut_copy, sizeof(mut_copy), "%s", mut_id);
        } else {
            parse_ok = false;
        }
        jdoc_free(&sdoc);
        if (!parse_ok) {
            free(ct_raw);
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Missing or invalid fields", NULL);
            return;
        }

        ash_sync_cfg_put_result_t *res = (ash_sync_cfg_put_result_t *)calloc(1u, sizeof(*res));
        if (res == NULL) {
            free(ct_raw);
            send_json_error(sock, 500, "Internal Server Error", "storage_error", "Out of memory", NULL);
            return;
        }
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_put_settings(srv->cfg.acc_svc, bearer, is_adv, base_ver,
                                                     has_if_match, if_match_ver, mut_copy, cfg_epoch,
                                                     (uint16_t)schema_u32, ct_raw, (uint32_t)ct_len,
                                                     res, &detail);
        ash_secure_zero(ct_raw, ct_len);
        free(ct_raw);
        if (err == ASH_ACC_ERR_CONFLICT) {
            hbuf_t b = { 0 };
            if (res->conflict_kind == ASH_SYNC_CONFLICT_EPOCH) {
                hbuf_puts(&b, "{\"error\":\"epoch_mismatch\",\"message\":\"Key epoch changed\",\"cfg_key_epoch\":");
                hbuf_put_u64(&b, res->cfg_key_epoch);
                hbuf_puts(&b, ",\"cfg_key_envelope\":");
                hbuf_put_b64(&b, res->cfg_env, res->cfg_env_len);
                hbuf_puts(&b, "}");
            } else {
                hbuf_puts(&b, "{\"error\":\"version_mismatch\",\"message\":\"Version conflict\"");
                if (res->has_server_record) {
                    hbuf_puts(&b, ",\"server_record\":");
                    append_sync_cfg_view_json(&b, &res->server_record);
                }
                hbuf_puts(&b, "}");
            }
            free(res);
            if (!b.oom && (b.data != NULL)) {
                send_http_response(sock, 409, "Conflict", "application/json; charset=utf-8", b.data, b.len);
            }
            hbuf_free(&b);
            return;
        }
        if (err != ASH_ACC_OK) {
            free(res);
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }

        char etag[64];
        snprintf(etag, sizeof(etag), "ETag: \"v%llu\"\r\n", (unsigned long long)res->version);
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"version\":");
        hbuf_put_u64(&b, res->version);
        hbuf_puts(&b, ",\"cfg_key_epoch\":");
        hbuf_put_u64(&b, res->cfg_key_epoch);
        hbuf_puts(&b, "}");
        free(res);
        send_json_ok_ex(sock, etag, &b);
        hbuf_free(&b);
        return;
    }

    if ((strcmp(method, "POST") == 0) && (strcmp(path, "/api/v1/sync/rotate-cfg-key") == 0)) {
        jdoc_t sdoc = { 0 };
        if ((body_len == 0u) || !jdoc_parse(&sdoc, body, body_len) || (sdoc.nodes[0].type != J_OBJ)) {
            jdoc_free(&sdoc);
            send_json_error(sock, 400, "Bad Request", "invalid_json", "Malformed JSON body", NULL);
            return;
        }
        uint32_t base_epoch = 0u;
        uint64_t base_dev_seq = 0ULL, base_basic_ver = 0ULL, base_adv_ver = 0ULL;
        const char *env_b64   = jobj_get_str(&sdoc, 0u, "cfg_key_envelope");
        const char *basic_b64 = jobj_get_str(&sdoc, 0u, "basic_ciphertext_b64");
        const char *adv_b64   = jobj_get_str(&sdoc, 0u, "advanced_ciphertext_b64");
        uint8_t cfg_env[ASH_ACC_ENV_MAX];
        size_t cfg_env_len = 0u;
        uint8_t *basic_ct = NULL, *adv_ct = NULL;
        size_t basic_len = 0u, adv_len = 0u;

        bool ok = jobj_get_u32(&sdoc, 0u, "base_cfg_epoch", &base_epoch) &&
                  jobj_get_u64(&sdoc, 0u, "base_dev_sync_seq", &base_dev_seq) &&
                  jobj_get_u64(&sdoc, 0u, "base_basic_version", &base_basic_ver) &&
                  jobj_get_u64(&sdoc, 0u, "base_advanced_version", &base_adv_ver) &&
                  (env_b64 != NULL) &&
                  ash_http_base64_decode(env_b64, cfg_env, sizeof(cfg_env), &cfg_env_len) &&
                  (cfg_env_len > 0u);

        if (ok && (basic_b64 != NULL) && (basic_b64[0] != '\0')) {
            basic_ct = (uint8_t *)malloc(ASH_SYNC_CFG_CT_MAX);
            if ((basic_ct == NULL) ||
                !ash_http_base64_decode(basic_b64, basic_ct, ASH_SYNC_CFG_CT_MAX, &basic_len) ||
                (basic_len == 0u)) {
                ok = false;
            }
        }
        if (ok && (adv_b64 != NULL) && (adv_b64[0] != '\0')) {
            adv_ct = (uint8_t *)malloc(ASH_SYNC_CFG_CT_MAX);
            if ((adv_ct == NULL) ||
                !ash_http_base64_decode(adv_b64, adv_ct, ASH_SYNC_CFG_CT_MAX, &adv_len) ||
                (adv_len == 0u)) {
                ok = false;
            }
        }

        ash_sync_rotate_dev_item_t *ditems = NULL;
        uint8_t **dct_bufs = NULL;
        size_t dcnt = 0u;
        size_t devs_idx = jobj_get(&sdoc, 0u, "devices");
        if (ok && (devs_idx != SIZE_MAX)) {
            if (sdoc.nodes[devs_idx].type != J_ARR) {
                ok = false;
            } else {
                size_t cur_it = sdoc.nodes[devs_idx].first_child;
                while (cur_it != SIZE_MAX) {
                    dcnt++;
                    cur_it = sdoc.nodes[cur_it].next_sibling;
                }
                if (ok && (dcnt > 0u)) {
                    ditems   = (ash_sync_rotate_dev_item_t *)calloc(dcnt, sizeof(*ditems));
                    dct_bufs = (uint8_t **)calloc(dcnt, sizeof(uint8_t *));
                    if ((ditems == NULL) || (dct_bufs == NULL)) {
                        ok = false;
                    } else {
                        size_t idx = 0u;
                        cur_it = sdoc.nodes[devs_idx].first_child;
                        while ((cur_it != SIZE_MAX) && ok) {
                            if (sdoc.nodes[cur_it].type != J_OBJ) { ok = false; break; }
                            const char *rid_hex = jobj_get_str(&sdoc, cur_it, "record_id");
                            const char *ct_b64  = jobj_get_str(&sdoc, cur_it, "ciphertext_b64");
                            dct_bufs[idx] = (uint8_t *)malloc(ASH_SYNC_DEV_CT_MAX);
                            size_t dct_len = 0u;
                            if ((dct_bufs[idx] == NULL) || (rid_hex == NULL) || (strlen(rid_hex) != 32u) ||
                                !ash_hex_decode(rid_hex, ditems[idx].record_id, ASH_ACC_ID_BYTES) ||
                                (ct_b64 == NULL) ||
                                !ash_http_base64_decode(ct_b64, dct_bufs[idx], ASH_SYNC_DEV_CT_MAX, &dct_len) ||
                                (dct_len == 0u)) {
                                ok = false;
                                break;
                            }
                            ditems[idx].deleted = jobj_get_bool(&sdoc, cur_it, "deleted", false);
                            ditems[idx].ct_len  = (uint16_t)dct_len;
                            ditems[idx].ct      = dct_bufs[idx];
                            idx++;
                            cur_it = sdoc.nodes[cur_it].next_sibling;
                        }
                    }
                }
            }
        }
        jdoc_free(&sdoc);

        ash_acc_err_detail_t detail = { 0 };
        uint32_t new_epoch = 0u;
        ash_acc_err_t err = ok
            ? ash_account_rotate_cfg_key(srv->cfg.acc_svc, bearer,
                                           base_epoch, base_dev_seq, base_basic_ver, base_adv_ver,
                                           cfg_env, (uint16_t)cfg_env_len,
                                           basic_ct, (uint32_t)basic_len,
                                           adv_ct, (uint32_t)adv_len,
                                           ditems, dcnt, &new_epoch, &detail)
            : ASH_ACC_ERR_INVALID_ARG;

        ash_secure_zero(cfg_env, sizeof(cfg_env));
        if (basic_ct != NULL) { ash_secure_zero(basic_ct, ASH_SYNC_CFG_CT_MAX); free(basic_ct); }
        if (adv_ct != NULL) { ash_secure_zero(adv_ct, ASH_SYNC_CFG_CT_MAX); free(adv_ct); }
        if (dct_bufs != NULL) {
            for (size_t i = 0u; i < dcnt; ++i) {
                if (dct_bufs[i] != NULL) {
                    ash_secure_zero(dct_bufs[i], ASH_SYNC_DEV_CT_MAX);
                    free(dct_bufs[i]);
                }
            }
            free(dct_bufs);
        }
        free(ditems);

        if (err == ASH_ACC_ERR_CONFLICT) {
            send_json_error(sock, 409, "Conflict", "stale_cursor",
                            "Sync cursor changed before key rotation", NULL);
            return;
        }
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"cfg_key_epoch\":");
        hbuf_put_u64(&b, new_epoch);
        hbuf_puts(&b, "}");
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if ((strcmp(method, "GET") == 0) && (strcmp(path, "/api/v1/account/meta") == 0)) {
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"service\":\"AshDesk Account Service\",\"api_version\":1,\"terms_url\":");
        hbuf_put_json_str(&b, srv->terms_url);
        hbuf_puts(&b, ",\"privacy_url\":");
        hbuf_put_json_str(&b, srv->privacy_url);
        hbuf_puts(&b, "}");
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if ((strcmp(method, "GET") == 0) && (strcmp(path, "/terms") == 0)) {
        static const char k_terms[] =
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>AshDesk Terms</title></head>"
            "<body><h1>AshDesk Terms of Use</h1>"
            "<p>Zero-knowledge end-to-end encrypted account &amp; sync service.</p>"
            "</body></html>\n";
        send_http_response(sock, 200, "OK", "text/html; charset=utf-8", k_terms, sizeof(k_terms) - 1u);
        return;
    }

    if ((strcmp(method, "GET") == 0) && (strcmp(path, "/privacy") == 0)) {
        static const char k_priv[] =
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>AshDesk Privacy</title></head>"
            "<body><h1>AshDesk Privacy Policy</h1>"
            "<p>The server stores your email, signed-in device metadata, password verifier hash, "
            "and encrypted envelopes/ciphertexts that only your client keys can decrypt.</p>"
            "</body></html>\n";
        send_http_response(sock, 200, "OK", "text/html; charset=utf-8", k_priv, sizeof(k_priv) - 1u);
        return;
    }

    if ((strcmp(method, "GET") == 0) && (strcmp(path, "/api/v1/account/devices") == 0)) {
        ash_acc_device_info_t stack_devs[ASH_ACC_MAX_DEVICES];
        ash_acc_device_info_t *dyn_devs = NULL;
        const ash_acc_device_info_t *devs = stack_devs;
        size_t cnt = 0u;
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_list_devices(srv->cfg.acc_svc, bearer, stack_devs, ASH_ACC_MAX_DEVICES,
                                                     &cnt, &detail);
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        if (cnt > ASH_ACC_MAX_DEVICES) {
            size_t cap = cnt;
            dyn_devs = (ash_acc_device_info_t *)calloc(cap, sizeof(*dyn_devs));
            if (dyn_devs == NULL) {
                send_json_error(sock, 500, "Internal Server Error", "storage_error", "Out of memory", NULL);
                return;
            }
            size_t cnt2 = 0u;
            err = ash_account_list_devices(srv->cfg.acc_svc, bearer, dyn_devs, cap, &cnt2, &detail);
            if (err != ASH_ACC_OK) {
                free(dyn_devs);
                audit_acc_err(srv, err, client_ip, NULL, NULL);
                send_acc_error(sock, err, &detail);
                return;
            }
            cnt  = (cnt2 < cap) ? cnt2 : cap;
            devs = dyn_devs;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"devices\":[");
        for (size_t i = 0u; i < cnt; ++i) {
            if (i > 0u) hbuf_puts(&b, ",");
            hbuf_puts(&b, "{\"device_id\":");
            hbuf_put_json_str(&b, devs[i].device_id);
            hbuf_puts(&b, ",\"device_name\":");
            hbuf_put_json_str(&b, devs[i].device_name);
            hbuf_puts(&b, ",\"device_code\":");
            hbuf_put_json_str(&b, devs[i].device_code);
            hbuf_puts(&b, ",\"platform\":");
            hbuf_put_json_str(&b, devs[i].platform);
            hbuf_puts(&b, ",\"last_seen_ms\":");
            hbuf_put_u64(&b, devs[i].last_seen_ms);
            hbuf_puts(&b, ",\"is_current\":");
            hbuf_puts(&b, devs[i].is_current ? "true}" : "false}");
        }
        hbuf_puts(&b, "]}");
        free(dyn_devs);
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    static const char k_dev_pfx[] = "/api/v1/account/devices/";
    if ((strcmp(method, "DELETE") == 0) && (strncmp(path, k_dev_pfx, sizeof(k_dev_pfx) - 1u) == 0)) {
        char target_id[ASH_ACC_DEV_ID_MAX];
        if (!url_decode_segment(path + (sizeof(k_dev_pfx) - 1u), target_id, sizeof(target_id))) {
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Invalid device_id", NULL);
            return;
        }
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_remove_device(srv->cfg.acc_svc, bearer, target_id, &detail);
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        static const char k_ok[] = "{\"ok\":true}";
        send_http_response(sock, 200, "OK", "application/json; charset=utf-8", k_ok, sizeof(k_ok) - 1u);
        return;
    }

    if (strcmp(method, "POST") != 0) {
        send_json_error(sock, 404, "Not Found", "not_found", "Endpoint not found", NULL);
        return;
    }

    /* /logout may pass empty body when using Bearer only */
    jdoc_t doc = { 0 };
    bool has_doc = false;
    if (body_len > 0u) {
        if (!jdoc_parse(&doc, body, body_len) || (doc.nodes[0].type != J_OBJ)) {
            jdoc_free(&doc);
            send_json_error(sock, 400, "Bad Request", "invalid_json", "Malformed JSON body", NULL);
            return;
        }
        has_doc = true;
    } else if (strcmp(path, "/api/v1/account/logout") != 0) {
        send_json_error(sock, 400, "Bad Request", "invalid_json", "JSON body required", NULL);
        return;
    }

    if (strcmp(path, "/api/v1/account/logout") == 0) {
        const char *ref_tok = has_doc ? jobj_get_str(&doc, 0u, "refresh_token") : NULL;
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_logout(srv->cfg.acc_svc, bearer, ref_tok, &detail);
        jdoc_free(&doc);
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        static const char k_ok[] = "{\"ok\":true}";
        send_http_response(sock, 200, "OK", "application/json; charset=utf-8", k_ok, sizeof(k_ok) - 1u);
        return;
    }

    if (strcmp(path, "/api/v1/account/send-code") == 0) {
        const char *email = jobj_get_str(&doc, 0u, "email");
        const char *purp  = jobj_get_str(&doc, 0u, "purpose");
        char email_copy[ASH_ACC_EMAIL_MAX] = { 0 };
        copy_jstr(&doc, 0u, "email", email_copy, sizeof(email_copy));
        ash_acc_otp_purpose_t purpose = ASH_ACC_PURPOSE_REGISTER;
        bool valid_purp = false;
        if (purp != NULL) {
            if (strcmp(purp, "register") == 0) {
                purpose    = ASH_ACC_PURPOSE_REGISTER;
                valid_purp = true;
            } else if (strcmp(purp, "reset_password") == 0) {
                purpose    = ASH_ACC_PURPOSE_RESET_PASSWORD;
                valid_purp = true;
            }
        }
        uint32_t cooldown = 0u, ttl = 0u;
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = valid_purp
            ? ash_account_send_code(srv->cfg.acc_svc, client_ip, email, purpose, &cooldown, &ttl, &detail)
            : ASH_ACC_ERR_INVALID_ARG;
        jdoc_free(&doc);
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, email_copy, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"ok\":true,\"cooldown_sec\":");
        hbuf_put_u64(&b, cooldown);
        hbuf_puts(&b, ",\"ttl_sec\":");
        hbuf_put_u64(&b, ttl);
        hbuf_puts(&b, "}");
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if (strcmp(path, "/api/v1/account/prelogin") == 0) {
        const char *email = jobj_get_str(&doc, 0u, "email");
        char email_copy[ASH_ACC_EMAIL_MAX] = { 0 };
        copy_jstr(&doc, 0u, "email", email_copy, sizeof(email_copy));
        ash_acc_kdf_t kdf = { 0 };
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_prelogin(srv->cfg.acc_svc, email, &kdf, &detail);
        jdoc_free(&doc);
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, email_copy, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"kdf_alg\":\"argon2id\",\"kdf_salt\":");
        hbuf_put_b64(&b, kdf.salt, ASH_ACC_KDF_SALT_LEN);
        hbuf_puts(&b, ",\"m\":");
        hbuf_put_u64(&b, kdf.m_kib);
        hbuf_puts(&b, ",\"t\":");
        hbuf_put_u64(&b, kdf.t);
        hbuf_puts(&b, ",\"p\":");
        hbuf_put_u64(&b, kdf.p);
        hbuf_puts(&b, "}");
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if (strcmp(path, "/api/v1/account/register") == 0) {
        const char *email   = jobj_get_str(&doc, 0u, "email");
        const char *code    = jobj_get_str(&doc, 0u, "code");
        const char *ver_b64 = jobj_get_str(&doc, 0u, "auth_verifier");
        const char *env_b64 = jobj_get_str(&doc, 0u, "cfg_key_envelope");
        bool keep           = jobj_get_bool(&doc, 0u, "keep_signed_in", true);
        uint32_t epoch      = 1u;
        (void)jobj_get_u32(&doc, 0u, "cfg_key_epoch", &epoch);
        char email_copy[ASH_ACC_EMAIL_MAX] = { 0 };
        copy_jstr(&doc, 0u, "email", email_copy, sizeof(email_copy));

        ash_acc_kdf_t kdf;
        ash_acc_device_input_t dev;
        memset(&kdf, 0, sizeof(kdf));
        memset(&dev, 0, sizeof(dev));
        uint8_t verifier[ASH_ACC_VERIFIER_LEN];
        uint8_t env_buf[ASH_ACC_ENV_MAX];
        size_t env_len = 0u;

        bool parse_ok = extract_kdf(&doc, jobj_get(&doc, 0u, "kdf"), &kdf) &&
                        extract_device(&doc, jobj_get(&doc, 0u, "device"), &dev) &&
                        (ver_b64 != NULL) && ash_base64_decode_exact(ver_b64, verifier, sizeof(verifier)) &&
                        (env_b64 != NULL) && ash_http_base64_decode(env_b64, env_buf, sizeof(env_buf), &env_len) &&
                        (env_len > 0u);
        if (!parse_ok) {
            jdoc_free(&doc);
            ash_secure_zero(verifier, sizeof(verifier));
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Missing or invalid fields", NULL);
            return;
        }
        ash_acc_auth_result_t res;
        ash_acc_err_detail_t detail;
        memset(&res, 0, sizeof(res));
        memset(&detail, 0, sizeof(detail));
        ash_acc_err_t err = ash_account_register(srv->cfg.acc_svc, client_ip, email, code, &kdf,
                                                 verifier, env_buf, (uint16_t)env_len, epoch, &dev, keep,
                                                 &res, &detail);
        jdoc_free(&doc);
        ash_secure_zero(verifier, sizeof(verifier));
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, email_copy, dev.device_id);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        append_auth_json(&b, &res);
        ash_secure_zero(&res, sizeof(res));
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if (strcmp(path, "/api/v1/account/login") == 0) {
        const char *email   = jobj_get_str(&doc, 0u, "email");
        const char *ver_b64 = jobj_get_str(&doc, 0u, "auth_verifier");
        bool keep           = jobj_get_bool(&doc, 0u, "keep_signed_in", true);
        char email_copy[ASH_ACC_EMAIL_MAX] = { 0 };
        copy_jstr(&doc, 0u, "email", email_copy, sizeof(email_copy));
        ash_acc_device_input_t dev;
        memset(&dev, 0, sizeof(dev));
        uint8_t verifier[ASH_ACC_VERIFIER_LEN];

        bool parse_ok = extract_device(&doc, jobj_get(&doc, 0u, "device"), &dev) &&
                        (ver_b64 != NULL) && ash_base64_decode_exact(ver_b64, verifier, sizeof(verifier));
        if (!parse_ok) {
            jdoc_free(&doc);
            ash_secure_zero(verifier, sizeof(verifier));
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Missing or invalid fields", NULL);
            return;
        }
        ash_acc_auth_result_t res;
        ash_acc_err_detail_t detail;
        memset(&res, 0, sizeof(res));
        memset(&detail, 0, sizeof(detail));
        ash_acc_err_t err = ash_account_login(srv->cfg.acc_svc, client_ip, email, verifier, &dev, keep, &res, &detail);
        jdoc_free(&doc);
        ash_secure_zero(verifier, sizeof(verifier));
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, email_copy, dev.device_id);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        append_auth_json(&b, &res);
        ash_secure_zero(&res, sizeof(res));
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if (strcmp(path, "/api/v1/account/token/refresh") == 0) {
        const char *ref_tok = jobj_get_str(&doc, 0u, "refresh_token");
        char new_acc[ASH_ACC_TOKEN_STR_MAX] = { 0 };
        char new_ref[ASH_ACC_TOKEN_STR_MAX] = { 0 };
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_refresh_token(srv->cfg.acc_svc, ref_tok, new_acc, new_ref, &detail);
        jdoc_free(&doc);
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"access_token\":");
        hbuf_put_json_str(&b, new_acc);
        hbuf_puts(&b, ",\"refresh_token\":");
        hbuf_put_json_str(&b, new_ref);
        hbuf_puts(&b, "}");
        ash_secure_zero(new_acc, sizeof(new_acc));
        ash_secure_zero(new_ref, sizeof(new_ref));
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if (strcmp(path, "/api/v1/account/reset-password/verify") == 0) {
        const char *email = jobj_get_str(&doc, 0u, "email");
        const char *code  = jobj_get_str(&doc, 0u, "code");
        char email_copy[ASH_ACC_EMAIL_MAX] = { 0 };
        copy_jstr(&doc, 0u, "email", email_copy, sizeof(email_copy));
        char ticket[ASH_ACC_TOKEN_STR_MAX] = { 0 };
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_reset_verify(srv->cfg.acc_svc, client_ip, email, code, ticket, &detail);
        jdoc_free(&doc);
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, email_copy, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"reset_ticket\":");
        hbuf_put_json_str(&b, ticket);
        hbuf_puts(&b, "}");
        ash_secure_zero(ticket, sizeof(ticket));
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if (strcmp(path, "/api/v1/account/reset-password/commit") == 0) {
        const char *email   = jobj_get_str(&doc, 0u, "email");
        const char *ticket  = jobj_get_str(&doc, 0u, "reset_ticket");
        const char *ver_b64 = jobj_get_str(&doc, 0u, "auth_verifier");
        const char *env_b64 = jobj_get_str(&doc, 0u, "cfg_key_envelope");
        bool replaces       = jobj_get_bool(&doc, 0u, "replaces_cfg_key", true);
        bool keep           = jobj_get_bool(&doc, 0u, "keep_signed_in", true);
        char email_copy[ASH_ACC_EMAIL_MAX] = { 0 };
        copy_jstr(&doc, 0u, "email", email_copy, sizeof(email_copy));

        ash_acc_kdf_t kdf;
        ash_acc_device_input_t dev;
        memset(&kdf, 0, sizeof(kdf));
        memset(&dev, 0, sizeof(dev));
        uint8_t verifier[ASH_ACC_VERIFIER_LEN];
        uint8_t env_buf[ASH_ACC_ENV_MAX];
        size_t env_len = 0u;

        bool parse_ok = extract_kdf(&doc, jobj_get(&doc, 0u, "kdf"), &kdf) &&
                        extract_device(&doc, jobj_get(&doc, 0u, "device"), &dev) &&
                        (ver_b64 != NULL) && ash_base64_decode_exact(ver_b64, verifier, sizeof(verifier)) &&
                        (env_b64 != NULL) && ash_http_base64_decode(env_b64, env_buf, sizeof(env_buf), &env_len) &&
                        (env_len > 0u);
        if (!parse_ok) {
            jdoc_free(&doc);
            ash_secure_zero(verifier, sizeof(verifier));
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Missing or invalid fields", NULL);
            return;
        }
        ash_acc_auth_result_t res;
        ash_acc_err_detail_t detail;
        memset(&res, 0, sizeof(res));
        memset(&detail, 0, sizeof(detail));
        ash_acc_err_t err = ash_account_reset_commit(srv->cfg.acc_svc, client_ip, email, ticket, &kdf,
                                                     verifier, env_buf, (uint16_t)env_len, replaces, &dev, keep,
                                                     &res, &detail);
        jdoc_free(&doc);
        ash_secure_zero(verifier, sizeof(verifier));
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, email_copy, dev.device_id);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        append_auth_json(&b, &res);
        ash_secure_zero(&res, sizeof(res));
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    if (strcmp(path, "/api/v1/account/change-password") == 0) {
        const char *old_b64 = jobj_get_str(&doc, 0u, "auth_verifier_old");
        const char *new_b64 = jobj_get_str(&doc, 0u, "auth_verifier_new");
        const char *env_b64 = jobj_get_str(&doc, 0u, "cfg_key_envelope_new");
        ash_acc_kdf_t kdf_new = { 0 };
        uint8_t ver_old[ASH_ACC_VERIFIER_LEN];
        uint8_t ver_new[ASH_ACC_VERIFIER_LEN];
        uint8_t env_new[ASH_ACC_ENV_MAX];
        size_t env_len = 0u;

        bool parse_ok = extract_kdf(&doc, jobj_get(&doc, 0u, "kdf_new"), &kdf_new) &&
                        (old_b64 != NULL) && ash_base64_decode_exact(old_b64, ver_old, sizeof(ver_old)) &&
                        (new_b64 != NULL) && ash_base64_decode_exact(new_b64, ver_new, sizeof(ver_new)) &&
                        (env_b64 != NULL) && ash_http_base64_decode(env_b64, env_new, sizeof(env_new), &env_len) &&
                        (env_len > 0u);
        jdoc_free(&doc);
        if (!parse_ok) {
            ash_secure_zero(ver_old, sizeof(ver_old));
            ash_secure_zero(ver_new, sizeof(ver_new));
            send_json_error(sock, 400, "Bad Request", "invalid_request", "Missing or invalid fields", NULL);
            return;
        }

        uint32_t out_epoch = 0u;
        ash_acc_err_detail_t detail = { 0 };
        ash_acc_err_t err = ash_account_change_password(srv->cfg.acc_svc, client_ip, bearer, ver_old,
                                                        &kdf_new, ver_new, env_new, (uint16_t)env_len,
                                                        &out_epoch, &detail);
        ash_secure_zero(ver_old, sizeof(ver_old));
        ash_secure_zero(ver_new, sizeof(ver_new));
        if (err != ASH_ACC_OK) {
            audit_acc_err(srv, err, client_ip, NULL, NULL);
            send_acc_error(sock, err, &detail);
            return;
        }
        hbuf_t b = { 0 };
        hbuf_puts(&b, "{\"cfg_key_epoch\":");
        hbuf_put_u64(&b, out_epoch);
        hbuf_puts(&b, "}");
        send_json_ok(sock, &b);
        hbuf_free(&b);
        return;
    }

    jdoc_free(&doc);
    send_json_error(sock, 404, "Not Found", "not_found", "Endpoint not found", NULL);
}

/* ---------------- Connection Worker & Accept Loop ---------------- */

static void set_sock_timeout_ms(ash_sock_t s, int opt, uint32_t ms) {
#ifdef _WIN32
    DWORD tv = (DWORD)ms;
    (void)setsockopt(s, SOL_SOCKET, opt, (const char *)&tv, (int)sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec  = (time_t)(ms / 1000u);
    tv.tv_usec = (suseconds_t)((ms % 1000u) * 1000u);
    (void)setsockopt(s, SOL_SOCKET, opt, &tv, (socklen_t)sizeof(tv));
#endif
}

static void set_conn_timeouts(ash_sock_t s) {
#ifdef _WIN32
    /* Clear inherited FIONBIO from listening socket so SO_RCVTIMEO/SO_SNDTIMEO take effect */
    u_long nonblock = 0UL;
    (void)ioctlsocket(s, (long)FIONBIO, &nonblock);
#endif
    set_sock_timeout_ms(s, SO_SNDTIMEO, HTTP_IO_TIMEOUT_MS);
}

/* The per-call recv timeout alone lets a peer trickling one byte per timeout hold a worker for hours, so each recv is
 * also capped by what is left of the whole-request deadline. Returns <= 0 once the deadline has passed. */
static int recv_by_deadline(ash_sock_t s, char *buf, size_t len, uint64_t deadline_us) {
    const uint64_t now_us = ash_now_us();
    if (now_us >= deadline_us) {
#ifndef _WIN32
        errno = ETIMEDOUT; /* callers retry on a stale EINTR */
#endif
        return -1;
    }
    const uint64_t left_ms = ((deadline_us - now_us) + 999ULL) / 1000ULL;
    set_sock_timeout_ms(s, SO_RCVTIMEO, (left_ms < HTTP_IO_TIMEOUT_MS) ? (uint32_t)left_ms : HTTP_IO_TIMEOUT_MS);
#ifdef _WIN32
    return recv(s, buf, (int)len, 0);
#else
    return (int)recv(s, buf, len, 0);
#endif
}

static bool parse_content_length_str(const char *s, size_t *out) {
    if ((s == NULL) || (*s == '\0')) return false;
    uint64_t acc = 0ULL;
    for (size_t i = 0u; s[i] != '\0'; ++i) {
        if ((s[i] < '0') || (s[i] > '9')) return false;
        uint64_t dig = (uint64_t)(uint8_t)(s[i] - '0');
        if (acc > ((UINT64_MAX - dig) / 10ULL)) return false;
        acc = (acc * 10ULL) + dig;
    }
    if (acc > (uint64_t)SIZE_MAX) return false;
    *out = (size_t)acc;
    return true;
}

static void handle_client_socket(ash_http_account_t *srv, ash_sock_t sock, const ash_ep_t *peer) {
    set_conn_timeouts(sock);
    const uint64_t deadline_us = ash_now_us() + ((uint64_t)srv->cfg.request_deadline_ms * 1000ULL);

    char hdr_buf[HTTP_MAX_HEADER_BYTES + 1u];
    size_t hdr_used = 0u;
    size_t hdr_end = 0u;
    bool found_end = false;

    while (!found_end && (hdr_used < HTTP_MAX_HEADER_BYTES)) {
        size_t space = HTTP_MAX_HEADER_BYTES - hdr_used;
        int rd = recv_by_deadline(sock, hdr_buf + hdr_used, space, deadline_us);
        if (rd <= 0) {
#ifndef _WIN32
            if ((rd < 0) && (errno == EINTR)) continue;
#endif
            return;
        }
        hdr_used += (size_t)rd;
        hdr_buf[hdr_used] = '\0';
        const char *marker = strstr(hdr_buf, "\r\n\r\n");
        if (marker != NULL) {
            hdr_end = (size_t)(marker - hdr_buf) + 4u;
            found_end = true;
            break;
        }
    }

    if (!found_end) {
        send_json_error(sock, 431, "Request Header Fields Too Large", "headers_too_large",
                        "HTTP headers too large", NULL);
        return;
    }

    /* Split first line */
    char *crlf = strstr(hdr_buf, "\r\n");
    if ((crlf == NULL) || ((size_t)(crlf - hdr_buf) >= hdr_end)) {
        send_json_error(sock, 400, "Bad Request", "bad_request", "Malformed HTTP request line", NULL);
        return;
    }
    *crlf = '\0';
    char *sp1 = strchr(hdr_buf, ' ');
    char *sp2 = (sp1 != NULL) ? strchr(sp1 + 1, ' ') : NULL;
    if ((sp1 == NULL) || (sp2 == NULL) || (sp1 == hdr_buf) || (sp2 == sp1 + 1)) {
        send_json_error(sock, 400, "Bad Request", "bad_request", "Malformed HTTP request line", NULL);
        return;
    }
    *sp1 = '\0';
    *sp2 = '\0';
    const char *method = hdr_buf;
    const char *target = sp1 + 1;
    const char *ver    = sp2 + 1;
    if ((strncmp(ver, "HTTP/1.", 7u) != 0) || (strlen(method) > 12u)) {
        send_json_error(sock, 400, "Bad Request", "bad_request", "Unsupported HTTP version or method", NULL);
        return;
    }

    char path[512];
    const char *query = "";
    const char *qmark = strchr(target, '?');
    size_t plen = (qmark != NULL) ? (size_t)(qmark - target) : strlen(target);
    if ((plen == 0u) || (plen >= sizeof(path)) || (target[0] != '/')) {
        send_json_error(sock, 400, "Bad Request", "bad_request", "Invalid request target", NULL);
        return;
    }
    memcpy(path, target, plen);
    path[plen] = '\0';
    if (qmark != NULL) query = qmark + 1;

    /* Parse headers */
    bool has_cl = false;
    size_t content_len = 0u;
    bool chunked = false;
    bool has_if_match = false;
    uint64_t if_match_ver = 0ULL;
    char bearer[128] = "";
    char xff[256] = "";
    char xreal[128] = "";

    char *cur = crlf + 2;
    char *hdr_stop = hdr_buf + hdr_end - 2u;
    while (cur < hdr_stop) {
        char *next = strstr(cur, "\r\n");
        if (next == NULL) break;
        *next = '\0';
        char *colon = strchr(cur, ':');
        if (colon != NULL) {
            *colon = '\0';
            const char *hname = cur;
            const char *hval = colon + 1;
            while ((*hval == ' ') || (*hval == '\t')) ++hval;
            size_t hlen = strlen(hval);
            while ((hlen > 0u) && ((hval[hlen - 1u] == ' ') || (hval[hlen - 1u] == '\t'))) {
                --hlen;
            }

            char val_clean[512];
            if (hlen >= sizeof(val_clean)) hlen = sizeof(val_clean) - 1u;
            memcpy(val_clean, hval, hlen);
            val_clean[hlen] = '\0';

            if (ascii_ci_eq(hname, "Content-Length")) {
                size_t parsed_cl = 0u;
                if (!parse_content_length_str(val_clean, &parsed_cl) || (has_cl && (parsed_cl != content_len))) {
                    send_json_error(sock, 400, "Bad Request", "bad_request", "Invalid Content-Length", NULL);
                    return;
                }
                has_cl = true;
                content_len = parsed_cl;
            } else if (ascii_ci_eq(hname, "Transfer-Encoding")) {
                if (ascii_ci_contains(val_clean, "chunked")) chunked = true;
            } else if (ascii_ci_eq(hname, "Authorization")) {
                if ((hlen > 7u) &&
                    (ascii_lower((uint8_t)val_clean[0]) == 'b') &&
                    (ascii_lower((uint8_t)val_clean[1]) == 'e') &&
                    (ascii_lower((uint8_t)val_clean[2]) == 'a') &&
                    (ascii_lower((uint8_t)val_clean[3]) == 'r') &&
                    (ascii_lower((uint8_t)val_clean[4]) == 'e') &&
                    (ascii_lower((uint8_t)val_clean[5]) == 'r') &&
                    (val_clean[6] == ' ')) {
                    size_t blen = hlen - 7u;
                    if (blen >= sizeof(bearer)) blen = sizeof(bearer) - 1u;
                    memcpy(bearer, val_clean + 7u, blen);
                    bearer[blen] = '\0';
                }
            } else if (ascii_ci_eq(hname, "X-Forwarded-For")) {
                size_t xlen = (hlen < sizeof(xff)) ? hlen : (sizeof(xff) - 1u);
                memcpy(xff, val_clean, xlen);
                xff[xlen] = '\0';
            } else if (ascii_ci_eq(hname, "X-Real-IP")) {
                size_t rlen = (hlen < sizeof(xreal)) ? hlen : (sizeof(xreal) - 1u);
                memcpy(xreal, val_clean, rlen);
                xreal[rlen] = '\0';
            } else if (ascii_ci_eq(hname, "If-Match")) {
                const char *vp = val_clean;
                size_t vlen = hlen;
                if ((vlen >= 2u) && (vp[0] == '"') && (vp[vlen - 1u] == '"')) {
                    vp++;
                    vlen -= 2u;
                }
                if ((vlen >= 1u) && ((vp[0] == 'v') || (vp[0] == 'V'))) {
                    vp++;
                    vlen--;
                }
                if (vlen > 0u) {
                    bool ok_num = true;
                    uint64_t acc = 0ULL;
                    for (size_t i = 0u; i < vlen; ++i) {
                        if ((vp[i] < '0') || (vp[i] > '9')) { ok_num = false; break; }
                        uint64_t dig = (uint64_t)(uint8_t)(vp[i] - '0');
                        if (acc > ((UINT64_MAX - dig) / 10ULL)) { ok_num = false; break; }
                        acc = (acc * 10ULL) + dig;
                    }
                    if (ok_num) {
                        has_if_match = true;
                        if_match_ver = acc;
                    }
                }
            }
        }
        cur = next + 2;
    }

    if (chunked) {
        send_json_error(sock, 400, "Bad Request", "bad_request", "Chunked encoding unsupported", NULL);
        return;
    }

    size_t max_body = (strncmp(path, "/api/v1/sync/", 13u) == 0)
                    ? (size_t)ASH_HTTP_SYNC_MAX_BODY_BYTES
                    : (size_t)ASH_HTTP_ACC_MAX_BODY_BYTES;
    if (content_len > max_body) {
        send_json_error(sock, 413, "Payload Too Large", "payload_too_large",
                        "Request body exceeds maximum size", NULL);
        return;
    }

    char *body = NULL;
    if (content_len > 0u) {
        body = (char *)malloc(content_len + 1u);
        if (body == NULL) {
            send_json_error(sock, 500, "Internal Server Error", "storage_error", "Out of memory", NULL);
            return;
        }
        size_t already = hdr_used - hdr_end;
        if (already > content_len) already = content_len;
        if (already > 0u) memcpy(body, hdr_buf + hdr_end, already);
        size_t got = already;
        while (got < content_len) {
            size_t rem = content_len - got;
            int rd = recv_by_deadline(sock, body + got, rem, deadline_us);
            if (rd <= 0) {
#ifndef _WIN32
                if ((rd < 0) && (errno == EINTR)) continue;
#endif
                ash_secure_zero(body, got);
                free(body);
                return;
            }
            got += (size_t)rd;
        }
        body[content_len] = '\0';
    }

    char client_ip[64];
    ash_http_account_resolve_client_ip(peer, &srv->cfg.trusted_proxy, srv->cfg.trust_loopback_proxy,
                                       xff, xreal, client_ip, sizeof(client_ip));

    handle_account_request(srv, sock, method, path, query, client_ip, bearer,
                           has_if_match, if_match_ver, body, content_len);

    if (body != NULL) {
        ash_secure_zero(body, content_len);
        free(body);
    }
    ash_secure_zero(bearer, sizeof(bearer));
}

static void worker_thread_fn(void *arg) {
    ash_http_account_t *srv = (ash_http_account_t *)arg;
    for (;;) {
        ash_mutex_lock(&srv->q_mu);
        while ((srv->q_count == 0u) && !srv->stopping) {
            ash_cond_wait(&srv->q_cond, &srv->q_mu);
        }
        if ((srv->q_count == 0u) && srv->stopping) {
            ash_mutex_unlock(&srv->q_mu);
            break;
        }
        ash_sock_t s = srv->q_socks[srv->q_head];
        ash_ep_t peer = srv->q_peers[srv->q_head];
        srv->q_head = (srv->q_head + 1u) % HTTP_QUEUE_CAP;
        srv->q_count--;
        ash_mutex_unlock(&srv->q_mu);

        handle_client_socket(srv, s, &peer);
        ash_sock_close(s);
    }
}

static void accept_thread_fn(void *arg) {
    ash_http_account_t *srv = (ash_http_account_t *)arg;
    uint64_t last_tick_us = ash_now_us();

    for (;;) {
        ash_mutex_lock(&srv->q_mu);
        bool stop = srv->stopping;
        ash_mutex_unlock(&srv->q_mu);
        if (stop) break;

#ifdef _WIN32
        WSAPOLLFD pfd;
        pfd.fd      = srv->listen_fd;
        pfd.events  = POLLRDNORM;
        pfd.revents = 0;
        int rc = WSAPoll(&pfd, 1u, 50);
#else
        struct pollfd pfd;
        pfd.fd      = srv->listen_fd;
        pfd.events  = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1u, 50);
#endif
        if (rc > 0) {
            for (;;) {
                struct sockaddr_storage ss;
                socklen_t sl = (socklen_t)sizeof(ss);
                ash_sock_t c = accept(srv->listen_fd, (struct sockaddr *)&ss, &sl);
                if (c == ASH_INVALID_SOCK) break;
                ash_ep_t peer;
                ash_ep_from_sockaddr(&ss, 6u, &peer);

                ash_mutex_lock(&srv->q_mu);
                if (srv->stopping || (srv->q_count >= HTTP_QUEUE_CAP)) {
                    ash_mutex_unlock(&srv->q_mu);
                    static const char k_busy[] = "{\"error\":\"server_busy\",\"message\":\"Queue full\"}";
                    send_http_response(c, 503, "Service Unavailable", "application/json; charset=utf-8",
                                       k_busy, sizeof(k_busy) - 1u);
                    ash_sock_close(c);
                } else {
                    srv->q_socks[srv->q_tail] = c;
                    srv->q_peers[srv->q_tail] = peer;
                    srv->q_tail = (srv->q_tail + 1u) % HTTP_QUEUE_CAP;
                    srv->q_count++;
                    ash_cond_signal(&srv->q_cond);
                    ash_mutex_unlock(&srv->q_mu);
                }
            }
        }

        uint64_t now_us = ash_now_us();
        if ((now_us > last_tick_us) && ((now_us - last_tick_us) >= 250000ULL)) {
            last_tick_us = now_us;
            ash_account_tick(srv->cfg.acc_svc);
        }
    }
}

void ash_http_account_cfg_defaults(ash_http_account_cfg_t *cfg) {
    if (cfg == NULL) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->bind_ip              = "127.0.0.1";
    cfg->trust_loopback_proxy = true;
}

ash_http_account_t *ash_http_account_start(const ash_http_account_cfg_t *cfg) {
    if ((cfg == NULL) || (cfg->acc_svc == NULL) || (cfg->port == 0u)) return NULL;

    ash_http_account_t *srv = (ash_http_account_t *)calloc(1u, sizeof(ash_http_account_t));
    if (srv == NULL) return NULL;
    srv->cfg = *cfg;
    if (srv->cfg.request_deadline_ms == 0u) srv->cfg.request_deadline_ms = HTTP_REQUEST_DEADLINE_MS;
    srv->listen_fd = ASH_INVALID_SOCK;
    snprintf(srv->terms_url, sizeof(srv->terms_url), "%s",
             (cfg->terms_url != NULL && cfg->terms_url[0] != '\0') ? cfg->terms_url : "/terms");
    snprintf(srv->privacy_url, sizeof(srv->privacy_url), "%s",
             (cfg->privacy_url != NULL && cfg->privacy_url[0] != '\0') ? cfg->privacy_url : "/privacy");

    const char *bind_ip = (cfg->bind_ip != NULL && cfg->bind_ip[0] != '\0') ? cfg->bind_ip : "127.0.0.1";
    uint16_t req_port = (cfg->port == 65535u) ? 0u : cfg->port;
    srv->listen_fd = ash_tcp_listen(bind_ip, req_port, false, 256);
    if (srv->listen_fd == ASH_INVALID_SOCK) {
        free(srv);
        return NULL;
    }
    srv->bound_port = ash_sock_bound_port(srv->listen_fd);

    ash_mutex_init(&srv->q_mu);
    ash_cond_init(&srv->q_cond);

    for (uint32_t i = 0u; i < HTTP_WORKERS; ++i) {
        if (!ash_thread_start(&srv->worker_threads[i], worker_thread_fn, srv, -1)) {
            ash_http_account_stop(srv);
            return NULL;
        }
        srv->workers_started++;
    }

    if (!ash_thread_start(&srv->accept_thread, accept_thread_fn, srv, -1)) {
        ash_http_account_stop(srv);
        return NULL;
    }
    srv->accept_started = true;
    return srv;
}

void ash_http_account_stop(ash_http_account_t *srv) {
    if (srv == NULL) return;
    ash_mutex_lock(&srv->q_mu);
    srv->stopping = true;
    ash_cond_broadcast(&srv->q_cond);
    ash_mutex_unlock(&srv->q_mu);

    if (srv->accept_started) {
        ash_thread_join(&srv->accept_thread);
        srv->accept_started = false;
    }
    for (uint32_t i = 0u; i < srv->workers_started; ++i) {
        ash_thread_join(&srv->worker_threads[i]);
    }
    srv->workers_started = 0u;

    while (srv->q_count > 0u) {
        ash_sock_close(srv->q_socks[srv->q_head]);
        srv->q_head = (srv->q_head + 1u) % HTTP_QUEUE_CAP;
        srv->q_count--;
    }

    if (srv->listen_fd != ASH_INVALID_SOCK) {
        ash_sock_close(srv->listen_fd);
        srv->listen_fd = ASH_INVALID_SOCK;
    }

    ash_cond_destroy(&srv->q_cond);
    ash_mutex_destroy(&srv->q_mu);
    free(srv);
}

uint16_t ash_http_account_port(const ash_http_account_t *srv) {
    return (srv != NULL) ? srv->bound_port : 0u;
}
