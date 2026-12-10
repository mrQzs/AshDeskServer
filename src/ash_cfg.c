#include "ash_cfg.h"

#include "ash_crypto.h"

#include <stdio.h>
#include <string.h>

#define ASHCFG_PREFIX "ashcfg1_"

static bool parse_port(const char *text, unsigned *port) {
    if (*text == '\0') return false;
    unsigned value = 0u;
    for (const char *p = text; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') return false;
        value = (value * 10u) + (unsigned)(*p - '0');
        if (value > 65535u) return false;
    }
    if (value == 0u) return false;
    *port = value;
    return true;
}

static bool valid_hostport_or_empty(const char *value) {
    if (value[0] == '\0') return true;

    char host[ASH_CFG_FIELD_MAX];
    unsigned port = 44200u;
    if (value[0] == '[') {
        const char *close = strchr(value + 1, ']');
        if (close == NULL || close == value + 1 ||
            memchr(value + 1, '[', (size_t)(close - (value + 1))) != NULL) {
            return false;
        }
        const size_t host_len = (size_t)(close - (value + 1));
        if (host_len >= sizeof host) return false;
        if (close[1] == ':') {
            if (!parse_port(close + 2, &port)) return false;
        } else if (close[1] != '\0') {
            return false;
        }
        memcpy(host, value + 1, host_len);
        host[host_len] = '\0';
    } else {
        if (strchr(value, '[') != NULL || strchr(value, ']') != NULL) return false;
        const char *first = strchr(value, ':');
        const char *last = strrchr(value, ':');
        if (first != NULL && first == last) {
            const size_t host_len = (size_t)(first - value);
            if (host_len == 0u || host_len >= sizeof host || !parse_port(first + 1, &port)) {
                return false;
            }
            memcpy(host, value, host_len);
            host[host_len] = '\0';
        } else {
            const size_t host_len = strlen(value);
            if (host_len >= sizeof host) return false;
            memcpy(host, value, host_len + 1u);
        }
    }

    for (const unsigned char *p = (const unsigned char *)host; *p != '\0'; ++p) {
        if (*p <= 0x20u || *p == '"' || *p == '?' || *p == '&' ||
            *p == '/' || *p == '\\' || *p == '@') {
            return false;
        }
    }
    return strlen(host) <= 253u && port <= 65535u;
}

static bool valid_api_or_empty(const char *value) {
    if (value[0] == '\0') return true;
    const char *authority = NULL;
    if (strncmp(value, "https://", 8u) == 0) authority = value + 8u;
    else if (strncmp(value, "http://", 7u) == 0) authority = value + 7u;
    else return false;

    for (const unsigned char *p = (const unsigned char *)value; *p != '\0'; ++p) {
        if (*p <= 0x20u || *p > 0x7Eu || *p == '"' || *p == '\\' || *p == '#') return false;
    }

    const char *authority_end = strpbrk(authority, "/?");
    if (authority_end == NULL) authority_end = authority + strlen(authority);
    const size_t authority_len = (size_t)(authority_end - authority);
    if (authority_len == 0u || authority_len >= ASH_CFG_FIELD_MAX ||
        memchr(authority, '@', authority_len) != NULL) {
        return false;
    }

    const char *first_colon = memchr(authority, ':', authority_len);
    const char *last_colon = first_colon;
    if (last_colon != NULL) {
        for (const char *p = first_colon + 1; p < authority_end; ++p) {
            if (*p == ':') last_colon = p;
        }
    }
    if (first_colon != last_colon && authority[0] != '[') return false;

    char hostport[ASH_CFG_FIELD_MAX];
    memcpy(hostport, authority, authority_len);
    hostport[authority_len] = '\0';
    return valid_hostport_or_empty(hostport);
}

static bool append_json_field(char *json, size_t cap, size_t *used, bool *first,
                              const char *name, const char *value) {
    const int written = snprintf(json + *used, cap - *used, "%s\"%s\":\"%s\"",
                                 *first ? "" : ",", name, value);
    if (written < 0 || (size_t)written >= cap - *used) return false;
    *used += (size_t)written;
    *first = false;
    return true;
}

static size_t base64url_encode(const uint8_t *input, size_t length, char *output, size_t cap) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const size_t groups = length / 3u;
    const size_t remainder = length % 3u;
    const size_t needed = groups * 4u + (remainder == 1u ? 2u : remainder == 2u ? 3u : 0u);
    if (needed + 1u > cap) return 0u;

    size_t written = 0u;
    for (size_t i = 0u; i < length; i += 3u) {
        const size_t left = length - i;
        uint32_t bits = (uint32_t)input[i] << 16u;
        if (left >= 2u) bits |= (uint32_t)input[i + 1u] << 8u;
        if (left >= 3u) bits |= (uint32_t)input[i + 2u];
        output[written++] = alphabet[(bits >> 18u) & 0x3Fu];
        output[written++] = alphabet[(bits >> 12u) & 0x3Fu];
        if (left >= 2u) output[written++] = alphabet[(bits >> 6u) & 0x3Fu];
        if (left >= 3u) output[written++] = alphabet[bits & 0x3Fu];
    }
    output[written] = '\0';
    return written;
}

bool ash_cfg_encode_ashcfg1(const ash_cfg_t *cfg, char *out, size_t cap) {
    if (out != NULL && cap > 0u) out[0] = '\0';
    if (cfg == NULL || out == NULL || cap <= sizeof ASHCFG_PREFIX ||
        (!cfg->has_rv && !cfg->has_relay && !cfg->has_key && !cfg->has_api)) {
        return false;
    }
    if ((cfg->has_rv && !valid_hostport_or_empty(cfg->rv)) ||
        (cfg->has_relay && !valid_hostport_or_empty(cfg->relay)) ||
        (cfg->has_api && !valid_api_or_empty(cfg->api))) {
        return false;
    }

    char normalized_key[ASH_SKEY_B64_MAX] = "";
    if (cfg->has_key && cfg->key[0] != '\0') {
        uint8_t pub[ASH_ED25519_PUB_LEN];
        if (!ash_skey_parse_pub(cfg->key, pub)) return false;
        ash_skey_encode_pub(pub, normalized_key);
    }

    char json[1024];
    size_t used = 0u;
    bool first = true;
    json[used++] = '{';
    if ((cfg->has_rv && !append_json_field(json, sizeof json, &used, &first, "rv", cfg->rv)) ||
        (cfg->has_relay && !append_json_field(json, sizeof json, &used, &first, "relay", cfg->relay)) ||
        (cfg->has_key && !append_json_field(json, sizeof json, &used, &first, "key", normalized_key)) ||
        (cfg->has_api && !append_json_field(json, sizeof json, &used, &first, "api", cfg->api)) ||
        used + 2u > sizeof json) {
        return false;
    }
    json[used++] = '}';
    json[used] = '\0';

    const size_t prefix_len = sizeof ASHCFG_PREFIX - 1u;
    if (cap <= prefix_len) return false;
    memcpy(out, ASHCFG_PREFIX, prefix_len);
    if (base64url_encode((const uint8_t *)json, used, out + prefix_len, cap - prefix_len) == 0u) {
        out[0] = '\0';
        return false;
    }
    return true;
}
