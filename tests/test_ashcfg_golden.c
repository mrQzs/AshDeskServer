#include "ash_cfg.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int line_number;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            fprintf(stderr, "FAIL %s:%d (golden line %d): %s\n",              \
                    __FILE__, __LINE__, line_number, #condition);               \
            ++failures;                                                         \
        }                                                                       \
    } while (0)

static bool copy_field(char *dst, size_t cap, const char *src, bool *present) {
    *present = strcmp(src, "~") != 0;
    if (!*present) return true;
    const size_t len = strlen(src);
    if (len >= cap) return false;
    memcpy(dst, src, len + 1u);
    return true;
}

int main(void) {
    FILE *file = fopen(ASHCFG_GOLDEN_PATH, "rb");
    if (file == NULL) {
        fprintf(stderr, "cannot open %s\n", ASHCFG_GOLDEN_PATH);
        return 1;
    }

    char line[2048];
    int enc_cases = 0, noenc_cases = 0, nodec_cases = 0;
    while (fgets(line, sizeof line, file) != NULL) {
        ++line_number;
        const size_t length = strlen(line);
        if (length == sizeof line - 1u && line[length - 1u] != '\n' && !feof(file)) {
            CHECK(false);
            break;
        }
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '#' || line[0] == '\0') continue;

        char *columns[8];
        size_t count = 0u;
        char *cursor = line;
        for (;;) {
            if (count == sizeof columns / sizeof columns[0]) {
                count = 0u;
                break;
            }
            columns[count++] = cursor;
            char *tab = strchr(cursor, '\t');
            if (tab == NULL) break;
            *tab = '\0';
            cursor = tab + 1;
        }

        CHECK(count != 0u);
        if (count == 0u) continue;
        if (strcmp(columns[0], "NODEC") == 0) {
            CHECK(count == 2u);
            ++nodec_cases;
            continue;
        }
        const bool encode = strcmp(columns[0], "ENC") == 0;
        CHECK(encode || strcmp(columns[0], "NOENC") == 0);
        CHECK(count == (encode ? 6u : 5u));
        if (count != (encode ? 6u : 5u)) continue;

        ash_cfg_t cfg;
        memset(&cfg, 0, sizeof cfg);
        CHECK(copy_field(cfg.rv, sizeof cfg.rv, columns[1], &cfg.has_rv));
        CHECK(copy_field(cfg.relay, sizeof cfg.relay, columns[2], &cfg.has_relay));
        CHECK(copy_field(cfg.key, sizeof cfg.key, columns[3], &cfg.has_key));
        CHECK(copy_field(cfg.api, sizeof cfg.api, columns[4], &cfg.has_api));
        char output[2048];
        const bool encoded = ash_cfg_encode_ashcfg1(&cfg, output, sizeof output);
        if (encode) {
            CHECK(encoded);
            CHECK(strcmp(output, columns[5]) == 0);
            for (const char *p = output; *p != '\0'; ++p) {
                CHECK(*p != '+' && *p != '/' && *p != '=');
            }
            ++enc_cases;
        } else {
            CHECK(!encoded);
            ++noenc_cases;
        }
    }
    if (ferror(file)) {
        fprintf(stderr, "error reading %s\n", ASHCFG_GOLDEN_PATH);
        ++failures;
    }
    fclose(file);
    CHECK(enc_cases == 7 && noenc_cases == 5 && nodec_cases == 4);

    ash_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    CHECK(!ash_cfg_encode_ashcfg1(&cfg, line, sizeof line));
    cfg.has_rv = true;
    memcpy(cfg.rv, "rv.example.com", sizeof "rv.example.com");
    CHECK(!ash_cfg_encode_ashcfg1(&cfg, line, 8u));
    CHECK(line[0] == '\0');
    CHECK(!ash_cfg_encode_ashcfg1(NULL, line, sizeof line));
    CHECK(line[0] == '\0');
    return failures == 0 ? 0 : 1;
}
