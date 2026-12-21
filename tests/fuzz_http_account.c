/* libFuzzer target for the account/sync HTTP listener. Every input becomes one real TCP exchange with a live
 * ash_http_account over loopback, so the request parser, the JSON parser and all route handlers are exercised.
 *
 * The first input byte picks the shape:
 *   bit 7 set   - the rest is sent verbatim (request line, header and framing parsing)
 *   bit 7 clear - the rest is the body of one valid route (low bits select it) with correct headers, a live
 *                 access token and a fresh X-Forwarded-For (JSON parsing and handlers past authentication)
 *
 * Invariants on every input: the server ends the connection within 5 s of our half-close, and whatever it
 * says is an HTTP/1.x response that is not a 5xx. A crash, sanitizer report, hang or 5xx is a finding.
 *
 * Build (Linux, clang):
 *   cmake -S . -B out/fuzz -G Ninja -DCMAKE_C_COMPILER=clang -DASH_FUZZ=ON
 *   cmake --build out/fuzz --target fuzz_http_account
 * Run:
 *   mkdir -p out/fuzz/corpus
 *   out/fuzz/fuzz_http_account -dict=tests/fuzz_http_account.dict -max_len=70000 -max_total_time=60 out/fuzz/corpus
 */
#include "ash_account.h"
#include "ash_common.h"
#include "ash_http_account.h"

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define FUZZ_MAX_INPUT 70000u
#define FUZZ_REPLY_CAP 65536u

typedef struct {
    const char *method;
    const char *path;
    bool        auth;
} fuzz_route_t;

static const fuzz_route_t k_routes[] = {
    { "POST",   "/api/v1/account/send-code",             false },
    { "POST",   "/api/v1/account/prelogin",              false },
    { "POST",   "/api/v1/account/register",              false },
    { "POST",   "/api/v1/account/login",                 false },
    { "POST",   "/api/v1/account/token/refresh",         false },
    { "POST",   "/api/v1/account/reset-password/verify", false },
    { "POST",   "/api/v1/account/reset-password/commit", false },
    { "POST",   "/api/v1/account/change-password",       true  },
    { "POST",   "/api/v1/account/logout",                true  },
    { "GET",    "/api/v1/account/devices",               true  },
    { "DELETE", "/api/v1/account/devices/fuzz-dev",      true  },
    { "GET",    "/api/v1/sync/devices",                  true  },
    { "PUT",    "/api/v1/sync/devices/00000000-0000-4000-8000-000000000001", true },
    { "GET",    "/api/v1/sync/settings/basic",           true  },
    { "PUT",    "/api/v1/sync/settings/basic",           true  },
    { "PUT",    "/api/v1/sync/settings/advanced",        true  },
    { "GET",    "/api/v1/sync/secrets",                  true  },
    { "PUT",    "/api/v1/sync/secrets/00000000-0000-4000-8000-000000000002", true },
    { "GET",    "/api/v1/sync/secrets/envelope",         true  },
    { "PUT",    "/api/v1/sync/secrets/envelope",         true  },
    { "DELETE", "/api/v1/sync/secrets",                  true  },
    { "POST",   "/api/v1/sync/rotate-cfg-key",           true  },
};

static _Atomic uint64_t    g_now_ms = 1700000000000ULL;
static char                g_code[16];
static ash_account_svc_t  *g_svc;
static ash_http_account_t *g_http;
static uint16_t            g_port;
static char                g_access[ASH_ACC_TOKEN_STR_MAX];
static uint64_t            g_seq;

static void die(const char *what) {
    fprintf(stderr, "fuzz_http_account: %s\n", what);
    abort();
}

static uint64_t now_cb(void *ctx) {
    (void)ctx;
    return atomic_load(&g_now_ms);
}

static void otp_cb(const char *email, ash_acc_otp_purpose_t purpose, const char *code6, void *ctx) {
    (void)email;
    (void)purpose;
    (void)ctx;
    snprintf(g_code, sizeof(g_code), "%s", (code6 != NULL) ? code6 : "");
}

static bool new_session(void) {
    const uint64_t n = ++g_seq;
    char email[64];
    char ip[32];
    snprintf(email, sizeof(email), "fz%llu@example.com", (unsigned long long)n);
    snprintf(ip, sizeof(ip), "198.18.%u.%u", (unsigned)((n >> 8u) & 255u), (unsigned)(n & 255u));

    ash_acc_kdf_t kdf;
    memset(&kdf, 0, sizeof(kdf));
    kdf.alg   = ASH_ACC_KDF_ALG_ARGON2ID;
    kdf.m_kib = ASH_ACC_KDF_MEM_DEF_KIB;
    kdf.t     = ASH_ACC_KDF_ITER_DEF;
    kdf.p     = ASH_ACC_KDF_PAR_DEF;
    memset(kdf.salt, 0x11, sizeof(kdf.salt));

    uint8_t ver[ASH_ACC_VERIFIER_LEN];
    memset(ver, 0x22, sizeof(ver));
    const uint8_t env[12] = { 1, 2, 3 };
    ash_acc_device_input_t dev;
    memset(&dev, 0, sizeof(dev));
    snprintf(dev.device_id, sizeof(dev.device_id), "fuzz-dev");
    snprintf(dev.device_name, sizeof(dev.device_name), "Fuzz");
    snprintf(dev.platform, sizeof(dev.platform), "linux");

    uint32_t cooldown = 0u;
    uint32_t ttl = 0u;
    ash_acc_err_detail_t detail;
    memset(&detail, 0, sizeof(detail));
    if (ash_account_send_code(g_svc, ip, email, ASH_ACC_PURPOSE_REGISTER, &cooldown, &ttl, &detail) != ASH_ACC_OK) {
        return false;
    }
    ash_acc_auth_result_t auth;
    memset(&auth, 0, sizeof(auth));
    if (ash_account_register(g_svc, ip, email, g_code, &kdf, ver, env, (uint16_t)sizeof(env), 1u, &dev, true,
                             &auth, &detail) != ASH_ACC_OK) {
        return false;
    }
    snprintf(g_access, sizeof(g_access), "%s", auth.access_token);
    return true;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    (void)signal(SIGPIPE, SIG_IGN);
    if (!ash_net_init()) die("ash_net_init failed");

    ash_account_cfg_t acfg;
    ash_account_cfg_defaults(&acfg);
    acfg.pbkdf2_iters           = 1000u;
    acfg.allow_otp_without_smtp = true;
    acfg.now_ms_fn              = now_cb;
    acfg.on_otp_issued          = otp_cb;
    g_svc = ash_account_create(&acfg);
    if (g_svc == NULL) die("ash_account_create failed");

    ash_http_account_cfg_t hcfg;
    ash_http_account_cfg_defaults(&hcfg);
    hcfg.port    = 65535u;
    hcfg.acc_svc = g_svc;
    g_http       = ash_http_account_start(&hcfg);
    if (g_http == NULL) die("ash_http_account_start failed");
    g_port = ash_http_account_port(g_http);
    if (!new_session()) die("initial session failed");
    return 0;
}

/* Returns the reply length (0 when the server closed without a reply); aborts if the connection never ends. */
static size_t exchange(const uint8_t *req, size_t len, char *reply) {
    const int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0u;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(g_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        const int err = errno;
        close(s);
        if (err == ECONNREFUSED) die("listener stopped accepting connections");
        return 0u;
    }
    struct timeval tv = { 5, 0 };
    (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
    const struct linger lg = { 1, 0 };
    (void)setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, (socklen_t)sizeof(lg));

    size_t off = 0u;
    while (off < len) {
        const ssize_t wr = send(s, req + off, len - off, MSG_NOSIGNAL);
        if (wr <= 0) break;
        off += (size_t)wr;
    }
    (void)shutdown(s, SHUT_WR);

    size_t got = 0u;
    for (;;) {
        char tmp[4096];
        const ssize_t rd = recv(s, tmp, sizeof(tmp), 0);
        if (rd > 0) {
            const size_t room = FUZZ_REPLY_CAP - got;
            const size_t take = ((size_t)rd < room) ? (size_t)rd : room;
            memcpy(reply + got, tmp, take);
            got += take;
            continue;
        }
        if ((rd < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK))) die("connection still open 5 s after half-close");
        break;
    }
    close(s);
    reply[got] = '\0';
    return got;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if ((size == 0u) || (size > FUZZ_MAX_INPUT)) return 0;

    /* Tokens last 1 h; one fuzzed second per input, and a dead session (logout, device removal) is replaced */
    atomic_fetch_add(&g_now_ms, 1000ULL);
    if (ash_account_authenticate(g_svc, g_access, NULL, NULL, NULL) != ASH_ACC_OK) {
        if (!new_session()) die("session renewal failed");
    }

    static uint8_t req[FUZZ_MAX_INPUT + 1024u];
    static char    reply[FUZZ_REPLY_CAP + 1u];
    const uint8_t  mode = data[0];
    const uint8_t *rest = data + 1;
    const size_t   rest_len = size - 1u;
    size_t         req_len = 0u;

    if ((mode & 0x80u) != 0u) {
        memcpy(req, rest, rest_len);
        req_len = rest_len;
    } else {
        const fuzz_route_t *rt = &k_routes[mode % (sizeof(k_routes) / sizeof(k_routes[0]))];
        const uint64_t n = g_seq + atomic_load(&g_now_ms);
        int head = snprintf((char *)req, 1024u,
                            "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
                            "X-Forwarded-For: 10.%u.%u.%u\r\n",
                            rt->method, rt->path,
                            (unsigned)((n >> 16u) & 255u), (unsigned)((n >> 8u) & 255u), (unsigned)(n & 255u));
        if (rt->auth) {
            head += snprintf((char *)req + head, 1024u - (size_t)head, "Authorization: Bearer %s\r\n", g_access);
        }
        head += snprintf((char *)req + head, 1024u - (size_t)head,
                         "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n", rest_len);
        memcpy(req + head, rest, rest_len);
        req_len = (size_t)head + rest_len;
    }

    const size_t got = exchange(req, req_len, reply);
    if (got > 0u) {
        if ((got < 12u) || (memcmp(reply, "HTTP/1.", 7u) != 0)) die("reply is not an HTTP/1.x response");
        if (atoi(reply + 9) >= 500) {
            fprintf(stderr, "fuzz_http_account: 5xx reply: %.*s\n", 64, reply);
            abort();
        }
    }
    return 0;
}
